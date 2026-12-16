"""PersonaMemoryBridge — Per-profile local memory engine built atop HoronDB.

Key properties:
  - One isolated SQLite database per profile (`<memory_home>/profiles/<profile_id>/memory.db`).
  - WAL + busy_timeout(10000) + per-bridge serialized RLock (safe under concurrent reads/writes).
  - Hard offline / local-ONNX policy via `horon_guard` (0 outbound HTTP calls).
  - Sidecar `persona_memory_meta` + `persona_memory_idempotency` tables (zero mutation to
    Horon's native tables, 100% compatible with Horon Web UI & migrations).
  - 3-tier deduplication (idempotency key -> exact hash -> text + local vector similarity).
  - Hybrid retrieval (Horon keyword + asymmetric Qwen3/BGE local ONNX semantic search)
    with importance weighting, optional tech-noise demotion, and session seen-ID dedup.
  - Atomic `state/boot-cache.json` exported for the ~15ms Node.js SessionStart/compact hook.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import ProfileConfig, is_within_dir
from .embedder import LocalEmbedderError, LocalOnnxEmbedder
from .horon_guard import OfflinePolicyError, activate_local_policy, install_horon_guard

VALID_KINDS = frozenset(
    {"preference", "relationship", "episode", "creative", "commitment", "reflection", "private"}
)
VALID_CONFIDENCES = frozenset({"confirmed", "inferred", "tentative"})
VALID_IMPORTANCES = frozenset({"high", "medium", "low"})
VALID_SOURCES = frozenset({"user_explicit", "conversation", "migration", "manual"})
VALID_VISIBILITIES = frozenset({"persona_private", "shared_candidate"})

IMPORTANCE_BOOST = {"high": 0.02, "medium": 0.0, "low": -0.02}
BOOT_SEARCH_PENALTY_SEMANTIC = -0.06
BOOT_SEARCH_PENALTY_KEYWORD = -0.02
TECH_WORK_WORLD_PENALTY = -0.18
TECH_DAILY_LEAK_PENALTY = -0.10
NON_TECH_PROTECTED_KINDS = frozenset(
    {"relationship", "reflection", "preference", "private", "creative"}
)
TECH_NOISE_RE = re.compile(
    r"技术|调试|报错|修复|接口|配置|依赖|环境变量|命令行|脚本|重构|"
    r"\b(?:bug|error|traceback|api|mcp|python|sqlite|onnx|lora|comfyui|git|npm|uv|wal)\b",
    re.IGNORECASE,
)
BACKUP_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.db$")
POSITIVE_POLARITY_RE = re.compile(
    r"喜欢|爱吃|爱喝|习惯|总是|想要|答应|约定|约好|最爱|常用|支持|接受",
    re.IGNORECASE,
)
NEGATIVE_POLARITY_RE = re.compile(
    r"不喜欢|讨厌|不爱|不再|戒掉|忌口|过敏|避免|取消|改掉|不想|拒绝|反感|不吃|不喝|放弃",
    re.IGNORECASE,
)
_HAS_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_ASCII_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,}", re.IGNORECASE)
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
_CJK_SPLIT_RE = re.compile(
    r"(?:的时候|怎么样|为什么|是不是|能不能|有没有|怎么办|什么时候|"
    r"应该|如果|因为|所以|但是|还是|或者|已经|一下|一个|一些|怎么|什么|时候|"
    r"那些|这些|那个|这个|哪里|多少|可以|需要|其实|感觉|觉得|好像|有点|自己|别人|"
    r"[的了吗呢吧啊呀么在是有就也都把被给对和与跟到从向让会要去来着过他她它我你咱们])+"
)
_CJK_WEAK_BIGRAMS = frozenset(
    {
        "时候", "怎么", "什么", "这样", "那样", "可以", "应该", "如果", "因为", "所以",
        "还是", "或者", "已经", "一下", "一个", "一些", "自己", "别人", "其实", "感觉",
        "觉得", "好像", "有点", "不是", "没有", "就是", "都是", "也是", "不要", "不能",
    }
)
FORBIDDEN_TAG_CHARS = frozenset({"→", "&", ":", "|"})

SIDECAR_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS persona_memory_meta (
    concept_id   INTEGER PRIMARY KEY REFERENCES concepts(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL DEFAULT 'episode',
    world        TEXT NOT NULL DEFAULT 'daily',
    source       TEXT NOT NULL DEFAULT 'conversation',
    host         TEXT NOT NULL DEFAULT 'antigravity',
    occurred_at  TEXT,
    confidence   TEXT NOT NULL DEFAULT 'confirmed',
    visibility   TEXT NOT NULL DEFAULT 'persona_private',
    importance   TEXT NOT NULL DEFAULT 'medium',
    revision     INTEGER NOT NULL DEFAULT 1,
    archived     INTEGER NOT NULL DEFAULT 0,
    cue_text     TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT '',
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS persona_memory_idempotency (
    idempotency_key TEXT PRIMARY KEY,
    concept_id      INTEGER NOT NULL REFERENCES concepts(id) ON DELETE CASCADE,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS persona_memory_kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pm_meta_world_kind
    ON persona_memory_meta(archived, world, kind);
CREATE INDEX IF NOT EXISTS idx_pm_meta_hash
    ON persona_memory_meta(content_hash);
"""

_BUSY_TIMEOUT_MS = 10000
_MAX_SESSION_SEEN = 100


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).lower()


def _content_hash(name: str, content: str, world: str) -> str:
    payload = f"{_normalize_text(world)}\n{_normalize_text(name)}\n{_normalize_text(content)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _char_bigrams(text: str) -> set[str]:
    clean = re.sub(r"\s+", "", (text or "").lower())
    if len(clean) < 2:
        return {clean} if clean else set()
    return {clean[i : i + 2] for i in range(len(clean) - 1)}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / len(a | b)


def _snippet(text: str | None, max_chars: int = 180) -> str:
    flat = " ".join((text or "").split())
    if len(flat) <= max_chars:
        return flat
    return flat[: max_chars - 1].rstrip() + "…"


def _extract_cjk_search_tokens(query: str) -> list[str]:
    """Extract deduplicated CJK + ASCII search tokens from unspaced Chinese queries (zero deps)."""
    tokens: list[str] = []
    seen: set[str] = set()

    def _push(tok: str) -> None:
        t = tok.strip().lower()
        if len(t) < 2 or t in seen or t in _CJK_WEAK_BIGRAMS:
            return
        seen.add(t)
        tokens.append(t)

    for m in _ASCII_TOKEN_RE.finditer(query):
        _push(m.group(0))

    for seg in _CJK_SPLIT_RE.split(query):
        for run_m in _CJK_RUN_RE.finditer(seg):
            run = run_m.group(0)
            n = len(run)
            if n < 2:
                continue
            if n <= 4:
                _push(run)
            if n >= 3:
                for i in range(n - 1):
                    _push(run[i : i + 2])
    return tokens


def _snippet_around(text: str, needle: str, max_chars: int = 160) -> str:
    flat = " ".join((text or "").split())
    if len(flat) <= max_chars:
        return flat
    pos = flat.lower().find(needle.lower())
    if pos < 0:
        return _snippet(flat, max_chars)
    start = max(0, pos - max_chars // 3)
    end = min(len(flat), start + max_chars)
    chunk = flat[start:end].strip()
    if start > 0:
        chunk = "…" + chunk
    if end < len(flat):
        chunk = chunk + "…"
    return chunk


def _embedding_document(name: str | None, cue: str | None, content: str | None) -> str:
    """Build a rich local-embedding document combining title, trigger cue, and content lead."""
    parts: list[str] = []
    if name and name.strip():
        parts.append(name.strip())
    if cue and cue.strip():
        parts.append(cue.strip())
    if content and content.strip():
        parts.append(content.strip()[:360])
    return "\n".join(parts)


def _validate_tag(tag: str) -> str:
    clean = str(tag).strip()
    if not clean:
        raise ValueError("Tag cannot be empty.")
    if any(ch in FORBIDDEN_TAG_CHARS for ch in clean):
        raise ValueError(f"Tag {clean!r} cannot contain operator characters {sorted(FORBIDDEN_TAG_CHARS)}.")
    if len(clean) > 80:
        raise ValueError(f"Tag {clean!r} is too long (max 80 chars).")
    return clean


def _normalize_world(world: str | None, default_world: str) -> str:
    clean = (world or default_world or "daily").strip()
    if not clean:
        clean = "daily"
    if len(clean) > 80:
        raise ValueError("world is too long (max 80 chars).")
    return clean


def _apply_sqlite_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")


class PersonaMemoryBridge:
    """Thread-safe, per-profile local memory manager wrapping HoronDB."""

    def __init__(
        self,
        profile: ProfileConfig,
        *,
        shared_embedder: LocalOnnxEmbedder | None = None,
    ) -> None:
        self.profile = profile
        self._lock = threading.RLock()
        self._session_seen: dict[str, list[int]] = {}
        self._embedder: LocalOnnxEmbedder | None = None

        install_horon_guard(profile.horon_root)

        if profile.mode == "local-onnx" and profile.embedding_provider != "none":
            if shared_embedder is not None:
                self._embedder = shared_embedder
            else:
                model_dir = profile.model_dir
                if model_dir is not None:
                    self._embedder = LocalOnnxEmbedder(
                        provider=profile.embedding_provider,
                        model_dir=model_dir,
                        model_id=profile.embedding_model_id,
                        model_filename=profile.model_filename,
                        dimensions=profile.embedding_dimensions,
                        query_instruction=profile.query_instruction,
                    )

    @property
    def embedder(self) -> LocalOnnxEmbedder | None:
        return self._embedder

    @property
    def semantic_enabled(self) -> bool:
        return (
            self.profile.mode == "local-onnx"
            and self._embedder is not None
            and self._embedder.is_available
        )

    def ensure_initialized(self) -> dict[str, Any]:
        """Ensure profile directories, Horon DB, WAL mode, and sidecar tables exist."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            from backend.db import HoronDB, create_database, database_exists

            for d in (
                self.profile.profile_dir,
                self.profile.state_dir,
                self.profile.logs_dir,
                self.profile.backups_dir,
            ):
                d.mkdir(parents=True, exist_ok=True)

            created = False
            if not database_exists(self.profile.db_path):
                create_database(self.profile.db_path)
                created = True

            db = HoronDB(
                db_path=self.profile.db_path,
                session_id=f"{self.profile.host}:{self.profile.profile_id}:init",
                check_same_thread=False,
                snapshot_mode=True,
                plugins_enabled=False,
            )
            try:
                _apply_sqlite_pragmas(db.conn)
                db.conn.executescript(SIDECAR_SCHEMA_SQL)
                db.conn.execute(
                    "INSERT OR IGNORE INTO persona_memory_kv (key, value) VALUES ('boot_revision', '1')"
                )
                db.conn.commit()
                self._refresh_boot_cache_locked(db)
            finally:
                db.close()

            return {
                "ok": True,
                "profile_id": self.profile.profile_id,
                "db_path": str(self.profile.db_path),
                "created": created,
                "mode": self.profile.mode,
                "semantic_enabled": self.semantic_enabled,
                "sqlite_version": sqlite3.sqlite_version,
            }

    def _open_db(self, session_id: str):
        from backend.db import HoronDB

        if not self.profile.db_path.is_file():
            raise FileNotFoundError(
                f"Profile database not initialized: {self.profile.db_path}. "
                "Run `ensure_initialized()` / `init-profile` first."
            )
        db = HoronDB(
            db_path=self.profile.db_path,
            session_id=session_id,
            check_same_thread=False,
            snapshot_mode=True,
            plugins_enabled=False,
        )
        _apply_sqlite_pragmas(db.conn)
        db.conn.executescript(SIDECAR_SCHEMA_SQL)
        db.touch_session(self.profile.host)
        return db

    def _record_seen(self, session_id: str, concept_ids: list[int]) -> None:
        if not concept_ids:
            return
        seen = self._session_seen.setdefault(session_id, [])
        for cid in concept_ids:
            if cid in seen:
                seen.remove(cid)
            seen.append(cid)
        if len(seen) > _MAX_SESSION_SEEN:
            del seen[:-_MAX_SESSION_SEEN]

    def _get_seen(self, session_id: str) -> list[int]:
        return list(self._session_seen.get(session_id, []))

    def _bump_boot_revision_locked(self, db) -> int:
        row = db.conn.execute(
            "SELECT value FROM persona_memory_kv WHERE key = 'boot_revision'"
        ).fetchone()
        cur = int(row["value"]) if row and str(row["value"]).isdigit() else 0
        nxt = cur + 1
        db.conn.execute(
            "INSERT INTO persona_memory_kv (key, value) VALUES ('boot_revision', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(nxt),),
        )
        db.conn.commit()
        return nxt

    def _get_boot_revision_locked(self, db) -> int:
        row = db.conn.execute(
            "SELECT value FROM persona_memory_kv WHERE key = 'boot_revision'"
        ).fetchone()
        return int(row["value"]) if row and str(row["value"]).isdigit() else 1

    def _refresh_boot_cache_locked(self, db) -> dict[str, Any]:
        """Write compact boot digest for the lightweight Node.js SessionStart/compact hook."""
        boot_rev = self._get_boot_revision_locked(db)
        total_row = db.conn.execute(
            "SELECT COUNT(*) AS cnt FROM concepts c "
            "LEFT JOIN persona_memory_meta m ON m.concept_id = c.id "
            "WHERE COALESCE(m.archived, 0) = 0"
        ).fetchone()
        total_count = int(total_row["cnt"]) if total_row else 0

        boot_rows = db.conn.execute(
            "SELECT c.id, c.name, c.when_to_read, "
            "COALESCE(m.kind, 'episode') AS kind, "
            "COALESCE(m.world, ?) AS world, "
            "COALESCE(m.cue_text, c.when_to_read, '') AS cue "
            "FROM concepts c "
            "JOIN concept_tags ct ON ct.concept_id = c.id AND ct.tag = 'boot' "
            "LEFT JOIN persona_memory_meta m ON m.concept_id = c.id "
            "WHERE COALESCE(m.archived, 0) = 0 "
            "ORDER BY c.id ASC LIMIT 20",
            (self.profile.default_world,),
        ).fetchall()

        commitment_rows = db.conn.execute(
            "SELECT c.id, c.name, COALESCE(m.world, ?) AS world "
            "FROM concepts c "
            "JOIN persona_memory_meta m ON m.concept_id = c.id "
            "WHERE m.kind = 'commitment' AND m.archived = 0 "
            "ORDER BY c.updated_at DESC LIMIT 10",
            (self.profile.default_world,),
        ).fetchall()

        payload = {
            "version": 1,
            "profile_id": self.profile.profile_id,
            "display_name": self.profile.display_name,
            "mode": self.profile.mode,
            "semantic_enabled": self.semantic_enabled,
            "boot_revision": boot_rev,
            "total_count": total_count,
            "boot_nodes": [
                {
                    "id": int(r["id"]),
                    "name": r["name"],
                    "kind": r["kind"],
                    "world": r["world"],
                    "cue": _snippet(r["cue"], 90),
                }
                for r in boot_rows
            ],
            "active_commitments": [
                {"id": int(r["id"]), "name": r["name"], "world": r["world"]}
                for r in commitment_rows
            ],
            "updated_at": _utc_now(),
        }

        self.profile.state_dir.mkdir(parents=True, exist_ok=True)
        cache_path = self.profile.boot_cache_path
        tmp = cache_path.with_name(f"{cache_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, cache_path)
        return payload

    def _get_meta_map_locked(self, db, concept_ids: list[int]) -> dict[int, dict[str, Any]]:
        if not concept_ids:
            return {}
        ph = ",".join("?" * len(concept_ids))
        rows = db.conn.execute(
            f"SELECT * FROM persona_memory_meta WHERE concept_id IN ({ph})",
            concept_ids,
        ).fetchall()
        out: dict[int, dict[str, Any]] = {}
        for r in rows:
            out[int(r["concept_id"])] = {
                "kind": r["kind"],
                "world": r["world"],
                "source": r["source"],
                "host": r["host"],
                "occurred_at": r["occurred_at"],
                "confidence": r["confidence"],
                "visibility": r["visibility"],
                "importance": r["importance"],
                "revision": int(r["revision"]),
                "archived": bool(r["archived"]),
                "cue_text": r["cue_text"] or "",
                "updated_at": r["updated_at"],
            }
        return out

    def _default_meta(self) -> dict[str, Any]:
        return {
            "kind": "episode",
            "world": self.profile.default_world,
            "source": "conversation",
            "host": self.profile.host,
            "occurred_at": None,
            "confidence": "confirmed",
            "visibility": "persona_private",
            "importance": "medium",
            "revision": 1,
            "archived": False,
            "cue_text": "",
        }

    def _ensure_tags_registered_locked(self, db, tags: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in tags:
            tag = _validate_tag(raw)
            db.conn.execute(
                "INSERT OR IGNORE INTO tags (name, source_concept_id) VALUES (?, NULL)",
                (tag,),
            )
            cleaned.append(tag)
        db.conn.commit()
        return cleaned

    def _sync_local_embedding_locked(self, db, concept_id: int, cue_text: str) -> bool:
        """Compute and persist local ONNX embedding into Horon's concept_embeddings table."""
        if not self.semantic_enabled or not cue_text.strip():
            return False
        assert self._embedder is not None
        from backend.embedding import embedding_to_blob

        vec = self._embedder.embed([cue_text.strip()], is_query=False)[0]
        blob = embedding_to_blob(vec)
        with db.conn:
            db.conn.execute(
                """
                INSERT INTO concept_embeddings (concept_id, embedding, embedding_model, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(concept_id) DO UPDATE SET
                    embedding = excluded.embedding,
                    embedding_model = excluded.embedding_model,
                    updated_at = excluded.updated_at
                """,
                (concept_id, blob, self.profile.embedding_model_id, _utc_now()),
            )
        return True

    def _semantic_candidates_locked(
        self,
        db,
        query: str,
        *,
        is_query: bool = True,
        limit: int = 40,
    ) -> list[tuple[int, float]]:
        """Local CPU ONNX cosine similarity search against concept_embeddings."""
        if not self.semantic_enabled or not query.strip():
            return []
        import numpy as np

        assert self._embedder is not None

        q_vec = np.asarray(self._embedder.embed([query.strip()], is_query=is_query)[0], dtype=np.float32)
        dims = len(q_vec)
        expected_bytes = dims * 4

        rows = db.conn.execute(
            "SELECT concept_id, embedding FROM concept_embeddings WHERE embedding_model = ?",
            (self.profile.embedding_model_id,),
        ).fetchall()
        valid_ids: list[int] = []
        valid_blobs: list[bytes] = []
        for r in rows:
            blob = r["embedding"]
            if isinstance(blob, (bytes, bytearray, memoryview)) and len(blob) == expected_bytes:
                valid_ids.append(int(r["concept_id"]))
                valid_blobs.append(bytes(blob))

        if not valid_ids:
            return []

        matrix = np.frombuffer(b"".join(valid_blobs), dtype=np.float32).reshape(len(valid_ids), dims)
        sims = matrix @ q_vec
        k = min(limit, len(valid_ids))
        if len(sims) <= k:
            order = np.argsort(-sims)
        else:
            part = np.argpartition(-sims, k)[:k]
            order = part[np.argsort(-sims[part])]
        return [(valid_ids[int(i)], float(sims[int(i)])) for i in order]

    # ── Public 5 Core Memory Operations ──────────────────────────────────────

    def memory_boot(
        self,
        session_id: str,
        *,
        recent_limit: int = 8,
        include_protocol: bool = True,
    ) -> dict[str, Any]:
        """Load startup (`boot`) memories, active commitments, and recent updates."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(session_id)
            try:
                boot_overview = db.get_all_concepts_overview(tag_expr="boot")
                boot_ids = [int(o["id"]) for o in boot_overview]
                meta_map = self._get_meta_map_locked(db, boot_ids)

                active_boot_ids = [cid for cid in boot_ids if not meta_map.get(cid, {}).get("archived")]
                boot_nodes: list[dict[str, Any]] = []
                total_chars = 0
                truncated = False

                read_results = []
                for cid in active_boot_ids:
                    res = db.read_concept(cid)
                    read_results.append(res)
                    meta = meta_map.get(cid, self._default_meta())
                    body = res.content or ""
                    if total_chars + len(body) > self.profile.max_boot_chars:
                        remain = max(0, self.profile.max_boot_chars - total_chars)
                        body = body[:remain].rstrip() + ("\n…[truncated]" if remain > 0 else "[truncated]")
                        truncated = True
                    total_chars += len(body)
                    boot_nodes.append(
                        {
                            "id": res.id,
                            "name": res.name,
                            "when_to_read": meta.get("cue_text") or res.when_to_read or "",
                            "content": body,
                            "tags": res.tags,
                            "aliases": res.aliases,
                            "meta": meta,
                            "related": [
                                {"id": s.concept_id, "name": s.concept_name, "when_to_read": s.when_to_read or ""}
                                for s in res.suggested_next[:5]
                            ],
                        }
                    )

                if read_results:
                    try:
                        db.record_transition([r.id for r in read_results])
                    except Exception:
                        pass
                    self._record_seen(session_id, [r.id for r in read_results])

                commit_rows = db.conn.execute(
                    "SELECT c.id, c.name, c.when_to_read, m.world, m.occurred_at, m.importance "
                    "FROM concepts c JOIN persona_memory_meta m ON m.concept_id = c.id "
                    "WHERE m.kind = 'commitment' AND m.archived = 0 "
                    "ORDER BY c.updated_at DESC LIMIT 10"
                ).fetchall()
                commitments = [
                    {
                        "id": int(r["id"]),
                        "name": r["name"],
                        "world": r["world"],
                        "occurred_at": r["occurred_at"],
                        "importance": r["importance"],
                        "when_to_read": r["when_to_read"] or "",
                    }
                    for r in commit_rows
                ]

                recent_raw = db.recent_mutations(max(1, min(recent_limit, 20))) if recent_limit > 0 else []
                recent_ids = [int(r["concept_id"]) for r in recent_raw if not r.get("deleted")]
                recent_meta = self._get_meta_map_locked(db, recent_ids)
                recent_items = []
                for r in recent_raw:
                    if r.get("deleted"):
                        continue
                    cid = int(r["concept_id"])
                    m = recent_meta.get(cid, self._default_meta())
                    if m.get("archived"):
                        continue
                    recent_items.append(
                        {
                            "id": cid,
                            "name": r["name"],
                            "last_at": r["last_at"],
                            "when_to_read": m.get("cue_text") or r.get("when_to_read") or "",
                            "kind": m.get("kind"),
                            "world": m.get("world"),
                        }
                    )

                cache = self._refresh_boot_cache_locked(db)
                db.log_action(command="memory_boot", sub_action=f"boot={len(boot_nodes)}")

                result: dict[str, Any] = {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "display_name": self.profile.display_name,
                    "mode": self.profile.mode,
                    "semantic_enabled": self.semantic_enabled,
                    "total_memories": cache["total_count"],
                    "boot_revision": cache["boot_revision"],
                    "boot_nodes": boot_nodes,
                    "boot_truncated": truncated,
                    "active_commitments": commitments,
                    "recent_memories": recent_items,
                }
                if include_protocol:
                    manual_path = Path(__file__).resolve().parent.parent / "manuals" / "companion-memory-zh.md"
                    if manual_path.is_file():
                        result["protocol_hint"] = manual_path.read_text(encoding="utf-8").strip()
                return result
            finally:
                db.close()

    def _fallback_cjk_keyword_search_locked(
        self,
        db,
        clean_query: str,
        *,
        tag_expr: str | None,
        limit: int,
    ) -> tuple[dict[int, float], dict[int, str]]:
        """Token-based CJK keyword fallback for unspaced Chinese sentences."""
        tokens = _extract_cjk_search_tokens(clean_query)
        if not tokens:
            return {}, {}

        allowed_ids: set[int] | None = None
        if tag_expr:
            allowed_ids = {int(o["id"]) for o in db.get_all_concepts_overview(tag_expr=tag_expr)}
            if not allowed_ids:
                return {}, {}

        rows = db.conn.execute(
            "SELECT id, name, when_to_read, content FROM concepts"
        ).fetchall()
        aliases_by_id: dict[int, list[str]] = {}
        for ar in db.conn.execute("SELECT concept_id, alias FROM aliases").fetchall():
            aliases_by_id.setdefault(int(ar["concept_id"]), []).append(ar["alias"])

        # Prefer longer/distinct non-overlapping matches to prevent weak 1-bigram false positives.
        distinct_token_count = len(tokens)
        min_hits = 2 if distinct_token_count >= 4 else 1

        scored: list[tuple[float, int, str]] = []
        for r in rows:
            cid = int(r["id"])
            if allowed_ids is not None and cid not in allowed_ids:
                continue
            name_l = (r["name"] or "").lower()
            alias_l = " ".join(aliases_by_id.get(cid, [])).lower()
            cue_l = (r["when_to_read"] or "").lower()
            body_l = (r["content"] or "").lower()

            matched_tokens: list[str] = []
            weight_sum = 0.0
            first_match_field = ""
            first_match_tok = ""
            for tok in tokens:
                w = 0.0
                fld = ""
                if tok in name_l or tok in alias_l:
                    w = 2.0
                    fld = "name"
                elif tok in cue_l:
                    w = 1.3
                    fld = "cue"
                elif tok in body_l:
                    w = 1.0
                    fld = "body"
                if w > 0:
                    matched_tokens.append(tok)
                    weight_sum += w
                    if not first_match_tok:
                        first_match_tok = tok
                        first_match_field = fld

            if len(matched_tokens) < min_hits:
                continue
            # Count distinct non-substring matched tokens so e.g. "新玩意"+"新玩"+"玩意" counts cleanly
            unique_core = [
                t for t in matched_tokens
                if not any(other != t and t in other for other in matched_tokens)
            ]
            # Require either >=2 distinct core tokens (when query is long) or a >=3-char core phrase
            if distinct_token_count >= 5 and len(unique_core) < 2 and max(len(t) for t in unique_core) < 3:
                continue

            coverage = min(1.0, len(matched_tokens) / max(1, min(distinct_token_count, 6)))
            field_bonus = min(0.10, (weight_sum / max(1, len(matched_tokens)) - 1.0) * 0.08)
            kw_score = min(0.60, 0.24 + 0.30 * coverage + max(0.0, field_bonus))

            src_text = (
                (r["content"] or "")
                if first_match_field == "body"
                else ((r["when_to_read"] or "") if first_match_field == "cue" else (r["content"] or r["name"] or ""))
            )
            snippet = _snippet_around(src_text, first_match_tok, 160)
            scored.append((kw_score, cid, snippet))

        scored.sort(key=lambda x: (-x[0], x[1]))
        out_scores: dict[int, float] = {}
        out_snippets: dict[int, str] = {}
        for sc, cid, snip in scored[:limit]:
            out_scores[cid] = sc
            out_snippets[cid] = snip
        return out_scores, out_snippets

    def _purge_partial_concept_locked(self, db, concept_id: int) -> None:
        """Best-effort cleanup if a multi-step create fails midway after concepts INSERT."""
        try:
            alias_rows = db.conn.execute(
                "SELECT alias FROM aliases WHERE concept_id = ?", (concept_id,)
            ).fetchall()
            alias_list = [str(r["alias"]) for r in alias_rows]
            with db.conn:
                if alias_list:
                    ph = ",".join("?" * len(alias_list))
                    db.conn.execute(
                        f"DELETE FROM concept_name_embeddings WHERE alias IN ({ph})", alias_list
                    )
                for sql in (
                    "DELETE FROM concept_embeddings WHERE concept_id = ?",
                    "DELETE FROM concept_tags WHERE concept_id = ?",
                    "DELETE FROM aliases WHERE concept_id = ?",
                    "DELETE FROM snapshots WHERE concept_id = ?",
                    "DELETE FROM persona_memory_idempotency WHERE concept_id = ?",
                    "DELETE FROM persona_memory_meta WHERE concept_id = ?",
                    "DELETE FROM cli_audit_log WHERE concept_id = ?",
                    "DELETE FROM concepts WHERE id = ?",
                ):
                    db.conn.execute(sql, (concept_id,))
        except Exception:
            pass

    def memory_search(
        self,
        session_id: str,
        *,
        query: str,
        mode: str = "hybrid",
        tag: str | None = None,
        world: str | None = None,
        kind: str | None = None,
        limit: int = 8,
        exclude_seen: bool = False,
        exclude_ids: list[int] | None = None,
        include_archived: bool = False,
    ) -> dict[str, Any]:
        """Hybrid search (keyword + local CPU ONNX semantic) with metadata filtering & tech demotion."""
        clean_query = (query or "").strip()
        if not clean_query and not tag and not world and not kind:
            raise ValueError("Provide at least one of query, tag, world, or kind.")
        if mode not in ("hybrid", "keyword", "semantic"):
            raise ValueError(f"Unsupported search mode {mode!r}; use 'hybrid', 'keyword', or 'semantic'.")
        if kind is not None and kind not in VALID_KINDS:
            raise ValueError(f"Invalid kind {kind!r}; allowed: {sorted(VALID_KINDS)}")
        limit = max(1, min(int(limit), 30))

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(session_id)
            try:
                scores: dict[int, float] = {}
                kw_scores: dict[int, float] = {}
                sem_scores: dict[int, float] = {}
                kw_snippets: dict[int, str] = {}

                # 1. Keyword / Tag retrieval
                if mode in ("hybrid", "keyword"):
                    if clean_query:
                        kw_hits = db.search_concepts(clean_query, tag_expr=tag, limit=max(limit * 6, 40))
                        for idx, hit in enumerate(kw_hits):
                            cid = int(hit.concept_id)
                            rank_score = 0.65 - min(idx, 30) * 0.012
                            kw_scores[cid] = max(0.25, rank_score)
                            if hit.matches and hit.matches[0].snippet:
                                kw_snippets[cid] = hit.matches[0].snippet
                        # Unspaced Chinese sentence fallback so CJK natural queries also trigger keyword_hit
                        if _HAS_CJK_RE.search(clean_query) and len(clean_query) >= 4 and len(kw_scores) < limit:
                            fb_scores, fb_snips = self._fallback_cjk_keyword_search_locked(
                                db, clean_query, tag_expr=tag, limit=max(limit * 4, 30)
                            )
                            for cid, sc in fb_scores.items():
                                if cid not in kw_scores or sc > kw_scores[cid]:
                                    kw_scores[cid] = sc
                                if cid not in kw_snippets and cid in fb_snips:
                                    kw_snippets[cid] = fb_snips[cid]
                    else:
                        overview = db.get_all_concepts_overview(tag_expr=tag)
                        for idx, item in enumerate(overview[: max(limit * 6, 60)]):
                            cid = int(item["id"])
                            kw_scores[cid] = max(0.20, 0.50 - idx * 0.005)

                # 2. Local ONNX semantic retrieval (asymmetric query instruction)
                used_semantic = False
                if mode in ("hybrid", "semantic") and clean_query:
                    if not self.semantic_enabled:
                        if mode == "semantic":
                            raise OfflinePolicyError(
                                "Semantic search is unavailable because this profile runs in offline mode "
                                "or its local ONNX model is not installed."
                            )
                    else:
                        used_semantic = True
                        sem_hits = self._semantic_candidates_locked(
                            db, clean_query, is_query=True, limit=max(limit * 6, 50)
                        )
                        for cid, sim in sem_hits:
                            sem_scores[cid] = sim

                # Tag filter enforcement when semantic hits came in alongside a tag expression
                allowed_by_tag: set[int] | None = None
                if tag:
                    allowed_by_tag = {int(o["id"]) for o in db.get_all_concepts_overview(tag_expr=tag)}

                candidate_ids = sorted(set(kw_scores) | set(sem_scores))
                if allowed_by_tag is not None:
                    candidate_ids = [cid for cid in candidate_ids if cid in allowed_by_tag]

                if not candidate_ids:
                    return {
                        "ok": True,
                        "query": clean_query,
                        "mode": mode,
                        "used_semantic": used_semantic,
                        "results": [],
                    }

                ph = ",".join("?" * len(candidate_ids))
                concept_rows = db.conn.execute(
                    f"SELECT id, name, when_to_read, content, updated_at FROM concepts WHERE id IN ({ph})",
                    candidate_ids,
                ).fetchall()
                concept_map = {int(r["id"]): r for r in concept_rows}
                meta_map = self._get_meta_map_locked(db, candidate_ids)

                tag_rows = db.conn.execute(
                    f"SELECT concept_id, tag FROM concept_tags WHERE concept_id IN ({ph})",
                    candidate_ids,
                ).fetchall()
                tags_by_id: dict[int, list[str]] = {}
                for tr in tag_rows:
                    tags_by_id.setdefault(int(tr["concept_id"]), []).append(tr["tag"])

                query_is_tech = bool(TECH_NOISE_RE.search(clean_query))
                apply_tech_demotion = (
                    self.profile.tech_demotion
                    and not query_is_tech
                    and (world is None or world != "work")
                )
                requesting_boot_tag = bool(tag and re.search(r"\bboot\b", tag))
                query_bigrams = _char_bigrams(clean_query) if mode == "hybrid" else set()

                excluded_set: set[int] = set(int(x) for x in (exclude_ids or []))
                if exclude_seen:
                    excluded_set.update(self._get_seen(session_id))

                ranked: list[dict[str, Any]] = []
                for cid in candidate_ids:
                    row = concept_map.get(cid)
                    if row is None:
                        continue
                    meta = meta_map.get(cid, self._default_meta())
                    if not include_archived and meta.get("archived"):
                        continue
                    if world is not None and meta.get("world") != world:
                        continue
                    if kind is not None and meta.get("kind") != kind:
                        continue

                    kw_s = kw_scores.get(cid, 0.0)
                    sem_s = sem_scores.get(cid, 0.0)
                    if mode == "semantic":
                        base = sem_s
                    elif mode == "keyword":
                        base = kw_s
                    else:
                        if kw_s > 0 and sem_s > 0:
                            # Monotonic hybrid fusion: hitting BOTH semantic and keyword
                            # must strictly boost above single-channel semantic score.
                            base = max(sem_s, kw_s * 0.85) + min(0.16, kw_s * 0.28)
                        elif sem_s > 0:
                            lex_bonus = 0.0
                            if len(query_bigrams) >= 4:
                                doc_bigrams = _char_bigrams(f"{row['name']} {(row['content'] or '')[:400]}")
                                if doc_bigrams:
                                    lex_bonus = min(0.10, (len(query_bigrams & doc_bigrams) / len(query_bigrams)) * 0.35)
                            base = sem_s + lex_bonus
                        else:
                            base = kw_s * 0.85

                    imp_boost = IMPORTANCE_BOOST.get(meta.get("importance", "medium"), 0.0)
                    node_tags = tags_by_id.get(cid, [])
                    boot_penalty = 0.0
                    if "boot" in node_tags and not requesting_boot_tag:
                        if cid not in kw_scores:
                            boot_penalty = BOOT_SEARCH_PENALTY_SEMANTIC
                        elif not clean_query or clean_query.lower() not in row["name"].lower():
                            boot_penalty = BOOT_SEARCH_PENALTY_KEYWORD

                    demote = 0.0
                    if apply_tech_demotion:
                        node_world = meta.get("world")
                        node_kind = meta.get("kind", "episode")
                        if node_world == "work":
                            demote = TECH_WORK_WORLD_PENALTY
                        elif node_kind not in NON_TECH_PROTECTED_KINDS:
                            # Only gently demote non-work episode/commitment entries that look
                            # like misplaced troubleshooting logs (title/cue + multi-term density),
                            # so daily life memories casually mentioning coding/bugs are never penalized.
                            title_cue = f"{row['name']} {meta.get('cue_text') or row['when_to_read'] or ''}"
                            haystack = f"{title_cue} {(row['content'] or '')[:240]}"
                            title_hits = {m.group(0).lower() for m in TECH_NOISE_RE.finditer(title_cue)}
                            body_hits = {m.group(0).lower() for m in TECH_NOISE_RE.finditer(haystack)}
                            if len(title_hits) >= 1 and len(body_hits) >= 2:
                                demote = TECH_DAILY_LEAK_PENALTY

                    final_score = base + imp_boost + boot_penalty + demote
                    scores[cid] = final_score
                    ranked.append(
                        {
                            "id": cid,
                            "name": row["name"],
                            "when_to_read": meta.get("cue_text") or row["when_to_read"] or "",
                            "snippet": kw_snippets.get(cid) or _snippet(row["content"], 160),
                            "tags": sorted(tags_by_id.get(cid, [])),
                            "meta": meta,
                            "score": round(final_score, 4),
                            "semantic_similarity": round(sem_s, 4) if cid in sem_scores else None,
                            "keyword_hit": cid in kw_scores,
                            "already_seen_in_session": cid in excluded_set,
                        }
                    )

                ranked.sort(key=lambda item: (-item["score"], item["id"]))

                unseen = [item for item in ranked if not item["already_seen_in_session"]]
                if excluded_set and unseen:
                    selected = unseen[:limit]
                    fallback_used = False
                elif excluded_set and not unseen:
                    # CME-style fallback: never return empty purely due to seen-history exclusion.
                    selected = ranked[:limit]
                    fallback_used = True
                else:
                    selected = ranked[:limit]
                    fallback_used = False

                db.log_action(command="memory_search", sub_action=f"{mode}:{len(selected)}")
                return {
                    "ok": True,
                    "query": clean_query,
                    "mode": mode,
                    "used_semantic": used_semantic,
                    "dedup_fallback_used": fallback_used,
                    "results": selected,
                }
            finally:
                db.close()

    def memory_read(
        self,
        session_id: str,
        *,
        ids_or_names: list[str | int],
    ) -> dict[str, Any]:
        """Batch read one or more memories with associative `[ YOU MAY ALSO NEED ]` suggestions."""
        if not ids_or_names:
            raise ValueError("ids_or_names must contain at least one memory ID or name.")
        if len(ids_or_names) > 15:
            raise ValueError("Cannot read more than 15 memories in a single call.")

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(session_id)
            try:
                reads = [db.read_concept(target) for target in ids_or_names]
                cids = [r.id for r in reads]
                meta_map = self._get_meta_map_locked(db, cids)

                try:
                    db.record_transition(cids)
                except Exception:
                    pass
                self._record_seen(session_id, cids)
                for r in reads:
                    db.log_action(command="read_concept", concept_id=r.id, concept_name=r.name)

                items = []
                for r in reads:
                    meta = meta_map.get(r.id, self._default_meta())
                    items.append(
                        {
                            "id": r.id,
                            "name": r.name,
                            "when_to_read": meta.get("cue_text") or r.when_to_read or "",
                            "content": r.content or "",
                            "tags": r.tags,
                            "aliases": r.aliases,
                            "meta": meta,
                            "you_may_also_need": [
                                {
                                    "id": s.concept_id,
                                    "name": s.concept_name,
                                    "when_to_read": s.when_to_read or "",
                                    "weight": round(float(s.weight), 3),
                                }
                                for s in r.suggested_next[:6]
                            ],
                        }
                    )
                return {"ok": True, "count": len(items), "memories": items}
            finally:
                db.close()

    def memory_remember(
        self,
        session_id: str,
        *,
        name: str,
        content: str,
        when_to_read: str,
        kind: str = "episode",
        world: str | None = None,
        tags: list[str] | None = None,
        aliases: list[str] | None = None,
        importance: str = "medium",
        confidence: str = "confirmed",
        source: str = "conversation",
        visibility: str = "persona_private",
        occurred_at: str | None = None,
        boot: bool = False,
        idempotency_key: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Store a new structured memory with 3-tier deduplication and local-only embedding."""
        clean_name = (name or "").strip()
        clean_content = (content or "").strip()
        clean_cue = (when_to_read or "").strip()
        if not clean_name:
            raise ValueError("name cannot be empty.")
        if not clean_content:
            raise ValueError("content cannot be empty.")
        if not clean_cue:
            raise ValueError("when_to_read cannot be empty.")
        if kind not in VALID_KINDS:
            raise ValueError(f"Invalid kind {kind!r}; allowed: {sorted(VALID_KINDS)}")
        if importance not in VALID_IMPORTANCES:
            raise ValueError(f"Invalid importance {importance!r}; allowed: {sorted(VALID_IMPORTANCES)}")
        if confidence not in VALID_CONFIDENCES:
            raise ValueError(f"Invalid confidence {confidence!r}; allowed: {sorted(VALID_CONFIDENCES)}")
        if source not in VALID_SOURCES:
            raise ValueError(f"Invalid source {source!r}; allowed: {sorted(VALID_SOURCES)}")
        if visibility not in VALID_VISIBILITIES:
            raise ValueError(f"Invalid visibility {visibility!r}; allowed: {sorted(VALID_VISIBILITIES)}")
        clean_world = _normalize_world(world, self.profile.default_world)

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(session_id)
            try:
                # Tier 0: Idempotency key
                if idempotency_key:
                    idem_key = idempotency_key.strip()
                    if idem_key:
                        row = db.conn.execute(
                            "SELECT concept_id FROM persona_memory_idempotency WHERE idempotency_key = ?",
                            (idem_key,),
                        ).fetchone()
                        if row:
                            cid = int(row["concept_id"])
                            meta = self._get_meta_map_locked(db, [cid]).get(cid, self._default_meta())
                            existing = db.read_concept(cid)
                            return {
                                "ok": True,
                                "action": "idempotent_hit",
                                "id": cid,
                                "name": existing.name,
                                "revision": meta.get("revision", 1),
                                "meta": meta,
                            }

                chash = _content_hash(clean_name, clean_content, clean_world)

                # Tier 1: Exact name/alias or exact content hash
                if not force:
                    hash_row = db.conn.execute(
                        "SELECT m.concept_id, c.name, m.revision "
                        "FROM persona_memory_meta m JOIN concepts c ON c.id = m.concept_id "
                        "WHERE m.content_hash = ? AND m.archived = 0 LIMIT 1",
                        (chash,),
                    ).fetchone()
                    if hash_row:
                        return {
                            "ok": True,
                            "action": "dedup_exact",
                            "id": int(hash_row["concept_id"]),
                            "name": hash_row["name"],
                            "revision": int(hash_row["revision"]),
                            "note": "Identical memory already exists; skipped duplicate write.",
                        }

                    alias_row = db.conn.execute(
                        "SELECT a.concept_id, c.name, COALESCE(m.revision, 1) AS revision "
                        "FROM aliases a JOIN concepts c ON c.id = a.concept_id "
                        "LEFT JOIN persona_memory_meta m ON m.concept_id = a.concept_id "
                        "WHERE a.alias = ?",
                        (clean_name,),
                    ).fetchone()
                    if alias_row:
                        return {
                            "ok": True,
                            "action": "duplicate_suspected",
                            "reason": "name_exists",
                            "candidates": [
                                {
                                    "id": int(alias_row["concept_id"]),
                                    "name": alias_row["name"],
                                    "revision": int(alias_row["revision"]),
                                }
                            ],
                            "note": "A memory with this name/alias already exists; use memory_revise to update it or pick a distinct name.",
                        }

                    # Tier 2 (text bigram Jaccard) + Tier 3 (local ONNX cosine similarity)
                    suspects: dict[int, dict[str, Any]] = {}
                    new_bg = _char_bigrams(f"{clean_name} {clean_content}")
                    same_world_rows = db.conn.execute(
                        "SELECT c.id, c.name, c.content, m.revision, m.cue_text "
                        "FROM concepts c JOIN persona_memory_meta m ON m.concept_id = c.id "
                        "WHERE m.world = ? AND m.archived = 0",
                        (clean_world,),
                    ).fetchall()
                    for r in same_world_rows:
                        sim_txt = _jaccard(new_bg, _char_bigrams(f"{r['name']} {r['content'] or ''}"))
                        if sim_txt >= 0.78:
                            suspects[int(r["id"])] = {
                                "id": int(r["id"]),
                                "name": r["name"],
                                "revision": int(r["revision"]),
                                "text_similarity": round(sim_txt, 3),
                                "snippet": _snippet(r["content"], 120),
                            }

                    if self.semantic_enabled:
                        vec_hits = self._semantic_candidates_locked(db, clean_cue, is_query=False, limit=5)
                        if vec_hits:
                            hit_ids = [cid for cid, sim in vec_hits if sim >= 0.90]
                            if hit_ids:
                                meta_hits = self._get_meta_map_locked(db, hit_ids)
                                ph = ",".join("?" * len(hit_ids))
                                rows_map = {
                                    int(r["id"]): r
                                    for r in db.conn.execute(
                                        f"SELECT id, name, content FROM concepts WHERE id IN ({ph})",
                                        hit_ids,
                                    ).fetchall()
                                }
                                for cid, sim in vec_hits:
                                    if cid not in rows_map:
                                        continue
                                    m = meta_hits.get(cid, self._default_meta())
                                    if m.get("archived") or m.get("world") != clean_world:
                                        continue
                                    entry = suspects.setdefault(
                                        cid,
                                        {
                                            "id": cid,
                                            "name": rows_map[cid]["name"],
                                            "revision": m.get("revision", 1),
                                            "snippet": _snippet(rows_map[cid]["content"], 120),
                                        },
                                    )
                                    entry["vector_similarity"] = round(sim, 3)

                    if suspects:
                        return {
                            "ok": True,
                            "action": "duplicate_suspected",
                            "reason": "high_similarity",
                            "candidates": list(suspects.values())[:5],
                            "note": (
                                "Found highly similar memory in the same world. "
                                "Prefer memory_revise(append/update) on the existing node, "
                                "or call memory_remember(..., force=True) if genuinely distinct."
                            ),
                        }

                # Pre-flight validation of name, cue, tags, and aliases BEFORE any DB writes
                from backend._db_common import _validate_name, _validate_when_to_read

                clean_name = _validate_name(clean_name)
                clean_cue = _validate_when_to_read(clean_cue)

                tag_list: list[str] = []
                for raw_t in tags or []:
                    vt = _validate_tag(raw_t)
                    if vt not in tag_list:
                        tag_list.append(vt)
                if boot and "boot" not in tag_list:
                    tag_list.append("boot")

                clean_aliases: list[str] = []
                for raw_a in aliases or []:
                    if not str(raw_a).strip():
                        continue
                    va = _validate_name(str(raw_a))
                    if va != clean_name and va not in clean_aliases:
                        clean_aliases.append(va)

                all_candidate_names = [clean_name, *clean_aliases]
                ph_names = ",".join("?" * len(all_candidate_names))
                existing_alias_rows = db.conn.execute(
                    f"SELECT a.alias, a.concept_id, c.name AS owner_name "
                    f"FROM aliases a LEFT JOIN concepts c ON c.id = a.concept_id "
                    f"WHERE a.alias IN ({ph_names})",
                    all_candidate_names,
                ).fetchall()
                if existing_alias_rows:
                    conflicts_desc = ", ".join(
                        f"{r['alias']!r} (owned by #{r['concept_id']} {r['owner_name']!r})"
                        for r in existing_alias_rows
                    )
                    raise ValueError(f"Memory name/alias already exists: {conflicts_desc}")

                # Create concept cleanly: in offline mode omit Horon's `when_to_read` so
                # Horon's post-commit embedding hook is never even queued; cue lives in meta.cue_text.
                horon_cue = clean_cue if self.semantic_enabled else None
                res = db.create_concept(
                    name=clean_name,
                    when_to_read=horon_cue,
                    content=clean_content,
                    role="plain",
                )
                cid = int(res.concept_id)
                try:
                    if not self.semantic_enabled:
                        with db.conn:
                            db.conn.execute(
                                "UPDATE concepts SET when_to_read = ? WHERE id = ?",
                                (clean_cue, cid),
                            )
                    else:
                        self._sync_local_embedding_locked(
                            db, cid, _embedding_document(clean_name, clean_cue, clean_content)
                        )

                    now = _utc_now()
                    with db.conn:
                        db.conn.execute(
                            """
                            INSERT INTO persona_memory_meta (
                                concept_id, kind, world, source, host, occurred_at,
                                confidence, visibility, importance, revision, archived,
                                cue_text, content_hash, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?)
                            """,
                            (
                                cid,
                                kind,
                                clean_world,
                                source,
                                self.profile.host,
                                occurred_at,
                                confidence,
                                visibility,
                                importance,
                                clean_cue,
                                chash,
                                now,
                            ),
                        )
                        if idempotency_key and idempotency_key.strip():
                            db.conn.execute(
                                "INSERT OR IGNORE INTO persona_memory_idempotency (idempotency_key, concept_id, created_at) "
                                "VALUES (?, ?, ?)",
                                (idempotency_key.strip(), cid, now),
                            )

                    applied_tags: list[str] = []
                    if tag_list:
                        valid_tags = self._ensure_tags_registered_locked(db, tag_list)
                        for t in valid_tags:
                            db.add(cid, "tag", t)
                            applied_tags.append(t)

                    applied_aliases: list[str] = []
                    for clean_alias in clean_aliases:
                        db.add(cid, "name", clean_alias)
                        applied_aliases.append(clean_alias)
                except Exception:
                    self._purge_partial_concept_locked(db, cid)
                    raise

                db.log_action(command="create_concept", concept_id=cid, concept_name=clean_name)
                if boot or kind == "commitment":
                    self._bump_boot_revision_locked(db)
                self._refresh_boot_cache_locked(db)
                self._record_seen(session_id, [cid])

                return {
                    "ok": True,
                    "action": "created",
                    "id": cid,
                    "name": clean_name,
                    "revision": 1,
                    "embedded": self.semantic_enabled,
                    "tags": applied_tags,
                    "aliases": applied_aliases,
                    "world": clean_world,
                    "kind": kind,
                }
            finally:
                db.close()

    def memory_revise(
        self,
        session_id: str,
        *,
        id_or_name: str | int,
        expected_revision: int | None = None,
        new_content: str | None = None,
        append: str | None = None,
        old_text: str | None = None,
        new_text: str | None = None,
        new_when_to_read: str | None = None,
        new_name: str | None = None,
        add_tags: list[str] | None = None,
        remove_tags: list[str] | None = None,
        add_aliases: list[str] | None = None,
        kind: str | None = None,
        world: str | None = None,
        importance: str | None = None,
        confidence: str | None = None,
        occurred_at: str | None = None,
        boot: bool | None = None,
        archived: bool | None = None,
    ) -> dict[str, Any]:
        """Revise an existing memory with optimistic revision check and Horon snapshot preservation."""
        if kind is not None and kind not in VALID_KINDS:
            raise ValueError(f"Invalid kind {kind!r}; allowed: {sorted(VALID_KINDS)}")
        if importance is not None and importance not in VALID_IMPORTANCES:
            raise ValueError(f"Invalid importance {importance!r}; allowed: {sorted(VALID_IMPORTANCES)}")
        if confidence is not None and confidence not in VALID_CONFIDENCES:
            raise ValueError(f"Invalid confidence {confidence!r}; allowed: {sorted(VALID_CONFIDENCES)}")

        content_ops = sum(
            [
                new_content is not None,
                append is not None,
                old_text is not None or new_text is not None,
            ]
        )
        if content_ops > 1:
            raise ValueError("Specify at most one of new_content, append, or (old_text + new_text).")
        if (old_text is None) != (new_text is None):
            raise ValueError("old_text and new_text must be provided together.")

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(session_id)
            try:
                cid = db._resolve_id(id_or_name)
                before = db.read_concept(cid)
                meta = self._get_meta_map_locked(db, [cid]).get(cid, self._default_meta())
                current_rev = int(meta.get("revision", 1))

                if expected_revision is not None and int(expected_revision) != current_rev:
                    raise ValueError(
                        f"Revision conflict on memory {cid} ({before.name!r}): "
                        f"expected revision {expected_revision}, current is {current_rev}. "
                        "Read the latest memory before revising."
                    )

                # Pre-flight validation for new_name, new_when_to_read, tags, and add_aliases
                from backend._db_common import _validate_name, _validate_when_to_read

                validated_new_name: str | None = None
                if new_name is not None and new_name.strip() and new_name.strip() != before.name:
                    validated_new_name = _validate_name(new_name)

                validated_new_cue: str | None = None
                if new_when_to_read is not None and new_when_to_read.strip():
                    validated_new_cue = _validate_when_to_read(new_when_to_read)

                if add_tags:
                    for raw_t in add_tags:
                        _validate_tag(raw_t)
                if remove_tags:
                    for raw_t in remove_tags:
                        _validate_tag(raw_t)

                validated_add_aliases: list[str] = []
                if add_aliases:
                    existing_self_names = {before.name, *before.aliases}
                    if validated_new_name:
                        existing_self_names.add(validated_new_name)
                    for raw_a in add_aliases:
                        if not str(raw_a).strip():
                            continue
                        va = _validate_name(str(raw_a))
                        if va not in existing_self_names and va not in validated_add_aliases:
                            validated_add_aliases.append(va)

                names_to_check = [
                    x for x in ([validated_new_name] if validated_new_name else []) + validated_add_aliases
                ]
                if names_to_check:
                    ph_n = ",".join("?" * len(names_to_check))
                    clashes = db.conn.execute(
                        f"SELECT a.alias, a.concept_id, c.name AS owner_name "
                        f"FROM aliases a LEFT JOIN concepts c ON c.id = a.concept_id "
                        f"WHERE a.alias IN ({ph_n}) AND a.concept_id != ?",
                        [*names_to_check, cid],
                    ).fetchall()
                    if clashes:
                        desc = ", ".join(
                            f"{r['alias']!r} (owned by #{r['concept_id']} {r['owner_name']!r})"
                            for r in clashes
                        )
                        raise ValueError(f"Name/alias already belongs to another memory: {desc}")

                changes: list[str] = []
                updated_content = before.content or ""
                if new_content is not None:
                    updated_content = new_content.strip()
                    db.update(cid, "content", updated_content, expected_old=before.content)
                    changes.append("content_replaced")
                elif append is not None:
                    add_str = append.strip()
                    if not add_str:
                        raise ValueError("append text cannot be empty.")
                    updated_content = f"{updated_content}\n{add_str}".strip() if updated_content else add_str
                    db.update(cid, "content", updated_content, expected_old=before.content)
                    changes.append("content_appended")
                elif old_text is not None and new_text is not None:
                    count = updated_content.count(old_text)
                    if count == 0:
                        raise ValueError("old_text not found in current memory content.")
                    if count > 1:
                        raise ValueError(f"old_text matched {count} times; provide more surrounding context.")
                    updated_content = updated_content.replace(old_text, new_text, 1)
                    db.update(cid, "content", updated_content, expected_old=before.content)
                    changes.append("content_patched")

                updated_name = before.name
                if validated_new_name is not None:
                    updated_name = validated_new_name
                    db.set(cid, "name", updated_name)
                    changes.append("renamed")

                updated_cue = meta.get("cue_text") or before.when_to_read or ""
                if validated_new_cue is not None:
                    updated_cue = validated_new_cue
                    if self.semantic_enabled:
                        db.set(cid, "when_to_read", updated_cue)
                    else:
                        with db.conn:
                            if getattr(db, "snapshot_mode", False):
                                db.capture_snapshot(cid, "when_to_read")
                            db.conn.execute(
                                "UPDATE concepts SET when_to_read = ?, updated_at = ? WHERE id = ?",
                                (updated_cue, _utc_now(), cid),
                            )
                    changes.append("when_to_read_updated")

                boot_changed = False
                if add_tags:
                    valid_tags = self._ensure_tags_registered_locked(db, add_tags)
                    for t in valid_tags:
                        db.add(cid, "tag", t)
                        if t == "boot":
                            boot_changed = True
                    changes.append("tags_added")
                if remove_tags:
                    for raw_t in remove_tags:
                        t = _validate_tag(raw_t)
                        if t in before.tags:
                            db.delete(cid, "tag", t)
                            if t == "boot":
                                boot_changed = True
                    changes.append("tags_removed")
                if boot is True and "boot" not in before.tags:
                    db.add(cid, "tag", "boot")
                    boot_changed = True
                    changes.append("boot_enabled")
                elif boot is False and "boot" in before.tags:
                    db.delete(cid, "tag", "boot")
                    boot_changed = True
                    changes.append("boot_disabled")

                if validated_add_aliases:
                    for clean_alias in validated_add_aliases:
                        db.add(cid, "name", clean_alias)
                    changes.append("aliases_added")

                next_kind = kind or meta.get("kind", "episode")
                next_world = _normalize_world(world, meta.get("world", self.profile.default_world)) if world is not None else meta.get("world", self.profile.default_world)
                next_importance = importance or meta.get("importance", "medium")
                next_confidence = confidence or meta.get("confidence", "confirmed")
                next_occurred = occurred_at if occurred_at is not None else meta.get("occurred_at")
                next_archived = bool(archived) if archived is not None else bool(meta.get("archived", False))
                if archived is not None and next_archived != bool(meta.get("archived", False)):
                    changes.append("archived" if next_archived else "unarchived")
                    if "boot" in before.tags or next_kind == "commitment":
                        boot_changed = True

                next_rev = current_rev + 1
                chash = _content_hash(updated_name, updated_content, next_world)
                now = _utc_now()
                with db.conn:
                    db.conn.execute(
                        """
                        INSERT INTO persona_memory_meta (
                            concept_id, kind, world, source, host, occurred_at,
                            confidence, visibility, importance, revision, archived,
                            cue_text, content_hash, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(concept_id) DO UPDATE SET
                            kind = excluded.kind,
                            world = excluded.world,
                            occurred_at = excluded.occurred_at,
                            confidence = excluded.confidence,
                            importance = excluded.importance,
                            revision = excluded.revision,
                            archived = excluded.archived,
                            cue_text = excluded.cue_text,
                            content_hash = excluded.content_hash,
                            updated_at = excluded.updated_at
                        """,
                        (
                            cid,
                            next_kind,
                            next_world,
                            meta.get("source", "conversation"),
                            meta.get("host", self.profile.host),
                            next_occurred,
                            next_confidence,
                            meta.get("visibility", "persona_private"),
                            next_importance,
                            next_rev,
                            int(next_archived),
                            updated_cue,
                            chash,
                            now,
                        ),
                    )

                db.log_action(command="update", concept_id=cid, concept_name=updated_name, sub_action=",".join(changes))
                if self.semantic_enabled and (
                    {"content_replaced", "content_appended", "content_patched", "renamed", "when_to_read_updated"}
                    & set(changes)
                ):
                    self._sync_local_embedding_locked(
                        db, cid, _embedding_document(updated_name, updated_cue, updated_content)
                    )
                if boot_changed or "boot" in before.tags or next_kind == "commitment" or meta.get("kind") == "commitment":
                    self._bump_boot_revision_locked(db)
                self._refresh_boot_cache_locked(db)

                return {
                    "ok": True,
                    "action": "revised",
                    "id": cid,
                    "name": updated_name,
                    "revision": next_rev,
                    "changes": changes,
                    "archived": next_archived,
                    "world": next_world,
                    "kind": next_kind,
                }
            finally:
                db.close()

    # ── Phase 4: Console Inspection, Conflict Scan, Reviews & Hard Purge ─────

    def list_memories(
        self,
        *,
        world: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        include_archived: bool = False,
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List memories with metadata, facets, embedding status, and review flags."""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                allowed_by_tag: set[int] | None = None
                if tag:
                    allowed_by_tag = {int(o["id"]) for o in db.get_all_concepts_overview(tag_expr=tag)}

                rows = db.conn.execute(
                    "SELECT c.id, c.name, c.when_to_read, c.content, c.role, c.created_at, c.updated_at, "
                    "ce.embedding_model AS emb_model "
                    "FROM concepts c "
                    "LEFT JOIN concept_embeddings ce ON ce.concept_id = c.id "
                    "ORDER BY c.updated_at DESC, c.id DESC"
                ).fetchall()

                all_ids = [int(r["id"]) for r in rows]
                meta_map = self._get_meta_map_locked(db, all_ids) if all_ids else {}

                tags_by_id: dict[int, list[str]] = {}
                aliases_by_id: dict[int, list[str]] = {}
                pending_review_ids: set[int] = set()
                if all_ids:
                    for tr in db.conn.execute("SELECT concept_id, tag FROM concept_tags ORDER BY concept_id, tag").fetchall():
                        tags_by_id.setdefault(int(tr["concept_id"]), []).append(tr["tag"])
                    for ar in db.conn.execute("SELECT concept_id, alias FROM aliases ORDER BY concept_id, alias").fetchall():
                        aliases_by_id.setdefault(int(ar["concept_id"]), []).append(ar["alias"])
                    for sr in db.conn.execute("SELECT DISTINCT concept_id FROM snapshots").fetchall():
                        pending_review_ids.add(int(sr["concept_id"]))

                world_counts: dict[str, int] = {}
                kind_counts: dict[str, int] = {}
                total_active = 0
                total_archived = 0
                filtered: list[dict[str, Any]] = []

                for r in rows:
                    cid = int(r["id"])
                    meta = meta_map.get(cid, self._default_meta())
                    is_arch = bool(meta.get("archived", False))
                    if is_arch:
                        total_archived += 1
                    else:
                        total_active += 1
                        w = str(meta.get("world") or self.profile.default_world)
                        k = str(meta.get("kind") or "episode")
                        world_counts[w] = world_counts.get(w, 0) + 1
                        kind_counts[k] = kind_counts.get(k, 0) + 1

                    if not include_archived and is_arch:
                        continue
                    if world and meta.get("world") != world:
                        continue
                    if kind and meta.get("kind") != kind:
                        continue
                    if allowed_by_tag is not None and cid not in allowed_by_tag:
                        continue

                    aliases = [a for a in aliases_by_id.get(cid, []) if a != r["name"]]
                    tags = tags_by_id.get(cid, [])
                    filtered.append(
                        {
                            "id": cid,
                            "name": r["name"],
                            "when_to_read": meta.get("cue_text") or r["when_to_read"] or "",
                            "content": r["content"] or "",
                            "snippet": _snippet(r["content"], 180),
                            "role": r["role"],
                            "tags": tags,
                            "aliases": aliases,
                            "meta": meta,
                            "created_at": r["created_at"],
                            "updated_at": r["updated_at"],
                            "is_boot": "boot" in tags,
                            "has_embedding": bool(
                                self.profile.embedding_model_id
                                and r["emb_model"] == self.profile.embedding_model_id
                            ),
                            "pending_review": cid in pending_review_ids,
                        }
                    )

                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "total_matched": len(filtered),
                    "items": filtered[offset : offset + limit],
                    "facets": {
                        "active": total_active,
                        "archived": total_archived,
                        "worlds": world_counts,
                        "kinds": kind_counts,
                    },
                }
            finally:
                db.close()

    def get_graph_data(self, *, include_archived: bool = False) -> dict[str, Any]:
        """Return Horon-compatible Galaxy graph enriched with persona sidecar metadata."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                rows = db.conn.execute(
                    "SELECT c.id, c.name, c.when_to_read, c.content, c.role, c.lifespan, "
                    "c.activation_type, c.updated_at, ce.embedding_model AS emb_model "
                    "FROM concepts c "
                    "LEFT JOIN concept_embeddings ce ON ce.concept_id = c.id "
                    "ORDER BY c.id ASC"
                ).fetchall()
                all_ids = [int(r["id"]) for r in rows]
                meta_map = self._get_meta_map_locked(db, all_ids) if all_ids else {}

                tags_by_id: dict[int, list[str]] = {}
                for tr in db.conn.execute("SELECT concept_id, tag FROM concept_tags ORDER BY concept_id, tag").fetchall():
                    tags_by_id.setdefault(int(tr["concept_id"]), []).append(tr["tag"])
                pending_review_ids = {
                    int(sr["concept_id"])
                    for sr in db.conn.execute("SELECT DISTINCT concept_id FROM snapshots").fetchall()
                }

                visible_ids: set[int] = set()
                for r in rows:
                    cid = int(r["id"])
                    meta = meta_map.get(cid, self._default_meta())
                    if include_archived or not meta.get("archived", False):
                        visible_ids.add(cid)

                degree: dict[int, int] = {}
                links: list[dict[str, Any]] = []
                connected: set[tuple[int, int]] = set()

                for cr in db.conn.execute(
                    "SELECT c.id AS parent_id, c.activation_type, cm.member_concept_id "
                    "FROM compose_members cm JOIN concepts c ON cm.parent_concept_id = c.id "
                    "ORDER BY cm.parent_concept_id, cm.order_index"
                ).fetchall():
                    pid, mid = int(cr["parent_id"]), int(cr["member_concept_id"])
                    if pid not in visible_ids or mid not in visible_ids:
                        continue
                    atype = cr["activation_type"]
                    lkind = "directed" if atype == "CHAIN" else ("or" if atype == "OR" else "undirected")
                    links.append(
                        {"source": mid, "target": pid, "relation_id": pid, "kind": lkind, "weight": 1.0}
                    )
                    degree[mid] = degree.get(mid, 0) + 1
                    degree[pid] = degree.get(pid, 0) + 1
                    connected.add((min(mid, pid), max(mid, pid)))

                for ir in db.conn.execute(
                    "SELECT target_concept_id, inhibitor_concept_id FROM inhibitions"
                ).fetchall():
                    src, tgt = int(ir["inhibitor_concept_id"]), int(ir["target_concept_id"])
                    if src not in visible_ids or tgt not in visible_ids:
                        continue
                    links.append(
                        {"source": src, "target": tgt, "relation_id": tgt, "kind": "inhibition", "weight": 1.0}
                    )
                    degree[src] = degree.get(src, 0) + 1
                    degree[tgt] = degree.get(tgt, 0) + 1
                    connected.add((min(src, tgt), max(src, tgt)))

                reading_rows = db.conn.execute(
                    "SELECT from_concept_id, to_concept_id, weight FROM ("
                    "SELECT ct.from_concept_id, ct.to_concept_id, ct.weight, "
                    "ROW_NUMBER() OVER (PARTITION BY ct.from_concept_id "
                    "ORDER BY ct.weight DESC, ct.to_concept_id) AS rnk "
                    "FROM concept_transitions ct "
                    "WHERE ct.from_concept_id != ct.to_concept_id AND ct.weight > 0"
                    ") WHERE rnk <= 3"
                ).fetchall()
                for rr in reading_rows:
                    src, tgt = int(rr["from_concept_id"]), int(rr["to_concept_id"])
                    if src not in visible_ids or tgt not in visible_ids:
                        continue
                    pair = (min(src, tgt), max(src, tgt))
                    if pair in connected:
                        continue
                    connected.add(pair)
                    links.append(
                        {
                            "source": src,
                            "target": tgt,
                            "relation_id": src,
                            "kind": "association",
                            "weight": round(float(rr["weight"]), 3),
                        }
                    )

                nodes: list[dict[str, Any]] = []
                for r in rows:
                    cid = int(r["id"])
                    if cid not in visible_ids:
                        continue
                    meta = meta_map.get(cid, self._default_meta())
                    tags = tags_by_id.get(cid, [])
                    content = r["content"] or ""
                    nodes.append(
                        {
                            "id": cid,
                            "name": r["name"],
                            "role": r["role"],
                            "lifespan": r["lifespan"],
                            "activation_type": r["activation_type"],
                            "when_to_read": meta.get("cue_text") or r["when_to_read"] or "",
                            "snippet": _snippet(content, 140),
                            "degree": degree.get(cid, 0),
                            "tags": tags,
                            "byte_size": len(content.encode("utf-8")),
                            "world": meta.get("world", self.profile.default_world),
                            "kind": meta.get("kind", "episode"),
                            "importance": meta.get("importance", "medium"),
                            "confidence": meta.get("confidence", "confirmed"),
                            "archived": bool(meta.get("archived", False)),
                            "revision": int(meta.get("revision", 1)),
                            "is_boot": "boot" in tags,
                            "has_embedding": bool(
                                self.profile.embedding_model_id
                                and r["emb_model"] == self.profile.embedding_model_id
                            ),
                            "pending_review": cid in pending_review_ids,
                        }
                    )

                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "nodes": nodes,
                    "links": links,
                }
            finally:
                db.close()

    def get_neighborhood(self, concept_id: int) -> dict[str, Any]:
        """Inspect one memory with co-read incoming/outgoing edges and local semantic neighbors."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                focal = db.read_concept(concept_id)
                meta = self._get_meta_map_locked(db, [focal.id]).get(focal.id, self._default_meta())
                pending_review = bool(
                    db.conn.execute(
                        "SELECT 1 FROM snapshots WHERE concept_id = ? LIMIT 1", (focal.id,)
                    ).fetchone()
                )
                incoming = [
                    {
                        "id": int(r["from_concept_id"]),
                        "name": r["name"],
                        "when_to_read": r["when_to_read"] or "",
                        "weight": round(float(r["weight"]), 3),
                    }
                    for r in db.conn.execute(
                        "SELECT ct.from_concept_id, c.name, c.when_to_read, ct.weight "
                        "FROM concept_transitions ct JOIN concepts c ON c.id = ct.from_concept_id "
                        "WHERE ct.to_concept_id = ? AND ct.from_concept_id != ? "
                        "ORDER BY ct.weight DESC, ct.from_concept_id ASC LIMIT 8",
                        (focal.id, focal.id),
                    ).fetchall()
                ]
                outgoing = [
                    {
                        "id": s.concept_id,
                        "name": s.concept_name,
                        "when_to_read": s.when_to_read or "",
                        "weight": round(float(s.weight), 3),
                    }
                    for s in focal.suggested_next[:8]
                ]

                semantic_neighbors: list[dict[str, Any]] = []
                if self.profile.embedding_model_id:
                    emb_rows = db.conn.execute(
                        "SELECT ce.concept_id, ce.embedding, c.name, c.when_to_read "
                        "FROM concept_embeddings ce "
                        "JOIN concepts c ON c.id = ce.concept_id "
                        "LEFT JOIN persona_memory_meta m ON m.concept_id = c.id "
                        "WHERE ce.embedding_model = ? AND COALESCE(m.archived, 0) = 0",
                        (self.profile.embedding_model_id,),
                    ).fetchall()
                    focal_blob = next(
                        (r["embedding"] for r in emb_rows if int(r["concept_id"]) == focal.id), None
                    )
                    if isinstance(focal_blob, (bytes, bytearray, memoryview)) and len(focal_blob) >= 16:
                        import numpy as np

                        f_vec = np.frombuffer(bytes(focal_blob), dtype=np.float32)
                        dims = len(f_vec)
                        exp_bytes = dims * 4
                        others = [
                            r
                            for r in emb_rows
                            if int(r["concept_id"]) != focal.id
                            and isinstance(r["embedding"], (bytes, bytearray, memoryview))
                            and len(r["embedding"]) == exp_bytes
                        ]
                        if others:
                            mat = np.frombuffer(
                                b"".join(bytes(r["embedding"]) for r in others), dtype=np.float32
                            ).reshape(len(others), dims)
                            sims = mat @ f_vec
                            order = np.argsort(-sims)[:6]
                            for idx in order:
                                sim_val = float(sims[int(idx)])
                                if sim_val < 0.35:
                                    continue
                                row = others[int(idx)]
                                semantic_neighbors.append(
                                    {
                                        "id": int(row["concept_id"]),
                                        "name": row["name"],
                                        "when_to_read": row["when_to_read"] or "",
                                        "similarity": round(sim_val, 4),
                                    }
                                )

                return {
                    "ok": True,
                    "focal": {
                        "id": focal.id,
                        "name": focal.name,
                        "when_to_read": meta.get("cue_text") or focal.when_to_read or "",
                        "content": focal.content or "",
                        "role": focal.role,
                        "tags": focal.tags,
                        "aliases": focal.aliases,
                        "meta": meta,
                        "pending_review": pending_review,
                    },
                    "incoming": incoming,
                    "outgoing": outgoing,
                    "semantic_neighbors": semantic_neighbors,
                }
            finally:
                db.close()

    def scan_conflicts(
        self,
        *,
        sim_threshold: float = 0.82,
        max_pairs: int = 50,
    ) -> dict[str, Any]:
        """Scan active memories for near-duplicates, alias collisions, potential contradictions, and hygiene gaps."""
        sim_threshold = max(0.55, min(float(sim_threshold), 0.99))
        max_pairs = max(1, min(int(max_pairs), 200))

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                rows = db.conn.execute(
                    "SELECT c.id, c.name, c.when_to_read, c.content, c.updated_at, "
                    "ce.embedding AS emb_blob, ce.embedding_model AS emb_model "
                    "FROM concepts c "
                    "LEFT JOIN persona_memory_meta m ON m.concept_id = c.id "
                    "LEFT JOIN concept_embeddings ce ON ce.concept_id = c.id "
                    "WHERE COALESCE(m.archived, 0) = 0 "
                    "ORDER BY c.id ASC"
                ).fetchall()

                all_ids = [int(r["id"]) for r in rows]
                meta_map = self._get_meta_map_locked(db, all_ids) if all_ids else {}
                aliases_by_id: dict[int, list[str]] = {}
                for ar in db.conn.execute("SELECT concept_id, alias FROM aliases").fetchall():
                    aliases_by_id.setdefault(int(ar["concept_id"]), []).append(ar["alias"])

                items: list[dict[str, Any]] = []
                missing_embeddings: list[dict[str, Any]] = []
                missing_cues: list[dict[str, Any]] = []

                for r in rows:
                    cid = int(r["id"])
                    meta = meta_map.get(cid, self._default_meta())
                    cue = (meta.get("cue_text") or r["when_to_read"] or "").strip()
                    has_cur_emb = bool(
                        self.profile.embedding_model_id
                        and r["emb_model"] == self.profile.embedding_model_id
                        and isinstance(r["emb_blob"], (bytes, bytearray, memoryview))
                        and len(r["emb_blob"]) >= 16
                    )
                    if self.semantic_enabled and not has_cur_emb:
                        missing_embeddings.append({"id": cid, "name": r["name"]})
                    if not cue:
                        missing_cues.append({"id": cid, "name": r["name"]})

                    body = r["content"] or ""
                    items.append(
                        {
                            "id": cid,
                            "name": r["name"],
                            "world": str(meta.get("world") or self.profile.default_world),
                            "kind": str(meta.get("kind") or "episode"),
                            "importance": str(meta.get("importance") or "medium"),
                            "revision": int(meta.get("revision", 1)),
                            "cue": cue,
                            "content": body,
                            "snippet": _snippet(body, 140),
                            "aliases": aliases_by_id.get(cid, [r["name"]]),
                            "norm_aliases": {
                                _normalize_text(a) for a in aliases_by_id.get(cid, [r["name"]]) if _normalize_text(a)
                            },
                            "bigrams": _char_bigrams(f"{r['name']} {body}"),
                            "has_pos": bool(POSITIVE_POLARITY_RE.search(f"{r['name']} {body}")),
                            "has_neg": bool(NEGATIVE_POLARITY_RE.search(f"{r['name']} {body}")),
                            "emb_blob": bytes(r["emb_blob"]) if has_cur_emb else None,
                        }
                    )

                # Precompute pairwise cosine similarity matrix for items that have embeddings
                vec_sims: dict[tuple[int, int], float] = {}
                emb_items = [it for it in items if it["emb_blob"] is not None]
                if len(emb_items) >= 2:
                    import numpy as np

                    first_len = len(emb_items[0]["emb_blob"])
                    compatible = [it for it in emb_items if len(it["emb_blob"]) == first_len]
                    if len(compatible) >= 2:
                        dims = first_len // 4
                        mat = np.frombuffer(
                            b"".join(it["emb_blob"] for it in compatible), dtype=np.float32
                        ).reshape(len(compatible), dims)
                        sim_mat = mat @ mat.T
                        for i in range(len(compatible)):
                            for j in range(i + 1, len(compatible)):
                                s = float(sim_mat[i, j])
                                if s >= 0.68:
                                    a_id, b_id = compatible[i]["id"], compatible[j]["id"]
                                    vec_sims[(min(a_id, b_id), max(a_id, b_id))] = s

                conflicts: list[dict[str, Any]] = []
                n = len(items)
                for i in range(n):
                    a = items[i]
                    for j in range(i + 1, n):
                        b = items[j]
                        pair_key = (min(a["id"], b["id"]), max(a["id"], b["id"]))
                        vec_sim = vec_sims.get(pair_key)
                        lex_sim = _jaccard(a["bigrams"], b["bigrams"])
                        same_world = a["world"] == b["world"]

                        # Check name/alias overlap
                        alias_overlap = False
                        for na in a["norm_aliases"]:
                            for nb in b["norm_aliases"]:
                                if na == nb:
                                    alias_overlap = True
                                    break
                                if len(na) >= 3 and len(nb) >= 3 and (na in nb or nb in na):
                                    alias_overlap = True
                                    break
                            if alias_overlap:
                                break

                        conflict_type: str | None = None
                        severity = "low"
                        reason = ""
                        score = vec_sim if vec_sim is not None else lex_sim

                        polarity_clash = (
                            (a["has_pos"] and b["has_neg"] and not a["has_neg"])
                            or (b["has_pos"] and a["has_neg"] and not b["has_neg"])
                        )
                        sensitive_kind = (
                            a["kind"] in {"preference", "relationship", "commitment", "reflection"}
                            or b["kind"] in {"preference", "relationship", "commitment", "reflection"}
                        )

                        if same_world and polarity_clash and sensitive_kind and (
                            (vec_sim is not None and vec_sim >= 0.70)
                            or lex_sim >= 0.20
                            or alias_overlap
                        ):
                            conflict_type = "potential_contradiction"
                            severity = "high"
                            reason = "同分区主题高度相关但出现正向/负向表述反转，建议人工核对最新口径。"
                        elif same_world and (
                            (vec_sim is not None and vec_sim >= sim_threshold)
                            or (vec_sim is None and lex_sim >= 0.55)
                        ):
                            conflict_type = "near_duplicate"
                            severity = "high" if (vec_sim is not None and vec_sim >= 0.90) or lex_sim >= 0.75 else "medium"
                            reason = "同分区语义或文本高度重合，建议合并或归档旧条目。"
                        elif alias_overlap and (same_world or (vec_sim is not None and vec_sim >= 0.75)):
                            conflict_type = "name_alias_collision"
                            severity = "medium"
                            reason = "两条记忆的标题或别名高度重叠，检索时容易互相遮挡。"

                        if conflict_type is not None:
                            conflicts.append(
                                {
                                    "type": conflict_type,
                                    "severity": severity,
                                    "reason": reason,
                                    "similarity": round(float(score), 4),
                                    "vector_similarity": round(float(vec_sim), 4) if vec_sim is not None else None,
                                    "lexical_similarity": round(float(lex_sim), 4),
                                    "same_world": same_world,
                                    "a": {
                                        "id": a["id"],
                                        "name": a["name"],
                                        "world": a["world"],
                                        "kind": a["kind"],
                                        "revision": a["revision"],
                                        "snippet": a["snippet"],
                                    },
                                    "b": {
                                        "id": b["id"],
                                        "name": b["name"],
                                        "world": b["world"],
                                        "kind": b["kind"],
                                        "revision": b["revision"],
                                        "snippet": b["snippet"],
                                    },
                                }
                            )

                sev_rank = {"high": 0, "medium": 1, "low": 2}
                conflicts.sort(
                    key=lambda c: (sev_rank.get(c["severity"], 9), -c["similarity"], c["a"]["id"], c["b"]["id"])
                )
                pending_reviews = db.conn.execute(
                    "SELECT COUNT(DISTINCT concept_id) FROM snapshots"
                ).fetchone()[0]

                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "scanned_memories": len(items),
                    "sim_threshold": sim_threshold,
                    "conflict_count": len(conflicts),
                    "conflicts": conflicts[:max_pairs],
                    "hygiene": {
                        "missing_embeddings_count": len(missing_embeddings),
                        "missing_embeddings": missing_embeddings[:30],
                        "missing_cues_count": len(missing_cues),
                        "missing_cues": missing_cues[:30],
                        "pending_reviews_count": int(pending_reviews),
                    },
                }
            finally:
                db.close()

    def list_reviews(self) -> dict[str, Any]:
        """List pending Horon review snapshots enriched with current sidecar revision."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                raw_items = db.list_snapshots()
                cids = [it.concept_id for it in raw_items]
                meta_map = self._get_meta_map_locked(db, cids) if cids else {}
                items = []
                for it in raw_items:
                    dumped = it.model_dump()
                    meta = meta_map.get(it.concept_id, self._default_meta())
                    dumped["revision"] = int(meta.get("revision", 1))
                    dumped["world"] = meta.get("world", self.profile.default_world)
                    dumped["kind"] = meta.get("kind", "episode")
                    items.append(dumped)
                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "count": len(items),
                    "items": items,
                }
            finally:
                db.close()

    def approve_review(self, concept_id: int, *, expected_revision: int | None = None) -> dict[str, Any]:
        """Approve pending snapshots for a memory with optimistic revision guard."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                meta = self._get_meta_map_locked(db, [concept_id]).get(concept_id)
                current_rev = int(meta.get("revision", 1)) if meta else 1
                if expected_revision is not None and int(expected_revision) != current_rev:
                    raise ValueError(
                        f"Revision conflict while approving review for memory {concept_id}: "
                        f"expected {expected_revision}, current is {current_rev}."
                    )
                res = db.approve_snapshots(concept_id)
                db.log_action(command="review_approve", concept_id=concept_id, concept_name=res.concept_name)
                return {
                    "ok": True,
                    "action": "approved",
                    "concept_id": concept_id,
                    "concept_name": res.concept_name,
                    "message": res.message,
                }
            finally:
                db.close()

    def rollback_review(self, concept_id: int, *, expected_revision: int | None = None) -> dict[str, Any]:
        """Roll back pending snapshots with optimistic revision guard and sidecar sync."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                meta = self._get_meta_map_locked(db, [concept_id]).get(concept_id)
                current_rev = int(meta.get("revision", 1)) if meta else 1
                if expected_revision is not None and int(expected_revision) != current_rev:
                    raise ValueError(
                        f"Revision conflict while rolling back memory {concept_id}: "
                        f"expected {expected_revision}, current is {current_rev}."
                    )

                res = db.rollback_snapshots(concept_id)
                live_row = db.conn.execute(
                    "SELECT id, name, content, when_to_read FROM concepts WHERE id = ?",
                    (concept_id,),
                ).fetchone()

                if live_row is None:
                    with db.conn:
                        db.conn.execute("DELETE FROM persona_memory_meta WHERE concept_id = ?", (concept_id,))
                        db.conn.execute("DELETE FROM persona_memory_idempotency WHERE concept_id = ?", (concept_id,))
                else:
                    world = (meta or {}).get("world", self.profile.default_world)
                    cue = live_row["when_to_read"] or ""
                    chash = _content_hash(live_row["name"], live_row["content"] or "", world)
                    next_rev = current_rev + 1
                    now = _utc_now()
                    with db.conn:
                        db.conn.execute(
                            """
                            INSERT INTO persona_memory_meta (
                                concept_id, kind, world, source, host, occurred_at,
                                confidence, visibility, importance, revision, archived,
                                cue_text, content_hash, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(concept_id) DO UPDATE SET
                                revision = excluded.revision,
                                cue_text = excluded.cue_text,
                                content_hash = excluded.content_hash,
                                updated_at = excluded.updated_at
                            """,
                            (
                                concept_id,
                                (meta or {}).get("kind", "episode"),
                                world,
                                (meta or {}).get("source", "conversation"),
                                (meta or {}).get("host", self.profile.host),
                                (meta or {}).get("occurred_at"),
                                (meta or {}).get("confidence", "confirmed"),
                                (meta or {}).get("visibility", "persona_private"),
                                (meta or {}).get("importance", "medium"),
                                next_rev,
                                int(bool((meta or {}).get("archived", False))),
                                cue,
                                chash,
                                now,
                            ),
                        )
                    if self.semantic_enabled and (cue.strip() or (live_row["content"] or "").strip()):
                        self._sync_local_embedding_locked(
                            db,
                            concept_id,
                            _embedding_document(live_row["name"], cue, live_row["content"] or ""),
                        )

                db.log_action(command="review_rollback", concept_id=concept_id, concept_name=res.concept_name)
                self._bump_boot_revision_locked(db)
                self._refresh_boot_cache_locked(db)
                return {
                    "ok": True,
                    "action": "rolled_back",
                    "concept_id": concept_id,
                    "concept_name": res.concept_name,
                    "deleted": live_row is None,
                    "message": res.message,
                }
            finally:
                db.close()

    def purge_memory(
        self,
        concept_id: int,
        *,
        confirm_name: str,
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        """Hard-forget a memory across content, aliases, embeddings, transitions, snapshots, and audit logs."""
        clean_confirm = (confirm_name or "").strip()
        if not clean_confirm:
            raise ValueError("confirm_name is required to permanently purge a memory.")

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:console")
            try:
                row = db.conn.execute(
                    "SELECT id, name FROM concepts WHERE id = ?", (concept_id,)
                ).fetchone()
                if row is None:
                    raise ValueError(f"Memory {concept_id} not found.")
                actual_name = str(row["name"])
                if clean_confirm != actual_name:
                    raise ValueError(
                        f"confirm_name mismatch: expected exact memory name {actual_name!r}."
                    )

                meta = self._get_meta_map_locked(db, [concept_id]).get(concept_id)
                current_rev = int(meta.get("revision", 1)) if meta else 1
                if expected_revision is not None and int(expected_revision) != current_rev:
                    raise ValueError(
                        f"Revision conflict while purging memory {concept_id}: "
                        f"expected {expected_revision}, current is {current_rev}."
                    )

                alias_rows = db.conn.execute(
                    "SELECT alias FROM aliases WHERE concept_id = ?", (concept_id,)
                ).fetchall()
                alias_list = [str(r["alias"]) for r in alias_rows]

                with db.conn:
                    if alias_list:
                        ph = ",".join("?" * len(alias_list))
                        db.conn.execute(
                            f"DELETE FROM concept_name_embeddings WHERE alias IN ({ph})",
                            alias_list,
                        )
                    db.conn.execute("DELETE FROM concept_embeddings WHERE concept_id = ?", (concept_id,))
                    db.conn.execute(
                        "DELETE FROM concept_transitions WHERE from_concept_id = ? OR to_concept_id = ?",
                        (concept_id, concept_id),
                    )
                    db.conn.execute("DELETE FROM concept_tags WHERE concept_id = ?", (concept_id,))
                    db.conn.execute("DELETE FROM aliases WHERE concept_id = ?", (concept_id,))
                    db.conn.execute(
                        "DELETE FROM compose_members WHERE parent_concept_id = ? OR member_concept_id = ?",
                        (concept_id, concept_id),
                    )
                    db.conn.execute(
                        "DELETE FROM inhibitions WHERE target_concept_id = ? OR inhibitor_concept_id = ?",
                        (concept_id, concept_id),
                    )
                    db.conn.execute("DELETE FROM sensor_hooks WHERE sensor_concept_id = ?", (concept_id,))
                    db.conn.execute("DELETE FROM tool_guards WHERE guard_concept_id = ?", (concept_id,))
                    db.conn.execute(
                        "DELETE FROM active_chain_instances WHERE chain_concept_id = ?", (concept_id,)
                    )
                    db.conn.execute(
                        "DELETE FROM session_active_sensors WHERE concept_id = ?", (concept_id,)
                    )
                    db.conn.execute("DELETE FROM snapshots WHERE concept_id = ?", (concept_id,))
                    db.conn.execute(
                        "DELETE FROM persona_memory_idempotency WHERE concept_id = ?", (concept_id,)
                    )
                    db.conn.execute("DELETE FROM persona_memory_meta WHERE concept_id = ?", (concept_id,))
                    db.conn.execute(
                        "DELETE FROM cli_audit_log WHERE concept_id = ? OR concept_name = ?",
                        (concept_id, actual_name),
                    )
                    db.conn.execute("DELETE FROM concepts WHERE id = ?", (concept_id,))

                for seen_list in self._session_seen.values():
                    if concept_id in seen_list:
                        seen_list.remove(concept_id)

                self._bump_boot_revision_locked(db)
                self._refresh_boot_cache_locked(db)
                return {
                    "ok": True,
                    "action": "purged",
                    "concept_id": concept_id,
                    "purged_name": actual_name,
                    "purged_aliases": len(alias_list),
                    "backup_notice": "已从当前主库彻底清除正文、别名、向量、快照及审计记录；如需彻底抹除历史副本，请同步清理旧备份文件。",
                }
            finally:
                db.close()

    def list_backups(self) -> dict[str, Any]:
        """List validated SQLite backup files inside this profile's isolated backups directory."""
        bdir = self.profile.backups_dir.resolve()
        if not bdir.is_dir():
            return {"ok": True, "profile_id": self.profile.profile_id, "backups": []}
        items: list[dict[str, Any]] = []
        for entry in bdir.iterdir():
            if not entry.is_file() or not BACKUP_FILENAME_RE.fullmatch(entry.name):
                continue
            real = entry.resolve()
            if not is_within_dir(real, bdir):
                continue
            st = real.stat()
            items.append(
                {
                    "filename": entry.name,
                    "size_bytes": st.st_size,
                    "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%S+00:00"
                    ),
                }
            )
        items.sort(key=lambda x: (x["modified_at"], x["filename"]), reverse=True)
        return {"ok": True, "profile_id": self.profile.profile_id, "backups": items}

    def restore_backup_by_name(self, filename: str) -> dict[str, Any]:
        """Restore a backup strictly by validated single-segment filename inside profile backups_dir."""
        clean = (filename or "").strip()
        if not BACKUP_FILENAME_RE.fullmatch(clean):
            raise ValueError(f"Invalid backup filename: {filename!r}")
        bdir = self.profile.backups_dir.resolve()
        target = (bdir / clean).resolve()
        if not is_within_dir(target, bdir) or not target.is_file():
            raise FileNotFoundError(f"Backup not found: {clean}")
        return self.restore_db(target)

    # ── Maintenance: Reindex Embeddings, Backup, Restore, Status ─────────────

    def reindex_embeddings(self, *, force: bool = False) -> dict[str, Any]:
        """Re-compute missing, stale, or (when force=True) all local ONNX embeddings offline."""
        if not self.semantic_enabled:
            raise OfflinePolicyError("Cannot reindex embeddings: profile is offline or local ONNX model is missing.")

        with self._lock, activate_local_policy(self.profile, self._embedder):
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:reindex")
            try:
                rows = db.conn.execute(
                    "SELECT c.id, c.name, c.content, COALESCE(NULLIF(m.cue_text, ''), c.when_to_read) AS cue, ce.embedding_model "
                    "FROM concepts c "
                    "LEFT JOIN persona_memory_meta m ON m.concept_id = c.id "
                    "LEFT JOIN concept_embeddings ce ON ce.concept_id = c.id "
                    "WHERE COALESCE(m.archived, 0) = 0"
                ).fetchall()
                to_embed = [
                    (
                        int(r["id"]),
                        (r["cue"] or "").strip(),
                        _embedding_document(r["name"], r["cue"], r["content"]),
                    )
                    for r in rows
                    if _embedding_document(r["name"], r["cue"], r["content"]).strip()
                    and (force or r["embedding_model"] != self.profile.embedding_model_id)
                ]
                if not to_embed:
                    return {"ok": True, "reindexed": 0, "model": self.profile.embedding_model_id}

                t0 = time.perf_counter()
                assert self._embedder is not None
                from backend.embedding import embedding_to_blob

                batch_size = 16
                written = 0
                now = _utc_now()
                for start in range(0, len(to_embed), batch_size):
                    batch = to_embed[start : start + batch_size]
                    vecs = self._embedder.embed([doc for _, _, doc in batch], is_query=False)
                    with db.conn:
                        for (cid, cue, _doc), vec in zip(batch, vecs):
                            if cue:
                                db.conn.execute(
                                    "UPDATE concepts SET when_to_read = ? WHERE id = ? AND (when_to_read IS NULL OR when_to_read = '')",
                                    (cue, cid),
                                )
                            db.conn.execute(
                                """
                                INSERT INTO concept_embeddings (concept_id, embedding, embedding_model, updated_at)
                                VALUES (?, ?, ?, ?)
                                ON CONFLICT(concept_id) DO UPDATE SET
                                    embedding = excluded.embedding,
                                    embedding_model = excluded.embedding_model,
                                    updated_at = excluded.updated_at
                                """,
                                (cid, embedding_to_blob(vec), self.profile.embedding_model_id, now),
                            )
                            written += 1

                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                return {
                    "ok": True,
                    "reindexed": written,
                    "model": self.profile.embedding_model_id,
                    "elapsed_ms": elapsed_ms,
                }
            finally:
                db.close()

    def backup_db(self, dest_path: Path | None = None) -> dict[str, Any]:
        """Create an atomic, WAL-safe online SQLite backup."""
        with self._lock:
            if not self.profile.db_path.is_file():
                raise FileNotFoundError(f"Database not found: {self.profile.db_path}")
            self.profile.backups_dir.mkdir(parents=True, exist_ok=True)
            if dest_path is None:
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
                dest_path = self.profile.backups_dir / f"memory-{stamp}.db"
            dest = Path(dest_path).resolve()
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f"{dest.name}.tmp.{os.getpid()}")

            src_conn = sqlite3.connect(f"{self.profile.db_path.resolve().as_uri()}?mode=ro", uri=True)
            dst_conn = sqlite3.connect(str(tmp))
            try:
                src_conn.backup(dst_conn)
                integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
                if integrity != "ok":
                    raise RuntimeError(f"Backup integrity check failed: {integrity}")
            finally:
                dst_conn.close()
                src_conn.close()

            os.replace(tmp, dest)
            return {
                "ok": True,
                "backup_path": str(dest),
                "size_bytes": dest.stat().st_size,
            }

    def restore_db(self, backup_path: Path) -> dict[str, Any]:
        """Verify and restore a backup into the profile DB (taking a pre-restore safety backup first)."""
        src_path = Path(backup_path).resolve()
        if not src_path.is_file():
            raise FileNotFoundError(f"Backup file not found: {src_path}")

        with self._lock, activate_local_policy(self.profile, self._embedder):
            check_conn = sqlite3.connect(f"{src_path.as_uri()}?mode=ro", uri=True)
            try:
                integrity = check_conn.execute("PRAGMA integrity_check").fetchone()[0]
                if integrity != "ok":
                    raise ValueError(f"Backup failed integrity check: {integrity}")
                tables = {
                    r[0]
                    for r in check_conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if "concepts" not in tables:
                    raise ValueError("Backup is not a valid Horon/Persona Memory database.")
            finally:
                check_conn.close()

            pre_backup = None
            if self.profile.db_path.is_file():
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
                pre_backup = self.backup_db(self.profile.backups_dir / f"pre-restore-{stamp}.db")["backup_path"]

            self.profile.profile_dir.mkdir(parents=True, exist_ok=True)
            src_conn = sqlite3.connect(f"{src_path.as_uri()}?mode=ro", uri=True)
            dst_conn = sqlite3.connect(str(self.profile.db_path))
            try:
                _apply_sqlite_pragmas(dst_conn)
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()

            # Refresh boot cache after restore
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:restore")
            try:
                self._bump_boot_revision_locked(db)
                self._refresh_boot_cache_locked(db)
            finally:
                db.close()

            return {
                "ok": True,
                "restored_from": str(src_path),
                "pre_restore_backup": pre_backup,
            }

    def status(self) -> dict[str, Any]:
        """Return health, counts, WAL mode, embedding coverage, and SQLite version."""
        with self._lock, activate_local_policy(self.profile, self._embedder):
            if not self.profile.db_path.is_file():
                return {
                    "ok": True,
                    "initialized": False,
                    "profile_id": self.profile.profile_id,
                    "db_path": str(self.profile.db_path),
                    "mode": self.profile.mode,
                    "semantic_enabled": self.semantic_enabled,
                }
            db = self._open_db(f"{self.profile.host}:{self.profile.profile_id}:status")
            try:
                journal = db.conn.execute("PRAGMA journal_mode").fetchone()[0]
                integrity = db.conn.execute("PRAGMA quick_check").fetchone()[0]
                total = db.conn.execute("SELECT COUNT(*) FROM concepts").fetchone()[0]
                archived = db.conn.execute(
                    "SELECT COUNT(*) FROM persona_memory_meta WHERE archived = 1"
                ).fetchone()[0]
                embedded = db.conn.execute(
                    "SELECT COUNT(*) FROM concept_embeddings WHERE embedding_model = ?",
                    (self.profile.embedding_model_id,),
                ).fetchone()[0]
                boot_cnt = db.conn.execute(
                    "SELECT COUNT(*) FROM concept_tags WHERE tag = 'boot'"
                ).fetchone()[0]
                pending_reviews = db.conn.execute(
                    "SELECT COUNT(DISTINCT concept_id) FROM snapshots"
                ).fetchone()[0]
                backups_cnt = 0
                if self.profile.backups_dir.is_dir():
                    backups_cnt = sum(
                        1
                        for p in self.profile.backups_dir.iterdir()
                        if p.is_file() and BACKUP_FILENAME_RE.fullmatch(p.name)
                    )
                return {
                    "ok": True,
                    "initialized": True,
                    "profile_id": self.profile.profile_id,
                    "display_name": self.profile.display_name,
                    "host": self.profile.host,
                    "mode": self.profile.mode,
                    "db_path": str(self.profile.db_path),
                    "journal_mode": journal,
                    "integrity": integrity,
                    "sqlite_version": sqlite3.sqlite_version,
                    "total_concepts": int(total),
                    "active_concepts": max(0, int(total) - int(archived)),
                    "archived_concepts": int(archived),
                    "boot_concepts": int(boot_cnt),
                    "pending_reviews": int(pending_reviews),
                    "backups_count": int(backups_cnt),
                    "embedded_current_model": int(embedded),
                    "embedding_model": self.profile.embedding_model_id,
                    "semantic_enabled": self.semantic_enabled,
                    "embedder_loaded": bool(self._embedder and self._embedder.is_loaded),
                }
            finally:
                db.close()
