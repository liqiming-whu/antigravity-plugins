"""PersonaMemoryBridge v2.0.1 — Per-profile native SQLite + FTS5 + CPU ONNX memory engine.

Key properties:
  - Zero Horon dependency, zero third-party LLM/HTTP clients (architecturally 0 outbound egress).
  - One isolated SQLite database per profile (`<memory_home>/profiles/<profile_id>/memory.db`)
    with WAL + busy_timeout(10000) + foreign_keys=ON + cross-process maintenance locks.
  - Explicit `BEGIN IMMEDIATE` transactions with mandatory Compare-And-Swap (`WHERE id=? AND revision=?`)
    on revisions, transactional idempotency keys, and single-transaction Hard Purge.
  - True single-pass rich-text (`name + cue + content[:360]`) local CPU ONNX embedding reused across
    Tier-3 deduplication and storage, tracked via `embedding_doc_hash`.
  - Pre-filtered native SQLite FTS5 Chinese bigram + ASCII keyword search fused monotonically with
    pre-filtered local ONNX semantic search, layered tech-noise demotion, and session seen-ID dedup.
  - Staging-first `restore_db()` with full schema/FK validation, automatic v1->v2 upgrade on staging,
    and automatic rollback on post-swap verification failure.
  - Atomic `state/boot-cache.json` exported for the ~15ms Node.js SessionStart/compact hook.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import ProfileConfig, interprocess_file_lock, is_within_dir
from .embedder import LocalOnnxEmbedder
from .migrator import (
    MigrationError,
    _flush_to_single_file,
    detect_db_schema_version,
    migrate_v1_to_v2,
)
from .native_store import (
    ENGINE_NAME,
    SCHEMA_VERSION,
    VALID_CONFIDENCES,
    VALID_IMPORTANCES,
    VALID_KINDS,
    VALID_SOURCES,
    VALID_VISIBILITIES,
    NativeMemoryStore,
    OfflinePolicyError,
    apply_sqlite_pragmas,
    begin_immediate,
    char_bigrams,
    content_hash,
    embedding_doc_hash,
    embedding_document,
    embedding_to_blob,
    jaccard,
    normalize_text,
    normalize_world,
    snippet,
    utc_now,
    validate_name,
    validate_tag,
    validate_when_to_read,
)

IMPORTANCE_BOOST = {"high": 0.02, "medium": 0.0, "low": -0.02}
BOOT_SEARCH_PENALTY_SEMANTIC = -0.06
BOOT_SEARCH_PENALTY_KEYWORD = -0.02
TECH_WORK_WORLD_PENALTY = -0.18
TECH_DAILY_LEAK_PENALTY = -0.10
NON_TECH_PROTECTED_KINDS = frozenset(
    {"relationship", "reflection", "preference", "private", "creative"}
)
# Use ASCII lookarounds instead of `\b` so CJK-adjacent terms like "修一下SQLite的锁" match cleanly.
TECH_NOISE_RE = re.compile(
    r"技术|调试|报错|修复|接口|配置|依赖|环境变量|命令行|脚本|重构|"
    r"(?<![A-Za-z0-9_])(?:bug|error|traceback|api|mcp|python|sqlite|onnx|lora|comfyui|git|npm|uv|wal)(?![A-Za-z0-9_])",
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

_MAX_SESSION_SEEN = 100


class PersonaMemoryBridge:
    """Thread-safe, per-profile local memory manager powered by NativeMemoryStore."""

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

    def _auto_migrate_if_v1_locked(self) -> dict[str, Any] | None:
        if not self.profile.db_path.is_file():
            return None
        ver = detect_db_schema_version(self.profile.db_path)
        if ver == "v1":
            return migrate_v1_to_v2(
                self.profile.db_path,
                backups_dir=self.profile.backups_dir,
                default_world=self.profile.default_world,
                default_host=self.profile.host,
                create_backup=True,
                dry_run=False,
            )
        if ver == "unknown" and self.profile.db_path.stat().st_size > 0:
            raise MigrationError(
                f"Refusing to open unrecognized non-empty SQLite file: {self.profile.db_path}"
            )
        return None

    def migrate_v1_to_v2(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Explicitly migrate a legacy v1 Horon DB for this profile into native v2 format."""
        with self._lock:
            res = migrate_v1_to_v2(
                self.profile.db_path,
                backups_dir=self.profile.backups_dir,
                default_world=self.profile.default_world,
                default_host=self.profile.host,
                create_backup=not dry_run,
                dry_run=dry_run,
            )
            if not dry_run and res.get("action") == "migrated_v1_to_v2":
                self._session_seen.clear()
                with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:migrate") as store:
                    self._refresh_boot_cache_locked(store)
            return res

    def ensure_initialized(self) -> dict[str, Any]:
        """Ensure profile directories, native v2 DB, WAL mode, FTS5, and boot cache exist."""
        with self._lock:
            for d in (
                self.profile.profile_dir,
                self.profile.state_dir,
                self.profile.logs_dir,
                self.profile.backups_dir,
            ):
                d.mkdir(parents=True, exist_ok=True)

            created = not self.profile.db_path.is_file()
            migrated = None if created else self._auto_migrate_if_v1_locked()

            with NativeMemoryStore(
                self.profile.db_path,
                session_id=f"{self.profile.host}:{self.profile.profile_id}:init",
                host=self.profile.host,
                create_if_missing=True,
            ) as store:
                store.init_schema()
                self._refresh_boot_cache_locked(store)

            return {
                "ok": True,
                "profile_id": self.profile.profile_id,
                "db_path": str(self.profile.db_path),
                "created": created,
                "migrated_from_v1": bool(migrated and migrated.get("action") == "migrated_v1_to_v2"),
                "engine": ENGINE_NAME,
                "schema_version": SCHEMA_VERSION,
                "mode": self.profile.mode,
                "semantic_enabled": self.semantic_enabled,
                "sqlite_version": sqlite3.sqlite_version,
            }

    def _open_store(self, session_id: str, *, touch_session: bool = True) -> NativeMemoryStore:
        if not self.profile.db_path.is_file():
            raise FileNotFoundError(
                f"Profile database not initialized: {self.profile.db_path}. "
                "Run `ensure_initialized()` / `init-profile` first."
            )
        self._auto_migrate_if_v1_locked()
        store = NativeMemoryStore(
            self.profile.db_path,
            session_id=session_id,
            host=self.profile.host,
            create_if_missing=False,
        )
        store.init_schema()
        if touch_session:
            store.touch_session()
        return store

    def _record_seen(self, session_id: str, memory_ids: list[int]) -> None:
        if not memory_ids:
            return
        seen = self._session_seen.setdefault(session_id, [])
        for mid in memory_ids:
            if mid in seen:
                seen.remove(mid)
            seen.append(mid)
        if len(seen) > _MAX_SESSION_SEEN:
            del seen[:-_MAX_SESSION_SEEN]

    def _get_seen(self, session_id: str) -> list[int]:
        return list(self._session_seen.get(session_id, []))

    def _refresh_boot_cache_locked(self, store: NativeMemoryStore) -> dict[str, Any]:
        """Write compact boot digest for the lightweight Node.js SessionStart/compact hook."""
        boot_rev = store.get_boot_revision()
        db_gen = store.get_db_generation()
        total_row = store.conn.execute(
            "SELECT COUNT(*) AS cnt FROM memories WHERE archived = 0"
        ).fetchone()
        total_count = int(total_row["cnt"]) if total_row else 0

        boot_rows = store.conn.execute(
            "SELECT id, name, kind, world, cue_text "
            "FROM memories WHERE archived = 0 AND is_boot = 1 AND kind != 'private' "
            "ORDER BY id ASC LIMIT 20"
        ).fetchall()

        commitment_rows = store.conn.execute(
            "SELECT id, name, world "
            "FROM memories WHERE archived = 0 AND kind = 'commitment' "
            "ORDER BY updated_at DESC, id DESC LIMIT 10"
        ).fetchall()

        payload = {
            "version": 2,
            "engine": ENGINE_NAME,
            "profile_id": self.profile.profile_id,
            "display_name": self.profile.display_name,
            "mode": self.profile.mode,
            "semantic_enabled": self.semantic_enabled,
            "boot_revision": boot_rev,
            "db_generation": db_gen,
            "total_count": total_count,
            "boot_nodes": [
                {
                    "id": int(r["id"]),
                    "name": str(r["name"]),
                    "kind": str(r["kind"]),
                    "world": str(r["world"]),
                    "cue": snippet(r["cue_text"], 90),
                }
                for r in boot_rows
            ],
            "active_commitments": [
                {"id": int(r["id"]), "name": str(r["name"]), "world": str(r["world"])}
                for r in commitment_rows
            ],
            "updated_at": utc_now(),
        }

        self.profile.state_dir.mkdir(parents=True, exist_ok=True)
        cache_path = self.profile.boot_cache_path
        tmp = cache_path.with_name(f"{cache_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, cache_path)
        return payload

    def _compute_embedding_vec(self, doc_text: str) -> tuple[list[float], bytes, int, str] | None:
        """Compute ONE rich-text ONNX embedding outside SQLite write locks."""
        if not self.semantic_enabled or not doc_text.strip():
            return None
        assert self._embedder is not None
        clean_doc = doc_text.strip()
        vec = self._embedder.embed([clean_doc], is_query=False)[0]
        return vec, embedding_to_blob(vec), len(vec), embedding_doc_hash(clean_doc)

    def _semantic_candidates_from_vec_locked(
        self,
        store: NativeMemoryStore,
        q_vec_list: list[float],
        *,
        world: str | None = None,
        kind: str | None = None,
        include_archived: bool = False,
        tag_expr: str | None = None,
        limit: int = 40,
    ) -> list[tuple[int, float]]:
        """Pre-filtered local CPU ONNX cosine similarity search using an already-computed vector."""
        import numpy as np

        q_vec = np.asarray(q_vec_list, dtype=np.float32)
        dims = len(q_vec)
        expected_bytes = dims * 4

        where_sql, where_params = store._build_memory_filter_sql(
            world=world, kind=kind, include_archived=include_archived, tag_expr=tag_expr
        )
        rows = store.conn.execute(
            f"SELECT me.memory_id, me.embedding "
            f"FROM memory_embeddings me "
            f"JOIN memories m ON m.id = me.memory_id "
            f"WHERE me.embedding_model = ? AND ({where_sql})",
            [self.profile.embedding_model_id, *where_params],
        ).fetchall()

        valid_ids: list[int] = []
        valid_blobs: list[bytes] = []
        for r in rows:
            blob = r["embedding"]
            if isinstance(blob, (bytes, bytearray, memoryview)) and len(blob) == expected_bytes:
                valid_ids.append(int(r["memory_id"]))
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

    def _semantic_candidates_locked(
        self,
        store: NativeMemoryStore,
        query: str,
        *,
        is_query: bool = True,
        world: str | None = None,
        kind: str | None = None,
        include_archived: bool = False,
        tag_expr: str | None = None,
        limit: int = 40,
    ) -> list[tuple[int, float]]:
        """Pre-filtered local CPU ONNX cosine similarity search against memory_embeddings."""
        if not self.semantic_enabled or not query.strip():
            return []
        assert self._embedder is not None
        q_vec = self._embedder.embed([query.strip()], is_query=is_query)[0]
        return self._semantic_candidates_from_vec_locked(
            store,
            q_vec,
            world=world,
            kind=kind,
            include_archived=include_archived,
            tag_expr=tag_expr,
            limit=limit,
        )

    # ── Public 5 Core Memory Operations ──────────────────────────────────────

    def memory_boot(
        self,
        session_id: str,
        *,
        recent_limit: int = 8,
        include_protocol: bool = True,
    ) -> dict[str, Any]:
        """Load startup (`boot`) memories, active commitments, and recent updates."""
        with self._lock:
            with self._open_store(session_id) as store:
                boot_rows = store.conn.execute(
                    "SELECT id FROM memories WHERE archived = 0 AND is_boot = 1 ORDER BY id ASC"
                ).fetchall()
                boot_ids = [int(r["id"]) for r in boot_rows]

                boot_nodes: list[dict[str, Any]] = []
                fully_loaded_ids: list[int] = []
                total_chars = 0
                truncated = False
                for mid in boot_ids:
                    rec = store.read_memory_record(mid, suggestion_limit=5)
                    body = rec["content"]
                    node_truncated = False
                    if total_chars + len(body) > self.profile.max_boot_chars:
                        remain = max(0, self.profile.max_boot_chars - total_chars)
                        body = body[:remain].rstrip() + ("\n…[truncated]" if remain > 0 else "[truncated]")
                        truncated = True
                        node_truncated = True
                    total_chars += len(body)
                    if not node_truncated:
                        fully_loaded_ids.append(mid)
                    boot_nodes.append(
                        {
                            "id": rec["id"],
                            "name": rec["name"],
                            "when_to_read": rec["when_to_read"],
                            "content": body,
                            "tags": rec["tags"],
                            "aliases": rec["aliases"],
                            "meta": rec["meta"],
                            "related": [
                                {"id": s["id"], "name": s["name"], "when_to_read": s["when_to_read"]}
                                for s in rec["suggested_next"][:5]
                            ],
                        }
                    )

                # Only mark fully-loaded boot nodes as seen; never pollute co-read transition weights from boot.
                if fully_loaded_ids:
                    self._record_seen(session_id, fully_loaded_ids)

                commit_rows = store.conn.execute(
                    "SELECT id, name, cue_text, world, occurred_at, importance "
                    "FROM memories WHERE kind = 'commitment' AND archived = 0 "
                    "ORDER BY updated_at DESC, id DESC LIMIT 10"
                ).fetchall()
                commitments = [
                    {
                        "id": int(r["id"]),
                        "name": str(r["name"]),
                        "world": str(r["world"]),
                        "occurred_at": r["occurred_at"],
                        "importance": str(r["importance"]),
                        "when_to_read": str(r["cue_text"] or ""),
                    }
                    for r in commit_rows
                ]

                recent_items = store.recent_mutations(recent_limit) if recent_limit > 0 else []
                cache = self._refresh_boot_cache_locked(store)
                store.log_action("memory_boot", sub_action=f"boot={len(boot_nodes)}")

                result: dict[str, Any] = {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "display_name": self.profile.display_name,
                    "engine": ENGINE_NAME,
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
        """Pre-filtered hybrid search (FTS5 CJK keyword + local CPU ONNX semantic)."""
        clean_query = (query or "").strip()
        if not clean_query and not tag and not world and not kind:
            raise ValueError("Provide at least one of query, tag, world, or kind.")
        if mode not in ("hybrid", "keyword", "semantic"):
            raise ValueError(f"Unsupported search mode {mode!r}; use 'hybrid', 'keyword', or 'semantic'.")
        if kind is not None and kind not in VALID_KINDS:
            raise ValueError(f"Invalid kind {kind!r}; allowed: {sorted(VALID_KINDS)}")
        limit = max(1, min(int(limit), 30))

        with self._lock:
            with self._open_store(session_id) as store:
                kw_scores: dict[int, float] = {}
                sem_scores: dict[int, float] = {}
                kw_snippets: dict[int, str] = {}

                # 1. Pre-filtered Native FTS5 Keyword / Metadata browse
                if mode in ("hybrid", "keyword"):
                    if clean_query:
                        kw_scores, kw_snippets = store.search_keyword_fts(
                            clean_query,
                            tag_expr=tag,
                            world=world,
                            kind=kind,
                            include_archived=include_archived,
                            limit=max(limit * 6, 40),
                        )
                    else:
                        where_sql, where_params = store._build_memory_filter_sql(
                            world=world,
                            kind=kind,
                            include_archived=include_archived,
                            tag_expr=tag,
                        )
                        ordered_ids = [
                            int(r["id"])
                            for r in store.conn.execute(
                                f"SELECT m.id FROM memories m WHERE {where_sql} "
                                f"ORDER BY m.updated_at DESC, m.id DESC LIMIT ?",
                                [*where_params, max(limit * 6, 60)],
                            ).fetchall()
                        ]
                        for idx, mid in enumerate(ordered_ids):
                            kw_scores[mid] = max(0.20, 0.50 - idx * 0.005)

                # 2. Pre-filtered Local ONNX semantic retrieval (asymmetric query instruction)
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
                            store,
                            clean_query,
                            is_query=True,
                            world=world,
                            kind=kind,
                            include_archived=include_archived,
                            tag_expr=tag,
                            limit=max(limit * 6, 50),
                        )
                        for mid, sim in sem_hits:
                            sem_scores[mid] = sim

                candidate_ids = sorted(set(kw_scores) | set(sem_scores))
                if not candidate_ids:
                    return {
                        "ok": True,
                        "query": clean_query,
                        "mode": mode,
                        "used_semantic": used_semantic,
                        "dedup_fallback_used": False,
                        "results": [],
                    }

                ph = ",".join("?" * len(candidate_ids))
                mem_rows = store.conn.execute(
                    f"SELECT * FROM memories WHERE id IN ({ph})", candidate_ids
                ).fetchall()
                mem_map = {int(r["id"]): r for r in mem_rows}
                tags_by_id, _ = store.get_tags_and_aliases(candidate_ids)

                query_is_tech = bool(TECH_NOISE_RE.search(clean_query))
                apply_tech_demotion = (
                    self.profile.tech_demotion
                    and not query_is_tech
                    and (world is None or world != "work")
                )
                requesting_boot_tag = bool(tag and re.search(r"\bboot\b", tag))
                query_bigrams = char_bigrams(clean_query) if mode == "hybrid" else set()

                excluded_set: set[int] = set(int(x) for x in (exclude_ids or []))
                if exclude_seen:
                    excluded_set.update(self._get_seen(session_id))

                ranked: list[dict[str, Any]] = []
                for mid in candidate_ids:
                    row = mem_map.get(mid)
                    if row is None:
                        continue
                    meta = store.row_to_meta(row)
                    if not include_archived and meta["archived"]:
                        continue
                    if world is not None and meta["world"] != world:
                        continue
                    if kind is not None and meta["kind"] != kind:
                        continue

                    kw_s = kw_scores.get(mid, 0.0)
                    sem_s = sem_scores.get(mid, 0.0)
                    if mode == "semantic":
                        base = sem_s
                    elif mode == "keyword":
                        base = kw_s
                    else:
                        if kw_s > 0 and sem_s > 0:
                            base = max(sem_s, kw_s * 0.85) + min(0.16, kw_s * 0.28)
                        elif sem_s > 0:
                            lex_bonus = 0.0
                            if len(query_bigrams) >= 4:
                                doc_bg = char_bigrams(f"{row['name']} {(row['content'] or '')[:400]}")
                                if doc_bg:
                                    lex_bonus = min(
                                        0.10, (len(query_bigrams & doc_bg) / len(query_bigrams)) * 0.35
                                    )
                            base = sem_s + lex_bonus
                        else:
                            base = kw_s * 0.85

                    imp_boost = IMPORTANCE_BOOST.get(meta["importance"], 0.0)
                    node_tags = tags_by_id.get(mid, [])
                    boot_penalty = 0.0
                    if (bool(row["is_boot"]) or "boot" in node_tags) and not requesting_boot_tag:
                        if mid not in kw_scores:
                            boot_penalty = BOOT_SEARCH_PENALTY_SEMANTIC
                        elif not clean_query or clean_query.lower() not in str(row["name"]).lower():
                            boot_penalty = BOOT_SEARCH_PENALTY_KEYWORD

                    demote = 0.0
                    if apply_tech_demotion:
                        node_world = meta["world"]
                        node_kind = meta["kind"]
                        if node_world == "work":
                            demote = TECH_WORK_WORLD_PENALTY
                        elif node_kind not in NON_TECH_PROTECTED_KINDS:
                            title_cue = f"{row['name']} {row['cue_text'] or ''}"
                            haystack = f"{title_cue} {(row['content'] or '')[:240]}"
                            title_hits = {m.group(0).lower() for m in TECH_NOISE_RE.finditer(title_cue)}
                            body_hits = {m.group(0).lower() for m in TECH_NOISE_RE.finditer(haystack)}
                            if len(title_hits) >= 1 and len(body_hits) >= 2:
                                demote = TECH_DAILY_LEAK_PENALTY

                    final_score = base + imp_boost + boot_penalty + demote
                    ranked.append(
                        {
                            "id": mid,
                            "name": str(row["name"]),
                            "when_to_read": str(row["cue_text"] or ""),
                            "snippet": kw_snippets.get(mid) or snippet(row["content"], 160),
                            "tags": sorted(node_tags),
                            "meta": meta,
                            "score": round(final_score, 4),
                            "semantic_similarity": round(sem_s, 4) if mid in sem_scores else None,
                            "keyword_hit": mid in kw_scores,
                            "already_seen_in_session": mid in excluded_set,
                        }
                    )

                ranked.sort(key=lambda item: (-item["score"], item["id"]))

                unseen = [item for item in ranked if not item["already_seen_in_session"]]
                if excluded_set and unseen:
                    selected = unseen[:limit]
                    fallback_used = False
                elif excluded_set and not unseen:
                    selected = ranked[:limit]
                    fallback_used = True
                else:
                    selected = ranked[:limit]
                    fallback_used = False

                store.log_action("memory_search", sub_action=f"{mode}:{len(selected)}")
                return {
                    "ok": True,
                    "query": clean_query,
                    "mode": mode,
                    "used_semantic": used_semantic,
                    "dedup_fallback_used": fallback_used,
                    "results": selected,
                }

    def memory_read(
        self,
        session_id: str,
        *,
        ids_or_names: list[str | int],
    ) -> dict[str, Any]:
        """Batch read one or more memories with associative `you_may_also_need` suggestions."""
        if not ids_or_names:
            raise ValueError("ids_or_names must contain at least one memory ID or name.")
        if len(ids_or_names) > 15:
            raise ValueError("Cannot read more than 15 memories in a single call.")

        with self._lock:
            with self._open_store(session_id) as store:
                reads = [store.read_memory_record(target, suggestion_limit=6) for target in ids_or_names]
                mids = [r["id"] for r in reads]

                try:
                    store.record_transition(mids)
                except Exception:
                    pass
                self._record_seen(session_id, mids)

                batch_key = f"batch:{uuid.uuid4().hex[:8]}" if len(reads) > 1 else None
                # Only write audit rows for memories confirmed to still exist (prevents post-purge title re-logging)
                with begin_immediate(store.conn):
                    for r in reads:
                        still_live = store.conn.execute(
                            "SELECT name FROM memories WHERE id = ?", (r["id"],)
                        ).fetchone()
                        if still_live is not None:
                            store.log_action_in_tx(
                                "read_memory",
                                memory_id=r["id"],
                                memory_name=str(still_live["name"]),
                                sub_action=batch_key,
                            )

                items = [
                    {
                        "id": r["id"],
                        "name": r["name"],
                        "when_to_read": r["when_to_read"],
                        "content": r["content"],
                        "tags": r["tags"],
                        "aliases": r["aliases"],
                        "meta": r["meta"],
                        "you_may_also_need": r["suggested_next"][:6],
                    }
                    for r in reads
                ]
                return {"ok": True, "count": len(items), "memories": items}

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
        """Atomically store a new memory with 3-tier deduplication and true single-pass ONNX embedding."""
        clean_name = validate_name(name)
        clean_content = (content or "").strip()
        if not clean_content:
            raise ValueError("content cannot be empty.")
        clean_cue = validate_when_to_read(when_to_read)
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
        clean_world = normalize_world(world, self.profile.default_world)

        tag_list: list[str] = []
        for raw_t in tags or []:
            vt = validate_tag(raw_t)
            if vt not in tag_list:
                tag_list.append(vt)
        is_boot = bool(boot) or ("boot" in tag_list)
        if is_boot and "boot" not in tag_list:
            tag_list.append("boot")

        clean_aliases: list[str] = []
        for raw_a in aliases or []:
            if not str(raw_a).strip():
                continue
            va = validate_name(str(raw_a))
            if va != clean_name and va not in clean_aliases:
                clean_aliases.append(va)

        with self._lock:
            with self._open_store(session_id) as store:
                # Tier 0: Fast-path idempotency key lookup
                clean_idem = (idempotency_key or "").strip()
                if clean_idem:
                    idem_row = store.conn.execute(
                        "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?",
                        (clean_idem,),
                    ).fetchone()
                    if idem_row is not None:
                        mid = int(idem_row["memory_id"])
                        rec = store.read_memory_record(mid, suggestion_limit=0)
                        return {
                            "ok": True,
                            "action": "idempotent_hit",
                            "id": mid,
                            "name": rec["name"],
                            "revision": rec["meta"]["revision"],
                            "meta": rec["meta"],
                        }

                chash = content_hash(clean_name, clean_content, clean_world)

                # Tier 1: Exact hash / name collision before spending any ONNX compute
                if not force:
                    hash_row = store.conn.execute(
                        "SELECT id, name, revision FROM memories WHERE content_hash = ? AND archived = 0 LIMIT 1",
                        (chash,),
                    ).fetchone()
                    if hash_row is not None:
                        return {
                            "ok": True,
                            "action": "dedup_exact",
                            "id": int(hash_row["id"]),
                            "name": str(hash_row["name"]),
                            "revision": int(hash_row["revision"]),
                            "note": "Identical memory already exists; skipped duplicate write.",
                        }

                    alias_row = store.conn.execute(
                        "SELECT a.memory_id, m.name, m.revision "
                        "FROM memory_aliases a JOIN memories m ON m.id = a.memory_id "
                        "WHERE a.alias = ?",
                        (clean_name,),
                    ).fetchone()
                    if alias_row is not None:
                        return {
                            "ok": True,
                            "action": "duplicate_suspected",
                            "reason": "name_exists",
                            "candidates": [
                                {
                                    "id": int(alias_row["memory_id"]),
                                    "name": str(alias_row["name"]),
                                    "revision": int(alias_row["revision"]),
                                }
                            ],
                            "note": "A memory with this name/alias already exists; use memory_revise to update it or pick a distinct name.",
                        }

                # Pre-flight name/alias clash check before ONNX compute
                all_names = [clean_name, *clean_aliases]
                ph_n = ",".join("?" * len(all_names))
                clashes = store.conn.execute(
                    f"SELECT a.alias, a.memory_id, m.name AS owner_name "
                    f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                    f"WHERE a.alias IN ({ph_n})",
                    all_names,
                ).fetchall()
                if clashes:
                    desc = ", ".join(
                        f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})"
                        for r in clashes
                    )
                    raise ValueError(f"Memory name/alias already exists: {desc}")

                # Compute rich-text embedding ONCE outside SQLite write lock; reuse for BOTH Tier-3 dedup & storage!
                rich_doc = embedding_document(clean_name, clean_cue, clean_content)
                emb_tuple = self._compute_embedding_vec(rich_doc)

                if not force:
                    suspects: dict[int, dict[str, Any]] = {}
                    new_bg = char_bigrams(f"{clean_name} {clean_content}")
                    same_world_rows = store.conn.execute(
                        "SELECT id, name, content, revision FROM memories WHERE world = ? AND archived = 0",
                        (clean_world,),
                    ).fetchall()
                    for r in same_world_rows:
                        sim_txt = jaccard(new_bg, char_bigrams(f"{r['name']} {r['content'] or ''}"))
                        if sim_txt >= 0.78:
                            suspects[int(r["id"])] = {
                                "id": int(r["id"]),
                                "name": str(r["name"]),
                                "revision": int(r["revision"]),
                                "text_similarity": round(sim_txt, 3),
                                "snippet": snippet(r["content"], 120),
                            }

                    if emb_tuple is not None:
                        vec_list = emb_tuple[0]
                        vec_hits = self._semantic_candidates_from_vec_locked(
                            store, vec_list, world=clean_world, include_archived=False, limit=5
                        )
                        hit_ids = [mid for mid, sim in vec_hits if sim >= 0.90]
                        if hit_ids:
                            ph = ",".join("?" * len(hit_ids))
                            rows_map = {
                                int(r["id"]): r
                                for r in store.conn.execute(
                                    f"SELECT id, name, content, revision FROM memories WHERE id IN ({ph})",
                                    hit_ids,
                                ).fetchall()
                            }
                            for mid, sim in vec_hits:
                                row = rows_map.get(mid)
                                if row is None:
                                    continue
                                entry = suspects.setdefault(
                                    mid,
                                    {
                                        "id": mid,
                                        "name": str(row["name"]),
                                        "revision": int(row["revision"]),
                                        "snippet": snippet(row["content"], 120),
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

                now = utc_now()
                try:
                    with begin_immediate(store.conn):
                        # Re-check idempotency inside BEGIN IMMEDIATE to prevent cross-process duplicate creation
                        if clean_idem:
                            race_idem = store.conn.execute(
                                "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?",
                                (clean_idem,),
                            ).fetchone()
                            if race_idem is not None:
                                mid = int(race_idem["memory_id"])
                                rec = store.read_memory_record(mid, suggestion_limit=0)
                                return {
                                    "ok": True,
                                    "action": "idempotent_hit",
                                    "id": mid,
                                    "name": rec["name"],
                                    "revision": rec["meta"]["revision"],
                                    "meta": rec["meta"],
                                }

                        # Re-verify name/alias uniqueness inside BEGIN IMMEDIATE
                        tx_clashes = store.conn.execute(
                            f"SELECT a.alias, a.memory_id, m.name AS owner_name "
                            f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                            f"WHERE a.alias IN ({ph_n})",
                            all_names,
                        ).fetchall()
                        if tx_clashes:
                            desc = ", ".join(
                                f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})"
                                for r in tx_clashes
                            )
                            raise ValueError(f"Memory name/alias already exists: {desc}")

                        cur = store.conn.execute(
                            """
                            INSERT INTO memories (
                                name, content, cue_text, kind, world, source, host, occurred_at,
                                confidence, visibility, importance, revision, archived, is_boot,
                                content_hash, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?)
                            """,
                            (
                                clean_name,
                                clean_content,
                                clean_cue,
                                kind,
                                clean_world,
                                source,
                                self.profile.host,
                                occurred_at,
                                confidence,
                                visibility,
                                importance,
                                int(is_boot),
                                chash,
                                now,
                                now,
                            ),
                        )
                        mid = int(cur.lastrowid)

                        store.conn.execute(
                            "INSERT INTO memory_aliases (alias, memory_id, is_primary) VALUES (?, ?, 1)",
                            (clean_name, mid),
                        )
                        for al in clean_aliases:
                            store.conn.execute(
                                "INSERT INTO memory_aliases (alias, memory_id, is_primary) VALUES (?, ?, 0)",
                                (al, mid),
                            )
                        for t in tag_list:
                            store.conn.execute(
                                "INSERT OR IGNORE INTO memory_tags (memory_id, tag) VALUES (?, ?)",
                                (mid, t),
                            )

                        store.sync_fts_row_in_tx(mid)

                        if emb_tuple is not None:
                            _vec, blob, dims, dhash = emb_tuple
                            store.conn.execute(
                                """
                                INSERT INTO memory_embeddings
                                    (memory_id, embedding, embedding_model, dimensions, embedding_doc_hash, updated_at)
                                VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                (mid, blob, self.profile.embedding_model_id, dims, dhash, now),
                            )

                        if clean_idem:
                            # Strict INSERT (no OR IGNORE) so uniqueness violation rolls back entire tx
                            store.conn.execute(
                                "INSERT INTO memory_idempotency (idempotency_key, memory_id, created_at) "
                                "VALUES (?, ?, ?)",
                                (clean_idem, mid, now),
                            )

                        store.capture_creation_snapshot_in_tx(mid, clean_name, base_revision=1)
                        store.log_action_in_tx("create_memory", memory_id=mid, memory_name=clean_name)
                        if is_boot or kind == "commitment":
                            store.bump_boot_revision_in_tx()
                except sqlite3.IntegrityError:
                    if clean_idem:
                        win = store.conn.execute(
                            "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?",
                            (clean_idem,),
                        ).fetchone()
                        if win is not None:
                            mid = int(win["memory_id"])
                            rec = store.read_memory_record(mid, suggestion_limit=0)
                            return {
                                "ok": True,
                                "action": "idempotent_hit",
                                "id": mid,
                                "name": rec["name"],
                                "revision": rec["meta"]["revision"],
                                "meta": rec["meta"],
                            }
                    raise

                self._refresh_boot_cache_locked(store)
                self._record_seen(session_id, [mid])

                return {
                    "ok": True,
                    "action": "created",
                    "id": mid,
                    "name": clean_name,
                    "revision": 1,
                    "embedded": emb_tuple is not None,
                    "tags": tag_list,
                    "aliases": clean_aliases,
                    "world": clean_world,
                    "kind": kind,
                }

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
        allow_boot_mutation: bool = False,
    ) -> dict[str, Any]:
        """Atomically revise a memory using `BEGIN IMMEDIATE` + mandatory CAS (`WHERE id=? AND revision=?`)."""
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

        with self._lock:
            with self._open_store(session_id) as store:
                before = store.read_memory_record(id_or_name, suggestion_limit=0)
                mid = before["id"]
                meta = before["meta"]
                current_rev = int(meta["revision"])

                if expected_revision is not None and int(expected_revision) != current_rev:
                    raise ValueError(
                        f"Revision conflict on memory {mid} ({before['name']!r}): "
                        f"expected revision {expected_revision}, current is {current_rev}. "
                        "Read the latest memory before revising."
                    )

                validated_new_name: str | None = None
                if new_name is not None and new_name.strip() and new_name.strip() != before["name"]:
                    validated_new_name = validate_name(new_name)

                validated_new_cue: str | None = None
                if new_when_to_read is not None and new_when_to_read.strip():
                    validated_new_cue = validate_when_to_read(new_when_to_read)

                validated_add_tags: list[str] = [validate_tag(t) for t in (add_tags or [])]
                validated_remove_tags: list[str] = [validate_tag(t) for t in (remove_tags or [])]

                validated_add_aliases: list[str] = []
                if add_aliases:
                    existing_self = {before["name"], *before["aliases"]}
                    if validated_new_name:
                        existing_self.add(validated_new_name)
                    for raw_a in add_aliases:
                        if not str(raw_a).strip():
                            continue
                        va = validate_name(str(raw_a))
                        if va not in existing_self and va not in validated_add_aliases:
                            validated_add_aliases.append(va)

                changes: list[str] = []
                updated_content = before["content"]
                content_changed = False
                if new_content is not None:
                    updated_content = new_content.strip()
                    content_changed = True
                    changes.append("content_replaced")
                elif append is not None:
                    add_str = append.strip()
                    if not add_str:
                        raise ValueError("append text cannot be empty.")
                    updated_content = f"{updated_content}\n{add_str}".strip() if updated_content else add_str
                    content_changed = True
                    changes.append("content_appended")
                elif old_text is not None and new_text is not None:
                    count = updated_content.count(old_text)
                    if count == 0:
                        raise ValueError("old_text not found in current memory content.")
                    if count > 1:
                        raise ValueError(f"old_text matched {count} times; provide more surrounding context.")
                    updated_content = updated_content.replace(old_text, new_text, 1)
                    content_changed = True
                    changes.append("content_patched")

                updated_name = validated_new_name or before["name"]
                if validated_new_name is not None:
                    changes.append("renamed")

                updated_cue = before["when_to_read"]
                cue_changed = False
                if validated_new_cue is not None:
                    updated_cue = validated_new_cue
                    cue_changed = True
                    changes.append("when_to_read_updated")

                next_tags = set(before["tags"])
                boot_changed = False
                if validated_add_tags:
                    for t in validated_add_tags:
                        if t == "boot" and "boot" not in next_tags:
                            boot_changed = True
                        next_tags.add(t)
                    changes.append("tags_added")
                if validated_remove_tags:
                    for t in validated_remove_tags:
                        if t in next_tags:
                            next_tags.discard(t)
                            if t == "boot":
                                boot_changed = True
                    changes.append("tags_removed")
                if boot is True and "boot" not in next_tags:
                    next_tags.add("boot")
                    boot_changed = True
                    changes.append("boot_enabled")
                elif boot is False and "boot" in next_tags:
                    next_tags.discard("boot")
                    boot_changed = True
                    changes.append("boot_disabled")
                if validated_add_aliases:
                    changes.append("aliases_added")

                next_is_boot = "boot" in next_tags
                next_kind = kind or meta["kind"]
                next_world = normalize_world(world, meta["world"]) if world is not None else meta["world"]
                next_importance = importance or meta["importance"]
                next_confidence = confidence or meta["confidence"]
                next_occurred = occurred_at if occurred_at is not None else meta["occurred_at"]
                next_archived = bool(archived) if archived is not None else bool(meta["archived"])
                if archived is not None and next_archived != bool(meta["archived"]):
                    changes.append("archived" if next_archived else "unarchived")
                    if before["is_boot"] or next_kind == "commitment":
                        boot_changed = True

                # Normalized post-state boot-anchor guard (prevents whitespace tag bypass)
                if (
                    self.profile.protect_boot_anchors
                    and before["is_boot"]
                    and not allow_boot_mutation
                    and (next_archived or not next_is_boot)
                ):
                    raise ValueError(
                        f"Memory {mid} ({before['name']!r}) is a protected boot anchor; "
                        "pass allow_boot_mutation=True to archive or unpin it."
                    )

                names_to_check = (
                    ([validated_new_name] if validated_new_name else []) + validated_add_aliases
                )
                if names_to_check:
                    ph_n = ",".join("?" * len(names_to_check))
                    clashes = store.conn.execute(
                        f"SELECT a.alias, a.memory_id, m.name AS owner_name "
                        f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                        f"WHERE a.alias IN ({ph_n}) AND a.memory_id != ?",
                        [*names_to_check, mid],
                    ).fetchall()
                    if clashes:
                        desc = ", ".join(
                            f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})"
                            for r in clashes
                        )
                        raise ValueError(f"Name/alias already belongs to another memory: {desc}")

                next_rev = current_rev + 1
                chash = content_hash(updated_name, updated_content, next_world)

                # Single-pass ONNX embedding computation OUTSIDE the SQLite write transaction
                text_changed = bool(
                    {"content_replaced", "content_appended", "content_patched", "renamed", "when_to_read_updated"}
                    & set(changes)
                )
                emb_tuple = (
                    self._compute_embedding_vec(embedding_document(updated_name, updated_cue, updated_content))
                    if (self.semantic_enabled and text_changed)
                    else None
                )

                now = utc_now()
                with begin_immediate(store.conn):
                    # Re-check name/alias ownership inside BEGIN IMMEDIATE
                    if names_to_check:
                        ph_n = ",".join("?" * len(names_to_check))
                        tx_clashes = store.conn.execute(
                            f"SELECT a.alias, a.memory_id, m.name AS owner_name "
                            f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                            f"WHERE a.alias IN ({ph_n}) AND a.memory_id != ?",
                            [*names_to_check, mid],
                        ).fetchall()
                        if tx_clashes:
                            desc = ", ".join(
                                f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})"
                                for r in tx_clashes
                            )
                            raise ValueError(f"Name/alias already belongs to another memory: {desc}")

                    # Mandatory Compare-And-Swap UPDATE FIRST: aborts immediately if concurrently modified or purged!
                    cur = store.conn.execute(
                        """
                        UPDATE memories SET
                            name = ?, content = ?, cue_text = ?, kind = ?, world = ?,
                            occurred_at = ?, confidence = ?, importance = ?, revision = ?,
                            archived = ?, is_boot = ?, content_hash = ?, updated_at = ?
                        WHERE id = ? AND revision = ?
                        """,
                        (
                            updated_name,
                            updated_content,
                            updated_cue,
                            next_kind,
                            next_world,
                            next_occurred,
                            next_confidence,
                            next_importance,
                            next_rev,
                            int(next_archived),
                            int(next_is_boot),
                            chash,
                            now,
                            mid,
                            current_rev,
                        ),
                    )
                    if cur.rowcount != 1:
                        live_chk = store.conn.execute(
                            "SELECT revision FROM memories WHERE id = ?", (mid,)
                        ).fetchone()
                        if live_chk is None:
                            raise ValueError(
                                f"Revision conflict on memory {mid}: memory was deleted or purged concurrently."
                            )
                        raise ValueError(
                            f"Revision conflict on memory {mid} ({before['name']!r}): "
                            f"expected revision {current_rev}, current is {int(live_chk['revision'])}. "
                            "Read the latest memory before revising."
                        )

                    if content_changed:
                        store.capture_field_snapshot_in_tx(
                            mid, before["name"], "content", before["content"], base_revision=current_rev
                        )
                    if cue_changed:
                        store.capture_field_snapshot_in_tx(
                            mid, before["name"], "when_to_read", before["when_to_read"], base_revision=current_rev
                        )

                    if validated_new_name is not None:
                        store.conn.execute(
                            "UPDATE memory_aliases SET is_primary = 0 WHERE memory_id = ?", (mid,)
                        )
                        existing_self_alias = store.conn.execute(
                            "SELECT memory_id FROM memory_aliases WHERE alias = ?",
                            (validated_new_name,),
                        ).fetchone()
                        if existing_self_alias is not None:
                            if int(existing_self_alias["memory_id"]) != mid:
                                raise ValueError(
                                    f"Name {validated_new_name!r} already belongs to memory #{existing_self_alias['memory_id']}."
                                )
                            store.conn.execute(
                                "UPDATE memory_aliases SET is_primary = 1 WHERE alias = ? AND memory_id = ?",
                                (validated_new_name, mid),
                            )
                        else:
                            store.conn.execute(
                                "INSERT INTO memory_aliases (alias, memory_id, is_primary) VALUES (?, ?, 1)",
                                (validated_new_name, mid),
                            )

                    for al in validated_add_aliases:
                        store.conn.execute(
                            "INSERT INTO memory_aliases (alias, memory_id, is_primary) VALUES (?, ?, 0)",
                            (al, mid),
                        )

                    store.conn.execute("DELETE FROM memory_tags WHERE memory_id = ?", (mid,))
                    for t in sorted(next_tags):
                        store.conn.execute(
                            "INSERT INTO memory_tags (memory_id, tag) VALUES (?, ?)", (mid, t)
                        )

                    store.sync_fts_row_in_tx(mid)

                    if emb_tuple is not None:
                        _vec, blob, dims, dhash = emb_tuple
                        store.conn.execute(
                            """
                            INSERT INTO memory_embeddings
                                (memory_id, embedding, embedding_model, dimensions, embedding_doc_hash, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(memory_id) DO UPDATE SET
                                embedding = excluded.embedding,
                                embedding_model = excluded.embedding_model,
                                dimensions = excluded.dimensions,
                                embedding_doc_hash = excluded.embedding_doc_hash,
                                updated_at = excluded.updated_at
                            """,
                            (mid, blob, self.profile.embedding_model_id, dims, dhash, now),
                        )
                    elif text_changed:
                        # Offline revision: remove stale vector so semantic mode later never matches outdated content
                        store.conn.execute("DELETE FROM memory_embeddings WHERE memory_id = ?", (mid,))

                    store.log_action_in_tx(
                        "revise_memory",
                        memory_id=mid,
                        memory_name=updated_name,
                        sub_action=",".join(changes),
                    )
                    if (
                        boot_changed
                        or before["is_boot"]
                        or next_is_boot
                        or next_kind == "commitment"
                        or meta["kind"] == "commitment"
                    ):
                        store.bump_boot_revision_in_tx()

                self._refresh_boot_cache_locked(store)

                return {
                    "ok": True,
                    "action": "revised",
                    "id": mid,
                    "name": updated_name,
                    "revision": next_rev,
                    "changes": changes,
                    "archived": next_archived,
                    "world": next_world,
                    "kind": next_kind,
                }

    # ── Console Inspection, Galaxy Graph, Conflict Scan, Reviews & Hard Purge ─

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

        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                allowed_by_tag = store.get_ids_by_tag_expr(tag) if tag else None

                rows = store.conn.execute(
                    "SELECT m.*, me.embedding_model AS emb_model "
                    "FROM memories m "
                    "LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                    "ORDER BY m.updated_at DESC, m.id DESC"
                ).fetchall()

                all_ids = [int(r["id"]) for r in rows]
                tags_by_id, aliases_by_id = store.get_tags_and_aliases(all_ids)
                pending_review_ids = {
                    int(sr["memory_id"])
                    for sr in store.conn.execute("SELECT DISTINCT memory_id FROM memory_snapshots").fetchall()
                }

                world_counts: dict[str, int] = {}
                kind_counts: dict[str, int] = {}
                total_active = 0
                total_archived = 0
                filtered: list[dict[str, Any]] = []

                for r in rows:
                    mid = int(r["id"])
                    meta = store.row_to_meta(r)
                    is_arch = meta["archived"]
                    if is_arch:
                        total_archived += 1
                    else:
                        total_active += 1
                        world_counts[meta["world"]] = world_counts.get(meta["world"], 0) + 1
                        kind_counts[meta["kind"]] = kind_counts.get(meta["kind"], 0) + 1

                    if not include_archived and is_arch:
                        continue
                    if world and meta["world"] != world:
                        continue
                    if kind and meta["kind"] != kind:
                        continue
                    if allowed_by_tag is not None and mid not in allowed_by_tag:
                        continue

                    tags = tags_by_id.get(mid, [])
                    filtered.append(
                        {
                            "id": mid,
                            "name": str(r["name"]),
                            "when_to_read": str(r["cue_text"] or ""),
                            "content": str(r["content"] or ""),
                            "snippet": snippet(r["content"], 180),
                            "role": "plain",
                            "tags": tags,
                            "aliases": aliases_by_id.get(mid, []),
                            "meta": meta,
                            "created_at": r["created_at"],
                            "updated_at": r["updated_at"],
                            "is_boot": bool(r["is_boot"]) or ("boot" in tags),
                            "has_embedding": bool(
                                self.profile.embedding_model_id
                                and r["emb_model"] == self.profile.embedding_model_id
                            ),
                            "pending_review": mid in pending_review_ids,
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

    def get_graph_data(self, *, include_archived: bool = False) -> dict[str, Any]:
        """Return Galaxy graph nodes and co-read association links for the console UI."""
        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                rows = store.conn.execute(
                    "SELECT m.*, me.embedding_model AS emb_model "
                    "FROM memories m "
                    "LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                    "ORDER BY m.id ASC"
                ).fetchall()

                all_ids = [int(r["id"]) for r in rows]
                tags_by_id, _ = store.get_tags_and_aliases(all_ids)
                pending_review_ids = {
                    int(sr["memory_id"])
                    for sr in store.conn.execute("SELECT DISTINCT memory_id FROM memory_snapshots").fetchall()
                }

                visible_ids = {
                    int(r["id"]) for r in rows if include_archived or not bool(r["archived"])
                }

                degree: dict[int, int] = {}
                links: list[dict[str, Any]] = []
                connected: set[tuple[int, int]] = set()

                reading_rows = store.conn.execute(
                    "SELECT from_memory_id, to_memory_id, weight FROM ("
                    "SELECT mt.from_memory_id, mt.to_memory_id, mt.weight, "
                    "ROW_NUMBER() OVER (PARTITION BY mt.from_memory_id "
                    "ORDER BY mt.weight DESC, mt.to_memory_id) AS rnk "
                    "FROM memory_transitions mt "
                    "WHERE mt.from_memory_id != mt.to_memory_id AND mt.weight > 0"
                    ") WHERE rnk <= 3"
                ).fetchall()
                for rr in reading_rows:
                    src, tgt = int(rr["from_memory_id"]), int(rr["to_memory_id"])
                    if src not in visible_ids or tgt not in visible_ids:
                        continue
                    pair = (min(src, tgt), max(src, tgt))
                    if pair in connected:
                        continue
                    connected.add(pair)
                    degree[src] = degree.get(src, 0) + 1
                    degree[tgt] = degree.get(tgt, 0) + 1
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
                    mid = int(r["id"])
                    if mid not in visible_ids:
                        continue
                    tags = tags_by_id.get(mid, [])
                    body = str(r["content"] or "")
                    nodes.append(
                        {
                            "id": mid,
                            "name": str(r["name"]),
                            "role": "plain",
                            "lifespan": None,
                            "activation_type": None,
                            "when_to_read": str(r["cue_text"] or ""),
                            "snippet": snippet(body, 140),
                            "degree": degree.get(mid, 0),
                            "tags": tags,
                            "byte_size": len(body.encode("utf-8")),
                            "world": str(r["world"]),
                            "kind": str(r["kind"]),
                            "importance": str(r["importance"]),
                            "confidence": str(r["confidence"]),
                            "archived": bool(r["archived"]),
                            "revision": int(r["revision"]),
                            "is_boot": bool(r["is_boot"]) or ("boot" in tags),
                            "has_embedding": bool(
                                self.profile.embedding_model_id
                                and r["emb_model"] == self.profile.embedding_model_id
                            ),
                            "pending_review": mid in pending_review_ids,
                        }
                    )

                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "nodes": nodes,
                    "links": links,
                }

    def get_neighborhood(self, concept_id: int) -> dict[str, Any]:
        """Inspect one memory with co-read incoming/outgoing edges and local semantic neighbors."""
        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                focal = store.read_memory_record(concept_id, suggestion_limit=8)
                mid = focal["id"]
                pending_review = bool(
                    store.conn.execute(
                        "SELECT 1 FROM memory_snapshots WHERE memory_id = ? LIMIT 1", (mid,)
                    ).fetchone()
                )
                incoming = [
                    {
                        "id": int(r["from_memory_id"]),
                        "name": str(r["name"]),
                        "when_to_read": str(r["cue_text"] or ""),
                        "weight": round(float(r["weight"]), 3),
                    }
                    for r in store.conn.execute(
                        "SELECT mt.from_memory_id, m.name, m.cue_text, mt.weight "
                        "FROM memory_transitions mt JOIN memories m ON m.id = mt.from_memory_id "
                        "WHERE mt.to_memory_id = ? AND mt.from_memory_id != ? AND m.archived = 0 "
                        "ORDER BY mt.weight DESC, mt.from_memory_id ASC LIMIT 8",
                        (mid, mid),
                    ).fetchall()
                ]
                outgoing = focal["suggested_next"][:8]

                semantic_neighbors: list[dict[str, Any]] = []
                if self.profile.embedding_model_id:
                    emb_rows = store.conn.execute(
                        "SELECT me.memory_id, me.embedding, m.name, m.cue_text "
                        "FROM memory_embeddings me "
                        "JOIN memories m ON m.id = me.memory_id "
                        "WHERE me.embedding_model = ? AND m.archived = 0",
                        (self.profile.embedding_model_id,),
                    ).fetchall()
                    focal_blob = next(
                        (r["embedding"] for r in emb_rows if int(r["memory_id"]) == mid), None
                    )
                    if isinstance(focal_blob, (bytes, bytearray, memoryview)) and len(focal_blob) >= 16:
                        import numpy as np

                        f_vec = np.frombuffer(bytes(focal_blob), dtype=np.float32)
                        dims = len(f_vec)
                        exp_bytes = dims * 4
                        others = [
                            r
                            for r in emb_rows
                            if int(r["memory_id"]) != mid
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
                                        "id": int(row["memory_id"]),
                                        "name": str(row["name"]),
                                        "when_to_read": str(row["cue_text"] or ""),
                                        "similarity": round(sim_val, 4),
                                    }
                                )

                return {
                    "ok": True,
                    "focal": {
                        "id": mid,
                        "name": focal["name"],
                        "when_to_read": focal["when_to_read"],
                        "content": focal["content"],
                        "role": "plain",
                        "tags": focal["tags"],
                        "aliases": focal["aliases"],
                        "meta": focal["meta"],
                        "pending_review": pending_review,
                    },
                    "incoming": incoming,
                    "outgoing": outgoing,
                    "semantic_neighbors": semantic_neighbors,
                }

    def scan_conflicts(
        self,
        *,
        sim_threshold: float = 0.82,
        max_pairs: int = 50,
    ) -> dict[str, Any]:
        """Scan active memories for near-duplicates, alias collisions, potential contradictions, and hygiene gaps."""
        sim_threshold = max(0.55, min(float(sim_threshold), 0.99))
        max_pairs = max(1, min(int(max_pairs), 200))

        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                rows = store.conn.execute(
                    "SELECT m.*, me.embedding AS emb_blob, me.embedding_model AS emb_model "
                    "FROM memories m "
                    "LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                    "WHERE m.archived = 0 ORDER BY m.id ASC"
                ).fetchall()

                aliases_by_id: dict[int, list[str]] = {}
                for ar in store.conn.execute("SELECT memory_id, alias FROM memory_aliases").fetchall():
                    aliases_by_id.setdefault(int(ar["memory_id"]), []).append(str(ar["alias"]))

                items: list[dict[str, Any]] = []
                missing_embeddings: list[dict[str, Any]] = []
                missing_cues: list[dict[str, Any]] = []

                for r in rows:
                    mid = int(r["id"])
                    cue = str(r["cue_text"] or "").strip()
                    has_cur_emb = bool(
                        self.profile.embedding_model_id
                        and r["emb_model"] == self.profile.embedding_model_id
                        and isinstance(r["emb_blob"], (bytes, bytearray, memoryview))
                        and len(r["emb_blob"]) >= 16
                    )
                    if self.semantic_enabled and not has_cur_emb:
                        missing_embeddings.append({"id": mid, "name": str(r["name"])})
                    if not cue:
                        missing_cues.append({"id": mid, "name": str(r["name"])})

                    body = str(r["content"] or "")
                    all_al = aliases_by_id.get(mid, [str(r["name"])])
                    items.append(
                        {
                            "id": mid,
                            "name": str(r["name"]),
                            "world": str(r["world"]),
                            "kind": str(r["kind"]),
                            "importance": str(r["importance"]),
                            "revision": int(r["revision"]),
                            "cue": cue,
                            "content": body,
                            "snippet": snippet(body, 140),
                            "norm_aliases": {normalize_text(a) for a in all_al if normalize_text(a)},
                            "bigrams": char_bigrams(f"{r['name']} {body}"),
                            "has_pos": bool(POSITIVE_POLARITY_RE.search(f"{r['name']} {body}")),
                            "has_neg": bool(NEGATIVE_POLARITY_RE.search(f"{r['name']} {body}")),
                            "emb_blob": bytes(r["emb_blob"]) if has_cur_emb else None,
                        }
                    )

                vec_sims: dict[tuple[int, int], float] = {}
                emb_items = [it for it in items if it["emb_blob"] is not None]
                pre_floor = min(0.68, sim_threshold)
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
                                if s >= pre_floor:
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
                        lex_sim = jaccard(a["bigrams"], b["bigrams"])
                        same_world = a["world"] == b["world"]

                        alias_overlap = False
                        for na in a["norm_aliases"]:
                            for nb in b["norm_aliases"]:
                                if na == nb or (len(na) >= 3 and len(nb) >= 3 and (na in nb or nb in na)):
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
                pending_reviews = store.conn.execute(
                    "SELECT COUNT(DISTINCT memory_id) FROM memory_snapshots"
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

    def list_reviews(self) -> dict[str, Any]:
        """List pending review snapshots enriched with current revision, world, and kind."""
        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                items = store.list_snapshots(self.profile.default_world)
                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "count": len(items),
                    "items": items,
                }

    def approve_review(self, concept_id: int, *, expected_revision: int | None = None) -> dict[str, Any]:
        """Atomically approve pending snapshots inside `BEGIN IMMEDIATE` with optimistic revision guard."""
        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                cname, msg = store.approve_snapshots(concept_id, expected_revision=expected_revision)
                return {
                    "ok": True,
                    "action": "approved",
                    "concept_id": concept_id,
                    "concept_name": cname,
                    "message": msg,
                }

    def rollback_review(
        self,
        concept_id: int,
        *,
        expected_revision: int | None = None,
        allow_boot_mutation: bool = False,
    ) -> dict[str, Any]:
        """Atomically roll back pending snapshots with optimistic revision guard and CAS embedding refresh."""
        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                res = store.rollback_snapshots(
                    concept_id,
                    default_world=self.profile.default_world,
                    expected_revision=expected_revision,
                    protect_boot_anchors=self.profile.protect_boot_anchors,
                    allow_boot_mutation=allow_boot_mutation,
                )
                if not res["deleted"] and res.get("reembed_doc") and self.semantic_enabled:
                    emb_tuple = self._compute_embedding_vec(res["reembed_doc"])
                    if emb_tuple is not None:
                        _vec, blob, dims, dhash = emb_tuple
                        target_rev = int(res["revision"])
                        with begin_immediate(store.conn):
                            cur_row = store.conn.execute(
                                "SELECT revision FROM memories WHERE id = ?", (concept_id,)
                            ).fetchone()
                            if cur_row is not None and int(cur_row["revision"]) == target_rev:
                                store.conn.execute(
                                    """
                                    INSERT INTO memory_embeddings
                                        (memory_id, embedding, embedding_model, dimensions, embedding_doc_hash, updated_at)
                                    VALUES (?, ?, ?, ?, ?, ?)
                                    ON CONFLICT(memory_id) DO UPDATE SET
                                        embedding = excluded.embedding,
                                        embedding_model = excluded.embedding_model,
                                        dimensions = excluded.dimensions,
                                        embedding_doc_hash = excluded.embedding_doc_hash,
                                        updated_at = excluded.updated_at
                                    """,
                                    (concept_id, blob, self.profile.embedding_model_id, dims, dhash, utc_now()),
                                )

                self._refresh_boot_cache_locked(store)
                return {
                    "ok": True,
                    "action": "rolled_back",
                    "concept_id": concept_id,
                    "concept_name": res["concept_name"],
                    "deleted": res["deleted"],
                    "message": res["message"],
                }

    def purge_memory(
        self,
        concept_id: int,
        *,
        confirm_name: str,
        expected_revision: int | None = None,
        allow_boot_mutation: bool = False,
    ) -> dict[str, Any]:
        """Hard-forget a memory inside ONE `BEGIN IMMEDIATE` transaction across every table."""
        clean_confirm = (confirm_name or "").strip()
        if not clean_confirm:
            raise ValueError("confirm_name is required to permanently purge a memory.")

        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                with begin_immediate(store.conn):
                    row = store.conn.execute(
                        "SELECT id, name, revision, is_boot FROM memories WHERE id = ?", (concept_id,)
                    ).fetchone()
                    if row is None:
                        raise ValueError(f"Memory {concept_id} not found.")
                    actual_name = str(row["name"])
                    if clean_confirm != actual_name:
                        raise ValueError(
                            f"confirm_name mismatch: expected exact memory name {actual_name!r}."
                        )
                    current_rev = int(row["revision"])
                    if expected_revision is not None and int(expected_revision) != current_rev:
                        raise ValueError(
                            f"Revision conflict while purging memory {concept_id}: "
                            f"expected {expected_revision}, current is {current_rev}."
                        )
                    if self.profile.protect_boot_anchors and bool(row["is_boot"]) and not allow_boot_mutation:
                        raise ValueError(
                            f"Memory {concept_id} ({actual_name!r}) is a protected boot anchor; "
                            "pass allow_boot_mutation=True to purge it."
                        )

                    alias_cnt = int(
                        store.conn.execute(
                            "SELECT COUNT(*) FROM memory_aliases WHERE memory_id = ?", (concept_id,)
                        ).fetchone()[0]
                    )

                    store.conn.execute("DELETE FROM memory_fts WHERE rowid = ?", (concept_id,))
                    store.conn.execute("DELETE FROM memory_embeddings WHERE memory_id = ?", (concept_id,))
                    store.conn.execute(
                        "DELETE FROM memory_transitions WHERE from_memory_id = ? OR to_memory_id = ?",
                        (concept_id, concept_id),
                    )
                    store.conn.execute("DELETE FROM memory_tags WHERE memory_id = ?", (concept_id,))
                    store.conn.execute("DELETE FROM memory_aliases WHERE memory_id = ?", (concept_id,))
                    store.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (concept_id,))
                    store.conn.execute("DELETE FROM memory_idempotency WHERE memory_id = ?", (concept_id,))
                    # Scope audit deletion by memory_id (plus legacy NULL-id rows matching name)
                    store.conn.execute(
                        "DELETE FROM memory_audit_log WHERE memory_id = ? OR (memory_id IS NULL AND memory_name = ?)",
                        (concept_id, actual_name),
                    )
                    store.conn.execute("DELETE FROM memories WHERE id = ?", (concept_id,))
                    store.bump_boot_revision_in_tx()

                for seen_list in self._session_seen.values():
                    if concept_id in seen_list:
                        seen_list.remove(concept_id)

                self._refresh_boot_cache_locked(store)
                return {
                    "ok": True,
                    "action": "purged",
                    "concept_id": concept_id,
                    "purged_name": actual_name,
                    "purged_aliases": alias_cnt,
                    "backup_notice": "已从当前主库彻底清除正文、别名、全文索引、向量、快照及审计记录；如需彻底抹除历史副本，请同步清理旧备份文件。",
                }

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

    # ── Maintenance: Reindex Embeddings, Rebuild FTS5, Backup, Restore, Status ─

    def rebuild_fts(self) -> dict[str, Any]:
        """Atomically rebuild the FTS5 inverted index under the cross-process maintenance lock."""
        with self._lock, interprocess_file_lock(self.profile.maintenance_lock_path, timeout_sec=30.0):
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:rebuild-fts", touch_session=False) as store:
                t0 = time.perf_counter()
                count = store.rebuild_all_fts()
                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "indexed": count,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                }

    def reindex_embeddings(self, *, force: bool = False) -> dict[str, Any]:
        """Re-compute missing, stale (`embedding_doc_hash` mismatch), or all local ONNX embeddings offline."""
        if not self.semantic_enabled:
            raise OfflinePolicyError(
                "Cannot reindex embeddings: profile is offline or local ONNX model is missing."
            )

        with self._lock:
            with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:reindex", touch_session=False) as store:
                rows = store.conn.execute(
                    "SELECT m.id, m.name, m.cue_text, m.content, m.revision, "
                    "me.embedding_model, me.embedding_doc_hash "
                    "FROM memories m "
                    "LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                    "WHERE m.archived = 0"
                ).fetchall()
                to_embed: list[tuple[int, int, str, str]] = []
                for r in rows:
                    doc = embedding_document(r["name"], r["cue_text"], r["content"])
                    if not doc.strip():
                        continue
                    dhash = embedding_doc_hash(doc)
                    stored_model = r["embedding_model"]
                    stored_hash = r["embedding_doc_hash"] or ""
                    if (
                        force
                        or stored_model != self.profile.embedding_model_id
                        or (stored_hash and stored_hash != dhash)
                    ):
                        to_embed.append((int(r["id"]), int(r["revision"]), doc, dhash))

                if not to_embed:
                    return {"ok": True, "reindexed": 0, "model": self.profile.embedding_model_id}

                t0 = time.perf_counter()
                assert self._embedder is not None
                batch_size = 16
                written = 0
                now = utc_now()
                for start in range(0, len(to_embed), batch_size):
                    batch = to_embed[start : start + batch_size]
                    vecs = self._embedder.embed([doc for _, _, doc, _ in batch], is_query=False)
                    with begin_immediate(store.conn):
                        for (mid, snap_rev, _doc, dhash), vec in zip(batch, vecs):
                            # Guard against overwriting an embedding if memory was concurrently revised/purged
                            cur = store.conn.execute(
                                "SELECT revision FROM memories WHERE id = ?", (mid,)
                            ).fetchone()
                            if cur is None or int(cur["revision"]) != snap_rev:
                                continue
                            store.conn.execute(
                                """
                                INSERT INTO memory_embeddings
                                    (memory_id, embedding, embedding_model, dimensions, embedding_doc_hash, updated_at)
                                VALUES (?, ?, ?, ?, ?, ?)
                                ON CONFLICT(memory_id) DO UPDATE SET
                                    embedding = excluded.embedding,
                                    embedding_model = excluded.embedding_model,
                                    dimensions = excluded.dimensions,
                                    embedding_doc_hash = excluded.embedding_doc_hash,
                                    updated_at = excluded.updated_at
                                """,
                                (mid, embedding_to_blob(vec), self.profile.embedding_model_id, len(vec), dhash, now),
                            )
                            written += 1

                return {
                    "ok": True,
                    "reindexed": written,
                    "model": self.profile.embedding_model_id,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                }

    def backup_db(self, dest_path: Path | None = None) -> dict[str, Any]:
        """Create an atomic, WAL-safe online SQLite backup with microsecond+random collision safety."""
        with self._lock:
            live_db = self.profile.db_path.resolve()
            if not live_db.is_file():
                raise FileNotFoundError(f"Database not found: {live_db}")
            self.profile.backups_dir.mkdir(parents=True, exist_ok=True)
            if dest_path is None:
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
                dest_path = self.profile.backups_dir / f"memory-{stamp}-{secrets.token_hex(2)}.db"
            dest = Path(dest_path).resolve()
            if dest == live_db:
                raise ValueError("Backup destination cannot be the live database file itself.")
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f"{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(2)}")

            src_conn = sqlite3.connect(f"{live_db.as_uri()}?mode=ro", uri=True)
            dst_conn = sqlite3.connect(str(tmp))
            try:
                src_conn.backup(dst_conn)
                integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
                if integrity != "ok":
                    raise RuntimeError(f"Backup integrity check failed: {integrity}")
            except Exception:
                dst_conn.close()
                src_conn.close()
                tmp.unlink(missing_ok=True)
                raise
            else:
                dst_conn.close()
                src_conn.close()

            os.replace(tmp, dest)
            return {
                "ok": True,
                "backup_path": str(dest),
                "size_bytes": dest.stat().st_size,
            }

    def restore_db(self, backup_path: Path) -> dict[str, Any]:
        """Staging-first restore: validate & upgrade backup in staging BEFORE locking/touching live DB."""
        src_path = Path(backup_path).resolve()
        if not src_path.is_file():
            raise FileNotFoundError(f"Backup file not found: {src_path}")
        if src_path == self.profile.db_path.resolve():
            raise ValueError("Cannot restore a database onto itself.")

        with self._lock:
            self.profile.profile_dir.mkdir(parents=True, exist_ok=True)
            staging = self.profile.profile_dir / f".restore.staging.{os.getpid()}.{secrets.token_hex(3)}.db"
            upgraded_from_v1 = False

            try:
                # 1. Copy backup into isolated staging file and run full validation BEFORE touching live DB
                src_conn = sqlite3.connect(f"{src_path.as_uri()}?mode=ro", uri=True)
                st_conn = sqlite3.connect(str(staging))
                try:
                    src_conn.backup(st_conn)
                    ic = st_conn.execute("PRAGMA integrity_check").fetchone()[0]
                    if ic != "ok":
                        raise ValueError(f"Backup failed integrity check: {ic}")
                finally:
                    st_conn.close()
                    src_conn.close()

                bk_ver = detect_db_schema_version(staging)
                if bk_ver not in ("v1", "v2"):
                    raise ValueError("Backup is not a valid v1 or v2 Persona Memory database.")

                if bk_ver == "v1":
                    migrate_v1_to_v2(
                        staging,
                        backups_dir=None,
                        default_world=self.profile.default_world,
                        default_host=self.profile.host,
                        create_backup=False,
                        dry_run=False,
                    )
                    upgraded_from_v1 = True

                # Trial-open staging v2 DB, ensure schema columns, verify FK & integrity
                with NativeMemoryStore(
                    staging,
                    session_id=f"{self.profile.host}:{self.profile.profile_id}:restore-verify",
                    host=self.profile.host,
                    create_if_missing=False,
                ) as st_store:
                    st_store.init_schema()
                    st_ic = st_store.conn.execute("PRAGMA integrity_check").fetchone()[0]
                    if st_ic != "ok":
                        raise ValueError(f"Staged restore DB failed integrity_check: {st_ic}")
                    st_fk = st_store.conn.execute("PRAGMA foreign_key_check").fetchall()
                    if st_fk:
                        raise ValueError(f"Staged restore DB failed foreign_key_check ({len(st_fk)} issues).")
                    _ = st_store.conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0]

                _flush_to_single_file(staging, label="staged restore DB")

                # 2. Acquire cross-process maintenance lock, take pre-restore safety backup, and swap atomically
                with interprocess_file_lock(self.profile.maintenance_lock_path, timeout_sec=30.0):
                    pre_backup: str | None = None
                    if self.profile.db_path.is_file():
                        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
                        pre_path = self.profile.backups_dir / f"pre-restore-{stamp}-{secrets.token_hex(2)}.db"
                        pre_backup = self.backup_db(pre_path)["backup_path"]
                        _flush_to_single_file(self.profile.db_path, label="live DB before restore")

                    os.replace(staging, self.profile.db_path)

                    try:
                        with NativeMemoryStore(
                            self.profile.db_path,
                            session_id=f"{self.profile.host}:{self.profile.profile_id}:restore",
                            host=self.profile.host,
                            create_if_missing=False,
                        ) as store:
                            store.init_schema()
                            live_ic = store.conn.execute("PRAGMA integrity_check").fetchone()[0]
                            if live_ic != "ok":
                                raise RuntimeError(f"Post-restore live DB integrity failed: {live_ic}")
                            store.bump_db_generation()
                            store.bump_boot_revision()
                            self._refresh_boot_cache_locked(store)
                    except Exception:
                        # Automatic rollback to pre-restore backup if post-swap open/verify fails
                        if pre_backup and Path(pre_backup).is_file():
                            try:
                                b_src = sqlite3.connect(f"{Path(pre_backup).as_uri()}?mode=ro", uri=True)
                                b_dst = sqlite3.connect(str(self.profile.db_path))
                                try:
                                    b_src.backup(b_dst)
                                finally:
                                    b_dst.close()
                                    b_src.close()
                            except Exception:
                                pass
                        raise

                self._session_seen.clear()
                return {
                    "ok": True,
                    "restored_from": str(src_path),
                    "pre_restore_backup": pre_backup,
                    "upgraded_from_v1": upgraded_from_v1,
                }
            finally:
                for p in (staging, Path(f"{staging}-wal"), Path(f"{staging}-shm")):
                    p.unlink(missing_ok=True)

    def status(self) -> dict[str, Any]:
        """Strictly read-only health & stats inspection (never triggers auto-migration side effects)."""
        with self._lock:
            db_file = self.profile.db_path
            if not db_file.is_file():
                return {
                    "ok": True,
                    "initialized": False,
                    "profile_id": self.profile.profile_id,
                    "db_path": str(db_file),
                    "engine": ENGINE_NAME,
                    "schema_version": SCHEMA_VERSION,
                    "mode": self.profile.mode,
                    "semantic_enabled": self.semantic_enabled,
                }

            backups_cnt = 0
            if self.profile.backups_dir.is_dir():
                backups_cnt = sum(
                    1
                    for p in self.profile.backups_dir.iterdir()
                    if p.is_file() and BACKUP_FILENAME_RE.fullmatch(p.name)
                )

            ver = detect_db_schema_version(db_file)
            if ver == "v1":
                conn = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro", uri=True)
                try:
                    journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
                    integrity = conn.execute("PRAGMA quick_check").fetchone()[0]
                    total = conn.execute("SELECT COUNT(*) FROM concepts").fetchone()[0]
                finally:
                    conn.close()
                return {
                    "ok": True,
                    "initialized": True,
                    "needs_migration": True,
                    "engine": "legacy-v1",
                    "schema_version": 1,
                    "profile_id": self.profile.profile_id,
                    "display_name": self.profile.display_name,
                    "host": self.profile.host,
                    "mode": self.profile.mode,
                    "db_path": str(db_file),
                    "journal_mode": journal,
                    "integrity": integrity,
                    "sqlite_version": sqlite3.sqlite_version,
                    "total_concepts": int(total),
                    "backups_count": int(backups_cnt),
                    "semantic_enabled": self.semantic_enabled,
                }

            if ver != "v2":
                raise MigrationError(f"Unrecognized database schema at {db_file}")

            conn = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            try:
                journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
                integrity = conn.execute("PRAGMA quick_check").fetchone()[0]
                total = conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
                archived = conn.execute("SELECT COUNT(*) FROM memories WHERE archived = 1").fetchone()[0]
                embedded = conn.execute(
                    "SELECT COUNT(*) FROM memory_embeddings WHERE embedding_model = ?",
                    (self.profile.embedding_model_id,),
                ).fetchone()[0]
                boot_cnt = conn.execute(
                    "SELECT COUNT(*) FROM memories WHERE is_boot = 1 AND archived = 0"
                ).fetchone()[0]
                pending_reviews = conn.execute(
                    "SELECT COUNT(DISTINCT memory_id) FROM memory_snapshots"
                ).fetchone()[0]
                fts_rows = conn.execute("SELECT COUNT(*) FROM memory_fts").fetchone()[0]
                kv_rows = {
                    str(r["key"]): str(r["value"])
                    for r in conn.execute("SELECT key, value FROM memory_kv").fetchall()
                }
                db_gen = int(kv_rows["db_generation"]) if kv_rows.get("db_generation", "").isdigit() else 1
                return {
                    "ok": True,
                    "initialized": True,
                    "needs_migration": False,
                    "engine": ENGINE_NAME,
                    "schema_version": SCHEMA_VERSION,
                    "db_generation": db_gen,
                    "profile_id": self.profile.profile_id,
                    "display_name": self.profile.display_name,
                    "host": self.profile.host,
                    "mode": self.profile.mode,
                    "db_path": str(db_file),
                    "journal_mode": journal,
                    "integrity": integrity,
                    "sqlite_version": sqlite3.sqlite_version,
                    "total_concepts": int(total),
                    "active_concepts": max(0, int(total) - int(archived)),
                    "archived_concepts": int(archived),
                    "boot_concepts": int(boot_cnt),
                    "fts_rows": int(fts_rows),
                    "pending_reviews": int(pending_reviews),
                    "backups_count": int(backups_cnt),
                    "embedded_current_model": int(embedded),
                    "embedding_model": self.profile.embedding_model_id,
                    "semantic_enabled": self.semantic_enabled,
                    "embedder_loaded": bool(self._embedder and self._embedder.is_loaded),
                }
            finally:
                conn.close()
