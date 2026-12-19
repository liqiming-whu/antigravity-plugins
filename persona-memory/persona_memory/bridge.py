"""PersonaMemoryBridge v2.1.0 — Per-profile native SQLite + FTS5 + CPU ONNX memory engine.

Key properties:
  - Zero Horon dependency, zero third-party LLM/HTTP clients (architecturally 0 outbound egress).
  - One isolated SQLite database per profile (`<memory_home>/profiles/<profile_id>/memory.db`)
    with WAL + busy_timeout(10000) + foreign_keys=ON + cross-process maintenance locks.
  - True zero-write read-only query path (`?mode=ro` + `PRAGMA query_only=ON`) and resident
    NumPy vector matrix cache invalidated across processes via `db_uuid`/`db_generation`/`index_generation`.
  - Memory lifecycle governance (`status`, `valid_from`, `valid_until`, `supersedes_id`,
    `last_confirmed_at`, `auto_recall`, `recall_hint`).
  - Explicit `BEGIN IMMEDIATE` transactions with mandatory Compare-And-Swap (`WHERE id=? AND revision=?`)
    on revisions, transactional idempotency keys, and single-transaction Hard Purge.
  - True single-pass rich-text (`name + cue + content[:360]`) local CPU ONNX embedding reused across
    Tier-3 deduplication and storage, tracked via `embedding_doc_hash`.
  - Zero-write, latency-budgeted `peek_related()` returning 0-2 compact sanitized cue cards for
    opt-in shadow/proactive recall over per-profile read-only local IPC.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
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
    VALID_STATUSES,
    VALID_VISIBILITIES,
    NativeMemoryStore,
    OfflinePolicyError,
    StaleDatabaseEpochError,
    apply_sqlite_pragmas,
    begin_immediate,
    char_bigrams,
    content_hash,
    detect_pollution,
    embedding_doc_hash,
    embedding_document,
    embedding_to_blob,
    focus_snippet,
    jaccard,
    normalize_query_text,
    normalize_text,
    normalize_world,
    snippet,
    tombstone_body_hash,
    utc_now,
    utc_today,
    validate_iso_date_opt,
    validate_name,
    validate_recall_hint,
    validate_tag,
    validate_when_to_read,
)

IMPORTANCE_BOOST = {"high": 0.02, "medium": 0.0, "low": -0.02}
BOOT_SEARCH_PENALTY_SEMANTIC = -0.06
BOOT_SEARCH_PENALTY_KEYWORD = -0.02
TECH_WORK_WORLD_PENALTY = -0.18
TECH_DAILY_LEAK_PENALTY = -0.10
INACTIVE_STATUS_PENALTY = -0.14
NON_TECH_PROTECTED_KINDS = frozenset(
    {"relationship", "reflection", "preference", "private", "creative"}
)
_CARD_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")


def _read_boot_invalidation_marker(
    path: Path, db_generation: int, db_instance_id: str, boot_revision: int,
) -> tuple[int, int] | None:
    """Return applicable revision/purge floors under the cache lock. Only absence means no barrier."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeError("boot-cache.invalidated unreadable") from exc
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError("boot-cache.invalidated is not a regular file")
    try:
        marker = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise RuntimeError("boot-cache.invalidated unreadable") from exc
    except (ValueError, RecursionError) as exc:
        raise RuntimeError("boot-cache.invalidated marker is corrupted") from exc

    def valid_int(value: Any, minimum: int) -> bool:
        return type(value) is int and minimum <= value <= 2**53 - 1

    if not isinstance(marker, dict) or not (
        valid_int(marker.get("min_boot_revision"), 1)
        and valid_int(marker.get("min_purge_seq"), 0)
        and ("min_db_generation" not in marker or valid_int(marker["min_db_generation"], 1))
    ):
        raise RuntimeError("boot-cache.invalidated marker is corrupted")
    generation = marker.get("min_db_generation")
    instance = marker.get("db_instance_id")
    if "db_instance_id" in marker:
        if generation is None or not isinstance(instance, str) or not instance.strip():
            raise RuntimeError("boot-cache.invalidated marker is corrupted")
        instance = instance.strip()

    min_revision = marker["min_boot_revision"]
    if generation is not None and generation > db_generation:
        raise RuntimeError("boot cache refresh older than invalidation marker generation")
    if generation is not None and generation < db_generation:
        # Only a distinct, sufficiently new restore can reset the purge sequence.
        if not db_instance_id or instance == db_instance_id or boot_revision < min_revision:
            raise RuntimeError("boot cache refresh failed higher-generation invalidation contract")
        return min_revision, 0
    if instance and instance != db_instance_id:
        raise RuntimeError("boot cache refresh conflicts with same-generation invalidation db_instance_id")
    return min_revision, marker["min_purge_seq"]


def _compute_tech_demotion(
    *,
    apply_tech_demotion: bool,
    node_world: str,
    node_kind: str,
    title: str,
    cue_text: str,
    content: str,
    sem_s: float,
    kw_s: float,
) -> float:
    """Confidence-aware tech/work demotion: strongly blocks irrelevant work/code noise in daily chat,
    while tapering gently when a non-tech query clearly matches a work memory semantically or lexically.
    """
    if not apply_tech_demotion:
        return 0.0

    title_cue = f"{title} {cue_text}"
    title_hits = {m.group(0).lower() for m in TECH_NOISE_RE.finditer(title_cue)}

    if node_world == "work":
        is_dense_code_entry = len(title_hits) >= 2
        has_title_tech = len(title_hits) >= 1
        if sem_s >= 0.46 and kw_s >= 0.44:
            return -0.04 if is_dense_code_entry else (-0.02 if has_title_tech else 0.0)
        if sem_s >= 0.46:
            return -0.08 if is_dense_code_entry else (-0.03 if has_title_tech else 0.0)
        if kw_s >= 0.44 and sem_s >= 0.40:
            return -0.07 if is_dense_code_entry else (-0.03 if has_title_tech else -0.01)
        if sem_s >= 0.43:
            return -0.11 if is_dense_code_entry else -0.08
        return TECH_WORK_WORLD_PENALTY

    if node_kind not in NON_TECH_PROTECTED_KINDS:
        haystack = f"{title_cue} {content[:240]}"
        body_hits = {m.group(0).lower() for m in TECH_NOISE_RE.finditer(haystack)}
        if len(title_hits) >= 1 and len(body_hits) >= 2:
            if sem_s >= 0.48 or (kw_s >= 0.45 and sem_s >= 0.43):
                return -0.04
            return TECH_DAILY_LEAK_PENALTY
    return 0.0


def _sanitize_card_text(text: str | None, max_len: int) -> str:
    clean = re.sub(r"\s+", " ", _CARD_CTRL_RE.sub(" ", str(text or ""))).strip()
    if len(clean) <= max_len:
        return clean
    return clean[: max(1, max_len - 1)].rstrip() + "…"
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
        self._vec_cache: dict[str, Any] | None = None
        self._schema_ready_key: tuple[int, int] | None = None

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
                self._vec_cache = None
                self._schema_ready_key = None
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

            try:
                st = self.profile.db_path.stat()
                self._schema_ready_key = (st.st_dev, st.st_ino)
            except OSError:
                self._schema_ready_key = None
            self._vec_cache = None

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

    def _open_read_store(self, *, busy_timeout_ms: int = 2000) -> NativeMemoryStore:
        """Open a strictly zero-write SQLite store (`?mode=ro` + `PRAGMA query_only=ON`)."""
        if not self.profile.db_path.is_file():
            raise FileNotFoundError(
                f"Profile database not initialized: {self.profile.db_path}. "
                "Run `ensure_initialized()` / `init-profile` first."
            )
        return NativeMemoryStore(
            self.profile.db_path,
            session_id=f"{self.profile.host}:{self.profile.profile_id}:ro",
            host=self.profile.host,
            create_if_missing=False,
            read_only=True,
            busy_timeout_ms=busy_timeout_ms,
        )

    def _open_store(self, session_id: str, *, touch_session: bool = True) -> NativeMemoryStore:
        if not self.profile.db_path.is_file():
            raise FileNotFoundError(
                f"Profile database not initialized: {self.profile.db_path}. "
                "Run `ensure_initialized()` / `init-profile` first."
            )
        st = self.profile.db_path.stat()
        file_key = (st.st_dev, st.st_ino)
        needs_init = self._schema_ready_key != file_key
        if needs_init:
            self._auto_migrate_if_v1_locked()
        store = NativeMemoryStore(
            self.profile.db_path,
            session_id=session_id,
            host=self.profile.host,
            create_if_missing=False,
        )
        if needs_init:
            store.init_schema()
            try:
                st2 = self.profile.db_path.stat()
                self._schema_ready_key = (st2.st_dev, st2.st_ino)
            except OSError:
                self._schema_ready_key = None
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

    def _refresh_boot_cache_locked(
        self,
        store: NativeMemoryStore,
        *,
        require_published: bool = False,
    ) -> dict[str, Any]:
        """Write compact boot digest for the lightweight Node.js SessionStart/compact hook.

        Synchronized across ALL Bridge instances & processes via leaf lock `state/boot-cache.json.lock`
        (rank 80, strictly below `self._lock` and `.db.maintenance.lock`) with restore-identity-bound
        `(db_generation, db_instance_id, purge_seq, boot_revision)` pre-replace monotonic checks!
        When `require_published=True` (used by `purge_memory`), any aborted/skipped publish that does
        NOT leave an up-to-date clean cache on disk raises `RuntimeError` so the caller writes
        `boot-cache.invalidated` instead of treating a skipped publish as success.
        """
        self.profile.state_dir.mkdir(parents=True, exist_ok=True)
        cache_path = self.profile.boot_cache_path
        inv_path = self.profile.state_dir / "boot-cache.invalidated"
        boot_cache_lock = cache_path.with_name(f"{cache_path.name}.lock")

        with interprocess_file_lock(boot_cache_lock, timeout_sec=5.0):
            boot_rev = store.get_boot_revision()
            db_gen = store.get_db_generation()
            db_inst_id = store.get_db_instance_id()
            purge_seq = store.get_purge_seq()
            total_row = store.conn.execute(
                "SELECT COUNT(*) AS cnt FROM memories WHERE archived = 0"
            ).fetchone()
            total_count = int(total_row["cnt"]) if total_row else 0

            boot_rows = store.conn.execute(
                "SELECT id, name, kind, world, cue_text "
                "FROM memories WHERE archived = 0 AND is_boot = 1 AND kind != 'private' "
                "ORDER BY id ASC LIMIT 20"
            ).fetchall()

            commit_status_clause = "AND status = 'active' " if store.has_v21_lifecycle_columns() else ""
            commitment_rows = store.conn.execute(
                f"SELECT id, name, world "
                f"FROM memories WHERE archived = 0 AND kind = 'commitment' {commit_status_clause}"
                f"ORDER BY updated_at DESC, id DESC LIMIT 10"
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
                "db_instance_id": db_inst_id,
                "purge_seq": purge_seq,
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

            tmp = cache_path.with_name(
                f"{cache_path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:6]}"
            )
            try:
                tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

                # Re-verify live SQLite epochs & restore identity IMMEDIATELY before atomic replace!
                live_boot_rev = store.get_boot_revision()
                live_db_gen = store.get_db_generation()
                live_db_inst = store.get_db_instance_id()
                live_purge_seq = store.get_purge_seq()
                if (live_db_gen, live_db_inst, live_purge_seq, live_boot_rev) != (
                    db_gen,
                    db_inst_id,
                    purge_seq,
                    boot_rev,
                ):
                    tmp.unlink(missing_ok=True)
                    if require_published:
                        raise RuntimeError("boot cache refresh superseded by concurrent DB change")
                    return payload

                try:
                    floors = _read_boot_invalidation_marker(inv_path, db_gen, db_inst_id, boot_rev)
                    if floors is not None and (boot_rev < floors[0] or purge_seq < floors[1]):
                        raise RuntimeError("boot cache refresh below invalidation marker threshold")
                except RuntimeError:
                    if require_published:
                        raise
                    tmp.unlink(missing_ok=True)
                    return payload

                if cache_path.is_file():
                    try:
                        cur_disk = json.loads(cache_path.read_text(encoding="utf-8-sig"))
                        if isinstance(cur_disk, dict) and cur_disk.get("profile_id") == self.profile.profile_id:
                            d_inst = str(cur_disk.get("db_instance_id") or "")
                            d_gen_raw = cur_disk.get("db_generation")
                            d_pseq_raw = cur_disk.get("purge_seq")
                            d_brev_raw = cur_disk.get("boot_revision")
                            d_gen = d_gen_raw if (isinstance(d_gen_raw, int) and not isinstance(d_gen_raw, bool)) else 0
                            d_pseq = d_pseq_raw if (isinstance(d_pseq_raw, int) and not isinstance(d_pseq_raw, bool)) else 0
                            d_brev = d_brev_raw if (isinstance(d_brev_raw, int) and not isinstance(d_brev_raw, bool)) else 0
                            if d_inst and d_inst == db_inst_id:
                                # Same restore epoch: only skip if disk is strictly newer in this same epoch
                                if (d_gen, d_pseq, d_brev) > (db_gen, purge_seq, boot_rev):
                                    tmp.unlink(missing_ok=True)
                                    # If require_published, only safe if disk already reflects >= purge_seq & >= boot_rev!
                                    if require_published and (d_pseq < purge_seq or d_brev < boot_rev):
                                        raise RuntimeError("disk boot cache has inconsistent epoch ordering")
                                    return cur_disk
                            elif d_gen > db_gen:
                                # Disk belongs to a STRICTLY NEWER restore generation -> our snapshot is stale!
                                tmp.unlink(missing_ok=True)
                                if require_published:
                                    raise RuntimeError("boot cache refresh superseded by newer restore generation")
                                return cur_disk
                            # Otherwise (older restore epoch / legacy cache without db_instance_id): overwrite!
                    except RuntimeError:
                        raise
                    except Exception:
                        pass

                os.replace(tmp, cache_path)
                if floors is not None:
                    # Only clear invalidation marker if live SQLite has NOT moved further while replacing!
                    if (
                        store.get_db_generation() == db_gen
                        and store.get_db_instance_id() == db_inst_id
                        and store.get_purge_seq() == purge_seq
                        and store.get_boot_revision() == boot_rev
                    ):
                        try:
                            inv_path.unlink(missing_ok=True)
                        except OSError:
                            pass
            except Exception:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            return payload

    def _compute_embedding_vec(self, doc_text: str) -> tuple[list[float], bytes, int, str] | None:
        """Compute ONE rich-text ONNX embedding outside SQLite write locks."""
        if not self.semantic_enabled or not doc_text.strip():
            return None
        assert self._embedder is not None
        clean_doc = doc_text.strip()
        vec = self._embedder.embed([clean_doc], is_query=False)[0]
        return vec, embedding_to_blob(vec), len(vec), embedding_doc_hash(clean_doc)

    def _get_or_refresh_vec_cache_locked(
        self, store: NativeMemoryStore, dims: int
    ) -> tuple[dict[str, Any], bool]:
        """Return the resident NumPy embedding matrix cache, refreshing automatically on cross-process mutations."""
        import numpy as np

        db_uuid, db_gen, idx_gen = store.get_cache_signature()
        model_fp = self._embedder.model_fingerprint if self._embedder is not None else ""
        cache_key = (db_uuid, db_gen, idx_gen, self.profile.embedding_model_id, model_fp, dims)

        if self._vec_cache is not None and self._vec_cache["key"] == cache_key:
            return self._vec_cache, True

        has_lc = store.has_v21_lifecycle_columns()
        if has_lc:
            rows = store.conn.execute(
                "SELECT me.memory_id, me.embedding, m.revision, m.world, m.kind, m.archived, "
                "m.is_boot, m.confidence, m.status, m.valid_from, m.valid_until, m.auto_recall "
                "FROM memory_embeddings me "
                "JOIN memories m ON m.id = me.memory_id "
                "WHERE me.embedding_model = ? ORDER BY me.memory_id ASC",
                (self.profile.embedding_model_id,),
            ).fetchall()
        else:
            rows = store.conn.execute(
                "SELECT me.memory_id, me.embedding, m.revision, m.world, m.kind, m.archived, "
                "m.is_boot, m.confidence "
                "FROM memory_embeddings me "
                "JOIN memories m ON m.id = me.memory_id "
                "WHERE me.embedding_model = ? ORDER BY me.memory_id ASC",
                (self.profile.embedding_model_id,),
            ).fetchall()

        expected_bytes = dims * 4
        ids: list[int] = []
        revs: list[int] = []
        worlds: list[str] = []
        kinds: list[str] = []
        archived: list[bool] = []
        is_boot: list[bool] = []
        confidences: list[str] = []
        statuses: list[str] = []
        valid_froms: list[str] = []
        valid_untils: list[str] = []
        auto_recalls: list[bool] = []
        blobs: list[bytes] = []

        for r in rows:
            blob = r["embedding"]
            if isinstance(blob, (bytes, bytearray, memoryview)) and len(blob) == expected_bytes:
                ids.append(int(r["memory_id"]))
                revs.append(int(r["revision"]))
                worlds.append(str(r["world"]))
                k_val = str(r["kind"])
                kinds.append(k_val)
                archived.append(bool(r["archived"]))
                is_boot.append(bool(r["is_boot"]))
                confidences.append(str(r["confidence"]))
                if has_lc:
                    statuses.append(str(r["status"] or "active"))
                    valid_froms.append(str(r["valid_from"] or "")[:10])
                    valid_untils.append(str(r["valid_until"] or "")[:10])
                    auto_recalls.append(bool(r["auto_recall"]))
                else:
                    statuses.append("active")
                    valid_froms.append("")
                    valid_untils.append("")
                    auto_recalls.append(k_val != "private")
                blobs.append(bytes(blob))

        if blobs:
            matrix = np.frombuffer(b"".join(blobs), dtype=np.float32).reshape(len(ids), dims).copy()
        else:
            matrix = np.zeros((0, dims), dtype=np.float32)

        entry = {
            "key": cache_key,
            "db_uuid": db_uuid,
            "db_generation": db_gen,
            "index_generation": idx_gen,
            "ids": np.asarray(ids, dtype=np.int64),
            "revisions": np.asarray(revs, dtype=np.int64),
            "worlds": np.asarray(worlds, dtype=object),
            "kinds": np.asarray(kinds, dtype=object),
            "archived": np.asarray(archived, dtype=bool),
            "is_boot": np.asarray(is_boot, dtype=bool),
            "confidences": np.asarray(confidences, dtype=object),
            "statuses": np.asarray(statuses, dtype=object),
            "valid_froms": np.asarray(valid_froms, dtype=object),
            "valid_untils": np.asarray(valid_untils, dtype=object),
            "auto_recall": np.asarray(auto_recalls, dtype=bool),
            "matrix": matrix,
        }
        self._vec_cache = entry
        return entry, False

    def _semantic_candidates_from_vec_locked(
        self,
        store: NativeMemoryStore,
        q_vec_list: list[float],
        *,
        world: str | None = None,
        kind: str | None = None,
        include_archived: bool = False,
        tag_expr: str | None = None,
        active_only: bool = False,
        auto_recall_only: bool = False,
        exclude_private: bool = False,
        exclude_boot: bool = False,
        confirmed_only: bool = False,
        as_of_date: str | None = None,
        limit: int = 40,
        _meta_out: dict[str, Any] | None = None,
    ) -> list[tuple[int, float]]:
        """Pre-filtered resident NumPy cosine similarity search using an already-computed vector."""
        import numpy as np

        q_vec = np.asarray(q_vec_list, dtype=np.float32)
        dims = len(q_vec)
        cache, cache_hit = self._get_or_refresh_vec_cache_locked(store, dims)
        if _meta_out is not None:
            _meta_out["cache_hit"] = cache_hit
            _meta_out["db_uuid"] = cache["db_uuid"]
            _meta_out["db_generation"] = cache["db_generation"]
            _meta_out["index_generation"] = cache["index_generation"]

        n = len(cache["ids"])
        if n == 0:
            return []

        mask = np.ones(n, dtype=bool)
        if not include_archived:
            mask &= ~cache["archived"]
        if world is not None:
            mask &= cache["worlds"] == world
        if kind is not None:
            mask &= cache["kinds"] == kind
        if exclude_private:
            mask &= cache["kinds"] != "private"
        if exclude_boot:
            mask &= ~cache["is_boot"]
        if confirmed_only:
            mask &= cache["confidences"] == "confirmed"
        if active_only:
            mask &= cache["statuses"] == "active"
        if auto_recall_only:
            mask &= cache["auto_recall"]
        if as_of_date:
            cutoff = as_of_date[:10]
            vf = cache["valid_froms"]
            vu = cache["valid_untils"]
            mask &= (vf == "") | (vf <= cutoff)
            mask &= (vu == "") | (vu >= cutoff)
        if tag_expr:
            allowed_ids = store.get_ids_by_tag_expr(tag_expr)
            if not allowed_ids:
                return []
            mask &= np.isin(cache["ids"], np.fromiter(allowed_ids, dtype=np.int64))

        matched_idx = np.flatnonzero(mask)
        if len(matched_idx) == 0:
            return []

        sub_mat = cache["matrix"][matched_idx]
        sims = sub_mat @ q_vec
        k = min(limit, len(matched_idx))
        if len(sims) <= k:
            order = np.argsort(-sims)
        else:
            part = np.argpartition(-sims, k)[:k]
            order = part[np.argsort(-sims[part])]
        matched_ids = cache["ids"][matched_idx]
        return [(int(matched_ids[int(i)]), float(sims[int(i)])) for i in order]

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
        """Pre-filtered local CPU ONNX cosine similarity search backed by the resident matrix cache."""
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

                commit_status_clause = "AND status = 'active' " if store.has_v21_lifecycle_columns() else ""
                commit_rows = store.conn.execute(
                    f"SELECT id, name, cue_text, world, occurred_at, importance "
                    f"FROM memories WHERE kind = 'commitment' AND archived = 0 {commit_status_clause}"
                    f"ORDER BY updated_at DESC, id DESC LIMIT 10"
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
        """Strictly read-only, pre-filtered hybrid search (FTS5 CJK/alias + resident ONNX matrix cache)."""
        clean_query = normalize_query_text(query)
        if not clean_query and not tag and not world and not kind:
            raise ValueError("Provide at least one of query, tag, world, or kind.")
        if mode not in ("hybrid", "keyword", "semantic"):
            raise ValueError(f"Unsupported search mode {mode!r}; use 'hybrid', 'keyword', or 'semantic'.")
        if kind is not None and kind not in VALID_KINDS:
            raise ValueError(f"Invalid kind {kind!r}; allowed: {sorted(VALID_KINDS)}")
        limit = max(1, min(int(limit), 30))
        today_str = utc_today()

        with self._lock:
            with self._open_read_store(busy_timeout_ms=5000) as store:
                kw_scores: dict[int, float] = {}
                sem_scores: dict[int, float] = {}
                kw_snippets: dict[int, str] = {}

                # 1. Pre-filtered Native FTS5 Keyword / Alias / Metadata browse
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
                            has_lifecycle_cols=store.has_v21_lifecycle_columns(),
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

                # 2. Pre-filtered Local ONNX semantic retrieval via resident matrix cache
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

                    lifecycle_penalty = 0.0
                    vf = (meta.get("valid_from") or "")[:10]
                    vu = (meta.get("valid_until") or "")[:10]
                    if (
                        meta.get("status", "active") != "active"
                        or (vf and vf > today_str)
                        or (vu and vu < today_str)
                    ):
                        lifecycle_penalty = INACTIVE_STATUS_PENALTY

                    demote = _compute_tech_demotion(
                        apply_tech_demotion=apply_tech_demotion,
                        node_world=meta["world"],
                        node_kind=meta["kind"],
                        title=str(row["name"] or ""),
                        cue_text=str(row["cue_text"] or ""),
                        content=str(row["content"] or ""),
                        sem_s=sem_s,
                        kw_s=kw_s,
                    )

                    final_score = base + imp_boost + boot_penalty + lifecycle_penalty + demote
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

                # Apply focused multi-term sliding-window preview ONLY on final selected hits
                if clean_query:
                    for item in selected:
                        row = mem_map.get(item["id"])
                        if row is not None and row["content"]:
                            f_snip, p_lines = focus_snippet(row["content"], clean_query, width=180)
                            if p_lines is not None:
                                item["snippet"] = f_snip
                                item["preview_lines"] = p_lines

                return {
                    "ok": True,
                    "query": clean_query,
                    "mode": mode,
                    "used_semantic": used_semantic,
                    "dedup_fallback_used": fallback_used,
                    "results": selected,
                }

    def peek_related(
        self,
        *,
        query: str,
        world: str | None = None,
        exclude_keys: list[str] | None = None,
        max_cards: int = 2,
        min_score: float = 0.48,
        min_semantic: float = 0.43,
        budget_ms: int = 120,
        allow_private: bool = False,
        allow_cold_load: bool = False,
        as_of_date: str | None = None,
    ) -> dict[str, Any]:
        """Strictly zero-write, latency-budgeted cue-card retrieval for shadow/proactive recall.

        Guarantees:
          - Never mutates SQLite (no auto-migrate, no session touch, no audit log, no transitions).
          - Never mutates `_session_seen`; never echoes raw query; never returns full memory content.
          - Excludes archived, non-active (`fulfilled`/`cancelled`/`superseded`), expired (`valid_until`),
            `auto_recall=0`, `is_boot=1`, non-`confirmed`, and `kind='private'` (unless `allow_private`).
          - True zero-result semantics: never backfills already-excluded cards.
        """
        t0 = time.perf_counter()
        budget_ms = max(30, min(int(budget_ms), 200))
        deadline = t0 + budget_ms / 1000.0
        max_cards = max(1, min(int(max_cards), 2))
        norm_query = normalize_query_text(query)[:320]
        today_str = (as_of_date or utc_today())[:10]

        def _empty(skipped_reason: str | None = None, *, timed_out: bool = False, db_uuid: str = "", db_gen: int = 1, idx_gen: int = 1, used_semantic: bool = False, cache_hit: bool = False) -> dict[str, Any]:
            return {
                "ok": True,
                "profile_id": self.profile.profile_id,
                "db_uuid": db_uuid,
                "db_generation": db_gen,
                "index_generation": idx_gen,
                "cards": [],
                "used_semantic": used_semantic,
                "cache_hit": cache_hit,
                "timed_out": timed_out,
                "skipped_reason": skipped_reason,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        cjk_chars = len(_CJK_CHAR_RE.findall(norm_query))
        non_punct_len = len(re.sub(r"[\s\W_]+", "", norm_query))
        if cjk_chars < 3 and non_punct_len < 4:
            return _empty("query_too_short")

        lock_wait = min(0.04, max(0.005, (deadline - time.perf_counter()) * 0.4))
        if not self._lock.acquire(timeout=lock_wait):
            return _empty("bridge_busy", timed_out=True)

        try:
            if time.perf_counter() >= deadline:
                return _empty("budget_exceeded", timed_out=True)
            if not self.profile.db_path.is_file():
                return _empty("db_missing")

            try:
                store = self._open_read_store(busy_timeout_ms=min(budget_ms, 150))
            except Exception:
                return _empty("db_unavailable")

            with store:
                try:
                    db_uuid, db_gen, idx_gen = store.get_cache_signature()
                except sqlite3.Error:
                    return _empty("db_unavailable")

                excluded_keys = {str(k).strip() for k in (exclude_keys or []) if str(k).strip()}
                # Oversample upstream when dedup exclude_keys are present to avoid Top-K holes
                fetch_limit = min(48, max(16, max_cards + len(excluded_keys) + 6))

                # 1. Pre-filtered FTS5 + CJK + Alias retrieval
                kw_scores, _ = store.search_keyword_fts(
                    norm_query,
                    world=world,
                    include_archived=False,
                    active_only=True,
                    auto_recall_only=True,
                    exclude_private=not allow_private,
                    exclude_boot=True,
                    confirmed_only=True,
                    as_of_date=today_str,
                    limit=fetch_limit,
                )

                # 2. Bounded non-blocking semantic retrieval via resident NumPy matrix cache
                sem_scores: dict[int, float] = {}
                used_semantic = False
                cache_hit = False
                embedder_skipped: str | None = None

                if self.semantic_enabled and self._embedder is not None:
                    rem = deadline - time.perf_counter()
                    if rem <= 0.015:
                        embedder_skipped = "budget_exceeded"
                    else:
                        q_vecs = self._embedder.try_embed(
                            [norm_query],
                            is_query=True,
                            timeout_s=min(rem * 0.75, 0.08),
                            allow_cold_load=allow_cold_load,
                        )
                        if q_vecs is None:
                            embedder_skipped = (
                                "embedder_not_loaded" if not self._embedder.is_loaded else "embedder_busy"
                            )
                        elif q_vecs:
                            used_semantic = True
                            meta_out: dict[str, Any] = {}
                            sem_hits = self._semantic_candidates_from_vec_locked(
                                store,
                                q_vecs[0],
                                world=world,
                                include_archived=False,
                                active_only=True,
                                auto_recall_only=True,
                                exclude_private=not allow_private,
                                exclude_boot=True,
                                confirmed_only=True,
                                as_of_date=today_str,
                                limit=fetch_limit,
                                _meta_out=meta_out,
                            )
                            cache_hit = bool(meta_out.get("cache_hit", False))
                            for mid, sim in sem_hits:
                                sem_scores[mid] = sim

                if time.perf_counter() >= deadline and not kw_scores and not sem_scores:
                    return _empty(
                        "budget_exceeded",
                        timed_out=True,
                        db_uuid=db_uuid,
                        db_gen=db_gen,
                        idx_gen=idx_gen,
                        used_semantic=used_semantic,
                        cache_hit=cache_hit,
                    )

                candidate_ids = sorted(set(kw_scores) | set(sem_scores))
                if not candidate_ids:
                    return _empty(
                        embedder_skipped or "no_candidates",
                        db_uuid=db_uuid,
                        db_gen=db_gen,
                        idx_gen=idx_gen,
                        used_semantic=used_semantic,
                        cache_hit=cache_hit,
                    )

                ph = ",".join("?" * len(candidate_ids))
                mem_rows = store.conn.execute(
                    f"SELECT * FROM memories WHERE id IN ({ph})", candidate_ids
                ).fetchall()
                mem_map = {int(r["id"]): r for r in mem_rows}

                query_is_tech = bool(TECH_NOISE_RE.search(norm_query))
                apply_tech_demotion = (
                    self.profile.tech_demotion
                    and not query_is_tech
                    and (world is None or world != "work")
                )
                query_bigrams = char_bigrams(norm_query)

                cards: list[dict[str, Any]] = []
                for mid in candidate_ids:
                    row = mem_map.get(mid)
                    if row is None:
                        continue
                    meta = store.row_to_meta(row)
                    if meta["archived"] or bool(row["is_boot"]):
                        continue
                    if meta["status"] != "active" or not meta["auto_recall"]:
                        continue
                    if not allow_private and meta["kind"] == "private":
                        continue
                    if meta["confidence"] != "confirmed":
                        continue
                    vf = (meta.get("valid_from") or "")[:10]
                    vu = (meta.get("valid_until") or "")[:10]
                    if (vf and vf > today_str) or (vu and vu < today_str):
                        continue
                    if world is not None and meta["world"] != world:
                        continue
                    # Lightweight pollution guard: never proactively surface bare refusals or raw error dumps
                    polluted, _ = detect_pollution(row["content"], title=str(row["name"] or ""))
                    if polluted:
                        continue

                    rev = int(meta["revision"])
                    dedup_key = f"{mid}:{rev}"
                    if dedup_key in excluded_keys or str(mid) in excluded_keys:
                        continue

                    kw_s = kw_scores.get(mid, 0.0)
                    sem_s = sem_scores.get(mid, 0.0)
                    if kw_s > 0 and sem_s > 0:
                        base = max(sem_s, kw_s * 0.85) + min(0.16, kw_s * 0.28)
                    elif sem_s > 0:
                        lex_bonus = 0.0
                        if len(query_bigrams) >= 4:
                            doc_bg = char_bigrams(f"{row['name']} {(row['cue_text'] or '')} {(row['content'] or '')[:240]}")
                            if doc_bg:
                                lex_bonus = min(
                                    0.10, (len(query_bigrams & doc_bg) / len(query_bigrams)) * 0.35
                                )
                        base = sem_s + lex_bonus
                    else:
                        base = kw_s * 0.85

                    imp_boost = IMPORTANCE_BOOST.get(meta["importance"], 0.0)
                    demote = _compute_tech_demotion(
                        apply_tech_demotion=apply_tech_demotion,
                        node_world=meta["world"],
                        node_kind=meta["kind"],
                        title=str(row["name"] or ""),
                        cue_text=str(row["cue_text"] or ""),
                        content=str(row["content"] or ""),
                        sem_s=sem_s,
                        kw_s=kw_s,
                    )

                    final_score = base + imp_boost + demote

                    if used_semantic:
                        if final_score < min_score:
                            continue
                        if sem_s < min_semantic and kw_s < 0.56:
                            continue
                    else:
                        if kw_s < max(min_score, 0.54) or final_score < min_score * 0.85:
                            continue

                    # Never leak full content; prefer explicit `recall_hint`, falling back to sanitized `cue_text`.
                    cue_src = meta["recall_hint"] or meta["cue_text"]
                    cards.append(
                        {
                            "id": mid,
                            "revision": rev,
                            "dedup_key": dedup_key,
                            "name": _sanitize_card_text(row["name"], 32),
                            "world": meta["world"],
                            "kind": meta["kind"],
                            "confidence": meta["confidence"],
                            "cue": _sanitize_card_text(cue_src, 60),
                            "score": round(final_score, 4),
                            "semantic_similarity": round(sem_s, 4) if mid in sem_scores else None,
                            "keyword_hit": mid in kw_scores,
                        }
                    )

                cards.sort(key=lambda c: (-c["score"], c["id"]))
                selected = cards[:max_cards]
                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "db_uuid": db_uuid,
                    "db_generation": db_gen,
                    "index_generation": idx_gen,
                    "cards": selected,
                    "used_semantic": used_semantic,
                    "cache_hit": cache_hit,
                    "timed_out": False,
                    "skipped_reason": None if selected else (embedder_skipped or "below_threshold"),
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
        finally:
            self._lock.release()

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

    @staticmethod
    def _guard_private_idempotent_hit(
        clean_idem: str,
        rec: dict[str, Any],
        *,
        allow_private_hit: bool,
        digest_restricted: bool,
    ) -> None:
        """Uniform private-isolation guard across all 6 idempotency return paths (remember x3 + revise x3)."""
        if rec["meta"]["kind"] == "private" and (digest_restricted or not allow_private_hit):
            raise ValueError(f"Idempotency key {clean_idem!r} conflicts with a protected memory.")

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
        status: str = "active",
        valid_from: str | None = None,
        valid_until: str | None = None,
        supersedes_id: int | None = None,
        expected_supersedes_revision: int | None = None,
        auto_recall: bool | None = None,
        recall_hint: str = "",
        idempotency_key: str | None = None,
        force: bool = False,
        capture_snapshot: bool = True,
        digest_restricted: bool = False,
        exclude_private_from_dedup: bool = False,
        expected_db_instance_id: str | None = None,
        expected_purge_epoch: str | None = None,
    ) -> dict[str, Any]:
        """Atomically store a new memory with 3-tier deduplication, lifecycle fields, and single-pass ONNX embedding."""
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
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status {status!r}; allowed: {sorted(VALID_STATUSES)}")
        clean_valid_from = validate_iso_date_opt(valid_from, "valid_from")
        clean_valid_until = validate_iso_date_opt(valid_until, "valid_until")
        clean_recall_hint = validate_recall_hint(recall_hint)
        effective_auto_recall = (kind != "private") if auto_recall is None else bool(auto_recall)
        clean_supersedes_id = int(supersedes_id) if (supersedes_id is not None and int(supersedes_id) > 0) else None
        clean_world = normalize_world(world, self.profile.default_world)

        tag_list: list[str] = []
        for raw_t in tags or []:
            vt = validate_tag(raw_t)
            if digest_restricted and vt.lower() == "boot":
                raise ValueError("Auto-digest is forbidden from assigning the reserved 'boot' tag.")
            if vt not in tag_list:
                tag_list.append(vt)
        if digest_restricted:
            if boot or "boot" in tag_list:
                raise ValueError("Auto-digest is forbidden from creating boot anchors.")
            if kind == "private":
                raise ValueError("Auto-digest is forbidden from creating private memories.")
        is_boot = False if digest_restricted else (bool(boot) or ("boot" in tag_list))
        if is_boot and "boot" not in tag_list:
            tag_list.append("boot")
        # Non-private creations NEVER surface kind='private' titles/snippets via dedup or similarity checks
        hide_private_dedup = bool(exclude_private_from_dedup or digest_restricted or kind != "private")

        clean_aliases: list[str] = []
        for raw_a in aliases or []:
            if not str(raw_a).strip():
                continue
            va = validate_name(str(raw_a))
            if va != clean_name and va not in clean_aliases:
                clean_aliases.append(va)

        with self._lock:
            with self._open_store(session_id) as store:
                if digest_restricted and not expected_db_instance_id:
                    raise ValueError("Auto-digest write requires expected_db_instance_id for restore-epoch CAS.")
                if expected_db_instance_id and store.get_db_instance_id() != expected_db_instance_id:
                    raise StaleDatabaseEpochError(
                        "Database instance/restore epoch changed concurrently; aborting stale write."
                    )
                if expected_purge_epoch is not None and store.get_purge_epoch() != expected_purge_epoch:
                    raise StaleDatabaseEpochError(
                        "Database purge epoch changed concurrently; aborting stale write."
                    )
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
                        self._guard_private_idempotent_hit(
                            clean_idem,
                            rec,
                            allow_private_hit=(not hide_private_dedup),
                            digest_restricted=digest_restricted,
                        )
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
                    priv_clause = " AND kind != 'private'" if hide_private_dedup else ""
                    hash_row = store.conn.execute(
                        f"SELECT id, name, revision FROM memories WHERE content_hash = ? AND archived = 0{priv_clause} LIMIT 1",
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
                        "SELECT a.memory_id, m.name, m.revision, m.kind "
                        "FROM memory_aliases a JOIN memories m ON m.id = a.memory_id "
                        "WHERE a.alias = ?",
                        (clean_name,),
                    ).fetchone()
                    if alias_row is not None:
                        is_priv_alias = str(alias_row["kind"] or "") == "private"
                        cand_entry = (
                            {"id": int(alias_row["memory_id"]), "name": "[private]", "revision": int(alias_row["revision"])}
                            if is_priv_alias
                            else {
                                "id": int(alias_row["memory_id"]),
                                "name": str(alias_row["name"]),
                                "revision": int(alias_row["revision"]),
                            }
                        )
                        return {
                            "ok": True,
                            "action": "duplicate_suspected",
                            "reason": "name_exists",
                            "candidates": [cand_entry],
                            "note": "A memory with this name/alias already exists; use memory_revise to update it or pick a distinct name.",
                        }

                # Pre-flight name/alias clash check before ONNX compute (never leak private titles!)
                all_names = [clean_name, *clean_aliases]
                ph_n = ",".join("?" * len(all_names))
                clashes = store.conn.execute(
                    f"SELECT a.alias, a.memory_id, m.name AS owner_name, m.kind AS owner_kind "
                    f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                    f"WHERE a.alias IN ({ph_n})",
                    all_names,
                ).fetchall()
                if clashes:
                    parts: list[str] = []
                    for r in clashes:
                        if str(r["owner_kind"] or "") == "private":
                            parts.append(f"{r['alias']!r} (conflicts with protected memory)")
                        else:
                            parts.append(f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})")
                    raise ValueError(f"Memory name/alias already exists: {', '.join(parts)}")

                # Compute rich-text embedding ONCE outside SQLite write lock; reuse for BOTH Tier-3 dedup & storage!
                rich_doc = embedding_document(clean_name, clean_cue, clean_content)
                emb_tuple = self._compute_embedding_vec(rich_doc)

                if not force:
                    suspects: dict[int, dict[str, Any]] = {}
                    new_bg = char_bigrams(f"{clean_name} {clean_content}")
                    priv_filter = " AND kind != 'private'" if hide_private_dedup else ""
                    same_world_rows = store.conn.execute(
                        f"SELECT id, name, content, revision FROM memories WHERE world = ? AND archived = 0{priv_filter}",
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
                                    f"SELECT id, name, content, revision FROM memories WHERE id IN ({ph}){priv_filter}",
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
                        live_db_id = store.get_db_instance_id()
                        if digest_restricted and not expected_db_instance_id:
                            raise ValueError("Auto-digest write requires expected_db_instance_id for restore-epoch CAS.")
                        if expected_db_instance_id and live_db_id != expected_db_instance_id:
                            raise StaleDatabaseEpochError(
                                "Database instance/restore epoch changed concurrently; aborting stale write."
                            )
                        if expected_purge_epoch is not None and store.get_purge_epoch() != expected_purge_epoch:
                            raise StaleDatabaseEpochError(
                                "Database purge epoch changed concurrently; aborting stale write."
                            )
                        # Re-check idempotency inside BEGIN IMMEDIATE to prevent cross-process duplicate creation
                        if clean_idem:
                            race_idem = store.conn.execute(
                                "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?",
                                (clean_idem,),
                            ).fetchone()
                            if race_idem is not None:
                                mid = int(race_idem["memory_id"])
                                rec = store.read_memory_record(mid, suggestion_limit=0)
                                self._guard_private_idempotent_hit(
                                    clean_idem,
                                    rec,
                                    allow_private_hit=(not hide_private_dedup),
                                    digest_restricted=digest_restricted,
                                )
                                return {
                                    "ok": True,
                                    "action": "idempotent_hit",
                                    "id": mid,
                                    "name": rec["name"],
                                    "revision": rec["meta"]["revision"],
                                    "meta": rec["meta"],
                                }

                        # Re-verify name/alias uniqueness inside BEGIN IMMEDIATE (never leak private titles!)
                        tx_clashes = store.conn.execute(
                            f"SELECT a.alias, a.memory_id, m.name AS owner_name, m.kind AS owner_kind "
                            f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                            f"WHERE a.alias IN ({ph_n})",
                            all_names,
                        ).fetchall()
                        if tx_clashes:
                            tx_parts: list[str] = []
                            for r in tx_clashes:
                                if str(r["owner_kind"] or "") == "private":
                                    tx_parts.append(f"{r['alias']!r} (conflicts with protected memory)")
                                else:
                                    tx_parts.append(f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})")
                            raise ValueError(f"Memory name/alias already exists: {', '.join(tx_parts)}")

                        if clean_supersedes_id is not None:
                            sup_row = store.conn.execute(
                                "SELECT id, name, kind, is_boot, archived, status, revision FROM memories WHERE id = ?",
                                (clean_supersedes_id,),
                            ).fetchone()
                            if sup_row is None:
                                raise ValueError(f"supersedes_id {clean_supersedes_id} not found.")
                            if (not capture_snapshot or digest_restricted) and store.has_pending_creation_snapshot_in_tx(clean_supersedes_id):
                                raise ValueError(
                                    f"Cannot supersede memory #{clean_supersedes_id} while its creation snapshot is still pending review."
                                )
                            if digest_restricted:
                                if expected_supersedes_revision is None:
                                    raise ValueError(
                                        f"Auto-digest supersede of #{clean_supersedes_id} requires expected_supersedes_revision for CAS."
                                    )
                                if bool(sup_row["archived"]):
                                    raise ValueError(f"Auto-digest cannot supersede archived memory #{clean_supersedes_id}.")
                                if bool(sup_row["is_boot"]) or str(sup_row["kind"]) == "private":
                                    raise ValueError(
                                        f"Auto-digest cannot supersede protected boot/private memory #{clean_supersedes_id}."
                                    )
                                if str(sup_row["status"] or "active") != "active":
                                    raise ValueError(
                                        f"Auto-digest cannot supersede non-active memory #{clean_supersedes_id} "
                                        f"(status={sup_row['status']})."
                                    )
                            if (
                                expected_supersedes_revision is not None
                                and int(sup_row["revision"]) != int(expected_supersedes_revision)
                            ):
                                raise ValueError(
                                    f"Revision conflict on superseded memory #{clean_supersedes_id}: "
                                    f"expected revision {expected_supersedes_revision}, current is {int(sup_row['revision'])}."
                                )

                        last_confirmed = now if confidence == "confirmed" else None
                        cur = store.conn.execute(
                            """
                            INSERT INTO memories (
                                name, content, cue_text, kind, world, source, host, occurred_at,
                                confidence, visibility, importance, revision, archived, is_boot,
                                status, valid_from, valid_until, supersedes_id, last_confirmed_at,
                                auto_recall, recall_hint, content_hash, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                                status,
                                clean_valid_from,
                                clean_valid_until,
                                clean_supersedes_id,
                                last_confirmed,
                                int(effective_auto_recall),
                                clean_recall_hint,
                                chash,
                                now,
                                now,
                            ),
                        )
                        mid = int(cur.lastrowid)

                        did_supersede_target = False
                        if clean_supersedes_id is not None and clean_supersedes_id != mid:
                            upd_sup = store.conn.execute(
                                "UPDATE memories SET status = 'superseded', revision = revision + 1, updated_at = ? "
                                "WHERE id = ? AND status = 'active'",
                                (now, clean_supersedes_id),
                            )
                            did_supersede_target = (upd_sup.rowcount == 1)
                            if did_supersede_target:
                                if not capture_snapshot:
                                    store.clear_status_snapshot_in_tx(clean_supersedes_id)
                                store.log_action_in_tx(
                                    "revise_memory",
                                    memory_id=clean_supersedes_id,
                                    sub_action=f"superseded_by:{mid}",
                                )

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

                        if capture_snapshot:
                            store.capture_creation_snapshot_in_tx(
                                mid,
                                clean_name,
                                base_revision=1,
                                superseded_target_id=(
                                    clean_supersedes_id if did_supersede_target else None
                                ),
                            )
                        store.log_action_in_tx("create_memory", memory_id=mid, memory_name=clean_name)
                        store.bump_index_generation_in_tx()
                        if is_boot or kind == "commitment" or clean_supersedes_id is not None:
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
                            self._guard_private_idempotent_hit(
                                clean_idem,
                                rec,
                                allow_private_hit=(not hide_private_dedup),
                                digest_restricted=digest_restricted,
                            )
                            return {
                                "ok": True,
                                "action": "idempotent_hit",
                                "id": mid,
                                "name": rec["name"],
                                "revision": rec["meta"]["revision"],
                                "meta": rec["meta"],
                            }
                    raise

                boot_cache_warning: str | None = None
                try:
                    self._refresh_boot_cache_locked(store)
                except Exception as exc:
                    boot_cache_warning = str(exc)[:200]
                self._record_seen(session_id, [mid])

                res_payload: dict[str, Any] = {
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
                    "status": status,
                    "auto_recall": effective_auto_recall,
                    "supersedes_id": clean_supersedes_id,
                }
                if boot_cache_warning:
                    res_payload["boot_cache_warning"] = boot_cache_warning
                return res_payload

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
        status: str | None = None,
        valid_from: str | None = None,
        valid_until: str | None = None,
        clear_valid_until: bool = False,
        supersedes_id: int | None = None,
        auto_recall: bool | None = None,
        recall_hint: str | None = None,
        confirm_now: bool = False,
        allow_boot_mutation: bool = False,
        capture_snapshot: bool = True,
        digest_restricted: bool = False,
        expected_db_instance_id: str | None = None,
        expected_purge_epoch: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Atomically revise a memory using `BEGIN IMMEDIATE` + mandatory CAS (`WHERE id=? AND revision=?`)."""
        if kind is not None and kind not in VALID_KINDS:
            raise ValueError(f"Invalid kind {kind!r}; allowed: {sorted(VALID_KINDS)}")
        if importance is not None and importance not in VALID_IMPORTANCES:
            raise ValueError(f"Invalid importance {importance!r}; allowed: {sorted(VALID_IMPORTANCES)}")
        if confidence is not None and confidence not in VALID_CONFIDENCES:
            raise ValueError(f"Invalid confidence {confidence!r}; allowed: {sorted(VALID_CONFIDENCES)}")
        if status is not None and status not in VALID_STATUSES:
            raise ValueError(f"Invalid status {status!r}; allowed: {sorted(VALID_STATUSES)}")
        validated_valid_from = validate_iso_date_opt(valid_from, "valid_from") if valid_from is not None else None
        validated_valid_until = validate_iso_date_opt(valid_until, "valid_until") if valid_until is not None else None
        validated_recall_hint = validate_recall_hint(recall_hint) if recall_hint is not None else None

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

                # Check protected attributes & DB restore epoch BEFORE revision conflict so private titles NEVER leak!
                if digest_restricted:
                    if not expected_db_instance_id:
                        raise ValueError("Auto-digest revise requires expected_db_instance_id for restore-epoch CAS.")
                    if store.get_db_instance_id() != expected_db_instance_id:
                        raise StaleDatabaseEpochError(
                            "Database instance/restore epoch changed concurrently; aborting stale revise."
                        )
                    if before["is_boot"] or meta["kind"] == "private" or bool(meta["archived"]):
                        raise ValueError(
                            f"Auto-digest cannot revise protected boot/private/archived memory #{mid}."
                        )
                elif expected_db_instance_id and store.get_db_instance_id() != expected_db_instance_id:
                    raise StaleDatabaseEpochError(
                        "Database instance/restore epoch changed concurrently; aborting stale revise."
                    )
                if expected_purge_epoch is not None and store.get_purge_epoch() != expected_purge_epoch:
                    raise StaleDatabaseEpochError(
                        "Database purge epoch changed concurrently; aborting stale revise."
                    )

                clean_idem = (idempotency_key or "").strip()
                if clean_idem:
                    idem_row = store.conn.execute(
                        "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?",
                        (clean_idem,),
                    ).fetchone()
                    if idem_row is not None:
                        hit_mid = int(idem_row["memory_id"])
                        rec = store.read_memory_record(hit_mid, suggestion_limit=0)
                        self._guard_private_idempotent_hit(
                            clean_idem,
                            rec,
                            allow_private_hit=(meta["kind"] == "private" and hit_mid == mid),
                            digest_restricted=digest_restricted,
                        )
                        return {
                            "ok": True,
                            "action": "idempotent_hit",
                            "id": hit_mid,
                            "name": rec["name"],
                            "revision": rec["meta"]["revision"],
                            "meta": rec["meta"],
                        }

                if expected_revision is not None and int(expected_revision) != current_rev:
                    if digest_restricted or meta["kind"] == "private":
                        raise ValueError(
                            f"Revision conflict on memory #{mid}: "
                            f"expected revision {expected_revision}, current is {current_rev}."
                        )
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
                    if not updated_content:
                        raise ValueError("new_content cannot be empty.")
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

                next_status = status if status is not None else meta.get("status", "active")
                if status is not None and next_status != meta.get("status", "active"):
                    changes.append(f"status:{next_status}")
                    if next_kind == "commitment" or meta["kind"] == "commitment":
                        boot_changed = True
                next_valid_from = validated_valid_from if valid_from is not None else meta.get("valid_from")
                if clear_valid_until:
                    next_valid_until = None
                    if meta.get("valid_until"):
                        changes.append("valid_until_cleared")
                elif valid_until is not None:
                    next_valid_until = validated_valid_until
                    changes.append("valid_until_updated")
                else:
                    next_valid_until = meta.get("valid_until")

                next_supersedes_id = meta.get("supersedes_id")
                if supersedes_id is not None:
                    if int(supersedes_id) == mid:
                        raise ValueError("A memory cannot supersede itself.")
                    next_supersedes_id = int(supersedes_id) if int(supersedes_id) > 0 else None
                    changes.append("supersedes_updated")

                if auto_recall is not None:
                    next_auto_recall = bool(auto_recall)
                    if next_auto_recall != bool(meta.get("auto_recall", True)):
                        changes.append("auto_recall_updated")
                elif kind == "private" and meta["kind"] != "private":
                    next_auto_recall = False
                    changes.append("auto_recall_disabled_for_private")
                else:
                    next_auto_recall = bool(meta.get("auto_recall", next_kind != "private"))

                next_recall_hint = validated_recall_hint if validated_recall_hint is not None else meta.get("recall_hint", "")
                if validated_recall_hint is not None and next_recall_hint != meta.get("recall_hint", ""):
                    changes.append("recall_hint_updated")

                now = utc_now()
                next_last_confirmed = now if (confirm_now or (confidence == "confirmed" and meta["confidence"] != "confirmed")) else meta.get("last_confirmed_at")
                if confirm_now:
                    changes.append("confirmed")

                # Normalized post-state boot-anchor & digest_restricted guard
                if digest_restricted:
                    if before["is_boot"] or meta["kind"] == "private" or bool(meta["archived"]):
                        raise ValueError(
                            f"Auto-digest cannot revise protected boot/private/archived memory #{mid}."
                        )
                    if next_is_boot or next_kind == "private" or next_archived:
                        raise ValueError(
                            f"Auto-digest cannot promote memory #{mid} to boot/private/archived."
                        )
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
                        f"SELECT a.alias, a.memory_id, m.name AS owner_name, m.kind AS owner_kind "
                        f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                        f"WHERE a.alias IN ({ph_n}) AND a.memory_id != ?",
                        [*names_to_check, mid],
                    ).fetchall()
                    if clashes:
                        parts: list[str] = []
                        for r in clashes:
                            if str(r["owner_kind"] or "") == "private":
                                parts.append(f"{r['alias']!r} (conflicts with protected memory)")
                            else:
                                parts.append(f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})")
                        raise ValueError(f"Name/alias already belongs to another memory: {', '.join(parts)}")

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

                try:
                    with begin_immediate(store.conn):
                        live_db_id = store.get_db_instance_id()
                        if digest_restricted and not expected_db_instance_id:
                            raise ValueError("Auto-digest revise requires expected_db_instance_id for restore-epoch CAS.")
                        if expected_db_instance_id and live_db_id != expected_db_instance_id:
                            raise StaleDatabaseEpochError(
                                "Database instance/restore epoch changed concurrently; aborting stale revise."
                            )
                        if expected_purge_epoch is not None and store.get_purge_epoch() != expected_purge_epoch:
                            raise StaleDatabaseEpochError(
                                "Database purge epoch changed concurrently; aborting stale revise."
                            )
                        live_guard = store.conn.execute(
                            "SELECT revision, is_boot, kind, archived FROM memories WHERE id = ?",
                            (mid,),
                        ).fetchone()
                        if live_guard is None:
                            raise ValueError(
                                f"Revision conflict on memory #{mid}: memory was deleted or purged concurrently."
                            )
                        if digest_restricted and (
                            bool(live_guard["is_boot"])
                            or str(live_guard["kind"]) == "private"
                            or bool(live_guard["archived"])
                        ):
                            raise ValueError(
                                f"Auto-digest cannot revise protected boot/private/archived memory #{mid}."
                            )
                        if clean_idem:
                            race_idem = store.conn.execute(
                                "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?",
                                (clean_idem,),
                            ).fetchone()
                            if race_idem is not None:
                                hit_mid = int(race_idem["memory_id"])
                                rec = store.read_memory_record(hit_mid, suggestion_limit=0)
                                self._guard_private_idempotent_hit(
                                    clean_idem,
                                    rec,
                                    allow_private_hit=(str(live_guard["kind"]) == "private" and hit_mid == mid),
                                    digest_restricted=digest_restricted,
                                )
                                return {
                                    "ok": True,
                                    "action": "idempotent_hit",
                                    "id": hit_mid,
                                    "name": rec["name"],
                                    "revision": rec["meta"]["revision"],
                                    "meta": rec["meta"],
                                }
                        if int(live_guard["revision"]) != current_rev:
                            if digest_restricted or str(live_guard["kind"]) == "private":
                                raise ValueError(
                                    f"Revision conflict on memory #{mid}: "
                                    f"expected revision {current_rev}, current is {int(live_guard['revision'])}."
                                )
                            raise ValueError(
                                f"Revision conflict on memory {mid} ({before['name']!r}): "
                                f"expected revision {current_rev}, current is {int(live_guard['revision'])}. "
                                "Read the latest memory before revising."
                            )
                        if not capture_snapshot and store.has_pending_creation_snapshot_in_tx(mid):
                            if digest_restricted or str(live_guard["kind"]) == "private":
                                raise ValueError(
                                    f"Memory #{mid} has an unapproved creation review snapshot; "
                                    "approve or roll back that pending review before revising."
                                )
                            raise ValueError(
                                f"Memory #{mid} ({before['name']!r}) has an unapproved creation review snapshot; "
                                "approve or roll back that pending review before applying an unreviewed direct revision."
                            )

                        # Re-check name/alias ownership inside BEGIN IMMEDIATE
                        if names_to_check:
                            ph_n = ",".join("?" * len(names_to_check))
                            tx_clashes = store.conn.execute(
                                f"SELECT a.alias, a.memory_id, m.name AS owner_name, m.kind AS owner_kind "
                                f"FROM memory_aliases a LEFT JOIN memories m ON m.id = a.memory_id "
                                f"WHERE a.alias IN ({ph_n}) AND a.memory_id != ?",
                                [*names_to_check, mid],
                            ).fetchall()
                            if tx_clashes:
                                tx_parts: list[str] = []
                                for r in tx_clashes:
                                    if str(r["owner_kind"] or "") == "private":
                                        tx_parts.append(f"{r['alias']!r} (conflicts with protected memory)")
                                    else:
                                        tx_parts.append(f"{r['alias']!r} (owned by #{r['memory_id']} {r['owner_name']!r})")
                                raise ValueError(f"Name/alias already belongs to another memory: {', '.join(tx_parts)}")

                        # Mandatory Compare-And-Swap UPDATE FIRST: aborts immediately if concurrently modified or purged!
                        cur = store.conn.execute(
                            """
                            UPDATE memories SET
                                name = ?, content = ?, cue_text = ?, kind = ?, world = ?,
                                occurred_at = ?, confidence = ?, importance = ?, revision = ?,
                                archived = ?, is_boot = ?, status = ?, valid_from = ?, valid_until = ?,
                                supersedes_id = ?, last_confirmed_at = ?, auto_recall = ?, recall_hint = ?,
                                content_hash = ?, updated_at = ?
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
                                next_status,
                                next_valid_from,
                                next_valid_until,
                                next_supersedes_id,
                                next_last_confirmed,
                                int(next_auto_recall),
                                next_recall_hint,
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
                            if digest_restricted or meta["kind"] == "private":
                                raise ValueError(
                                    f"Revision conflict on memory #{mid}: "
                                    f"expected revision {current_rev}, current is {int(live_chk['revision'])}."
                                )
                            raise ValueError(
                                f"Revision conflict on memory {mid} ({before['name']!r}): "
                                f"expected revision {current_rev}, current is {int(live_chk['revision'])}. "
                                "Read the latest memory before revising."
                            )

                        if clean_idem:
                            store.conn.execute(
                                "INSERT INTO memory_idempotency (idempotency_key, memory_id, created_at) "
                                "VALUES (?, ?, ?)",
                                (clean_idem, mid, now),
                            )

                        if capture_snapshot and content_changed:
                            store.capture_field_snapshot_in_tx(
                                mid,
                                before["name"],
                                "content",
                                before["content"],
                                pending_value=updated_content,
                                base_revision=current_rev,
                            )
                        elif not capture_snapshot and content_changed:
                            store.clear_field_snapshot_in_tx(mid, "content")
                        if capture_snapshot and cue_changed:
                            store.capture_field_snapshot_in_tx(
                                mid,
                                before["name"],
                                "when_to_read",
                                before["when_to_read"],
                                pending_value=updated_cue,
                                base_revision=current_rev,
                            )
                        elif not capture_snapshot and cue_changed:
                            store.clear_field_snapshot_in_tx(mid, "when_to_read")
                        status_changed = status is not None and next_status != meta.get("status", "active")
                        if capture_snapshot and status_changed:
                            store.capture_status_snapshot_in_tx(
                                mid,
                                before["name"],
                                str(meta.get("status", "active")),
                                new_status=next_status,
                                current_cue=updated_cue,
                                base_revision=current_rev,
                            )
                        elif not capture_snapshot and status_changed:
                            store.clear_status_snapshot_in_tx(mid)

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
                        store.bump_index_generation_in_tx()
                        if (
                            boot_changed
                            or before["is_boot"]
                            or next_is_boot
                            or next_kind == "commitment"
                            or meta["kind"] == "commitment"
                        ):
                            store.bump_boot_revision_in_tx()
                except sqlite3.IntegrityError:
                    if clean_idem:
                        win = store.conn.execute(
                            "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?",
                            (clean_idem,),
                        ).fetchone()
                        if win is not None:
                            hit_mid = int(win["memory_id"])
                            rec = store.read_memory_record(hit_mid, suggestion_limit=0)
                            self._guard_private_idempotent_hit(
                                clean_idem,
                                rec,
                                allow_private_hit=(meta["kind"] == "private" and hit_mid == mid),
                                digest_restricted=digest_restricted,
                            )
                            return {
                                "ok": True,
                                "action": "idempotent_hit",
                                "id": hit_mid,
                                "name": rec["name"],
                                "revision": rec["meta"]["revision"],
                                "meta": rec["meta"],
                            }
                    raise

                boot_cache_warning: str | None = None
                try:
                    self._refresh_boot_cache_locked(store)
                except Exception as exc:
                    boot_cache_warning = str(exc)[:200]

                rev_payload: dict[str, Any] = {
                    "ok": True,
                    "action": "revised",
                    "id": mid,
                    "name": updated_name,
                    "revision": next_rev,
                    "changes": changes,
                    "archived": next_archived,
                    "status": next_status,
                    "auto_recall": next_auto_recall,
                    "world": next_world,
                    "kind": next_kind,
                }
                if boot_cache_warning:
                    rev_payload["boot_cache_warning"] = boot_cache_warning
                return rev_payload

    # ── Console Inspection, Galaxy Graph, Conflict Scan, Reviews & Hard Purge ─

    def list_memories(
        self,
        *,
        world: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        status: str | None = None,
        include_archived: bool = False,
        include_content: bool = True,
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Strictly read-only, SQL-paginated memory listing with GROUP BY facets and embedding/review flags."""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        if status is not None and status not in VALID_STATUSES:
            raise ValueError(f"Invalid status {status!r}; allowed: {sorted(VALID_STATUSES)}")

        with self._lock:
            with self._open_read_store(busy_timeout_ms=5000) as store:
                has_lc = store.has_v21_lifecycle_columns()

                # Lightweight SQL-level facet counts (never fetches content blobs across the whole table)
                total_active = int(
                    store.conn.execute("SELECT COUNT(*) FROM memories WHERE archived = 0").fetchone()[0]
                )
                total_archived = int(
                    store.conn.execute("SELECT COUNT(*) FROM memories WHERE archived = 1").fetchone()[0]
                )
                world_counts = {
                    str(r["world"]): int(r["cnt"])
                    for r in store.conn.execute(
                        "SELECT world, COUNT(*) AS cnt FROM memories WHERE archived = 0 GROUP BY world"
                    ).fetchall()
                }
                kind_counts = {
                    str(r["kind"]): int(r["cnt"])
                    for r in store.conn.execute(
                        "SELECT kind, COUNT(*) AS cnt FROM memories WHERE archived = 0 GROUP BY kind"
                    ).fetchall()
                }
                status_counts: dict[str, int] = {}
                if has_lc:
                    status_counts = {
                        str(r["status"]): int(r["cnt"])
                        for r in store.conn.execute(
                            "SELECT status, COUNT(*) AS cnt FROM memories WHERE archived = 0 GROUP BY status"
                        ).fetchall()
                    }

                where_sql, where_params = store._build_memory_filter_sql(
                    world=world,
                    kind=kind,
                    include_archived=include_archived,
                    tag_expr=tag,
                    has_lifecycle_cols=has_lc,
                )
                if status is not None and has_lc:
                    where_sql = f"({where_sql}) AND m.status = ?"
                    where_params = [*where_params, status]

                total_matched = int(
                    store.conn.execute(
                        f"SELECT COUNT(*) FROM memories m WHERE {where_sql}",
                        where_params,
                    ).fetchone()[0]
                )

                page_rows = store.conn.execute(
                    f"SELECT m.*, me.embedding_model AS emb_model "
                    f"FROM memories m "
                    f"LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                    f"WHERE {where_sql} "
                    f"ORDER BY m.updated_at DESC, m.id DESC "
                    f"LIMIT ? OFFSET ?",
                    [*where_params, limit, offset],
                ).fetchall()

                page_ids = [int(r["id"]) for r in page_rows]
                tags_by_id, aliases_by_id = store.get_tags_and_aliases(page_ids)
                pending_review_ids = store.get_pending_review_ids(page_ids)

                items: list[dict[str, Any]] = []
                for r in page_rows:
                    mid = int(r["id"])
                    meta = store.row_to_meta(r)
                    tags = tags_by_id.get(mid, [])
                    body_str = str(r["content"] or "")
                    item: dict[str, Any] = {
                        "id": mid,
                        "name": str(r["name"]),
                        "when_to_read": str(r["cue_text"] or ""),
                        "snippet": snippet(body_str, 180),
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
                    if include_content:
                        item["content"] = body_str
                    items.append(item)

                return {
                    "ok": True,
                    "profile_id": self.profile.profile_id,
                    "total_matched": total_matched,
                    "limit": limit,
                    "offset": offset,
                    "has_more": (offset + len(items)) < total_matched,
                    "items": items,
                    "facets": {
                        "active": total_active,
                        "archived": total_archived,
                        "worlds": world_counts,
                        "kinds": kind_counts,
                        "statuses": status_counts,
                    },
                }

    def get_graph_data(self, *, include_archived: bool = False) -> dict[str, Any]:
        """Return Galaxy graph nodes and co-read association links for the console UI (read-only)."""
        with self._lock:
            with self._open_read_store(busy_timeout_ms=5000) as store:
                rows = store.conn.execute(
                    "SELECT m.*, me.embedding_model AS emb_model "
                    "FROM memories m "
                    "LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                    "ORDER BY m.id ASC"
                ).fetchall()

                all_ids = [int(r["id"]) for r in rows]
                tags_by_id, _ = store.get_tags_and_aliases(all_ids)
                pending_review_ids = store.get_pending_review_ids()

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
        """Inspect one memory with co-read incoming/outgoing edges and local semantic neighbors (read-only)."""
        with self._lock:
            with self._open_read_store(busy_timeout_ms=5000) as store:
                focal = store.read_memory_record(concept_id, suggestion_limit=8)
                mid = focal["id"]
                pending_review = mid in store.get_pending_review_ids([mid])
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
            with self._open_read_store(busy_timeout_ms=5000) as store:
                status_filter = "AND m.status = 'active' " if store.has_v21_lifecycle_columns() else ""
                rows = store.conn.execute(
                    f"SELECT m.*, me.embedding AS emb_blob, me.embedding_model AS emb_model "
                    f"FROM memories m "
                    f"LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                    f"WHERE m.archived = 0 {status_filter}ORDER BY m.id ASC"
                ).fetchall()

                aliases_by_id: dict[int, list[str]] = {}
                for ar in store.conn.execute("SELECT memory_id, alias FROM memory_aliases").fetchall():
                    aliases_by_id.setdefault(int(ar["memory_id"]), []).append(str(ar["alias"]))

                items: list[dict[str, Any]] = []
                by_world: dict[str, list[dict[str, Any]]] = {}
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
                    it = {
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
                    items.append(it)
                    by_world.setdefault(it["world"], []).append(it)

                # Chunk pairwise vector + lexical comparison per world so O(N^2) scales cleanly across partitions.
                pre_floor = min(0.68, sim_threshold)
                conflicts: list[dict[str, Any]] = []
                for world_items in by_world.values():
                    if len(world_items) < 2:
                        continue
                    vec_sims: dict[tuple[int, int], float] = {}
                    emb_items = [it for it in world_items if it["emb_blob"] is not None]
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
                            hi_i, hi_j = np.where(np.triu(sim_mat >= pre_floor, k=1))
                            for ii, jj in zip(hi_i.tolist(), hi_j.tolist()):
                                a_id, b_id = compatible[ii]["id"], compatible[jj]["id"]
                                vec_sims[(min(a_id, b_id), max(a_id, b_id))] = float(sim_mat[ii, jj])

                    n_w = len(world_items)
                    for i in range(n_w):
                        a = world_items[i]
                        for j in range(i + 1, n_w):
                            b = world_items[j]
                            pair_key = (min(a["id"], b["id"]), max(a["id"], b["id"]))
                            vec_sim = vec_sims.get(pair_key)
                            lex_sim = jaccard(a["bigrams"], b["bigrams"])
                            same_world = True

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

                            if polarity_clash and sensitive_kind and (
                                (vec_sim is not None and vec_sim >= 0.70)
                                or lex_sim >= 0.20
                                or alias_overlap
                            ):
                                conflict_type = "potential_contradiction"
                                severity = "high"
                                reason = "同分区主题高度相关但出现正向/负向表述反转，建议人工核对最新口径。"
                            elif (
                                (vec_sim is not None and vec_sim >= sim_threshold)
                                or (vec_sim is None and lex_sim >= 0.55)
                            ):
                                conflict_type = "near_duplicate"
                                severity = "high" if (vec_sim is not None and vec_sim >= 0.90) or lex_sim >= 0.75 else "medium"
                                reason = "同分区语义或文本高度重合，建议合并或归档旧条目。"
                            elif alias_overlap:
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
                pending_reviews = store.count_pending_reviews()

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
        """List pending review snapshots enriched with current revision, world, and kind (read-only)."""
        with self._lock:
            with self._open_read_store(busy_timeout_ms=5000) as store:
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
                                store.bump_index_generation_in_tx()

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
        """Hard-forget a memory inside ONE `BEGIN IMMEDIATE` transaction across every table.

        Acquires digest artifact + egress send locks in strict global lock order
        (`cand_lock -> jobs_lock -> st_lock -> egress_lock -> self._lock -> SQLite BEGIN IMMEDIATE`)
        so SQLite deletion, durable hashed tombstone recording, and candidate/job/run-log scrubbing execute
        atomically with ZERO gap for concurrent `approve_digest_candidate`, staging, job publishing,
        external LLM request dispatch, or state writes.
        """
        clean_confirm = (confirm_name or "").strip()
        if not clean_confirm:
            raise ValueError("confirm_name is required to permanently purge a memory.")

        self.profile.state_dir.mkdir(parents=True, exist_ok=True)
        cand_lock = self.profile.digest_candidates_path.with_name(f"{self.profile.digest_candidates_path.name}.lock")
        jobs_lock = self.profile.state_dir / "digest-jobs.lock"
        st_lock = self.profile.digest_state_path.with_name(f"{self.profile.digest_state_path.name}.lock")
        egress_lock = self.profile.state_dir / "digest-egress.lock"
        digest_cleanup: dict[str, Any] | None = None
        digest_cleanup_warning: str | None = None

        with (
            interprocess_file_lock(cand_lock, timeout_sec=10.0),
            interprocess_file_lock(jobs_lock, timeout_sec=10.0),
            interprocess_file_lock(st_lock, timeout_sec=10.0),
            interprocess_file_lock(egress_lock, timeout_sec=10.0),
        ):
            with self._lock:
                with self._open_store(f"{self.profile.host}:{self.profile.profile_id}:console", touch_session=False) as store:
                    with begin_immediate(store.conn):
                        row = store.conn.execute(
                            "SELECT id, name, content, revision, is_boot, content_hash FROM memories WHERE id = ?",
                            (concept_id,),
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

                        alias_rows = store.conn.execute(
                            "SELECT alias FROM memory_aliases WHERE memory_id = ?", (concept_id,)
                        ).fetchall()
                        alias_cnt = len(alias_rows)
                        purged_names = list(
                            dict.fromkeys([actual_name, *(str(r["alias"]) for r in alias_rows if r["alias"])])
                        )
                        purged_content_hash = str(row["content_hash"] or "")
                        purged_content_text = str(row["content"] or "")

                        store.conn.execute("DELETE FROM memory_fts WHERE rowid = ?", (concept_id,))
                        store.conn.execute("DELETE FROM memory_embeddings WHERE memory_id = ?", (concept_id,))
                        store.conn.execute(
                            "DELETE FROM memory_transitions WHERE from_memory_id = ? OR to_memory_id = ?",
                            (concept_id, concept_id),
                        )
                        store.conn.execute("DELETE FROM memory_tags WHERE memory_id = ?", (concept_id,))
                        store.conn.execute("DELETE FROM memory_aliases WHERE memory_id = ?", (concept_id,))
                        store.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (concept_id,))
                        store.conn.execute("DELETE FROM memory_review_meta WHERE memory_id = ?", (concept_id,))
                        store.conn.execute("DELETE FROM memory_idempotency WHERE memory_id = ?", (concept_id,))
                        # Scope audit deletion by memory_id (plus legacy NULL-id rows matching name)
                        store.conn.execute(
                            "DELETE FROM memory_audit_log WHERE memory_id = ? OR (memory_id IS NULL AND memory_name = ?)",
                            (concept_id, actual_name),
                        )
                        if store.has_v21_lifecycle_columns():
                            store.conn.execute(
                                "UPDATE memories SET supersedes_id = NULL WHERE supersedes_id = ?", (concept_id,)
                            )
                        store.conn.execute("DELETE FROM memories WHERE id = ?", (concept_id,))
                        # Atomically rotate db_purge_epoch, bump db_purge_seq, and record unbounded zero-plaintext
                        # SHA-256 tombstone so residual/renamed candidates can NEVER resurrect this record!
                        new_purge_epoch = store.bump_purge_epoch_in_tx()
                        new_purge_seq = store.get_purge_seq()
                        store.record_purge_tombstone_in_tx(
                            concept_id,
                            purged_names,
                            purged_content_hash,
                            content_text=purged_content_text,
                            purge_seq=new_purge_seq,
                        )
                        new_boot_rev = store.bump_boot_revision_in_tx()
                        new_db_gen = store.get_db_generation()
                        new_db_inst = store.get_db_instance_id()
                        store.bump_index_generation_in_tx()

                    for seen_list in self._session_seen.values():
                        if concept_id in seen_list:
                            seen_list.remove(concept_id)

                    boot_cache_warning: str | None = None
                    try:
                        self._refresh_boot_cache_locked(store, require_published=True)
                    except Exception as bc_exc:
                        # Synchronize invalidation marker + cache unlink under the SAME cross-process leaf lock
                        # `boot-cache.json.lock` so no stale Bridge publisher can clobber it!
                        cache_path = self.profile.boot_cache_path
                        boot_cache_lock = cache_path.with_name(f"{cache_path.name}.lock")
                        marker_status = "缓存失效标记写入失败"
                        cache_status = "请手动删除 state/boot-cache.json"
                        try:
                            with interprocess_file_lock(boot_cache_lock, timeout_sec=5.0):
                                inv_path = self.profile.state_dir / "boot-cache.invalidated"
                                try:
                                    floors = _read_boot_invalidation_marker(
                                        inv_path, new_db_gen, new_db_inst, new_boot_rev
                                    )
                                except RuntimeError as marker_error:
                                    marker_status = f"已保留原失效标记（{marker_error}）"
                                else:
                                    min_rev, min_seq = floors or (1, 0)
                                    marker = {
                                        "min_boot_revision": max(min_rev, new_boot_rev),
                                        "min_purge_seq": max(min_seq, new_purge_seq),
                                        "min_db_generation": new_db_gen,
                                        "db_instance_id": new_db_inst,
                                        "updated_at": utc_now(),
                                    }
                                    inv_tmp = inv_path.with_name(f"{inv_path.name}.tmp.{uuid.uuid4().hex}")
                                    try:
                                        inv_tmp.write_text(json.dumps(marker, separators=(",", ":")) + "\n", encoding="utf-8")
                                        os.replace(inv_tmp, inv_path)
                                        marker_status = "已写入缓存失效标记"
                                    finally:
                                        inv_tmp.unlink(missing_ok=True)
                                finally:
                                    cache_path.unlink(missing_ok=True)
                                    cache_status = "已移除旧缓存"
                        except Exception as fallback_error:
                            cache_status += f"（{type(fallback_error).__name__}）"
                        boot_cache_warning = (
                            f"启动缓存刷新失败（{type(bc_exc).__name__}），{marker_status}，{cache_status}。"
                        )

            # Clean digest artifacts AFTER releasing self._lock while STILL holding cand/jobs/st/egress locks!
            try:
                from .digest import purge_digest_artifacts_for_memory

                digest_cleanup = purge_digest_artifacts_for_memory(
                    self.profile,
                    concept_id,
                    actual_name,
                    purged_names=purged_names,
                    purged_content_hash=purged_content_hash,
                    purged_body_hash=tombstone_body_hash(purged_content_text),
                    purged_content_text=purged_content_text,
                    new_purge_epoch=new_purge_epoch,
                    _locks_held=True,
                )
                cleanup_errs = digest_cleanup.get("errors") if isinstance(digest_cleanup, dict) else None
                if cleanup_errs:
                    digest_cleanup_warning = (
                        f"自动整理残留清理未完全成功（{'; '.join(str(e) for e in cleanup_errs[:3])}），"
                        "已写入持久删除墓碑禁止旧候选复活，请按需检查候选箱、任务目录与日志。"
                    )
            except Exception as exc:
                digest_cleanup_warning = (
                    f"自动整理残留清理未完全成功（{type(exc).__name__}），"
                    "已写入持久删除墓碑禁止旧候选复活，请手动检查候选箱与日志。"
                )

        warnings_joined = " ".join(w for w in (digest_cleanup_warning, boot_cache_warning) if w)
        res_purge: dict[str, Any] = {
            "ok": True,
            "action": "purged",
            "concept_id": concept_id,
            "purged_name": actual_name,
            "purged_aliases": alias_cnt,
            "digest_cleanup": digest_cleanup,
            "backup_notice": (
                warnings_joined
                if warnings_joined
                else "已从当前主库及自动整理候选/任务/日志中清除该记忆副本；原始客户端对话日志与历史备份文件需按需自行清理。"
            ),
        }
        if digest_cleanup_warning:
            res_purge["digest_cleanup_warning"] = digest_cleanup_warning
        if boot_cache_warning:
            res_purge["boot_cache_warning"] = boot_cache_warning
        return res_purge

    def get_db_instance_id(self) -> str:
        """Database instance + restore-epoch identifier for cross-restore candidate/job CAS."""
        with self._lock:
            if not self.profile.db_path.is_file():
                return "uninitialized"
            with self._open_read_store(busy_timeout_ms=5000) as store:
                has_epoch = bool(store.get_kv("db_restore_epoch", ""))
                if has_epoch:
                    return store.get_db_instance_id()
            # Pre-v2.2.1 DB missing db_restore_epoch: initialize epoch once before issuing any job/candidate
            self.ensure_initialized()
            with self._open_read_store(busy_timeout_ms=5000) as store:
                return store.get_db_instance_id()

    def get_purge_epoch(self) -> str:
        """Dedicated hard-purge epoch (decoupled from restore identity) for invalidating in-flight digest runs."""
        with self._lock:
            if not self.profile.db_path.is_file():
                return "uninitialized"
            with self._open_read_store(busy_timeout_ms=5000) as store:
                return store.get_purge_epoch()

    def get_purge_seq(self) -> int:
        """Monotonic hard-purge sequence number for comparing candidate age against durable purge tombstones."""
        with self._lock:
            if not self.profile.db_path.is_file():
                return 0
            with self._open_read_store(busy_timeout_ms=5000) as store:
                return store.get_purge_seq()

    def get_purge_tombstones(self) -> list[dict[str, Any]]:
        """Read durable zero-plaintext SHA-256 tombstones of hard-purged memories."""
        with self._lock:
            if not self.profile.db_path.is_file():
                return []
            with self._open_read_store(busy_timeout_ms=5000) as store:
                return store.get_purge_tombstones()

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
                        if written:
                            store.bump_index_generation_in_tx()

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

                # Trial-open staging v2 DB, ensure schema columns, verify FK & integrity BEFORE maintenance lock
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

                # 2. Acquire cross-process maintenance lock, read live+disk high-watermarks so repeated restores
                # of the SAME backup ALWAYS strictly advance db_generation, boot_revision, AND db_restore_epoch!
                with interprocess_file_lock(self.profile.maintenance_lock_path, timeout_sec=30.0):
                    high_gen = 0
                    high_brev = 0
                    if self.profile.db_path.is_file():
                        try:
                            with NativeMemoryStore(
                                self.profile.db_path,
                                session_id=f"{self.profile.host}:{self.profile.profile_id}:restore-hw",
                                host=self.profile.host,
                                create_if_missing=False,
                                read_only=True,
                            ) as cur_ro:
                                high_gen = max(high_gen, cur_ro.get_db_generation())
                                high_brev = max(high_brev, cur_ro.get_boot_revision())
                        except Exception:
                            pass
                    for meta_path, gen_key, brev_key in (
                        (self.profile.boot_cache_path, "db_generation", "boot_revision"),
                        (self.profile.state_dir / "boot-cache.invalidated", "min_db_generation", "min_boot_revision"),
                    ):
                        if meta_path.is_file():
                            try:
                                meta_obj = json.loads(meta_path.read_text(encoding="utf-8-sig"))
                                if isinstance(meta_obj, dict):
                                    gv = meta_obj.get(gen_key)
                                    bv = meta_obj.get(brev_key)
                                    if isinstance(gv, int) and not isinstance(gv, bool):
                                        high_gen = max(high_gen, gv)
                                    if isinstance(bv, int) and not isinstance(bv, bool):
                                        high_brev = max(high_brev, bv)
                            except Exception:
                                pass

                    with NativeMemoryStore(
                        staging,
                        session_id=f"{self.profile.host}:{self.profile.profile_id}:restore-stamp",
                        host=self.profile.host,
                        create_if_missing=False,
                    ) as st_store:
                        st_store.bump_db_generation(min_generation=high_gen + 1)
                        st_store.bump_boot_revision(min_revision=high_brev + 1)
                        with begin_immediate(st_store.conn):
                            st_store.bump_index_generation_in_tx()
                    _flush_to_single_file(staging, label="staged restore DB")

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
                self._vec_cache = None
                self._schema_ready_key = None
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
                has_meta_tbl = bool(
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_review_meta'"
                    ).fetchone()
                )
                if has_meta_tbl:
                    pending_reviews = conn.execute(
                        "SELECT COUNT(*) FROM ("
                        "  SELECT DISTINCT memory_id FROM memory_snapshots "
                        "  UNION "
                        "  SELECT DISTINCT memory_id FROM memory_review_meta WHERE original_status IS NOT NULL"
                        ")"
                    ).fetchone()[0]
                else:
                    pending_reviews = conn.execute(
                        "SELECT COUNT(DISTINCT memory_id) FROM memory_snapshots"
                    ).fetchone()[0]
                fts_rows = conn.execute("SELECT COUNT(*) FROM memory_fts").fetchone()[0]
                kv_rows = {
                    str(r["key"]): str(r["value"])
                    for r in conn.execute("SELECT key, value FROM memory_kv").fetchall()
                }
                db_gen = int(kv_rows["db_generation"]) if kv_rows.get("db_generation", "").isdigit() else 1
                idx_gen = int(kv_rows["index_generation"]) if kv_rows.get("index_generation", "").isdigit() else 1
                return {
                    "ok": True,
                    "initialized": True,
                    "needs_migration": False,
                    "engine": ENGINE_NAME,
                    "schema_version": SCHEMA_VERSION,
                    "db_generation": db_gen,
                    "index_generation": idx_gen,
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
                    "vec_cache_loaded": self._vec_cache is not None,
                }
            finally:
                conn.close()
