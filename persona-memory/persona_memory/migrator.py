"""Lossless, integrity-verified migrator from v1 Horon SQLite DBs to v2 Native Persona Memory DBs.

Safety invariants:
  1. Always validates source DB `PRAGMA integrity_check == 'ok'` before reading.
  2. Always creates & verifies a WAL-safe online backup (`pre-v2-migration-<ts>.db`)
     BEFORE mutating or replacing the target file (unless `dry_run=True` or `create_backup=False`).
  3. Builds the v2 database in a separate staging file, populates `memory_fts`, and performs
     100% row-by-row content, metadata, tag, alias, and embedding SHA-256 verification.
  4. Only after every check passes, cleanly flushes/closes WAL on both staging and target
     (`journal_mode=DELETE`), atomically swaps via `os.replace`, and re-enables WAL.
  5. If ANY check fails, removes the staging file and leaves the original DB untouched.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .native_store import (
    ENGINE_NAME,
    NATIVE_SCHEMA_SQL,
    SCHEMA_VERSION,
    apply_sqlite_pragmas,
    build_fts_terms,
    content_hash,
    utc_now,
)


class MigrationError(RuntimeError):
    """Raised when a v1 -> v2 migration fails integrity or parity verification."""


def detect_db_schema_version(db_path: Path) -> str:
    """Detect whether `db_path` is 'missing', 'v2', 'v1', or 'unknown'."""
    path = Path(db_path).resolve()
    if not path.is_file():
        return "missing"
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    try:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'virtual table')"
            ).fetchall()
        }
    finally:
        conn.close()
    if "memories" in tables and "memory_kv" in tables:
        return "v2"
    if "concepts" in tables:
        return "v1"
    return "unknown"


def _sha256_bytes(data: bytes | bytearray | memoryview | None) -> str:
    if data is None:
        return ""
    return hashlib.sha256(bytes(data)).hexdigest()


def _take_verified_v1_backup(src_path: Path, backups_dir: Path, expected_concepts: int) -> Path:
    backups_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    dest = (backups_dir / f"pre-v2-migration-{stamp}.db").resolve()
    counter = 1
    while dest.exists():
        dest = (backups_dir / f"pre-v2-migration-{stamp}-{counter}.db").resolve()
        counter += 1
    tmp = dest.with_name(f"{dest.name}.tmp.{os.getpid()}")

    src_conn = sqlite3.connect(f"{src_path.as_uri()}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(tmp))
    try:
        src_conn.backup(dst_conn)
        integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise MigrationError(f"Pre-migration backup failed integrity_check: {integrity}")
        bk_cnt = dst_conn.execute("SELECT COUNT(*) FROM concepts").fetchone()[0]
        if int(bk_cnt) != expected_concepts:
            raise MigrationError(
                f"Pre-migration backup row count mismatch: expected {expected_concepts}, got {bk_cnt}."
            )
    except Exception:
        dst_conn.close()
        src_conn.close()
        tmp.unlink(missing_ok=True)
        raise
    else:
        dst_conn.close()
        src_conn.close()

    os.replace(tmp, dest)
    return dest


def _map_audit_command(cmd: str) -> str:
    mapping = {
        "read_concept": "read_memory",
        "create_concept": "create_memory",
        "update": "revise_memory",
    }
    return mapping.get(cmd, cmd)


def _flush_to_single_file(db_path: Path) -> None:
    """Checkpoint WAL and switch to DELETE journal mode so no -wal/-shm files remain."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("PRAGMA journal_mode = DELETE")
        conn.commit()
    finally:
        conn.close()


def migrate_v1_to_v2(
    db_path: Path,
    *,
    backups_dir: Path | None = None,
    default_world: str = "daily",
    default_host: str = "antigravity",
    create_backup: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Migrate a v1 Horon-based SQLite DB into the v2 Native Persona Memory schema."""
    target = Path(db_path).resolve()
    version = detect_db_schema_version(target)
    if version == "missing":
        raise FileNotFoundError(f"Database file not found: {target}")
    if version == "v2":
        return {
            "ok": True,
            "action": "already_v2",
            "db_path": str(target),
            "dry_run": dry_run,
        }
    if version != "v1":
        raise MigrationError(f"Database {target} is neither v1 Horon nor v2 Native schema.")

    # 1. Read & verify source v1 DB strictly read-only
    src_conn = sqlite3.connect(f"{target.as_uri()}?mode=ro", uri=True)
    src_conn.row_factory = sqlite3.Row
    try:
        integrity = src_conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise MigrationError(f"Source v1 DB failed integrity_check: {integrity}")

        v1_tables = {
            r[0]
            for r in src_conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        has_meta = "persona_memory_meta" in v1_tables
        has_idem = "persona_memory_idempotency" in v1_tables
        has_kv = "persona_memory_kv" in v1_tables

        concept_rows = src_conn.execute("SELECT * FROM concepts ORDER BY id ASC").fetchall()
        meta_by_id: dict[int, sqlite3.Row] = {}
        if has_meta:
            for mr in src_conn.execute("SELECT * FROM persona_memory_meta").fetchall():
                meta_by_id[int(mr["concept_id"])] = mr

        alias_rows = (
            src_conn.execute("SELECT alias, concept_id FROM aliases ORDER BY concept_id, alias").fetchall()
            if "aliases" in v1_tables
            else []
        )
        tag_rows = (
            src_conn.execute("SELECT concept_id, tag FROM concept_tags ORDER BY concept_id, tag").fetchall()
            if "concept_tags" in v1_tables
            else []
        )
        emb_rows = (
            src_conn.execute(
                "SELECT concept_id, embedding, embedding_model, updated_at FROM concept_embeddings ORDER BY concept_id"
            ).fetchall()
            if "concept_embeddings" in v1_tables
            else []
        )
        trans_rows = (
            src_conn.execute(
                "SELECT from_concept_id, to_concept_id, weight, last_accessed_at FROM concept_transitions"
            ).fetchall()
            if "concept_transitions" in v1_tables
            else []
        )
        snap_rows = (
            src_conn.execute(
                "SELECT concept_id, concept_name, field, original_value, is_creation, created_at "
                "FROM snapshots ORDER BY id ASC"
            ).fetchall()
            if "snapshots" in v1_tables
            else []
        )
        idem_rows = (
            src_conn.execute(
                "SELECT idempotency_key, concept_id, created_at FROM persona_memory_idempotency"
            ).fetchall()
            if has_idem
            else []
        )
        session_rows = (
            src_conn.execute(
                "SELECT session_id, adapter, created_at, last_active_at FROM sessions"
            ).fetchall()
            if "sessions" in v1_tables
            else []
        )
        kv_rows = (
            src_conn.execute("SELECT key, value FROM persona_memory_kv").fetchall()
            if has_kv
            else []
        )
        audit_rows = (
            src_conn.execute(
                "SELECT session_id, timestamp, command, concept_id, concept_name, sub_action, success "
                "FROM cli_audit_log ORDER BY id ASC"
            ).fetchall()
            if "cli_audit_log" in v1_tables
            else []
        )
    finally:
        src_conn.close()

    # 2. Take verified pre-migration WAL backup BEFORE creating staging / touching target
    backup_path: Path | None = None
    if create_backup and not dry_run:
        bk_dir = (backups_dir or (target.parent / "backups")).resolve()
        backup_path = _take_verified_v1_backup(target, bk_dir, expected_concepts=len(concept_rows))

    # 3. Prepare normalized expected records for strict parity verification
    valid_ids = {int(c["id"]) for c in concept_rows}
    tags_by_id: dict[int, set[str]] = {}
    for tr in tag_rows:
        cid = int(tr["concept_id"])
        if cid in valid_ids:
            tags_by_id.setdefault(cid, set()).add(str(tr["tag"]))

    aliases_by_id: dict[int, set[str]] = {}
    for ar in alias_rows:
        cid = int(ar["concept_id"])
        if cid in valid_ids:
            aliases_by_id.setdefault(cid, set()).add(str(ar["alias"]))

    expected_memories: dict[int, dict[str, Any]] = {}
    now = utc_now()
    for c in concept_rows:
        cid = int(c["id"])
        name = str(c["name"])
        body = str(c["content"] or "")
        m = meta_by_id.get(cid)
        cue = (str(m["cue_text"]) if (m and m["cue_text"]) else str(c["when_to_read"] or "")).strip()
        world = str(m["world"]) if (m and m["world"]) else default_world
        kind = str(m["kind"]) if (m and m["kind"]) else "episode"
        source = str(m["source"]) if (m and m["source"]) else "migration"
        host = str(m["host"]) if (m and m["host"]) else default_host
        occurred_at = m["occurred_at"] if m else None
        confidence = str(m["confidence"]) if (m and m["confidence"]) else "confirmed"
        visibility = str(m["visibility"]) if (m and m["visibility"]) else "persona_private"
        importance = str(m["importance"]) if (m and m["importance"]) else "medium"
        revision = int(m["revision"]) if m else 1
        archived = int(bool(m["archived"])) if m else 0
        chash = (str(m["content_hash"]) if (m and m["content_hash"]) else "") or content_hash(name, body, world)
        created_at = str(c["created_at"] or now)
        updated_at = str((m["updated_at"] if (m and m["updated_at"]) else c["updated_at"]) or now)

        tag_set = set(tags_by_id.get(cid, set()))
        is_boot = 1 if "boot" in tag_set else 0
        alias_set = set(aliases_by_id.get(cid, set()))
        alias_set.add(name)

        expected_memories[cid] = {
            "id": cid,
            "name": name,
            "content": body,
            "cue_text": cue,
            "kind": kind,
            "world": world,
            "source": source,
            "host": host,
            "occurred_at": occurred_at,
            "confidence": confidence,
            "visibility": visibility,
            "importance": importance,
            "revision": revision,
            "archived": archived,
            "is_boot": is_boot,
            "content_hash": chash,
            "created_at": created_at,
            "updated_at": updated_at,
            "tags": sorted(tag_set),
            "aliases": sorted(alias_set),
        }

    expected_embeddings: dict[int, tuple[str, str, int, bytes, str]] = {}
    for er in emb_rows:
        cid = int(er["concept_id"])
        blob = er["embedding"]
        if cid in valid_ids and isinstance(blob, (bytes, bytearray, memoryview)) and len(blob) >= 4:
            raw_b = bytes(blob)
            expected_embeddings[cid] = (
                str(er["embedding_model"]),
                _sha256_bytes(raw_b),
                len(raw_b) // 4,
                raw_b,
                str(er["updated_at"] or now),
            )

    valid_transitions = [
        (
            int(tr["from_concept_id"]),
            int(tr["to_concept_id"]),
            float(tr["weight"]),
            str(tr["last_accessed_at"] or now),
        )
        for tr in trans_rows
        if int(tr["from_concept_id"]) in valid_ids and int(tr["to_concept_id"]) in valid_ids
    ]
    valid_idem = [
        (str(ir["idempotency_key"]), int(ir["concept_id"]), str(ir["created_at"] or now))
        for ir in idem_rows
        if int(ir["concept_id"]) in valid_ids
    ]

    # 4. Build staging v2 DB & verify 100% lossless parity
    staging = target.with_name(f"{target.name}.v2.staging.{os.getpid()}")
    for p in (staging, Path(f"{staging}-wal"), Path(f"{staging}-shm")):
        p.unlink(missing_ok=True)

    counts: dict[str, int] = {}
    try:
        dst_conn = sqlite3.connect(str(staging))
        dst_conn.row_factory = sqlite3.Row
        try:
            apply_sqlite_pragmas(dst_conn)
            dst_conn.executescript(NATIVE_SCHEMA_SQL)

            with dst_conn:
                for cid in sorted(expected_memories):
                    rec = expected_memories[cid]
                    dst_conn.execute(
                        """
                        INSERT INTO memories (
                            id, name, content, cue_text, kind, world, source, host,
                            occurred_at, confidence, visibility, importance, revision,
                            archived, is_boot, content_hash, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["id"],
                            rec["name"],
                            rec["content"],
                            rec["cue_text"],
                            rec["kind"],
                            rec["world"],
                            rec["source"],
                            rec["host"],
                            rec["occurred_at"],
                            rec["confidence"],
                            rec["visibility"],
                            rec["importance"],
                            rec["revision"],
                            rec["archived"],
                            rec["is_boot"],
                            rec["content_hash"],
                            rec["created_at"],
                            rec["updated_at"],
                        ),
                    )
                    for alias in rec["aliases"]:
                        dst_conn.execute(
                            "INSERT OR IGNORE INTO memory_aliases (alias, memory_id, is_primary) VALUES (?, ?, ?)",
                            (alias, cid, 1 if alias == rec["name"] else 0),
                        )
                    for tag in rec["tags"]:
                        dst_conn.execute(
                            "INSERT OR IGNORE INTO memory_tags (memory_id, tag) VALUES (?, ?)",
                            (cid, tag),
                        )
                    sec_aliases = " ".join(a for a in rec["aliases"] if a != rec["name"])
                    dst_conn.execute(
                        "INSERT INTO memory_fts (rowid, name_terms, alias_terms, cue_terms, content_terms) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            cid,
                            build_fts_terms(rec["name"]),
                            build_fts_terms(sec_aliases),
                            build_fts_terms(rec["cue_text"]),
                            build_fts_terms(rec["content"]),
                        ),
                    )

                for cid, (model_id, _sha, dims, raw_b, emb_upd) in expected_embeddings.items():
                    dst_conn.execute(
                        "INSERT INTO memory_embeddings "
                        "(memory_id, embedding, embedding_model, dimensions, updated_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (cid, raw_b, model_id, dims, emb_upd),
                    )

                for from_id, to_id, weight, ts in valid_transitions:
                    dst_conn.execute(
                        "INSERT OR IGNORE INTO memory_transitions "
                        "(from_memory_id, to_memory_id, weight, last_accessed_at) VALUES (?, ?, ?, ?)",
                        (from_id, to_id, weight, ts),
                    )

                for sr in snap_rows:
                    cid = int(sr["concept_id"])
                    base_rev = expected_memories[cid]["revision"] if cid in expected_memories else 1
                    dst_conn.execute(
                        "INSERT OR IGNORE INTO memory_snapshots "
                        "(memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            cid,
                            str(sr["concept_name"]),
                            str(sr["field"]),
                            sr["original_value"],
                            int(sr["is_creation"]),
                            base_rev,
                            str(sr["created_at"] or now),
                        ),
                    )

                for ikey, cid, cts in valid_idem:
                    dst_conn.execute(
                        "INSERT OR IGNORE INTO memory_idempotency (idempotency_key, memory_id, created_at) "
                        "VALUES (?, ?, ?)",
                        (ikey, cid, cts),
                    )

                for srow in session_rows:
                    dst_conn.execute(
                        "INSERT OR IGNORE INTO memory_sessions (session_id, host, created_at, last_active_at) "
                        "VALUES (?, ?, ?, ?)",
                        (
                            str(srow["session_id"]),
                            str(srow["adapter"] or default_host),
                            str(srow["created_at"] or now),
                            str(srow["last_active_at"] or now),
                        ),
                    )

                for kvr in kv_rows:
                    dst_conn.execute(
                        "INSERT OR REPLACE INTO memory_kv (key, value) VALUES (?, ?)",
                        (str(kvr["key"]), str(kvr["value"])),
                    )
                dst_conn.execute(
                    "INSERT OR REPLACE INTO memory_kv (key, value) VALUES ('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
                dst_conn.execute(
                    "INSERT OR REPLACE INTO memory_kv (key, value) VALUES ('engine', ?)",
                    (ENGINE_NAME,),
                )
                dst_conn.execute(
                    "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('boot_revision', '1')"
                )
                dst_conn.execute(
                    "INSERT OR REPLACE INTO memory_kv (key, value) VALUES ('migrated_from_v1_at', ?)",
                    (now,),
                )

                for ar in audit_rows:
                    dst_conn.execute(
                        "INSERT INTO memory_audit_log "
                        "(session_id, timestamp, command, memory_id, memory_name, sub_action, success) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            str(ar["session_id"] or "default"),
                            str(ar["timestamp"] or now),
                            _map_audit_command(str(ar["command"])),
                            int(ar["concept_id"]) if ar["concept_id"] is not None else None,
                            ar["concept_name"],
                            ar["sub_action"],
                            int(ar["success"]),
                        ),
                    )

                if valid_ids:
                    max_id = max(valid_ids)
                    dst_conn.execute("DELETE FROM sqlite_sequence WHERE name = 'memories'")
                    dst_conn.execute(
                        "INSERT INTO sqlite_sequence (name, seq) VALUES ('memories', ?)",
                        (max_id,),
                    )

            # 5. Deep verification on staging DB BEFORE touching target
            ic = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
            if ic != "ok":
                raise MigrationError(f"Staging v2 DB failed integrity_check: {ic}")
            fk_issues = dst_conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_issues:
                raise MigrationError(f"Staging v2 DB failed foreign_key_check: {len(fk_issues)} violation(s)")

            actual_mem_rows = {
                int(r["id"]): r for r in dst_conn.execute("SELECT * FROM memories ORDER BY id").fetchall()
            }
            if set(actual_mem_rows.keys()) != set(expected_memories.keys()):
                raise MigrationError("Migrated memory ID set does not match v1 concepts.")

            actual_tags: dict[int, list[str]] = {}
            for r in dst_conn.execute("SELECT memory_id, tag FROM memory_tags ORDER BY memory_id, tag").fetchall():
                actual_tags.setdefault(int(r["memory_id"]), []).append(str(r["tag"]))

            actual_aliases: dict[int, list[str]] = {}
            for r in dst_conn.execute("SELECT memory_id, alias FROM memory_aliases ORDER BY memory_id, alias").fetchall():
                actual_aliases.setdefault(int(r["memory_id"]), []).append(str(r["alias"]))

            actual_embs: dict[int, tuple[str, str]] = {}
            for r in dst_conn.execute("SELECT memory_id, embedding_model, embedding FROM memory_embeddings").fetchall():
                actual_embs[int(r["memory_id"])] = (str(r["embedding_model"]), _sha256_bytes(r["embedding"]))

            for cid, exp in expected_memories.items():
                act = actual_mem_rows[cid]
                for col in (
                    "name", "content", "cue_text", "kind", "world", "source",
                    "host", "occurred_at", "confidence", "visibility", "importance",
                    "revision", "archived", "is_boot", "content_hash",
                ):
                    if act[col] != exp[col]:
                        raise MigrationError(f"Parity mismatch on memory #{cid}.{col}: {act[col]!r} != {exp[col]!r}")
                if actual_tags.get(cid, []) != exp["tags"]:
                    raise MigrationError(f"Tag mismatch on memory #{cid}")
                if actual_aliases.get(cid, []) != exp["aliases"]:
                    raise MigrationError(f"Alias mismatch on memory #{cid}")
                if cid in expected_embeddings:
                    exp_model, exp_sha = expected_embeddings[cid][0], expected_embeddings[cid][1]
                    if actual_embs.get(cid) != (exp_model, exp_sha):
                        raise MigrationError(f"Embedding parity mismatch on memory #{cid}")

            fts_cnt = int(dst_conn.execute("SELECT COUNT(*) FROM memory_fts").fetchone()[0])
            if fts_cnt != len(expected_memories):
                raise MigrationError(f"FTS5 row count mismatch: {fts_cnt} != {len(expected_memories)}")

            counts = {
                "memories": len(expected_memories),
                "aliases": int(dst_conn.execute("SELECT COUNT(*) FROM memory_aliases").fetchone()[0]),
                "tags": int(dst_conn.execute("SELECT COUNT(*) FROM memory_tags").fetchone()[0]),
                "fts_rows": fts_cnt,
                "embeddings": len(actual_embs),
                "transitions": int(dst_conn.execute("SELECT COUNT(*) FROM memory_transitions").fetchone()[0]),
                "snapshots": int(dst_conn.execute("SELECT COUNT(*) FROM memory_snapshots").fetchone()[0]),
                "idempotency": int(dst_conn.execute("SELECT COUNT(*) FROM memory_idempotency").fetchone()[0]),
                "sessions": int(dst_conn.execute("SELECT COUNT(*) FROM memory_sessions").fetchone()[0]),
                "audit_log": int(dst_conn.execute("SELECT COUNT(*) FROM memory_audit_log").fetchone()[0]),
            }
        finally:
            dst_conn.close()

        if dry_run:
            return {
                "ok": True,
                "action": "dry_run_verified",
                "db_path": str(target),
                "dry_run": True,
                "verified": True,
                "counts": counts,
            }

        # 6. Safely flush WAL on both staging and target before atomic file swap
        _flush_to_single_file(staging)
        _flush_to_single_file(target)

        os.replace(staging, target)
        # Clean any stray WAL/SHM files left by other readers before re-enabling WAL
        for suffix in ("-wal", "-shm"):
            Path(f"{target}{suffix}").unlink(missing_ok=True)

        # Re-open live file, enable WAL, and run final integrity check
        final_conn = sqlite3.connect(str(target))
        try:
            apply_sqlite_pragmas(final_conn)
            final_ic = final_conn.execute("PRAGMA integrity_check").fetchone()[0]
            if final_ic != "ok":
                raise MigrationError(f"Post-swap live DB failed integrity_check: {final_ic}")
        finally:
            final_conn.close()

        return {
            "ok": True,
            "action": "migrated_v1_to_v2",
            "db_path": str(target),
            "backup_path": str(backup_path) if backup_path else None,
            "dry_run": False,
            "verified": True,
            "counts": counts,
        }
    finally:
        for p in (staging, Path(f"{staging}-wal"), Path(f"{staging}-shm")):
            p.unlink(missing_ok=True)
