"""Hajimi security, data-integrity, and authorization policy layer (P0-3, P0-4, P0-5).

Enforces:
  - P0-5: Zero `private` kind invariant across SQLite triggers, startup/restore scans, and all tool inputs.
  - P0-4: Irreversible out-of-DB monotonic purge tombstone log (`purge-tombstones.json`) replayed & verified
          onto staging databases before any backup restore is permitted.
  - P0-3: Strict separation between Hajimi model authority and UI-only external endpoint / API key authorization
          (`hajimi-auth.json` + Windows ACL/DPAPI + fail-closed redaction).
  - Two-phase single-use confirmation tokens bound to `(action, target_key, expected_revision, db_instance_id)`
    with 120s TTL for destructive operations (`purge`, `backup_restore`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from persona_memory.config import (
    load_digest_redaction_secrets,
    normalize_url_origin,
)
from persona_memory.digest import _redact_response_tree
from persona_memory.native_store import (
    _validate_tombstone_entry,
    begin_immediate,
    content_hash,
    tombstone_body_hash,
    tombstone_name_hash,
)

from .ext_store import ensure_ext_schema
from .runtime_config import (
    HajimiRuntimeConfig,
    dpapi_protect_bytes,
    dpapi_unprotect_bytes,
    restrict_secret_file_acl,
    validate_local,
)

HAJIMI_ALLOWED_KINDS = frozenset(
    {"preference", "relationship", "episode", "creative", "commitment", "reflection"}
)

_KIND_SQL = ", ".join(repr(k) for k in sorted(HAJIMI_ALLOWED_KINDS))


def _install_triggers(conn: sqlite3.Connection) -> None:
    allowed = {"trg_hajimi_no_private_insert", "trg_hajimi_no_private_update"}
    triggers = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    if triggers - allowed:
        raise PolicyError("Unexpected triggers in memory database.")
    for name in sorted(allowed):
        operation = "INSERT" if name.endswith("insert") else "UPDATE"
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        conn.execute(f"""
            CREATE TRIGGER {name} BEFORE {operation} ON memories
            WHEN NEW.kind IS NULL OR NEW.kind COLLATE BINARY NOT IN ({_KIND_SQL})
            BEGIN SELECT RAISE(ABORT, 'HAJIMI_PRIVATE_FORBIDDEN'); END
        """)


class PolicyError(PermissionError):
    """Raised when a security, isolation, or authorization invariant is violated."""


class PrivateDataViolationError(PolicyError):
    """Raised when `kind='private'` is detected or attempted anywhere in Hajimi's store."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, payload: dict[str, Any], *, secret_acl: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}")
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    try:
        with tmp.open("x", encoding="utf-8") as stream:
            if secret_acl:
                restrict_secret_file_acl(tmp)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def validate_hajimi_kind(raw: str | None, *, allow_all: bool = False, allow_unchanged: bool = False) -> str | None:
    """Validate `kind` strictly forbidding `private`."""
    cleaned = str(raw or "").strip().lower()
    if not cleaned:
        return None
    if cleaned == "private":
        raise PrivateDataViolationError("哈基米记忆库不涉及私密记忆，禁止使用 kind='private'。")
    if allow_all and cleaned == "all":
        return None
    if allow_unchanged and cleaned == "unchanged":
        return None
    if cleaned not in HAJIMI_ALLOWED_KINDS:
        raise ValueError(
            f"Unsupported kind {raw!r}; allowed: {sorted(HAJIMI_ALLOWED_KINDS)}"
        )
    return cleaned


def assert_no_private_rows(conn: sqlite3.Connection, context: str = "database") -> None:
    row = conn.execute(
        f"SELECT COUNT(*) FROM memories WHERE kind IS NULL OR kind COLLATE BINARY NOT IN ({_KIND_SQL})"
    ).fetchone()
    cnt = int(row[0]) if row is not None else 0
    if cnt > 0:
        raise PrivateDataViolationError(
            f"Refusing {context}: detected {cnt} forbidden kind='private' record(s) in Hajimi store."
        )


def ensure_hajimi_db_invariants(db_path: Path) -> None:
    """Install Hajimi's NO-PRIVATE SQLite triggers & extension table and verify 0 private rows."""
    conn = sqlite3.connect(str(db_path), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        with begin_immediate(conn):
            assert_no_private_rows(conn, context=f"live DB {db_path.name}")
            _install_triggers(conn)
            ensure_ext_schema(conn)
    finally:
        conn.close()


# ── P0-4: Irreversible Out-of-DB Monotonic Purge Tombstone Log ─────────────


def _validated_entries(rows: list, counter: int) -> list[dict]:
    if type(counter) is not int or len(rows) != counter:
        raise PolicyError("Purge sequence gap.")
    entries = []
    for i, r in enumerate(rows, 1):
        if not isinstance(r, dict) or r.get("seq") != i:
            raise PolicyError("Invalid purge sequence.")
        entry = _validate_tombstone_entry(
            seq=i if type(r["seq"]) is int else None, memory_id=r.get("memory_id"),
            name_hashes=r.get("name_hashes"), content_hash_val=r.get("content_hash"),
            body_hash_val=r.get("body_hash"), label="Hajimi purge log",
        )
        if not entry["content_hash"] or not entry["body_hash"]:
            raise PolicyError("Missing purge fingerprints.")
        entry["name_hashes"] = sorted(set(entry["name_hashes"]))
        entry["created_at"] = str(r.get("created_at", ""))
        entries.append(entry)
    return entries


def _db_tombs(conn: sqlite3.Connection) -> list[dict]:
    counter = conn.execute("SELECT value FROM memory_kv WHERE key='db_purge_seq'").fetchone()
    rows = [dict(r) for r in conn.execute("SELECT * FROM memory_purge_tombstones ORDER BY seq")]
    for r in rows:
        r["name_hashes"] = json.loads(r["name_hashes"])
    if conn.execute("SELECT 1 FROM memory_kv WHERE key='purged_tombstones'").fetchone():
        raise PolicyError("Unsupported legacy tombstone representation.")
    return _validated_entries(rows, int(counter[0]) if counter else 0)


def _assert_prefix(older: list[dict], newer: list[dict]) -> None:
    if len(older) > len(newer) or any(
        any(a[k] != b[k] for k in a if k != "created_at") for a, b in zip(older, newer)
    ):
        raise PolicyError("Conflicting purge histories. Refusing rollback.")


def sync_tombstones_from_db_locked(runtime: HajimiRuntimeConfig, db_path: Path) -> dict[str, Any]:
    """Only append committed rows. A crash between SQLite commit and fsync is recoverable."""
    path = validate_local(runtime.tombstone_log_path, directory=False)
    old = []
    if path.exists():
        log = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(log, dict) or log.get("version") != 1 or not isinstance(log.get("entries"), list):
            raise PolicyError("Corrupt purge log.")
        old = _validated_entries(log["entries"], log.get("max_seq"))
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN")
        entries = _db_tombs(conn)
    finally:
        conn.close()
    _assert_prefix(old, entries)
    out = {"version": 1, "max_seq": len(entries), "entries": entries, "updated_at": _utc_now()}
    if entries != old:
        _atomic_write_json(path, out)
    return out


def backup_digest(path: Path) -> str:
    with validate_local(path, directory=False).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare_sanitized_restore_staging(
    runtime: HajimiRuntimeConfig,
    backup_path: Path,
    live_db_path: Path,
    *, expected_hash: str,
) -> tuple[Path, dict[str, Any]]:
    """Copy backup to a staging DB, enforce NO-PRIVATE, and replay irreversible out-of-DB tombstones.

    Returns `(staging_db_path, report)`. Caller MUST unlink `staging_db_path` (and its temp dir) after restore.
    """
    if not backup_path.is_file():
        raise FileNotFoundError(f"Backup file not found: {backup_path.name}")

    # Sync any tombstones from current live DB into the monotonic external log first.
    tomb_log = sync_tombstones_from_db_locked(runtime, live_db_path)

    tmp_dir = Path(tempfile.mkdtemp(prefix="hajimi-restore-stage-", dir=str(runtime.profile.backups_dir)))
    staging_path = tmp_dir / "staging.db"
    try:
        shutil.copyfile(backup_path, staging_path)
        if not hmac.compare_digest(expected_hash, backup_digest(staging_path)):
            raise PolicyError("Backup changed after confirmation.")
        conn = sqlite3.connect(str(staging_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        removed_ids: list[int] = []
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            # Integrity & required table verification
            integrity = conn.execute("PRAGMA integrity_check;").fetchone()
            if not integrity or str(integrity[0]).lower() != "ok":
                raise PolicyError("Backup failed SQLite integrity_check.")
            has_memories = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memories'"
            ).fetchone()
            if not has_memories:
                raise PolicyError("Backup is missing required `memories` table.")

            with begin_immediate(conn):
                # P0-5: Reject ANY backup containing `kind='private'`
                assert_no_private_rows(conn, context=f"backup {backup_path.name}")
                _install_triggers(conn)
                # Only this plugin's own schema can be restored. Never trust backup DDL.
                sql = ("SELECT type,name,sql FROM sqlite_master WHERE type IN ('table','view','index') "
                       "AND name NOT LIKE 'sqlite_%' ORDER BY type,name")
                live = sqlite3.connect(f"{live_db_path.as_uri()}?mode=ro", uri=True)
                try:
                    if [tuple(r) for r in conn.execute(sql)] != live.execute(sql).fetchall():
                        raise PolicyError("Unexpected backup schema.")
                finally:
                    live.close()
                ensure_ext_schema(conn)

                entries = tomb_log.get("entries", [])
                _assert_prefix(_db_tombs(conn), entries)
                if entries:
                    tomb_mids: set[int] = set()
                    tomb_name_hashes: set[str] = set()
                    tomb_content_hashes: set[str] = set()
                    tomb_body_hashes: set[str] = set()
                    for e in entries:
                        mid = int(e.get("memory_id", 0))
                        if mid > 0:
                            tomb_mids.add(mid)
                        for nh in e.get("name_hashes") or []:
                            if nh:
                                tomb_name_hashes.add(str(nh))
                        if e.get("content_hash"):
                            tomb_content_hashes.add(str(e["content_hash"]))
                        if e.get("body_hash"):
                            tomb_body_hashes.add(str(e["body_hash"]))

                    # Inspect all rows in staging backup to catch any resurrected purged memory
                    rows = conn.execute(
                        "SELECT id, name, content, world, content_hash FROM memories"
                    ).fetchall()
                    alias_rows = conn.execute("SELECT memory_id, alias FROM memory_aliases").fetchall()
                    aliases_by_mid: dict[int, list[str]] = {}
                    for ar in alias_rows:
                        aliases_by_mid.setdefault(int(ar["memory_id"]), []).append(str(ar["alias"]))

                    to_delete: list[int] = []
                    for r in rows:
                        rid = int(r["id"])
                        rname = str(r["name"] or "")
                        rcontent = str(r["content"] or "")
                        rworld = str(r["world"] or "daily")
                        rch = str(r["content_hash"] or "") or content_hash(rname, rcontent, rworld)
                        rbh = tombstone_body_hash(rcontent)
                        r_nhs = {tombstone_name_hash(rname)}
                        for al in aliases_by_mid.get(rid, []):
                            r_nhs.add(tombstone_name_hash(al))

                        hit = (
                            rid in tomb_mids
                            or (rch and rch in tomb_content_hashes)
                            or (rbh and rbh in tomb_body_hashes)
                            or bool(r_nhs & tomb_name_hashes)
                        )
                        if hit:
                            to_delete.append(rid)

                    # Snapshots have no FK. Rollback can recreate a missing record.
                    stale_reviews = set(tomb_mids) | set(to_delete)
                    for snap in conn.execute("SELECT * FROM memory_snapshots"):
                        if (tombstone_name_hash(snap["memory_name"]) in tomb_name_hashes
                                or (snap["field"] == "content" and any(
                                    tombstone_body_hash(snap[k]) in tomb_body_hashes
                                    for k in ("original_value", "pending_value")
                                ))):
                            stale_reviews.add(snap["memory_id"])
                    for rid in stale_reviews:
                        conn.execute("DELETE FROM memory_snapshots WHERE memory_id=?", (rid,))
                        conn.execute("DELETE FROM memory_review_meta WHERE memory_id=?", (rid,))
                        conn.execute("DELETE FROM memory_audit_log WHERE memory_id=?", (rid,))
                    for row in conn.execute("SELECT id, memory_name FROM memory_audit_log WHERE memory_id IS NULL").fetchall():
                        if tombstone_name_hash(row["memory_name"]) in tomb_name_hashes:
                            conn.execute("DELETE FROM memory_audit_log WHERE id=?", (row["id"],))

                    for rid in to_delete:
                        conn.execute("UPDATE memories SET supersedes_id = NULL WHERE supersedes_id = ?", (rid,))
                        conn.execute("DELETE FROM memory_fts WHERE rowid = ?", (rid,))
                        conn.execute("DELETE FROM memories WHERE id = ?", (rid,))
                        removed_ids.append(rid)

                    conn.execute("DELETE FROM memory_purge_tombstones")
                    conn.executemany(
                        "INSERT INTO memory_purge_tombstones "
                        "(seq,memory_id,name_hashes,content_hash,body_hash,created_at) VALUES (?,?,?,?,?,?)",
                        [(e["seq"], e["memory_id"], json.dumps(e["name_hashes"]), e["content_hash"],
                          e["body_hash"], e["created_at"]) for e in entries],
                    )
                    conn.executemany("INSERT OR REPLACE INTO memory_kv(key,value) VALUES (?,?)",
                                     [("db_purge_seq", str(len(entries))), ("db_purge_epoch", secrets.token_hex(16))])
                    # Restoring a pre-insert backup must not recycle a purged identity.
                    if not conn.execute("UPDATE sqlite_sequence SET seq=max(seq,?) WHERE name='memories'",
                                        (max(tomb_mids),)).rowcount:
                        conn.execute("INSERT INTO sqlite_sequence VALUES ('memories',?)", (max(tomb_mids),))
                    _assert_prefix(entries, _db_tombs(conn))
                    if any(conn.execute("SELECT 1 FROM memories WHERE id=?", (i,)).fetchone() for i in to_delete):
                        raise PolicyError("Incomplete purge replay.")

                # Final verification inside staging transaction
                assert_no_private_rows(conn, context=f"sanitized staging {backup_path.name}")
        finally:
            conn.close()

        return staging_path, {
            "replayed_tombstones": len(tomb_log.get("entries", [])),
            "suppressed_resurrected_ids": removed_ids,
            "tombstone_max_seq": int(tomb_log.get("max_seq", 0)),
        }
    except Exception:
        shutil.rmtree(tmp_dir)
        raise


# ── P0-3: UI-Authorized External Endpoint Manifest (DPAPI + ACL) ───────────


def load_authorized_endpoint_manifest(runtime: HajimiRuntimeConfig) -> dict[str, Any]:
    """Load the UI-authorized external digest endpoint manifest (read-only safe)."""
    path = validate_local(runtime.auth_manifest_path, directory=False)
    if not path.is_file():
        return {"authorized_origin": "", "authorized_base_url": "", "updated_at": ""}
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise PolicyError("hajimi-auth.json 已损坏，已拒绝外发端点授权。") from exc
    if not isinstance(raw, dict):
        raise PolicyError("hajimi-auth.json 格式非法。")

    if os.name == "nt" and (raw.get("protected") != "dpapi" or not isinstance(raw.get("dpapi_blob"), str)
                             or not raw["dpapi_blob"].strip()):
        raise PolicyError("Unprotected authorization manifest.")
    if isinstance(raw.get("dpapi_blob"), str) and raw["dpapi_blob"].strip():
        plain = dpapi_unprotect_bytes(raw["dpapi_blob"].strip())
        if plain is None:
            raise PolicyError("无法通过 DPAPI 解密 hajimi-auth.json，已拒绝外发端点授权。")
        try:
            inner = json.loads(plain.decode("utf-8"))
        except Exception as exc:
            raise PolicyError("解密后的 hajimi-auth.json 格式损坏。") from exc
        if not isinstance(inner, dict):
            raise PolicyError("解密后的 hajimi-auth.json 结构非法。")
        return {
            "authorized_origin": str(inner.get("authorized_origin") or "").strip(),
            "authorized_base_url": str(inner.get("authorized_base_url") or "").strip(),
            "updated_at": str(inner.get("updated_at") or ""),
            "key_count": inner.get("key_count", 0),
        }

    return {
        "authorized_origin": str(raw.get("authorized_origin") or "").strip(),
        "authorized_base_url": str(raw.get("authorized_base_url") or "").strip(),
        "updated_at": str(raw.get("updated_at") or ""),
        "key_count": raw.get("key_count", 0),
    }


def save_authorized_endpoint_manifest(runtime: HajimiRuntimeConfig, api_base_url: str, *, key_count: int) -> dict[str, Any]:
    """Persist UI-authorized external API origin (only callable from Panel App RPC)."""
    cleaned = str(api_base_url or "").strip().rstrip("/")
    if cleaned:
        origin = normalize_url_origin(cleaned)
        norm_url = cleaned
    else:
        norm_url = ""
        origin = ""
    inner = {
        "version": 1,
        "authorized_origin": origin,
        "authorized_base_url": norm_url,
        "key_count": key_count,
        "updated_at": _utc_now(),
    }
    blob = dpapi_protect_bytes(json.dumps(inner, ensure_ascii=False).encode("utf-8"))
    if not blob and os.name == "nt":
        raise PolicyError("DPAPI protection failed.")
    if blob:
        disk_payload: dict[str, Any] = {"version": 1, "protected": "dpapi", "dpapi_blob": blob, "updated_at": inner["updated_at"]}
    else:
        disk_payload = inner
    _atomic_write_json(runtime.auth_manifest_path, disk_payload, secret_acl=True)
    return inner


def assert_model_may_use_external_endpoint(runtime: HajimiRuntimeConfig, api_base_url: str) -> str:
    """Verify the target `external_api` endpoint was explicitly authorized via Panel UI."""
    manifest = load_authorized_endpoint_manifest(runtime)
    auth_origin = manifest.get("authorized_origin", "")
    if not auth_origin:
        raise PolicyError(
            "尚未在「哈基米记忆屋」面板中授权外部整理端点；出于凭据安全边界，模型不可自行首次开启外发或新增未知端点。"
        )
    target = str(api_base_url or "").strip().rstrip("/")
    if not target:
        raise PolicyError("未配置有效的已授权外部整理端点 URL。")
    target_origin = normalize_url_origin(target)
    if target_origin != auth_origin or target != manifest["authorized_base_url"]:
        raise PolicyError(
            f"目标端点 Origin ({target_origin}) 未经面板明确授权（当前已授权：{auth_origin}）。"
        )
    return target


def checked_redaction_keys(runtime: HajimiRuntimeConfig) -> list[str]:
    """Missing retired-key history must not silently disable redaction."""
    for path in (runtime.profile.digest_secrets_path, runtime.profile.digest_redaction_keys_path):
        validate_local(Path(path), directory=False)
    keys = load_digest_redaction_secrets(runtime.profile, strict=True)
    manifest = load_authorized_endpoint_manifest(runtime)
    expected = manifest.get("key_count", 0)
    if type(expected) is not int or expected < 0 or len(keys) < expected:
        raise PolicyError("Credential history incomplete.")
    return sorted(keys, key=len, reverse=True)


def redact_response_fail_closed(runtime: HajimiRuntimeConfig, payload: Any) -> Any:
    """Fail-closed recursive secret redaction across model/UI outputs."""
    secrets_list = checked_redaction_keys(runtime)
    reject_private_payload(payload)
    return _redact_response_tree(payload, extra_secrets=secrets_list, skip_keys=frozenset())


def reject_private_payload(payload: Any) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).strip().casefold() in ("kind", "new_kind") and str(value).strip().casefold() == "private":
                raise PrivateDataViolationError("Forbidden private record.")
            reject_private_payload(value)
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            reject_private_payload(item)


# ── Two-Phase Single-Use Confirmation Token Store ──────────────────────────


@dataclass
class _ConfirmTokenEntry:
    token: str
    action: str
    target_key: str
    expected_revision: int
    db_instance_id: str
    expires_at: float


class ConfirmTokenStore:
    """Short-lived single-use tokens binding destructive actions to target + revision + DB instance."""

    def __init__(self, *, ttl_sec: float = 120.0, max_tokens: int = 64) -> None:
        self._ttl_sec = ttl_sec
        self._max_tokens = max_tokens
        self._lock = threading.Lock()
        self._tokens: dict[str, _ConfirmTokenEntry] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._tokens.items() if v.expires_at <= now]
        for k in expired:
            self._tokens.pop(k, None)
        while len(self._tokens) > self._max_tokens:
            oldest = min(self._tokens.values(), key=lambda e: e.expires_at)
            self._tokens.pop(oldest.token, None)

    def issue(
        self,
        *,
        action: str,
        target_key: str,
        expected_revision: int,
        db_instance_id: str,
    ) -> dict[str, Any]:
        now = time.monotonic()
        token = f"hjm_cfm_{secrets.token_hex(16)}"
        with self._lock:
            self._prune_locked(now)
            self._tokens[token] = _ConfirmTokenEntry(
                token=token,
                action=action,
                target_key=str(target_key),
                expected_revision=int(expected_revision),
                db_instance_id=str(db_instance_id),
                expires_at=now + self._ttl_sec,
            )
            self._prune_locked(now)
        return {
            "confirm_token": token,
            "expires_in_sec": int(self._ttl_sec),
            "bound_action": action,
            "bound_target": str(target_key),
            "bound_revision": int(expected_revision),
        }

    def consume(
        self,
        token: str,
        *,
        action: str,
        target_key: str,
        expected_revision: int,
        db_instance_id: str,
    ) -> None:
        raw = str(token or "").strip()
        if not raw or not raw.isascii():
            raise PolicyError("缺少两阶段确认令牌 confirm_token。")
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            matched_key: str | None = None
            for k in self._tokens:
                if hmac.compare_digest(k, raw):
                    matched_key = k
                    break
            if matched_key is None:
                raise PolicyError("确认令牌无效或已过期，请重新发起操作获取新的 confirm_token。")
            entry = self._tokens.pop(matched_key)
            if (
                entry.action != action
                or entry.target_key != str(target_key)
                or entry.expected_revision != int(expected_revision)
                or entry.db_instance_id != str(db_instance_id)
            ):
                raise PolicyError(
                    "确认令牌与当前目标对象、版本号或数据库实例不匹配（可能已发生并发变更），请重新确认。"
                )
