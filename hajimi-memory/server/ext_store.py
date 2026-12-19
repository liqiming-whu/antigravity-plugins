"""Hajimi engineering provenance & freshness extension table (`hajimi_memory_ext`).

Stored inside Hajimi's own isolated SQLite database alongside `persona_memory`'s native tables
without modifying any core schema column or breaking `persona_memory` compatibility.
Cascade-deletes automatically whenever a memory is purged.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any

VALID_VERIFICATION_STATUSES = frozenset({"unverified", "verified", "stale", "superseded"})
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")
_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$")
MAX_FILE_REFS = 16
MAX_FILE_REF_LEN = 320


EXT_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS hajimi_memory_ext (
    memory_id           INTEGER PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
    project             TEXT    NOT NULL DEFAULT '',
    file_refs_json      TEXT    NOT NULL DEFAULT '[]',
    git_commit          TEXT    NOT NULL DEFAULT '',
    verification_status TEXT    NOT NULL DEFAULT 'unverified'
                        CHECK(verification_status IN ('unverified', 'verified', 'stale', 'superseded')),
    verified_at         TEXT    NOT NULL DEFAULT '',
    updated_at          TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_hajimi_ext_project ON hajimi_memory_ext(project);
CREATE INDEX IF NOT EXISTS idx_hajimi_ext_verification ON hajimi_memory_ext(verification_status);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def normalize_project(raw: str | None) -> str:
    cleaned = str(raw or "").strip()
    if not cleaned:
        return ""
    if not _PROJECT_RE.fullmatch(cleaned):
        raise ValueError(
            "Field 'project' must be 1-80 safe characters (letters, digits, '.', '_', '-', ':', '/')."
        )
    return cleaned


def normalize_git_commit(raw: str | None) -> str:
    cleaned = str(raw or "").strip()
    if not cleaned:
        return ""
    if not _COMMIT_RE.fullmatch(cleaned):
        raise ValueError("Field 'git_commit' must be a 4-64 character hexadecimal commit hash.")
    return cleaned.lower()


def normalize_verification_status(raw: str | None, *, default: str = "unverified") -> str:
    cleaned = str(raw or "").strip().lower()
    if not cleaned:
        return default
    if cleaned not in VALID_VERIFICATION_STATUSES:
        raise ValueError(
            f"Invalid verification_status {raw!r}; allowed: {sorted(VALID_VERIFICATION_STATUSES)}"
        )
    return cleaned


def normalize_verified_at(raw: str | None, *, status: str) -> str:
    cleaned = str(raw or "").strip()
    if not cleaned:
        return _utc_today() if status == "verified" else ""
    if not _ISO_DATE_RE.fullmatch(cleaned):
        raise ValueError("Field 'verified_at' must use YYYY-MM-DD format.")
    # Validate actual calendar date
    datetime.strptime(cleaned, "%Y-%m-%d")
    return cleaned


def normalize_file_refs(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("Field 'file_refs' must be a list of path strings.")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("Each item in 'file_refs' must be a string.")
        clean = item.strip()
        if not clean:
            continue
        if len(clean) > MAX_FILE_REF_LEN or any(ord(c) < 32 for c in clean):
            raise ValueError(f"Invalid file_ref entry: {clean[:40]!r}")
        key = clean.lower()
        if key not in seen:
            seen.add(key)
            out.append(clean)
        if len(out) > MAX_FILE_REFS:
            raise ValueError(f"Too many file_refs (max {MAX_FILE_REFS}).")
    return out


def ensure_ext_schema(conn: sqlite3.Connection) -> None:
    for statement in EXT_SCHEMA_SQL.split(";"):
        if statement.strip():
            conn.execute(statement)


def default_ext_dict() -> dict[str, Any]:
    return {
        "project": "",
        "file_refs": [],
        "git_commit": "",
        "verification_status": "unverified",
        "verified_at": "",
        "updated_at": "",
    }


def _row_to_ext(row: sqlite3.Row | None) -> dict[str, Any]:
    if row is None:
        return default_ext_dict()
    try:
        refs = json.loads(row["file_refs_json"] or "[]")
        if not isinstance(refs, list):
            refs = []
    except Exception:
        refs = []
    return {
        "project": str(row["project"] or ""),
        "file_refs": [str(x) for x in refs if isinstance(x, str)],
        "git_commit": str(row["git_commit"] or ""),
        "verification_status": str(row["verification_status"] or "unverified"),
        "verified_at": str(row["verified_at"] or ""),
        "updated_at": str(row["updated_at"] or ""),
    }


def get_ext_map(conn: sqlite3.Connection, memory_ids: list[int]) -> dict[int, dict[str, Any]]:
    if not memory_ids:
        return {}
    # Gracefully handle DBs where ext table doesn't exist yet (e.g. read-only probe)
    has_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='hajimi_memory_ext'"
    ).fetchone()
    if not has_tbl:
        return {int(mid): default_ext_dict() for mid in memory_ids}
    unique_ids = sorted({int(mid) for mid in memory_ids if isinstance(mid, int) and mid > 0})
    if not unique_ids:
        return {}
    placeholders = ",".join("?" for _ in unique_ids)
    rows = conn.execute(
        f"SELECT memory_id, project, file_refs_json, git_commit, verification_status, verified_at, updated_at "
        f"FROM hajimi_memory_ext WHERE memory_id IN ({placeholders})",
        unique_ids,
    ).fetchall()
    found = {int(r["memory_id"]): _row_to_ext(r) for r in rows}
    return {mid: found.get(mid, default_ext_dict()) for mid in unique_ids}


def upsert_ext(
    conn: sqlite3.Connection,
    memory_id: int,
    *,
    project: str | None = None,
    file_refs: list[str] | None = None,
    git_commit: str | None = None,
    verification_status: str | None = None,
    verified_at: str | None = None,
) -> dict[str, Any]:
    """Create or partially update engineering provenance/freshness metadata for a memory."""
    existing_row = conn.execute(
        "SELECT memory_id, project, file_refs_json, git_commit, verification_status, verified_at, updated_at "
        "FROM hajimi_memory_ext WHERE memory_id = ?",
        (int(memory_id),),
    ).fetchone()
    cur = _row_to_ext(existing_row)

    next_project = normalize_project(project) if project is not None else cur["project"]
    next_refs = normalize_file_refs(file_refs) if file_refs is not None else cur["file_refs"]
    next_commit = normalize_git_commit(git_commit) if git_commit is not None else cur["git_commit"]
    next_status = (
        normalize_verification_status(verification_status)
        if verification_status is not None
        else cur["verification_status"]
    )
    if verified_at is not None:
        next_verified_at = normalize_verified_at(verified_at, status=next_status)
    elif verification_status == "verified" and not cur["verified_at"]:
        next_verified_at = _utc_today()
    else:
        next_verified_at = cur["verified_at"]

    now = _utc_now()
    conn.execute(
        """
        INSERT INTO hajimi_memory_ext (
            memory_id, project, file_refs_json, git_commit, verification_status, verified_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(memory_id) DO UPDATE SET
            project = excluded.project,
            file_refs_json = excluded.file_refs_json,
            git_commit = excluded.git_commit,
            verification_status = excluded.verification_status,
            verified_at = excluded.verified_at,
            updated_at = excluded.updated_at
        """,
        (
            int(memory_id),
            next_project,
            json.dumps(next_refs, ensure_ascii=False),
            next_commit,
            next_status,
            next_verified_at,
            now,
        ),
    )
    return {
        "project": next_project,
        "file_refs": next_refs,
        "git_commit": next_commit,
        "verification_status": next_status,
        "verified_at": next_verified_at,
        "updated_at": now,
    }


def summarize_ext_health(conn: sqlite3.Connection) -> dict[str, Any]:
    """Summarize projects and verification freshness counts for Boot & Health dashboards."""
    has_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='hajimi_memory_ext'"
    ).fetchone()
    if not has_tbl:
        return {"projects": [], "verification_counts": {"verified": 0, "stale": 0, "unverified": 0, "superseded": 0}}

    proj_rows = conn.execute(
        """
        SELECT e.project, COUNT(*) AS cnt
        FROM hajimi_memory_ext e
        JOIN memories m ON m.id = e.memory_id
        WHERE m.archived = 0 AND e.project != ''
        GROUP BY e.project
        ORDER BY cnt DESC, e.project ASC
        LIMIT 24
        """
    ).fetchall()

    ver_rows = conn.execute(
        """
        SELECT COALESCE(e.verification_status, 'unverified') AS st, COUNT(*) AS cnt
        FROM memories m
        LEFT JOIN hajimi_memory_ext e ON e.memory_id = m.id
        WHERE m.archived = 0
        GROUP BY st
        """
    ).fetchall()
    counts = {"verified": 0, "stale": 0, "unverified": 0, "superseded": 0}
    for r in ver_rows:
        st = str(r["st"] or "unverified")
        if st in counts:
            counts[st] = int(r["cnt"])

    return {
        "projects": [{"project": str(r["project"]), "count": int(r["cnt"])} for r in proj_rows],
        "verification_counts": counts,
    }
