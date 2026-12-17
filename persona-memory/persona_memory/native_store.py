"""Zero-Horon native SQLite + FTS5 storage and retrieval kernel for Persona Memory v2.0.1.

Key properties:
  - Pure Python stdlib `sqlite3` (FTS5 `unicode61` + deterministic CJK bigram tokenization).
  - Explicit `BEGIN IMMEDIATE` transactions (`isolation_level=None`) across `memories`,
    `memory_aliases`, `memory_tags`, `memory_fts`, `memory_embeddings`, `memory_snapshots`,
    `memory_idempotency`, and `memory_audit_log` — safe against cross-process races.
  - WAL + `busy_timeout=10000` + `foreign_keys=ON`.
  - Pre-filtered FTS5 + CJK search (world / kind / archived / tag applied BEFORE Top-K LIMIT).
  - Architecturally zero outbound network clients (no HTTP library, no remote API keys).
  - Never persists raw conversation user/assistant message text in SQLite.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import struct
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 2
ENGINE_NAME = "persona-memory-native"

VALID_KINDS = frozenset(
    {"preference", "relationship", "episode", "creative", "commitment", "reflection", "private"}
)
VALID_CONFIDENCES = frozenset({"confirmed", "inferred", "tentative"})
VALID_IMPORTANCES = frozenset({"high", "medium", "low"})
VALID_SOURCES = frozenset({"user_explicit", "conversation", "migration", "manual"})
VALID_VISIBILITIES = frozenset({"persona_private", "shared_candidate"})

FORBIDDEN_NAME_CHARS = frozenset({"→", "&", ":", "|"})
FORBIDDEN_TAG_CHARS = frozenset({"→", "&", ":", "|"})

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_NAME_LEN = 200
MAX_CUE_LEN = 500
MAX_TAG_LEN = 80
MAX_WORLD_LEN = 80

_HAS_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_ASCII_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,}", re.IGNORECASE)
_ASCII_SUBPART_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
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

_BUSY_TIMEOUT_MS = 10000
_DECAY_GAMMA = 0.95
_PRUNING_THRESHOLD = 0.05
_AUTO_TRANSITION_STEP = 0.8
_RECENT_BATCH_GAP = timedelta(minutes=30)
_MUTATING_COMMANDS = (
    "create_memory",
    "revise_memory",
    "create_concept",
    "update",
    "set",
    "add",
    "delete",
    "review_rollback",
)
_READ_COMMANDS = ("read_memory", "read_concept")

NATIVE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS memories (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE,
    content      TEXT    NOT NULL DEFAULT '',
    cue_text     TEXT    NOT NULL DEFAULT '',
    kind         TEXT    NOT NULL DEFAULT 'episode',
    world        TEXT    NOT NULL DEFAULT 'daily',
    source       TEXT    NOT NULL DEFAULT 'conversation',
    host         TEXT    NOT NULL DEFAULT 'antigravity',
    occurred_at  TEXT,
    confidence   TEXT    NOT NULL DEFAULT 'confirmed',
    visibility   TEXT    NOT NULL DEFAULT 'persona_private',
    importance   TEXT    NOT NULL DEFAULT 'medium',
    revision     INTEGER NOT NULL DEFAULT 1,
    archived     INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0, 1)),
    is_boot      INTEGER NOT NULL DEFAULT 0 CHECK(is_boot IN (0, 1)),
    content_hash TEXT    NOT NULL DEFAULT '',
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_aliases (
    alias      TEXT    PRIMARY KEY,
    memory_id  INTEGER NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    is_primary INTEGER NOT NULL DEFAULT 0 CHECK(is_primary IN (0, 1))
);

CREATE TABLE IF NOT EXISTS memory_tags (
    memory_id  INTEGER NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    tag        TEXT    NOT NULL,
    PRIMARY KEY (memory_id, tag)
);

CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
    name_terms,
    alias_terms,
    cue_terms,
    content_terms,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS memory_embeddings (
    memory_id          INTEGER PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
    embedding          BLOB    NOT NULL,
    embedding_model    TEXT    NOT NULL,
    dimensions         INTEGER NOT NULL,
    embedding_doc_hash TEXT    NOT NULL DEFAULT '',
    updated_at         TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_transitions (
    from_memory_id   INTEGER NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    to_memory_id     INTEGER NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    weight           REAL    NOT NULL DEFAULT 0.0,
    last_accessed_at TEXT    NOT NULL,
    PRIMARY KEY (from_memory_id, to_memory_id)
);

CREATE TABLE IF NOT EXISTS memory_snapshots (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id      INTEGER NOT NULL,
    memory_name    TEXT    NOT NULL,
    field          TEXT    NOT NULL CHECK(field IN ('content', 'when_to_read')),
    original_value TEXT,
    is_creation    INTEGER NOT NULL DEFAULT 0 CHECK(is_creation IN (0, 1)),
    base_revision  INTEGER NOT NULL DEFAULT 1,
    created_at     TEXT    NOT NULL,
    UNIQUE(memory_id, field)
);

CREATE TABLE IF NOT EXISTS memory_idempotency (
    idempotency_key TEXT PRIMARY KEY,
    memory_id       INTEGER NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    created_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_sessions (
    session_id     TEXT PRIMARY KEY,
    host           TEXT NOT NULL DEFAULT 'antigravity',
    created_at     TEXT NOT NULL,
    last_active_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT    NOT NULL DEFAULT 'default',
    timestamp   TEXT    NOT NULL,
    command     TEXT    NOT NULL,
    memory_id   INTEGER,
    memory_name TEXT,
    sub_action  TEXT,
    success     INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_memories_active_world_kind
    ON memories(archived, world, kind);
CREATE INDEX IF NOT EXISTS idx_memories_boot
    ON memories(archived, is_boot, id);
CREATE INDEX IF NOT EXISTS idx_memories_hash
    ON memories(content_hash);
CREATE INDEX IF NOT EXISTS idx_memories_updated
    ON memories(updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_memory_aliases_mid
    ON memory_aliases(memory_id);
CREATE INDEX IF NOT EXISTS idx_memory_tags_tag
    ON memory_tags(tag);
CREATE INDEX IF NOT EXISTS idx_memory_embeddings_model
    ON memory_embeddings(embedding_model);
CREATE INDEX IF NOT EXISTS idx_memory_transitions_to
    ON memory_transitions(to_memory_id, weight DESC);
CREATE INDEX IF NOT EXISTS idx_memory_snapshots_mid
    ON memory_snapshots(memory_id);
CREATE INDEX IF NOT EXISTS idx_memory_audit_session
    ON memory_audit_log(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_memory_audit_mem
    ON memory_audit_log(memory_id);
"""


class OfflinePolicyError(RuntimeError):
    """Raised when semantic search or reindexing is requested in offline mode or without local weights."""


@contextmanager
def begin_immediate(conn: sqlite3.Connection) -> Iterator[None]:
    """Run a write block inside an explicit SQLite `BEGIN IMMEDIATE` transaction (savepoint if nested)."""
    if conn.in_transaction:
        sp = f"sp_{uuid.uuid4().hex[:8]}"
        conn.execute(f"SAVEPOINT {sp}")
        try:
            yield
        except Exception:
            conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
            conn.execute(f"RELEASE SAVEPOINT {sp}")
            raise
        else:
            conn.execute(f"RELEASE SAVEPOINT {sp}")
        return

    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    else:
        if conn.in_transaction:
            conn.execute("COMMIT")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def normalize_text(text: str | None) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).lower()


def content_hash(name: str, content: str, world: str) -> str:
    payload = f"{normalize_text(world)}\n{normalize_text(name)}\n{normalize_text(content)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def embedding_doc_hash(doc_text: str | None) -> str:
    clean = (doc_text or "").strip()
    if not clean:
        return ""
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def char_bigrams(text: str | None) -> set[str]:
    clean = re.sub(r"\s+", "", (text or "").lower())
    if len(clean) < 2:
        return {clean} if clean else set()
    return {clean[i : i + 2] for i in range(len(clean) - 1)}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / len(a | b)


def snippet(text: str | None, max_chars: int = 180) -> str:
    flat = " ".join((text or "").split())
    if len(flat) <= max_chars:
        return flat
    return flat[: max_chars - 1].rstrip() + "…"


def snippet_around(text: str | None, needle: str, max_chars: int = 160) -> str:
    flat = " ".join((text or "").split())
    if len(flat) <= max_chars:
        return flat
    pos = flat.lower().find(needle.lower())
    if pos < 0:
        return snippet(flat, max_chars)
    start = max(0, pos - max_chars // 3)
    end = min(len(flat), start + max_chars)
    chunk = flat[start:end].strip()
    if start > 0:
        chunk = "…" + chunk
    if end < len(flat):
        chunk = chunk + "…"
    return chunk


def embedding_document(name: str | None, cue: str | None, content: str | None) -> str:
    """Rich embedding text combining title, trigger cue, and content lead."""
    parts: list[str] = []
    if name and name.strip():
        parts.append(name.strip())
    if cue and cue.strip():
        parts.append(cue.strip())
    if content and content.strip():
        parts.append(content.strip()[:360])
    return "\n".join(parts)


def embedding_to_blob(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *(float(x) for x in vec))


def validate_name(name: str) -> str:
    clean = str(name or "").strip()
    if not clean:
        raise ValueError("Name cannot be empty.")
    if len(clean) > MAX_NAME_LEN:
        raise ValueError(f"Name too long ({len(clean)} chars, max {MAX_NAME_LEN}).")
    if _CONTROL_CHAR_RE.search(clean):
        raise ValueError("Name cannot contain control characters.")
    bad = FORBIDDEN_NAME_CHARS & set(clean)
    if bad:
        raise ValueError(f"Name cannot contain operator characters: {sorted(bad)}")
    try:
        int(clean)
    except (ValueError, TypeError):
        pass
    else:
        raise ValueError("Name cannot be purely numeric (ambiguous with memory ID).")
    return clean


def validate_when_to_read(text: str) -> str:
    clean = str(text or "").strip()
    if not clean:
        raise ValueError("when_to_read cannot be empty.")
    if len(clean) > MAX_CUE_LEN:
        raise ValueError(f"when_to_read too long ({len(clean)} chars, max {MAX_CUE_LEN}).")
    return clean


def validate_tag(tag: str) -> str:
    clean = str(tag or "").strip()
    if not clean:
        raise ValueError("Tag cannot be empty.")
    if any(ch in FORBIDDEN_TAG_CHARS for ch in clean):
        raise ValueError(
            f"Tag {clean!r} cannot contain operator characters {sorted(FORBIDDEN_TAG_CHARS)}."
        )
    if len(clean) > MAX_TAG_LEN:
        raise ValueError(f"Tag {clean!r} is too long (max {MAX_TAG_LEN} chars).")
    return clean


def normalize_world(world: str | None, default_world: str) -> str:
    clean = (world or default_world or "daily").strip()
    if not clean:
        clean = "daily"
    if len(clean) > MAX_WORLD_LEN:
        raise ValueError(f"world is too long (max {MAX_WORLD_LEN} chars).")
    return clean


def extract_cjk_search_tokens(query: str) -> list[str]:
    """Extract deduplicated CJK + ASCII search tokens while preserving tail phrases in long queries."""
    cjk_phrases: list[str] = []
    cjk_bigrams: list[str] = []
    ascii_tokens: list[str] = []
    seen: set[str] = set()

    def _push(bucket: list[str], tok: str) -> None:
        t = tok.strip().lower()
        if len(t) < 2 or t in seen or t in _CJK_WEAK_BIGRAMS:
            return
        seen.add(t)
        bucket.append(t)

    for seg in _CJK_SPLIT_RE.split(query):
        for run_m in _CJK_RUN_RE.finditer(seg):
            run = run_m.group(0)
            n = len(run)
            if n < 2:
                continue
            if n <= 4:
                _push(cjk_phrases, run)
            if n >= 3:
                for i in range(n - 1):
                    _push(cjk_bigrams, run[i : i + 2])

    for m in _ASCII_TOKEN_RE.finditer(query):
        _push(ascii_tokens, m.group(0))
        for sub in _ASCII_SUBPART_RE.findall(m.group(0)):
            if len(sub) >= 2:
                _push(ascii_tokens, sub)

    # Prioritize 3-4 char phrases + tail/head bigrams + bounded ASCII so long tech prefixes never drown out the end.
    def _head_tail(items: list[str], cap: int) -> list[str]:
        if len(items) <= cap:
            return items
        half = cap // 2
        return items[:half] + items[-(cap - half) :]

    selected_cjk = _head_tail(cjk_phrases, 14) + _head_tail(cjk_bigrams, 14)
    selected_ascii = _head_tail(ascii_tokens, 8)
    return selected_cjk + selected_ascii


def build_fts_terms(text: str | None) -> str:
    """Convert mixed Chinese + ASCII text into deterministic FTS5 unicode61 token stream."""
    if not text:
        return ""
    out: list[str] = []
    raw = str(text)
    for m in re.finditer(r"[\u4e00-\u9fff]+|[A-Za-z0-9][A-Za-z0-9_.-]*", raw):
        seg = m.group(0)
        if _HAS_CJK_RE.match(seg):
            n = len(seg)
            if n == 1:
                out.append(seg)
            else:
                for i in range(n - 1):
                    out.append(seg[i : i + 2])
        else:
            low = seg.lower()
            parts = _ASCII_SUBPART_RE.findall(low)
            if parts:
                joined = "".join(parts)
                if len(parts) > 1:
                    out.append(joined)
                out.extend(parts)
    return " ".join(out)


def _fts_phrase_for_term(term: str) -> str | None:
    tokens = build_fts_terms(term).split()
    if not tokens:
        return None
    escaped = [t.replace('"', "") for t in tokens if t.replace('"', "")]
    if not escaped:
        return None
    if len(escaped) == 1:
        return f'"{escaped[0]}"'
    return '"' + " ".join(escaped) + '"'


def apply_sqlite_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")


def parse_tag_filter_sql(tag_expr: str) -> tuple[str, list[Any]]:
    """Parse tag filter expression (`A`, `A & B`, `A | B`) into a `memory_tags` subquery."""
    has_and = "&" in tag_expr
    has_or = "|" in tag_expr
    if has_and and has_or:
        raise ValueError("Tag filter cannot mix & and |. Use one operator per tag expression.")

    if has_or:
        parts = [p.strip() for p in tag_expr.split("|")]
        mode = "OR"
    elif has_and:
        parts = [p.strip() for p in tag_expr.split("&")]
        mode = "AND"
    else:
        parts = [tag_expr.strip()]
        mode = "AND"

    parts = list(dict.fromkeys(p for p in parts if p))
    if not parts:
        raise ValueError("Tag filter expression is empty.")

    placeholders = ",".join("?" for _ in parts)
    if mode == "AND":
        subq = (
            f"SELECT memory_id FROM memory_tags "
            f"WHERE tag IN ({placeholders}) "
            f"GROUP BY memory_id "
            f"HAVING COUNT(DISTINCT tag) = ?"
        )
        return subq, [*parts, len(parts)]

    subq = f"SELECT DISTINCT memory_id FROM memory_tags WHERE tag IN ({placeholders})"
    return subq, list(parts)


class NativeMemoryStore:
    """Self-owned SQLite + FTS5 connection wrapper for a single profile memory DB."""

    def __init__(
        self,
        db_path: Path,
        *,
        session_id: str,
        host: str = "antigravity",
        create_if_missing: bool = False,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.session_id = session_id
        self.host = host
        if not create_if_missing and not self.db_path.is_file():
            raise FileNotFoundError(
                f"Profile database not initialized: {self.db_path}. "
                "Run `ensure_initialized()` / `init-profile` first."
            )
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # Explicit manual transaction control (`isolation_level=None`) paired with `begin_immediate()`
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        apply_sqlite_pragmas(self.conn)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def __enter__(self) -> "NativeMemoryStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def init_schema(self) -> None:
        self.conn.executescript(NATIVE_SCHEMA_SQL)
        # Non-destructive column upgrade for v2.0.0 DBs lacking `embedding_doc_hash`
        emb_cols = {
            r["name"] for r in self.conn.execute("PRAGMA table_info(memory_embeddings)").fetchall()
        }
        with begin_immediate(self.conn):
            if "embedding_doc_hash" not in emb_cols:
                self.conn.execute(
                    "ALTER TABLE memory_embeddings ADD COLUMN embedding_doc_hash TEXT NOT NULL DEFAULT ''"
                )
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('engine', ?)",
                (ENGINE_NAME,),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('boot_revision', '1')"
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('db_uuid', ?)",
                (uuid.uuid4().hex,),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('db_generation', '1')"
            )

    def touch_session(self) -> None:
        now = utc_now()
        with begin_immediate(self.conn):
            self.conn.execute(
                """
                INSERT INTO memory_sessions (session_id, host, created_at, last_active_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    host = excluded.host,
                    last_active_at = excluded.last_active_at
                """,
                (self.session_id, self.host, now, now),
            )

    def get_kv(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM memory_kv WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def get_boot_revision(self) -> int:
        val = self.get_kv("boot_revision", "1")
        return int(val) if val.isdigit() else 1

    def bump_boot_revision(self) -> int:
        with begin_immediate(self.conn):
            return self.bump_boot_revision_in_tx()

    def bump_boot_revision_in_tx(self) -> int:
        cur = self.get_boot_revision()
        nxt = cur + 1
        self.conn.execute(
            "INSERT INTO memory_kv (key, value) VALUES ('boot_revision', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(nxt),),
        )
        return nxt

    def get_db_generation(self) -> int:
        val = self.get_kv("db_generation", "1")
        return int(val) if val.isdigit() else 1

    def bump_db_generation(self) -> int:
        with begin_immediate(self.conn):
            cur = self.get_db_generation()
            nxt = cur + 1
            self.conn.execute(
                "INSERT INTO memory_kv (key, value) VALUES ('db_generation', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(nxt),),
            )
            return nxt

    def resolve_id(self, id_or_name: str | int) -> int:
        if isinstance(id_or_name, bool):
            raise ValueError("Invalid memory identifier (boolean).")
        if isinstance(id_or_name, int):
            row = self.conn.execute("SELECT id FROM memories WHERE id = ?", (id_or_name,)).fetchone()
            if row is None:
                raise KeyError(f"Memory ID {id_or_name} not found.")
            return int(row["id"])

        raw = str(id_or_name or "").strip()
        if not raw:
            raise ValueError("Memory ID or name cannot be empty.")

        if raw.isdigit():
            mid = int(raw)
            row = self.conn.execute("SELECT id FROM memories WHERE id = ?", (mid,)).fetchone()
            if row is None:
                raise KeyError(f"Memory ID {mid} not found.")
            return int(row["id"])

        row = self.conn.execute("SELECT memory_id FROM memory_aliases WHERE alias = ?", (raw,)).fetchone()
        if row is not None:
            return int(row["memory_id"])

        row = self.conn.execute("SELECT id FROM memories WHERE name = ?", (raw,)).fetchone()
        if row is not None:
            return int(row["id"])

        raise KeyError(f"Memory {raw!r} not found.")

    def get_ids_by_tag_expr(self, tag_expr: str) -> set[int]:
        subq, params = parse_tag_filter_sql(tag_expr)
        rows = self.conn.execute(subq, params).fetchall()
        return {int(r[0]) for r in rows}

    def sync_fts_row_in_tx(self, memory_id: int) -> None:
        """Upsert one memory's FTS5 row inside the caller's open SQLite write transaction."""
        row = self.conn.execute(
            "SELECT id, name, cue_text, content FROM memories WHERE id = ?",
            (memory_id,),
        ).fetchone()
        self.conn.execute("DELETE FROM memory_fts WHERE rowid = ?", (memory_id,))
        if row is None:
            return
        alias_rows = self.conn.execute(
            "SELECT alias FROM memory_aliases WHERE memory_id = ? AND alias != ? ORDER BY alias",
            (memory_id, row["name"]),
        ).fetchall()
        aliases_text = " ".join(str(r["alias"]) for r in alias_rows)
        self.conn.execute(
            "INSERT INTO memory_fts (rowid, name_terms, alias_terms, cue_terms, content_terms) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                memory_id,
                build_fts_terms(row["name"]),
                build_fts_terms(aliases_text),
                build_fts_terms(row["cue_text"]),
                build_fts_terms(row["content"]),
            ),
        )

    def rebuild_all_fts(self) -> int:
        """Atomically rebuild the entire FTS5 inverted index inside ONE `BEGIN IMMEDIATE` transaction."""
        with begin_immediate(self.conn):
            rows = self.conn.execute(
                "SELECT id, name, cue_text, content FROM memories ORDER BY id"
            ).fetchall()
            aliases_by_id: dict[int, list[str]] = {}
            for ar in self.conn.execute(
                "SELECT memory_id, alias FROM memory_aliases WHERE is_primary = 0 ORDER BY memory_id, alias"
            ).fetchall():
                aliases_by_id.setdefault(int(ar["memory_id"]), []).append(str(ar["alias"]))

            self.conn.execute("DELETE FROM memory_fts")
            for r in rows:
                mid = int(r["id"])
                aliases_text = " ".join(a for a in aliases_by_id.get(mid, []) if a != r["name"])
                self.conn.execute(
                    "INSERT INTO memory_fts (rowid, name_terms, alias_terms, cue_terms, content_terms) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        mid,
                        build_fts_terms(r["name"]),
                        build_fts_terms(aliases_text),
                        build_fts_terms(r["cue_text"]),
                        build_fts_terms(r["content"]),
                    ),
                )
            return len(rows)

    def log_action(
        self,
        command: str,
        *,
        memory_id: int | None = None,
        memory_name: str | None = None,
        sub_action: str | None = None,
        success: int = 1,
    ) -> None:
        with begin_immediate(self.conn):
            self.log_action_in_tx(
                command,
                memory_id=memory_id,
                memory_name=memory_name,
                sub_action=sub_action,
                success=success,
            )

    def log_action_in_tx(
        self,
        command: str,
        *,
        memory_id: int | None = None,
        memory_name: str | None = None,
        sub_action: str | None = None,
        success: int = 1,
    ) -> None:
        self.conn.execute(
            "INSERT INTO memory_audit_log "
            "(session_id, timestamp, command, memory_id, memory_name, sub_action, success) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.session_id, utc_now(), command, memory_id, memory_name, sub_action, int(success)),
        )

    # ── Meta & Read Helpers ──────────────────────────────────────────────────

    @staticmethod
    def row_to_meta(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "kind": row["kind"],
            "world": row["world"],
            "source": row["source"],
            "host": row["host"],
            "occurred_at": row["occurred_at"],
            "confidence": row["confidence"],
            "visibility": row["visibility"],
            "importance": row["importance"],
            "revision": int(row["revision"]),
            "archived": bool(row["archived"]),
            "cue_text": row["cue_text"] or "",
            "updated_at": row["updated_at"],
        }

    def get_tags_and_aliases(self, memory_ids: list[int]) -> tuple[dict[int, list[str]], dict[int, list[str]]]:
        if not memory_ids:
            return {}, {}
        ph = ",".join("?" * len(memory_ids))
        tags_by_id: dict[int, list[str]] = {}
        for tr in self.conn.execute(
            f"SELECT memory_id, tag FROM memory_tags WHERE memory_id IN ({ph}) ORDER BY memory_id, tag",
            memory_ids,
        ).fetchall():
            tags_by_id.setdefault(int(tr["memory_id"]), []).append(str(tr["tag"]))

        aliases_by_id: dict[int, list[str]] = {}
        for ar in self.conn.execute(
            f"SELECT memory_id, alias, is_primary FROM memory_aliases "
            f"WHERE memory_id IN ({ph}) ORDER BY memory_id, alias",
            memory_ids,
        ).fetchall():
            if not ar["is_primary"]:
                aliases_by_id.setdefault(int(ar["memory_id"]), []).append(str(ar["alias"]))
        return tags_by_id, aliases_by_id

    def get_suggested_transitions(
        self, memory_id: int, *, focal_world: str | None = None, limit: int = 8
    ) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT mt.to_memory_id, m.name, m.cue_text, m.world, mt.weight "
            "FROM memory_transitions mt "
            "JOIN memories m ON m.id = mt.to_memory_id "
            "WHERE mt.from_memory_id = ? AND m.archived = 0 "
            "ORDER BY mt.weight DESC, mt.to_memory_id ASC LIMIT ?",
            (memory_id, limit),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item: dict[str, Any] = {
                "id": int(r["to_memory_id"]),
                "name": str(r["name"]),
                "when_to_read": str(r["cue_text"] or ""),
                "world": str(r["world"]),
                "weight": round(float(r["weight"]), 3),
            }
            if focal_world is not None:
                item["same_world"] = str(r["world"]) == focal_world
            out.append(item)
        return out

    def read_memory_record(self, id_or_name: str | int, *, suggestion_limit: int = 6) -> dict[str, Any]:
        mid = self.resolve_id(id_or_name)
        row = self.conn.execute("SELECT * FROM memories WHERE id = ?", (mid,)).fetchone()
        if row is None:
            raise KeyError(f"Memory {id_or_name!r} not found.")
        tags_map, aliases_map = self.get_tags_and_aliases([mid])
        return {
            "id": mid,
            "name": str(row["name"]),
            "when_to_read": str(row["cue_text"] or ""),
            "content": str(row["content"] or ""),
            "role": "plain",
            "tags": tags_map.get(mid, []),
            "aliases": aliases_map.get(mid, []),
            "meta": self.row_to_meta(row),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "is_boot": bool(row["is_boot"]),
            "suggested_next": self.get_suggested_transitions(
                mid, focal_world=str(row["world"]), limit=suggestion_limit
            ),
        }

    # ── Co-Read Transitions & Recent Mutations ───────────────────────────────

    def record_transition(self, to_ids: list[int]) -> None:
        """Record implicit co-read attention transitions A -> B across explicit reads."""
        if ":ephemeral-" in self.session_id:
            return
        unique_to = list(dict.fromkeys(int(x) for x in to_ids))
        if not unique_to:
            return

        ph_cmd = ",".join("?" for _ in _READ_COMMANDS)
        recent_reads = self.conn.execute(
            f"SELECT id, memory_id, timestamp, sub_action FROM memory_audit_log "
            f"WHERE command IN ({ph_cmd}) AND success = 1 AND session_id = ? AND memory_id IS NOT NULL "
            f"ORDER BY id DESC LIMIT 60",
            (*_READ_COMMANDS, self.session_id),
        ).fetchall()
        if not recent_reads:
            return

        now_time = datetime.now(timezone.utc)
        last_time = now_time
        reads: list[tuple[list[int], Any]] = []
        for row in recent_reads:
            try:
                row_time = datetime.fromisoformat(row["timestamp"])
            except Exception:
                continue
            if (last_time - row_time).total_seconds() > 30 * 60:
                break
            last_time = row_time
            key = row["sub_action"] or row["id"]
            if reads and reads[-1][1] == key:
                reads[-1][0].append(int(row["memory_id"]))
            else:
                reads.append(([int(row["memory_id"])], key))

        sources: list[tuple[int, float]] = []
        used: set[int] = set(unique_to)
        n_reads = 0
        for members, _ in reads:
            fresh = [m for m in dict.fromkeys(members) if m not in used]
            if not fresh:
                continue
            used.update(fresh)
            sources.extend((m, 0.5**n_reads) for m in fresh)
            n_reads += 1
            if n_reads == 3:
                break

        if not sources:
            return

        now_str = utc_now()
        delta_base = _AUTO_TRANSITION_STEP / len(unique_to)
        with begin_immediate(self.conn):
            for from_id, relevance in sources:
                exists = self.conn.execute(
                    "SELECT 1 FROM memories WHERE id = ?", (from_id,)
                ).fetchone()
                if not exists:
                    continue
                self.conn.execute(
                    "UPDATE memory_transitions SET weight = weight * ? WHERE from_memory_id = ?",
                    (_DECAY_GAMMA**relevance, from_id),
                )
                self.conn.execute(
                    "DELETE FROM memory_transitions WHERE from_memory_id = ? AND weight < ?",
                    (from_id, _PRUNING_THRESHOLD),
                )
                for to_id in unique_to:
                    if to_id == from_id:
                        continue
                    to_exists = self.conn.execute(
                        "SELECT 1 FROM memories WHERE id = ?", (to_id,)
                    ).fetchone()
                    if not to_exists:
                        continue
                    cur = self.conn.execute(
                        "SELECT weight FROM memory_transitions "
                        "WHERE from_memory_id = ? AND to_memory_id = ?",
                        (from_id, to_id),
                    ).fetchone()
                    w0 = float(cur["weight"]) if cur else 0.0
                    new_w = w0 + delta_base * relevance
                    self.conn.execute(
                        """
                        INSERT INTO memory_transitions
                            (from_memory_id, to_memory_id, weight, last_accessed_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(from_memory_id, to_memory_id) DO UPDATE SET
                            weight = excluded.weight,
                            last_accessed_at = excluded.last_accessed_at
                        """,
                        (from_id, to_id, new_w, now_str),
                    )

    def recent_mutations(self, limit: int = 8) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 20))
        ph = ",".join("?" for _ in _MUTATING_COMMANDS)
        rows = self.conn.execute(
            f"""
            SELECT a.memory_id, a.timestamp AS last_at,
                   m.name, m.cue_text, m.kind, m.world, m.archived
            FROM memory_audit_log a
            JOIN (
                SELECT memory_id, MAX(id) AS max_id
                FROM memory_audit_log
                WHERE success = 1 AND memory_id IS NOT NULL AND command IN ({ph})
                GROUP BY memory_id
            ) last ON last.max_id = a.id
            JOIN memories m ON m.id = a.memory_id
            WHERE m.archived = 0
            ORDER BY a.id DESC
            LIMIT ?
            """,
            (*_MUTATING_COMMANDS, limit),
        ).fetchall()

        if rows:
            return [
                {
                    "id": int(r["memory_id"]),
                    "name": str(r["name"]),
                    "last_at": str(r["last_at"]),
                    "when_to_read": str(r["cue_text"] or ""),
                    "kind": str(r["kind"]),
                    "world": str(r["world"]),
                }
                for r in rows
            ]

        fb = self.conn.execute(
            "SELECT id, name, updated_at, cue_text, kind, world "
            "FROM memories WHERE archived = 0 ORDER BY updated_at DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "name": str(r["name"]),
                "last_at": str(r["updated_at"]),
                "when_to_read": str(r["cue_text"] or ""),
                "kind": str(r["kind"]),
                "world": str(r["world"]),
            }
            for r in fb
        ]

    # ── Native Pre-Filtered FTS5 + CJK Hybrid Keyword Search ─────────────────

    @staticmethod
    def _build_memory_filter_sql(
        *,
        world: str | None,
        kind: str | None,
        include_archived: bool,
        tag_expr: str | None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if not include_archived:
            clauses.append("m.archived = 0")
        if world is not None:
            clauses.append("m.world = ?")
            params.append(world)
        if kind is not None:
            clauses.append("m.kind = ?")
            params.append(kind)
        if tag_expr:
            subq, tag_params = parse_tag_filter_sql(tag_expr)
            clauses.append(f"m.id IN ({subq})")
            params.extend(tag_params)
        return (" AND ".join(clauses) if clauses else "1=1"), params

    def _run_like_filtered_search(
        self,
        terms: list[str],
        *,
        where_sql: str,
        where_params: list[Any],
        limit: int,
    ) -> list[sqlite3.Row]:
        likes = [
            "%" + t.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            for t in terms
        ]
        cond_parts = [
            "(m.name LIKE ? ESCAPE '\\' OR m.cue_text LIKE ? ESCAPE '\\' OR m.content LIKE ? ESCAPE '\\' "
            "OR EXISTS (SELECT 1 FROM memory_aliases a WHERE a.memory_id = m.id AND a.alias LIKE ? ESCAPE '\\'))"
            for _ in terms
        ]
        params: list[Any] = list(where_params)
        for lk in likes:
            params.extend([lk, lk, lk, lk])
        return self.conn.execute(
            f"SELECT m.id, m.name, m.cue_text, m.content, 0.0 AS rank_score "
            f"FROM memories m WHERE ({where_sql}) AND {' AND '.join(cond_parts)} "
            f"ORDER BY m.id ASC LIMIT ?",
            [*params, max(limit * 4, 80)],
        ).fetchall()

    def _run_fts_exact_search(
        self,
        clean_query: str,
        *,
        where_sql: str,
        where_params: list[Any],
        limit: int,
    ) -> tuple[dict[int, float], dict[int, str]]:
        """Pre-filtered all-terms keyword search backed by FTS5 BM25 + exact field attribution."""
        terms = list(dict.fromkeys(clean_query.split()))
        if not terms:
            return {}, {}

        is_single_char = len(terms) == 1 and len(terms[0]) == 1
        is_unspaced_long_cjk = (
            len(terms) == 1 and len(clean_query) >= 4 and bool(_HAS_CJK_RE.search(clean_query))
        )

        candidate_rows: list[sqlite3.Row] = []
        if is_single_char:
            # Single-character queries always use bounded pre-filtered substring search so
            # adding a standalone 1-char entry never masks multi-char entries containing that char.
            candidate_rows = self._run_like_filtered_search(
                terms, where_sql=where_sql, where_params=where_params, limit=limit
            )
        else:
            fts_parts: list[str] = []
            can_use_fts = True
            for t in terms:
                expr = _fts_phrase_for_term(t)
                if not expr:
                    can_use_fts = False
                    break
                fts_parts.append(expr)

            if can_use_fts and fts_parts:
                match_expr = " ".join(fts_parts)
                try:
                    candidate_rows = self.conn.execute(
                        f"""
                        SELECT m.id, m.name, m.cue_text, m.content,
                               bm25(memory_fts, 4.0, 3.5, 2.0, 1.0) AS rank_score
                        FROM memory_fts
                        JOIN memories m ON m.id = memory_fts.rowid
                        WHERE memory_fts MATCH ? AND ({where_sql})
                        ORDER BY rank_score ASC, m.id ASC
                        LIMIT ?
                        """,
                        [match_expr, *where_params, max(limit * 4, 80)],
                    ).fetchall()
                except sqlite3.OperationalError:
                    candidate_rows = []

            # Skip wasteful full-table LIKE for unspaced natural CJK sentences (handled by FTS5 CJK stage)
            if not candidate_rows and not is_unspaced_long_cjk:
                candidate_rows = self._run_like_filtered_search(
                    terms, where_sql=where_sql, where_params=where_params, limit=limit
                )

        if not candidate_rows:
            return {}, {}

        cids = [int(r["id"]) for r in candidate_rows]
        _, aliases_by_id = self.get_tags_and_aliases(cids)
        terms_lower = [t.lower() for t in terms]
        q_lower = clean_query.lower()

        scored: list[tuple[int, int, int, str]] = []
        for r in candidate_rows:
            mid = int(r["id"])
            name_s = str(r["name"] or "")
            cue_s = str(r["cue_text"] or "")
            body_s = str(r["content"] or "")
            aliases_list = aliases_by_id.get(mid, [])

            combined_l = f"{name_s}\n{' '.join(aliases_list)}\n{cue_s}\n{body_s}".lower()
            if not all(t in combined_l for t in terms_lower):
                continue

            name_l = name_s.lower()
            best_rank = 4
            best_text = body_s
            if any(t in name_l for t in terms_lower):
                if name_l == q_lower:
                    best_rank = 0
                elif name_l.startswith(q_lower):
                    best_rank = 1
                else:
                    best_rank = 2
                best_text = name_s
            else:
                for al in aliases_list:
                    al_l = al.lower()
                    if any(t in al_l for t in terms_lower):
                        r_al = 0 if al_l == q_lower else (1 if al_l.startswith(q_lower) else 2)
                        if r_al < best_rank:
                            best_rank = r_al
                            best_text = al
                if best_rank > 3 and any(t in cue_s.lower() for t in terms_lower):
                    best_rank = 3
                    best_text = cue_s

            hit_count = sum(combined_l.count(t) for t in terms_lower)
            first_term = next((t for t in terms if t.lower() in best_text.lower()), terms[0])
            snip = best_text if best_rank <= 2 else snippet_around(best_text, first_term, 160)
            scored.append((best_rank, -hit_count, mid, snip))

        scored.sort(key=lambda x: (x[0], x[1], x[2]))
        kw_scores: dict[int, float] = {}
        kw_snippets: dict[int, str] = {}
        for idx, (_br, _hc, mid, snip) in enumerate(scored[:limit]):
            kw_scores[mid] = max(0.25, 0.65 - min(idx, 30) * 0.012)
            kw_snippets[mid] = snip
        return kw_scores, kw_snippets

    def _run_fts_cjk_sentence_search(
        self,
        clean_query: str,
        *,
        where_sql: str,
        where_params: list[Any],
        limit: int,
    ) -> tuple[dict[int, float], dict[int, str]]:
        """Pre-filtered FTS5-indexed CJK token retrieval for natural unspaced Chinese sentences."""
        tokens = extract_cjk_search_tokens(clean_query)
        if not tokens:
            return {}, {}

        fts_or_parts: list[str] = []
        for tok in tokens[:28]:
            expr = _fts_phrase_for_term(tok)
            if expr and expr not in fts_or_parts:
                fts_or_parts.append(expr)
        if not fts_or_parts:
            return {}, {}

        match_expr = " OR ".join(fts_or_parts)
        try:
            rows = self.conn.execute(
                f"""
                SELECT m.id, m.name, m.cue_text, m.content,
                       bm25(memory_fts, 4.0, 3.5, 2.0, 1.0) AS rank_score
                FROM memory_fts
                JOIN memories m ON m.id = memory_fts.rowid
                WHERE memory_fts MATCH ? AND ({where_sql})
                ORDER BY rank_score ASC, m.id ASC
                LIMIT ?
                """,
                [match_expr, *where_params, max(limit * 4, 80)],
            ).fetchall()
        except sqlite3.OperationalError:
            return {}, {}

        if not rows:
            return {}, {}

        cids = [int(r["id"]) for r in rows]
        _, aliases_by_id = self.get_tags_and_aliases(cids)

        distinct_token_count = len(tokens)
        min_hits = 2 if distinct_token_count >= 4 else 1

        scored: list[tuple[float, int, str]] = []
        for r in rows:
            mid = int(r["id"])
            name_l = str(r["name"] or "").lower()
            alias_l = " ".join(aliases_by_id.get(mid, [])).lower()
            cue_l = str(r["cue_text"] or "").lower()
            body_l = str(r["content"] or "").lower()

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

            unique_core = [
                t
                for t in matched_tokens
                if not any(other != t and t in other for other in matched_tokens)
            ]
            if distinct_token_count >= 5 and len(unique_core) < 2 and max(len(t) for t in unique_core) < 3:
                continue

            coverage = min(1.0, len(matched_tokens) / max(1, min(distinct_token_count, 6)))
            field_bonus = min(0.10, (weight_sum / max(1, len(matched_tokens)) - 1.0) * 0.08)
            kw_score = min(0.60, 0.24 + 0.30 * coverage + max(0.0, field_bonus))

            src_text = (
                str(r["content"] or "")
                if first_match_field == "body"
                else (
                    str(r["cue_text"] or "")
                    if first_match_field == "cue"
                    else str(r["content"] or r["name"] or "")
                )
            )
            snip = snippet_around(src_text, first_match_tok, 160)
            scored.append((kw_score, mid, snip))

        scored.sort(key=lambda x: (-x[0], x[1]))
        out_scores: dict[int, float] = {}
        out_snippets: dict[int, str] = {}
        for sc, mid, snip in scored[:limit]:
            out_scores[mid] = sc
            out_snippets[mid] = snip
        return out_scores, out_snippets

    def search_keyword_fts(
        self,
        clean_query: str,
        *,
        tag_expr: str | None = None,
        world: str | None = None,
        kind: str | None = None,
        include_archived: bool = False,
        limit: int = 40,
    ) -> tuple[dict[int, float], dict[int, str]]:
        """Pre-filtered exact FTS5 + CJK sentence FTS5 retrieval."""
        where_sql, where_params = self._build_memory_filter_sql(
            world=world, kind=kind, include_archived=include_archived, tag_expr=tag_expr
        )
        kw_scores, kw_snippets = self._run_fts_exact_search(
            clean_query, where_sql=where_sql, where_params=where_params, limit=limit
        )
        if _HAS_CJK_RE.search(clean_query) and len(clean_query) >= 4 and len(kw_scores) < limit:
            fb_scores, fb_snips = self._run_fts_cjk_sentence_search(
                clean_query, where_sql=where_sql, where_params=where_params, limit=limit
            )
            for mid, sc in fb_scores.items():
                if mid not in kw_scores or sc > kw_scores[mid]:
                    kw_scores[mid] = sc
                if mid not in kw_snippets and mid in fb_snips:
                    kw_snippets[mid] = fb_snips[mid]
        return kw_scores, kw_snippets

    # ── Snapshots (Human Review & Atomic Transactional Rollback) ─────────────

    def capture_creation_snapshot_in_tx(
        self, memory_id: int, memory_name: str, *, base_revision: int = 1
    ) -> None:
        now = utc_now()
        for field in ("content", "when_to_read"):
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_snapshots "
                "(memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                "VALUES (?, ?, ?, NULL, 1, ?, ?)",
                (memory_id, memory_name, field, base_revision, now),
            )

    def capture_field_snapshot_in_tx(
        self,
        memory_id: int,
        memory_name: str,
        field: str,
        original_value: str | None,
        *,
        base_revision: int,
    ) -> None:
        if field not in ("content", "when_to_read"):
            return
        self.conn.execute(
            "INSERT OR IGNORE INTO memory_snapshots "
            "(memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
            "VALUES (?, ?, ?, ?, 0, ?, ?)",
            (memory_id, memory_name, field, original_value, base_revision, utc_now()),
        )

    def list_snapshots(self, default_world: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT s.id AS snap_id, s.memory_id, s.memory_name AS snap_name,
                   s.field, s.original_value, s.is_creation, s.base_revision,
                   s.created_at AS snap_created_at,
                   m.id AS live_id, m.name AS live_name, m.content AS live_content,
                   m.cue_text AS live_cue, m.revision AS live_revision,
                   m.world AS live_world, m.kind AS live_kind
            FROM memory_snapshots s
            LEFT JOIN memories m ON m.id = s.memory_id
            ORDER BY s.memory_id ASC, s.id ASC
            """
        ).fetchall()
        if not rows:
            return []

        grouped: dict[int, list[sqlite3.Row]] = {}
        for r in rows:
            grouped.setdefault(int(r["memory_id"]), []).append(r)

        items: list[dict[str, Any]] = []
        for mid, snap_rows in grouped.items():
            first = snap_rows[0]
            is_deleted = first["live_id"] is None
            is_creation = any(int(r["is_creation"]) == 1 for r in snap_rows)
            name = str(first["live_name"]) if not is_deleted else str(first["snap_name"])
            cur_content = str(first["live_content"] or "") if not is_deleted else None
            cur_cue = str(first["live_cue"] or "") if not is_deleted else None

            changes: list[dict[str, Any]] = []
            for r in snap_rows:
                fld = str(r["field"])
                changes.append(
                    {
                        "field": fld,
                        "original_value": r["original_value"],
                        "current_value": cur_content if fld == "content" else cur_cue,
                        "created_at": str(r["snap_created_at"]),
                    }
                )

            items.append(
                {
                    "concept_id": mid,
                    "concept_name": name,
                    "role": None if is_deleted else "plain",
                    "is_deleted": is_deleted,
                    "is_creation": is_creation,
                    "changes": changes,
                    "created_at": str(first["snap_created_at"]),
                    "revision": int(first["live_revision"]) if not is_deleted else int(first["base_revision"]),
                    "base_revision": int(first["base_revision"]),
                    "world": str(first["live_world"]) if not is_deleted else default_world,
                    "kind": str(first["live_kind"]) if not is_deleted else "episode",
                }
            )
        return items

    def approve_snapshots(
        self, memory_id: int, *, expected_revision: int | None = None
    ) -> tuple[str, str]:
        with begin_immediate(self.conn):
            snap_row = self.conn.execute(
                "SELECT memory_name, base_revision FROM memory_snapshots WHERE memory_id = ? LIMIT 1",
                (memory_id,),
            ).fetchone()
            if snap_row is None:
                raise ValueError(f"No pending snapshots found for memory ID {memory_id}.")
            live_row = self.conn.execute(
                "SELECT revision, name FROM memories WHERE id = ?", (memory_id,)
            ).fetchone()
            current_rev = int(live_row["revision"]) if live_row else int(snap_row["base_revision"])
            if expected_revision is not None and int(expected_revision) != current_rev:
                raise ValueError(
                    f"Revision conflict while approving review for memory {memory_id}: "
                    f"expected {expected_revision}, current is {current_rev}."
                )
            cname = str(live_row["name"]) if live_row else str(snap_row["memory_name"])
            self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
            self.log_action_in_tx("review_approve", memory_id=memory_id, memory_name=cname)
            return cname, f"Success. Approved changes for memory '{cname}' (id={memory_id})."

    def rollback_snapshots(
        self,
        memory_id: int,
        *,
        default_world: str,
        expected_revision: int | None = None,
        protect_boot_anchors: bool = False,
        allow_boot_mutation: bool = False,
    ) -> dict[str, Any]:
        """Atomically roll back pending snapshots inside `BEGIN IMMEDIATE`, clearing stale vectors."""
        with begin_immediate(self.conn):
            snap_rows = self.conn.execute(
                "SELECT id, memory_name, field, original_value, is_creation, base_revision "
                "FROM memory_snapshots WHERE memory_id = ?",
                (memory_id,),
            ).fetchall()
            if not snap_rows:
                raise ValueError(f"No pending snapshots found for memory ID {memory_id}.")

            snap_name = str(snap_rows[0]["memory_name"])
            is_creation = any(int(r["is_creation"]) == 1 for r in snap_rows)
            live = self.conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
            current_rev = int(live["revision"]) if live else int(snap_rows[0]["base_revision"])
            if expected_revision is not None and int(expected_revision) != current_rev:
                raise ValueError(
                    f"Revision conflict while rolling back memory {memory_id}: "
                    f"expected {expected_revision}, current is {current_rev}."
                )

            if (
                live is not None
                and is_creation
                and protect_boot_anchors
                and bool(live["is_boot"])
                and not allow_boot_mutation
            ):
                raise ValueError(
                    f"Memory {memory_id} ({live['name']!r}) is a protected boot anchor; "
                    "pass allow_boot_mutation=True to roll back its creation."
                )

            now = utc_now()
            deleted = False
            reembed_doc: str | None = None
            final_name = snap_name
            final_rev = current_rev

            if live is None:
                if is_creation:
                    self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
                    deleted = True
                else:
                    c_row = next((r for r in snap_rows if r["field"] == "content"), None)
                    q_row = next((r for r in snap_rows if r["field"] == "when_to_read"), None)
                    orig_content = (c_row["original_value"] if c_row else "") or ""
                    orig_cue = (q_row["original_value"] if q_row else "") or ""
                    chash = content_hash(snap_name, orig_content, default_world)
                    self.conn.execute(
                        """
                        INSERT INTO memories (
                            id, name, content, cue_text, kind, world, source, host,
                            occurred_at, confidence, visibility, importance, revision,
                            archived, is_boot, content_hash, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, 'episode', ?, 'conversation', ?, NULL,
                                  'confirmed', 'persona_private', 'medium', 1, 0, 0, ?, ?, ?)
                        """,
                        (memory_id, snap_name, orig_content, orig_cue, default_world, self.host, chash, now, now),
                    )
                    self.conn.execute(
                        "INSERT OR IGNORE INTO memory_aliases (alias, memory_id, is_primary) VALUES (?, ?, 1)",
                        (snap_name, memory_id),
                    )
                    self.sync_fts_row_in_tx(memory_id)
                    self.conn.execute("DELETE FROM memory_embeddings WHERE memory_id = ?", (memory_id,))
                    self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
                    final_rev = 1
                    reembed_doc = embedding_document(snap_name, orig_cue, orig_content)
            elif is_creation:
                self.conn.execute("DELETE FROM memory_fts WHERE rowid = ?", (memory_id,))
                self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
                self.conn.execute("DELETE FROM memories WHERE id = ?", (memory_id,))
                deleted = True
            else:
                final_name = str(live["name"])
                next_content = str(live["content"] or "")
                next_cue = str(live["cue_text"] or "")
                for r in snap_rows:
                    if r["field"] == "content":
                        next_content = str(r["original_value"] or "")
                    elif r["field"] == "when_to_read":
                        next_cue = str(r["original_value"] or "")
                world = str(live["world"] or default_world)
                final_rev = current_rev + 1
                chash = content_hash(final_name, next_content, world)
                cur = self.conn.execute(
                    "UPDATE memories SET content = ?, cue_text = ?, revision = ?, "
                    "content_hash = ?, updated_at = ? WHERE id = ? AND revision = ?",
                    (next_content, next_cue, final_rev, chash, now, memory_id, current_rev),
                )
                if cur.rowcount != 1:
                    raise ValueError(
                        f"Revision conflict while rolling back memory {memory_id}: concurrent write detected."
                    )
                self.sync_fts_row_in_tx(memory_id)
                # Clear potentially stale embedding inside the same transaction so offline/failed ONNX never leaves stale vectors
                self.conn.execute("DELETE FROM memory_embeddings WHERE memory_id = ?", (memory_id,))
                self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
                reembed_doc = embedding_document(final_name, next_cue, next_content)

            self.log_action_in_tx("review_rollback", memory_id=memory_id, memory_name=final_name)
            self.bump_boot_revision_in_tx()

        return {
            "concept_name": final_name,
            "deleted": deleted,
            "revision": final_rev,
            "reembed_doc": reembed_doc,
            "message": f"Success. Rolled back changes for memory '{final_name}' (id={memory_id}).",
        }
