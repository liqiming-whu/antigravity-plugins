"""Zero-Horon native SQLite + FTS5 storage and retrieval kernel for Persona Memory v2.1.0.

Key properties:
  - Pure Python stdlib `sqlite3` (FTS5 `unicode61` + deterministic CJK bigram tokenization).
  - True zero-write `read_only=True` SQLite URI mode (`?mode=ro` + `PRAGMA query_only=ON`).
  - Explicit `BEGIN IMMEDIATE` transactions (`isolation_level=None`) across `memories`,
    `memory_aliases`, `memory_tags`, `memory_fts`, `memory_embeddings`, `memory_snapshots`,
    `memory_idempotency`, and `memory_audit_log` — safe against cross-process races.
  - Lifecycle governance (`status`, `valid_from`, `valid_until`, `supersedes_id`,
    `last_confirmed_at`, `auto_recall`, `recall_hint`) + cross-process `index_generation`.
  - Pre-filtered FTS5 + NFKC CJK + query-side alias matching applied BEFORE Top-K LIMIT.
  - Architecturally zero outbound network clients (no HTTP library, no remote API keys).
  - Never persists raw conversation user/assistant message text in SQLite.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import struct
import unicodedata
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote as _url_quote

SCHEMA_VERSION = 2
ENGINE_NAME = "persona-memory-native"

VALID_KINDS = frozenset(
    {"preference", "relationship", "episode", "creative", "commitment", "reflection", "private"}
)
VALID_CONFIDENCES = frozenset({"confirmed", "inferred", "tentative"})
VALID_IMPORTANCES = frozenset({"high", "medium", "low"})
VALID_SOURCES = frozenset({"user_explicit", "conversation", "migration", "manual"})
VALID_VISIBILITIES = frozenset({"persona_private", "shared_candidate"})
VALID_STATUSES = frozenset({"active", "fulfilled", "cancelled", "superseded"})

FORBIDDEN_NAME_CHARS = frozenset({"→", "&", ":", "|"})
FORBIDDEN_TAG_CHARS = frozenset({"→", "&", ":", "|"})

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_NAME_LEN = 200
MAX_CUE_LEN = 500
MAX_RECALL_HINT_LEN = 120
MAX_TAG_LEN = 80
MAX_WORLD_LEN = 80

_HAS_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_ASCII_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,}", re.IGNORECASE)
_ASCII_SUBPART_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_CAMEL_BOUNDARY_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_BOUNDARY_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")

_POLLUTION_REFUSAL_RE = re.compile(
    r"\b(?:i'?m sorry|i apologize),?\s+but\s+i\s+(?:cannot|can't|am unable to)\s+(?:assist|help|fulfill|comply|provide|generate)\b|"
    r"\bas an ai(?:\s+language\s+model)?,?\s+i\s+(?:cannot|can't|do not|am unable to)\b|"
    r"\bthis\s+request\s+violates\s+(?:our\s+)?(?:safety|content|usage)\s+polic|"
    r"(?:很?抱歉|对不起)[，,、\s]*(?:我)?(?:无法|不能)(?:协助|帮助|提供|满足|回答|生成|执行)(?:此|该|这个|您的)?(?:请求|内容|操作|要求)|"
    r"(?:作为(?:一个)?\s*(?:AI|人工智能|语言模型))[，,、\s]*(?:我)?(?:无法|不能)|"
    r"(?:违反|不符合)(?:了)?(?:安全|内容|使用)(?:政策|规范|准则)",
    re.IGNORECASE,
)
_POLLUTION_ERROR_PATTERNS = (
    re.compile(r"traceback\s*\(most recent call last\)", re.IGNORECASE),
    re.compile(r"\bunhandled(?:promise)?rejection\b", re.IGNORECASE),
    re.compile(r"\b(?:ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|ERR_CONNECTION_REFUSED)\b"),
    re.compile(r"\b(?:502 Bad Gateway|503 Service Unavailable|504 Gateway Time-?out|429 Too Many Requests)\b", re.IGNORECASE),
    re.compile(r"\b(?:TypeError|ReferenceError|SyntaxError|RangeError|AssertionError)\s*:"),
    re.compile(r"at\s+(?:async\s+)?[\w$.<>]+\s+\([^)]+:\d+:\d+\)"),
    re.compile(r"Encountered error in tool execution", re.IGNORECASE),
)
_RESOLUTION_SIGNAL_RE = re.compile(
    r"根因|原因在于|解决方案|修复|已解决|已修复|改用|改为|排查结论|经验总结|规避方法|"
    r"workaround|fixed by|root cause|resolved by|solution",
    re.IGNORECASE,
)
_CJK_SPLIT_RE = re.compile(
    r"(?:上次我们聊了半天|我们上次聊的|帮我查一下|请问一下|顺便问问|到底是什么|是什么意思|"
    r"的时候|怎么样|为什么|是不是|能不能|有没有|怎么办|什么时候|来着|"
    r"应该|如果|因为|所以|但是|还是|或者|已经|一下|一个|一些|怎么|什么|时候|"
    r"那些|这些|那个|这个|哪里|多少|可以|需要|其实|感觉|觉得|好像|有点|自己|别人|"
    r"[的了吗呢吧啊呀么在是有就也都把被给对和与跟到从向让会要去来着过他她它我你咱们])+"
)
_CJK_WEAK_BIGRAMS = frozenset(
    {
        "时候", "怎么", "什么", "这样", "那样", "可以", "应该", "如果", "因为", "所以",
        "还是", "或者", "已经", "一下", "一个", "一些", "自己", "别人", "其实", "感觉",
        "觉得", "好像", "有点", "不是", "没有", "就是", "都是", "也是", "不要", "不能",
        "上次", "聊了", "半天", "到底", "来着", "请问", "顺便", "问问", "记得", "知道",
    }
)
_GENERIC_AUTO_TAGS = frozenset(
    {
        "boot", "daily", "work", "private", "core", "high", "medium", "low", "active",
        "episode", "preference", "relationship", "reflection", "creative", "commitment",
        "manual", "migration", "conversation", "default", "general", "other", "misc",
        "日常", "生活", "工作", "学习", "技术", "记录", "备注", "记忆", "其他", "通用",
        "重要", "个人", "核心", "测试", "默认", "情感", "感悟", "约定", "陪伴",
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
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT    NOT NULL UNIQUE,
    content           TEXT    NOT NULL DEFAULT '',
    cue_text          TEXT    NOT NULL DEFAULT '',
    kind              TEXT    NOT NULL DEFAULT 'episode',
    world             TEXT    NOT NULL DEFAULT 'daily',
    source            TEXT    NOT NULL DEFAULT 'conversation',
    host              TEXT    NOT NULL DEFAULT 'antigravity',
    occurred_at       TEXT,
    confidence        TEXT    NOT NULL DEFAULT 'confirmed',
    visibility        TEXT    NOT NULL DEFAULT 'persona_private',
    importance        TEXT    NOT NULL DEFAULT 'medium',
    revision          INTEGER NOT NULL DEFAULT 1,
    archived          INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0, 1)),
    is_boot           INTEGER NOT NULL DEFAULT 0 CHECK(is_boot IN (0, 1)),
    status            TEXT    NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'fulfilled', 'cancelled', 'superseded')),
    valid_from        TEXT,
    valid_until       TEXT,
    supersedes_id     INTEGER,
    last_confirmed_at TEXT,
    auto_recall       INTEGER NOT NULL DEFAULT 1 CHECK(auto_recall IN (0, 1)),
    recall_hint       TEXT    NOT NULL DEFAULT '',
    content_hash      TEXT    NOT NULL DEFAULT '',
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL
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
    pending_value  TEXT,
    is_creation    INTEGER NOT NULL DEFAULT 0 CHECK(is_creation IN (0, 1)),
    base_revision  INTEGER NOT NULL DEFAULT 1,
    created_at     TEXT    NOT NULL,
    UNIQUE(memory_id, field)
);

CREATE TABLE IF NOT EXISTS memory_review_meta (
    memory_id            INTEGER PRIMARY KEY,
    original_status      TEXT,
    pending_status       TEXT,
    status_base_revision INTEGER,
    superseded_target_id INTEGER,
    created_at           TEXT NOT NULL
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

CREATE TABLE IF NOT EXISTS memory_purge_tombstones (
    seq          INTEGER PRIMARY KEY,
    memory_id    INTEGER NOT NULL,
    name_hashes  TEXT    NOT NULL DEFAULT '[]',
    content_hash TEXT    NOT NULL DEFAULT '',
    body_hash    TEXT    NOT NULL DEFAULT '',
    created_at   TEXT    NOT NULL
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
CREATE INDEX IF NOT EXISTS idx_purge_tombstones_mid
    ON memory_purge_tombstones(memory_id);
CREATE INDEX IF NOT EXISTS idx_memory_audit_session
    ON memory_audit_log(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_memory_audit_mem
    ON memory_audit_log(memory_id);
"""


class OfflinePolicyError(RuntimeError):
    """Raised when semantic search or reindexing is requested in offline mode or without local weights."""


class StaleDatabaseEpochError(ValueError):
    """Raised when a write's expected DB instance/restore/purge epoch no longer matches live SQLite."""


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


def utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def normalize_query_text(text: str) -> str:
    """Layer-1 query normalization: NFKC fullwidth/ASCII/digit unification preserving negations."""
    raw = unicodedata.normalize("NFKC", str(text or ""))
    raw = _CONTROL_CHAR_RE.sub(" ", raw)
    return re.sub(r"\s+", " ", raw).strip()


def validate_recall_hint(text: str | None) -> str:
    clean = re.sub(r"\s+", " ", _CONTROL_CHAR_RE.sub(" ", str(text or ""))).strip()
    if len(clean) > MAX_RECALL_HINT_LEN:
        raise ValueError(f"recall_hint is too long (max {MAX_RECALL_HINT_LEN} chars).")
    return clean


def validate_iso_date_opt(value: str | None, field_name: str = "date") -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be an ISO date/timestamp string.")
    clean = value.strip()
    if not clean:
        return None
    if _CONTROL_CHAR_RE.search(clean) or len(clean) > 32:
        raise ValueError(f"{field_name} must be a concise ISO date/timestamp string (<=32 chars).")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", clean):
        try:
            date.fromisoformat(clean)
        except ValueError as exc:
            raise ValueError(f"{field_name} is not a valid calendar date: {clean!r}") from exc
        return clean
    if re.fullmatch(
        r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?",
        clean,
    ):
        try:
            datetime.fromisoformat(clean.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{field_name} is not a valid ISO timestamp: {clean!r}") from exc
        return clean
    raise ValueError(
        f"{field_name} must be a valid ISO-8601 date (YYYY-MM-DD) or timestamp, got: {clean!r}"
    )


def normalize_text(text: str | None) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).lower()


def content_hash(name: str, content: str, world: str) -> str:
    payload = f"{normalize_text(world)}\n{normalize_text(name)}\n{normalize_text(content)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def tombstone_name_hash(name: str | None) -> str:
    """One-way SHA-256 fingerprint for hard-purged memory names/aliases (zero plaintext persisted in DB)."""
    norm = normalize_text(name)
    if not norm:
        return ""
    return hashlib.sha256(f"purge-tombstone-v1:{norm}".encode("utf-8")).hexdigest()


def tombstone_body_hash(content: str | None) -> str:
    """One-way SHA-256 fingerprint for ALL non-empty hard-purged memory bodies (zero length floor, zero plaintext)."""
    norm = normalize_text(content)
    if not norm:
        return ""
    return hashlib.sha256(f"purge-body-v1:{norm}".encode("utf-8")).hexdigest()


def _validate_tombstone_entry(
    *,
    seq: Any,
    memory_id: Any,
    name_hashes: Any,
    content_hash_val: Any,
    body_hash_val: Any,
    label: str,
) -> dict[str, Any]:
    if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
        raise ValueError(f"{label} has invalid seq ({seq!r}); refusing operation.")
    if isinstance(memory_id, bool) or not isinstance(memory_id, int) or memory_id <= 0:
        raise ValueError(f"{label} has invalid memory_id ({memory_id!r}); refusing operation.")
    if not isinstance(name_hashes, list) or not name_hashes:
        raise ValueError(f"{label} has empty or non-list name_hashes; refusing operation.")
    clean_nh: list[str] = []
    for h in name_hashes:
        if not isinstance(h, str) or not _SHA256_HEX_RE.fullmatch(h):
            raise ValueError(f"{label} contains malformed SHA-256 name hash; refusing operation.")
        clean_nh.append(h)
    ch = "" if content_hash_val is None else content_hash_val
    bh = "" if body_hash_val is None else body_hash_val
    if not isinstance(ch, str) or (ch and not _SHA256_HEX_RE.fullmatch(ch)):
        raise ValueError(f"{label} contains malformed SHA-256 content_hash; refusing operation.")
    if not isinstance(bh, str) or (bh and not _SHA256_HEX_RE.fullmatch(bh)):
        raise ValueError(f"{label} contains malformed SHA-256 body_hash; refusing operation.")
    return {
        "seq": seq,
        "memory_id": memory_id,
        "name_hashes": clean_nh,
        "content_hash": ch,
        "body_hash": bh,
    }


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


def _split_camel_parts(ident: str) -> list[str]:
    spaced = _CAMEL_BOUNDARY_2_RE.sub(r"\1 \2", _CAMEL_BOUNDARY_1_RE.sub(r"\1 \2", str(ident or "")))
    return [p.lower() for p in re.split(r"[\s_.-]+", spaced) if len(p) >= 2]


def _is_ascii_ident_boundary(text: str, idx: int) -> bool:
    if idx <= 0 or idx >= len(text):
        return True
    left, right = text[idx - 1], text[idx]
    if not left.isascii() or not right.isascii():
        return True
    if not left.isalnum() or not right.isalnum():
        return True
    # Allow camelCase boundaries: `ServerPort` boundary at `P`, `HTTPServer` boundary at `S`
    if right.isupper() and (left.islower() or left.isdigit() or (idx + 1 < len(text) and text[idx + 1].islower())):
        return True
    return False


def _find_boundary_hits(body: str, body_lower: str, term: str, *, max_hits: int = 12) -> list[tuple[int, int]]:
    t = term.lower()
    if not t:
        return []
    is_ascii = t.isascii() and any(ch.isalnum() for ch in t)
    hits: list[tuple[int, int]] = []
    pos = -1
    tlen = len(t)
    while len(hits) < max_hits:
        pos = body_lower.find(t, pos + 1)
        if pos < 0:
            break
        if is_ascii:
            if not (_is_ascii_ident_boundary(body, pos) and _is_ascii_ident_boundary(body, pos + tlen)):
                continue
        hits.append((pos, pos + tlen))
    return hits


def focus_snippet(body: str | None, query: str, *, width: int = 180) -> tuple[str, list[int] | None]:
    """Two-pointer sliding-window preview locating the passage covering the most distinct query terms.

    Returns `(preview_text, [start_line, end_line] | None)` — shifts from the opening ONLY when
    a later passage covers strictly more distinct query terms (boundary-aware for ASCII/camelCase).
    """
    raw = str(body or "")
    if not raw or len(raw) <= width or not query.strip():
        return snippet(raw, width), None

    tokens = extract_cjk_search_tokens(query)
    if not tokens:
        return snippet(raw, width), None

    term_forms: list[tuple[str, list[str]]] = []
    for tok in tokens[:18]:
        forms = [tok]
        if tok.isascii() and any(c in tok for c in ("_", "-", ".")):
            parts = _split_camel_parts(tok)
            if len(parts) >= 2:
                joined = "".join(parts)
                if joined not in forms:
                    forms.append(joined)
        term_forms.append((tok, forms))

    inspected = raw[:65536]
    inspected_lower = inspected.lower()
    head_slice = inspected[:width]
    head_lower = head_slice.lower()

    head_covered = 0
    all_hits: list[tuple[int, int, str]] = []
    for tok, forms in term_forms:
        if any(_find_boundary_hits(head_slice, head_lower, f, max_hits=1) for f in forms):
            head_covered += 1
        for f in forms:
            if len(f) > width - 24:
                continue
            for st, en in _find_boundary_hits(inspected, inspected_lower, f, max_hits=12):
                all_hits.append((st, en, tok))

    if head_covered >= len(term_forms) or not all_hits:
        return snippet(raw, width), None

    all_hits.sort(key=lambda x: x[0])
    counts: dict[str, int] = {}
    left = 0
    best_cov = head_covered
    best_start = -1
    best_end = 0

    for st, en, tok in all_hits:
        counts[tok] = counts.get(tok, 0) + 1
        while en - all_hits[left][0] > width - 24:
            ltok = all_hits[left][2]
            if counts[ltok] <= 1:
                del counts[ltok]
            else:
                counts[ltok] -= 1
            left += 1
        if len(counts) > best_cov:
            best_cov = len(counts)
            best_start = all_hits[left][0]
            best_end = en

    if best_start < 0:
        return snippet(raw, width), None

    win_start = max(0, best_start - 36, best_end - width + 4)
    line_start = inspected.rfind("\n", 0, best_start) + 1
    if line_start > win_start:
        win_start = line_start
    win_end = min(len(inspected), win_start + width - 2)
    chunk = inspected[win_start:win_end].rstrip()
    start_line = inspected.count("\n", 0, win_start) + 1
    end_line = start_line + chunk.count("\n")
    flat = " ".join(chunk.split())
    prefix = "…" if win_start > 0 else ""
    suffix = "…" if win_end < len(raw) else ""
    return f"{prefix}{flat}{suffix}", [start_line, end_line]


def detect_pollution(text: str | None, *, title: str = "") -> tuple[bool, str]:
    """Detect bare refusal boilerplate or raw error/stack dumps without resolution value."""
    combined = f"{str(title or '').strip()}\n{str(text or '').strip()}".strip()
    if not combined:
        return False, "empty"
    has_resolution = bool(_RESOLUTION_SIGNAL_RE.search(combined))
    if _POLLUTION_REFUSAL_RE.search(combined) and not has_resolution and len(combined) < 900:
        return True, "refusal_template"
    err_hits = sum(1 for pat in _POLLUTION_ERROR_PATTERNS if pat.search(combined))
    if err_hits >= 2 and not has_resolution:
        return True, "error_dump"
    if err_hits == 1 and not has_resolution and len(combined) < 260:
        return True, "error_dump"
    return False, "clean"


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
    """Layer-2 salience-weighted CJK + ASCII token selection preserving tail phrases in long queries."""
    norm_query = normalize_query_text(query)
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

    for seg in _CJK_SPLIT_RE.split(norm_query):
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

    for m in _ASCII_TOKEN_RE.finditer(norm_query):
        raw_tok = m.group(0)
        _push(ascii_tokens, raw_tok)
        camel_parts = _split_camel_parts(raw_tok)
        if len(camel_parts) > 1:
            _push(ascii_tokens, "".join(camel_parts))
            for cp in camel_parts:
                _push(ascii_tokens, cp)
        else:
            for sub in _ASCII_SUBPART_RE.findall(raw_tok):
                if len(sub) >= 2:
                    _push(ascii_tokens, sub)

    # Prioritize 3-4 char phrases + tail-favored bigrams + bounded ASCII so long conversational lead-ins never drown out the end.
    def _head_tail(items: list[str], cap: int) -> list[str]:
        if len(items) <= cap:
            return items
        head = max(2, cap // 3)
        tail = cap - head
        return items[:head] + items[-tail:]

    selected_cjk = _head_tail(cjk_phrases, 14) + _head_tail(cjk_bigrams, 14)
    selected_ascii = _head_tail(ascii_tokens, 8)
    return selected_cjk + selected_ascii


def build_fts_terms(text: str | None, *, cap_repeats: bool = True) -> str:
    """Convert mixed Chinese + ASCII/camelCase text into deterministic FTS5 unicode61 token stream.

    When `cap_repeats=True` (index time): preserves opening 2500 chars + closing 384 chars on long
    bodies and caps per-token repetition at 3 so repetitive headings/logs never drown tail decisions.
    """
    if not text:
        return ""
    raw = unicodedata.normalize("NFKC", str(text))
    if cap_repeats and len(raw) > 2884:
        raw = raw[:2500] + "\n" + raw[-384:]

    out: list[str] = []
    counts: dict[str, int] = {}

    def _emit(tok: str) -> None:
        if not tok:
            return
        if cap_repeats:
            c = counts.get(tok, 0)
            if c >= 3:
                return
            counts[tok] = c + 1
        out.append(tok)

    for m in re.finditer(r"[\u4e00-\u9fff]+|[A-Za-z0-9][A-Za-z0-9_.-]*", raw):
        seg = m.group(0)
        if _HAS_CJK_RE.match(seg):
            n = len(seg)
            if n == 1:
                _emit(seg)
            else:
                for i in range(n - 1):
                    _emit(seg[i : i + 2])
        else:
            low = seg.lower()
            parts = _split_camel_parts(seg)
            if len(parts) > 1:
                joined = "".join(parts)
                _emit(joined)
                if low != joined:
                    _emit(low)
                for p in parts:
                    _emit(p)
            else:
                subparts = _ASCII_SUBPART_RE.findall(low)
                if subparts:
                    joined = "".join(subparts)
                    if len(subparts) > 1:
                        _emit(joined)
                    for p in subparts:
                        _emit(p)
        if cap_repeats and len(out) >= 2400:
            break
    return " ".join(out)


def _fts_phrase_for_term(term: str) -> str | None:
    tokens = build_fts_terms(term, cap_repeats=False).split()
    if not tokens:
        return None
    escaped = [t.replace('"', "") for t in tokens if t.replace('"', "")]
    if not escaped:
        return None
    if len(escaped) == 1:
        return f'"{escaped[0]}"'
    if term.isascii() and " " not in term and len(_split_camel_parts(term)) > 1:
        parts = _split_camel_parts(term)
        joined = "".join(parts)
        return f'("{joined}" OR "{" ".join(parts)}")'
    return '"' + " ".join(escaped) + '"'


def apply_sqlite_pragmas(
    conn: sqlite3.Connection,
    *,
    read_only: bool = False,
    busy_timeout_ms: int = _BUSY_TIMEOUT_MS,
) -> None:
    conn.execute(f"PRAGMA busy_timeout = {max(20, int(busy_timeout_ms))}")
    if read_only:
        conn.execute("PRAGMA query_only = ON")
        return
    conn.execute("PRAGMA foreign_keys = ON")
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
        read_only: bool = False,
        busy_timeout_ms: int = _BUSY_TIMEOUT_MS,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.session_id = session_id
        self.host = host
        self.read_only = bool(read_only)
        if not create_if_missing and not self.db_path.is_file():
            raise FileNotFoundError(
                f"Profile database not initialized: {self.db_path}. "
                "Run `ensure_initialized()` / `init-profile` first."
            )
        if self.read_only:
            uri_path = _url_quote(self.db_path.as_posix(), safe="/:")
            self.conn = sqlite3.connect(
                f"file:{uri_path}?mode=ro",
                uri=True,
                check_same_thread=False,
                isolation_level=None,
            )
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            # Explicit manual transaction control (`isolation_level=None`) paired with `begin_immediate()`
            self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        apply_sqlite_pragmas(self.conn, read_only=self.read_only, busy_timeout_ms=busy_timeout_ms)
        self._has_v21_lifecycle_cache: bool | None = None
        self._has_review_meta_cache: bool | None = None
        self._has_review_meta_v221_cols_cache: bool | None = None
        self._has_snapshot_pending_val_cache: bool | None = None

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def __enter__(self) -> "NativeMemoryStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def has_v21_lifecycle_columns(self) -> bool:
        if self._has_v21_lifecycle_cache is None:
            cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(memories)").fetchall()}
            self._has_v21_lifecycle_cache = {
                "status",
                "valid_from",
                "valid_until",
                "supersedes_id",
                "last_confirmed_at",
                "auto_recall",
                "recall_hint",
            }.issubset(cols)
        return self._has_v21_lifecycle_cache

    def has_review_meta_table(self) -> bool:
        if self._has_review_meta_cache is None:
            row = self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_review_meta' LIMIT 1"
            ).fetchone()
            self._has_review_meta_cache = row is not None
        return self._has_review_meta_cache

    def has_review_meta_v221_columns(self) -> bool:
        if self._has_review_meta_v221_cols_cache is None:
            if not self.has_review_meta_table():
                self._has_review_meta_v221_cols_cache = False
            else:
                cols = {
                    r["name"] for r in self.conn.execute("PRAGMA table_info(memory_review_meta)").fetchall()
                }
                self._has_review_meta_v221_cols_cache = {"pending_status", "status_base_revision"}.issubset(cols)
        return self._has_review_meta_v221_cols_cache

    def has_snapshot_pending_value_column(self) -> bool:
        if self._has_snapshot_pending_val_cache is None:
            cols = {
                r["name"] for r in self.conn.execute("PRAGMA table_info(memory_snapshots)").fetchall()
            }
            self._has_snapshot_pending_val_cache = "pending_value" in cols
        return self._has_snapshot_pending_val_cache

    def init_schema(self) -> None:
        if self.read_only:
            raise sqlite3.OperationalError("Cannot run init_schema() on a read_only NativeMemoryStore.")
        self.conn.executescript(NATIVE_SCHEMA_SQL)
        # Perform ALL schema introspection, ALTER TABLE upgrades, and legacy backfills INSIDE BEGIN IMMEDIATE
        # so concurrent Bridge initializations serialize cleanly with zero `duplicate column name` races!
        with begin_immediate(self.conn):
            emb_cols = {
                r["name"] for r in self.conn.execute("PRAGMA table_info(memory_embeddings)").fetchall()
            }
            mem_cols = {
                r["name"] for r in self.conn.execute("PRAGMA table_info(memories)").fetchall()
            }
            review_meta_cols = {
                r["name"] for r in self.conn.execute("PRAGMA table_info(memory_review_meta)").fetchall()
            }
            snap_cols = {
                r["name"] for r in self.conn.execute("PRAGMA table_info(memory_snapshots)").fetchall()
            }
            if "embedding_doc_hash" not in emb_cols:
                self.conn.execute(
                    "ALTER TABLE memory_embeddings ADD COLUMN embedding_doc_hash TEXT NOT NULL DEFAULT ''"
                )
            if "pending_value" not in snap_cols:
                self.conn.execute("ALTER TABLE memory_snapshots ADD COLUMN pending_value TEXT")
            if "pending_status" not in review_meta_cols:
                self.conn.execute("ALTER TABLE memory_review_meta ADD COLUMN pending_status TEXT")
            if "status_base_revision" not in review_meta_cols:
                self.conn.execute("ALTER TABLE memory_review_meta ADD COLUMN status_base_revision INTEGER")
            added_auto_recall = False
            v21_col_defs = [
                ("status", "TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'fulfilled', 'cancelled', 'superseded'))"),
                ("valid_from", "TEXT"),
                ("valid_until", "TEXT"),
                ("supersedes_id", "INTEGER"),
                ("last_confirmed_at", "TEXT"),
                ("auto_recall", "INTEGER NOT NULL DEFAULT 1 CHECK(auto_recall IN (0, 1))"),
                ("recall_hint", "TEXT NOT NULL DEFAULT ''"),
            ]
            for col_name, col_ddl in v21_col_defs:
                if col_name not in mem_cols:
                    self.conn.execute(f"ALTER TABLE memories ADD COLUMN {col_name} {col_ddl}")
                    if col_name == "auto_recall":
                        added_auto_recall = True
            if added_auto_recall:
                # Private memories opt out of proactive auto-recall by default.
                self.conn.execute("UPDATE memories SET auto_recall = 0 WHERE kind = 'private'")
            # Conservative legacy backfill: ONLY trust live value as `pending_value` / `pending_status`
            # when revision proves ZERO post-snapshot edits occurred; ambiguous upgraded rows get a NUL-prefixed
            # sentinel so rollback NEVER destroys pre-upgrade committed edits!
            self.conn.execute(
                """
                UPDATE memory_review_meta
                SET status_base_revision = COALESCE(
                        status_base_revision,
                        (SELECT CASE WHEN m.revision > 1 THEN m.revision - 1 ELSE 1 END
                         FROM memories m WHERE m.id = memory_review_meta.memory_id),
                        1
                    ),
                    pending_status = COALESCE(
                        pending_status,
                        CASE
                            WHEN (SELECT m.id FROM memories m WHERE m.id = memory_review_meta.memory_id) IS NULL
                            THEN NULL
                            WHEN (SELECT m.revision FROM memories m WHERE m.id = memory_review_meta.memory_id) = 2
                            THEN (SELECT m.status FROM memories m WHERE m.id = memory_review_meta.memory_id)
                            ELSE char(0) || '__LEGACY_UNVERIFIED__'
                        END
                    )
                WHERE original_status IS NOT NULL
                  AND (pending_status IS NULL OR status_base_revision IS NULL)
                """
            )
            self.conn.execute(
                """
                UPDATE memory_snapshots
                SET pending_value = CASE
                    WHEN (SELECT m.id FROM memories m WHERE m.id = memory_snapshots.memory_id) IS NULL
                    THEN pending_value
                    WHEN (SELECT m.revision FROM memories m WHERE m.id = memory_snapshots.memory_id)
                         = memory_snapshots.base_revision + 1
                    THEN CASE field
                        WHEN 'content' THEN (SELECT m.content FROM memories m WHERE m.id = memory_snapshots.memory_id)
                        WHEN 'when_to_read' THEN (SELECT m.cue_text FROM memories m WHERE m.id = memory_snapshots.memory_id)
                        ELSE pending_value
                    END
                    ELSE char(0) || '__LEGACY_UNVERIFIED__'
                END
                WHERE is_creation = 0 AND pending_value IS NULL
                """
            )
            # Conservative legacy backfill for pre-R5 creation snapshots (`is_creation = 1 AND pending_value IS NULL`):
            # ONLY trust as a pure deletable creation when BOTH `m.revision = 1` AND `base_revision = 1`
            # (blocks `v1 rev3 -> 069d1f2 migrator (rev=3, base_rev=3, is_creation=1) -> upgrade` deletion bug!).
            self.conn.execute(
                """
                UPDATE memory_review_meta
                SET superseded_target_id = NULL
                WHERE memory_id IN (
                    SELECT s.memory_id
                    FROM memory_snapshots s
                    JOIN memories m ON m.id = s.memory_id
                    WHERE s.is_creation = 1
                      AND s.pending_value IS NULL
                      AND NOT (m.revision = 1 AND s.base_revision = 1)
                )
                """
            )
            self.conn.execute(
                """
                UPDATE memory_snapshots
                SET is_creation = CASE
                        WHEN (SELECT m.id FROM memories m WHERE m.id = memory_snapshots.memory_id) IS NULL
                        THEN is_creation
                        WHEN (SELECT m.revision FROM memories m WHERE m.id = memory_snapshots.memory_id) = 1
                             AND memory_snapshots.base_revision = 1
                        THEN 1
                        ELSE 0
                    END,
                    pending_value = CASE
                        WHEN (SELECT m.id FROM memories m WHERE m.id = memory_snapshots.memory_id) IS NULL
                        THEN pending_value
                        WHEN (SELECT m.revision FROM memories m WHERE m.id = memory_snapshots.memory_id) = 1
                             AND memory_snapshots.base_revision = 1
                        THEN CASE field
                            WHEN 'content' THEN (SELECT m.content FROM memories m WHERE m.id = memory_snapshots.memory_id)
                            WHEN 'when_to_read' THEN (SELECT m.cue_text FROM memories m WHERE m.id = memory_snapshots.memory_id)
                            ELSE pending_value
                        END
                        ELSE char(0) || '__LEGACY_UNVERIFIED__'
                    END
                WHERE is_creation = 1 AND pending_value IS NULL
                """
            )
            # Migrate strictly valid legacy KV tombstones into unbounded `memory_purge_tombstones` table
            # inside an atomic SQLite SAVEPOINT (if ANY entry is invalid or conflicts with existing rows,
            # roll back the SAVEPOINT completely so ZERO partial inserts remain and `get_purge_tombstones()` fails closed!)
            legacy_kv_row = self.conn.execute(
                "SELECT value FROM memory_kv WHERE key = 'purged_tombstones'"
            ).fetchone()
            if legacy_kv_row is not None:
                raw_kv_val = str(legacy_kv_row["value"] or "")
                if raw_kv_val.strip():
                    self.conn.execute("SAVEPOINT migrate_legacy_tombstones")
                    try:
                        parsed_kv = json.loads(raw_kv_val)
                        if not isinstance(parsed_kv, list):
                            raise ValueError("not a list")
                        validated_ents: list[dict[str, Any]] = []
                        seen_mig_seqs: set[int] = set()
                        for ent in parsed_kv:
                            if not isinstance(ent, dict):
                                raise ValueError("non-dict entry")
                            ve = _validate_tombstone_entry(
                                seq=ent.get("seq"),
                                memory_id=ent.get("memory_id"),
                                name_hashes=ent.get("name_hashes"),
                                content_hash_val=ent.get("content_hash", ""),
                                body_hash_val=ent.get("body_hash", ""),
                                label="Legacy KV tombstone",
                            )
                            if ve["seq"] in seen_mig_seqs:
                                raise ValueError("duplicate seq")
                            seen_mig_seqs.add(ve["seq"])
                            validated_ents.append(ve)
                        now_mig = utc_now()
                        for ve in validated_ents:
                            self.conn.execute(
                                "INSERT INTO memory_purge_tombstones "
                                "(seq, memory_id, name_hashes, content_hash, body_hash, created_at) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                (
                                    ve["seq"],
                                    ve["memory_id"],
                                    json.dumps(ve["name_hashes"], separators=(",", ":")),
                                    ve["content_hash"],
                                    ve["body_hash"],
                                    now_mig,
                                ),
                            )
                        self.conn.execute("DELETE FROM memory_kv WHERE key = 'purged_tombstones'")
                        self.conn.execute("RELEASE SAVEPOINT migrate_legacy_tombstones")
                    except Exception:
                        self.conn.execute("ROLLBACK TO SAVEPOINT migrate_legacy_tombstones")
                        self.conn.execute("RELEASE SAVEPOINT migrate_legacy_tombstones")
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_memories_lifecycle "
                "ON memories(archived, status, auto_recall, world, kind)"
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
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('db_restore_epoch', ?)",
                (uuid.uuid4().hex,),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('db_purge_epoch', '0')"
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_kv (key, value) VALUES ('index_generation', '1')"
            )
        self._has_v21_lifecycle_cache = True
        self._has_review_meta_cache = True
        self._has_review_meta_v221_cols_cache = True
        self._has_snapshot_pending_val_cache = True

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

    def bump_boot_revision(self, *, min_revision: int | None = None) -> int:
        with begin_immediate(self.conn):
            return self.bump_boot_revision_in_tx(min_revision=min_revision)

    def bump_boot_revision_in_tx(self, *, min_revision: int | None = None) -> int:
        cur = self.get_boot_revision()
        nxt = cur + 1
        if min_revision is not None and int(min_revision) > nxt:
            nxt = int(min_revision)
        self.conn.execute(
            "INSERT INTO memory_kv (key, value) VALUES ('boot_revision', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(nxt),),
        )
        return nxt

    def get_db_generation(self) -> int:
        val = self.get_kv("db_generation", "1")
        return int(val) if val.isdigit() else 1

    def get_db_instance_id(self) -> str:
        db_uuid = self.get_kv("db_uuid", "legacy")
        db_gen = self.get_db_generation()
        epoch = self.get_kv("db_restore_epoch", "0")
        return f"{db_uuid}:{db_gen}:{epoch}"

    def get_purge_epoch(self) -> str:
        """Separate hard-purge epoch (decoupled from restore identity so purges never invalidate unrelated candidates/idempotency)."""
        return self.get_kv("db_purge_epoch", "0")

    def _max_tombstone_seq(self) -> int:
        has_tbl = (
            self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_purge_tombstones' LIMIT 1"
            ).fetchone()
            is not None
        )
        if not has_tbl:
            return 0
        row = self.conn.execute("SELECT MAX(seq) AS mx FROM memory_purge_tombstones").fetchone()
        if row is None or row["mx"] is None:
            return 0
        mx = int(row["mx"])
        if mx < 0:
            raise ValueError(f"memory_purge_tombstones has invalid negative seq ({mx}); refusing operation.")
        return mx

    def get_purge_seq(self) -> int:
        """Strict monotonic hard-purge sequence counter (fails closed if corrupted or regressed below table max)."""
        kv_row = self.conn.execute("SELECT value FROM memory_kv WHERE key = 'db_purge_seq'").fetchone()
        if kv_row is None:
            kv_seq = 0
        else:
            raw_val = str(kv_row["value"] or "").strip()
            if not raw_val.isdigit():
                raise ValueError(f"db_purge_seq metadata is corrupted ({raw_val!r}); refusing operation.")
            kv_seq = int(raw_val)
        max_tbl_seq = self._max_tombstone_seq()
        if kv_seq < max_tbl_seq:
            raise ValueError(
                f"db_purge_seq ({kv_seq}) regressed below max purge tombstone seq ({max_tbl_seq}); refusing operation."
            )
        return kv_seq

    def bump_purge_epoch_in_tx(self) -> str:
        """Rotate `db_purge_epoch` and strictly increment `db_purge_seq` atomically inside a purge transaction."""
        new_epoch = uuid.uuid4().hex
        nxt_seq = self.get_purge_seq() + 1
        self.conn.execute(
            "INSERT INTO memory_kv (key, value) VALUES ('db_purge_epoch', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (new_epoch,),
        )
        self.conn.execute(
            "INSERT INTO memory_kv (key, value) VALUES ('db_purge_seq', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(nxt_seq),),
        )
        return new_epoch

    def get_purge_tombstones(self) -> list[dict[str, Any]]:
        """Read ALL durable hashed hard-purge tombstones with strict SHA-256, seq, uniqueness, AND completeness validation (FAIL-CLOSED)."""
        # Verify counter integrity against table max FIRST!
        live_purge_seq = self.get_purge_seq()
        results_by_seq: dict[int, dict[str, Any]] = {}

        # 1. Fail closed if legacy KV key exists with blank/corrupt/duplicate/malformed content
        kv_row = self.conn.execute("SELECT value FROM memory_kv WHERE key = 'purged_tombstones'").fetchone()
        if kv_row is not None:
            raw_kv = str(kv_row["value"] or "")
            if not raw_kv.strip():
                raise ValueError("Purge tombstone KV row exists but is blank/empty; refusing operation.")
            try:
                parsed = json.loads(raw_kv)
            except Exception as exc:
                raise ValueError(f"Purge tombstone KV store is corrupted ({type(exc).__name__}); refusing operation.") from exc
            if not isinstance(parsed, list):
                raise ValueError("Purge tombstone KV store has invalid format (expected list); refusing operation.")
            for idx, item in enumerate(parsed):
                if not isinstance(item, dict):
                    raise ValueError(f"Purge tombstone KV entry #{idx} is not an object; refusing operation.")
                ve = _validate_tombstone_entry(
                    seq=item.get("seq"),
                    memory_id=item.get("memory_id"),
                    name_hashes=item.get("name_hashes"),
                    content_hash_val=item.get("content_hash", ""),
                    body_hash_val=item.get("body_hash", ""),
                    label=f"Purge tombstone KV entry #{idx}",
                )
                if ve["seq"] in results_by_seq:
                    raise ValueError(f"Purge tombstone KV store has duplicate seq={ve['seq']}; refusing operation.")
                results_by_seq[ve["seq"]] = ve

        # 2. Read unbounded SQLite table `memory_purge_tombstones` (if table exists)
        has_tbl = (
            self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_purge_tombstones' LIMIT 1"
            ).fetchone()
            is not None
        )
        if has_tbl:
            rows = self.conn.execute(
                "SELECT seq, memory_id, name_hashes, content_hash, body_hash "
                "FROM memory_purge_tombstones ORDER BY seq DESC"
            ).fetchall()
            for r in rows:
                try:
                    nh_list = json.loads(str(r["name_hashes"] or ""))
                except Exception as exc:
                    raise ValueError(
                        f"Purge tombstone table row seq={r['seq']} has corrupted name_hashes JSON; refusing operation."
                    ) from exc
                ve = _validate_tombstone_entry(
                    seq=r["seq"],
                    memory_id=r["memory_id"],
                    name_hashes=nh_list,
                    content_hash_val=r["content_hash"],
                    body_hash_val=r["body_hash"],
                    label=f"Purge tombstone table row seq={r['seq']}",
                )
                if ve["seq"] in results_by_seq:
                    raise ValueError(
                        f"Purge tombstone seq={ve['seq']} conflicts between legacy KV and table; refusing operation."
                    )
                results_by_seq[ve["seq"]] = ve

        # 3. Strict O(N) completeness check (Pigeonhole principle — ZERO range() allocation, immune to OOM on huge db_purge_seq!):
        # Since results_by_seq holds distinct integer keys, {1..live_purge_seq} iff count == live_purge_seq and min==1 and max==live_purge_seq!
        if live_purge_seq < 0:
            raise ValueError(f"db_purge_seq={live_purge_seq} is negative; refusing operation.")
        if live_purge_seq == 0:
            if results_by_seq:
                raise ValueError(
                    "db_purge_seq is 0 but purge tombstones exist; refusing operation."
                )
        else:
            if len(results_by_seq) != live_purge_seq:
                raise ValueError(
                    f"Purge tombstone count ({len(results_by_seq)}) does not match db_purge_seq={live_purge_seq}; "
                    "refusing operation."
                )
            min_seq = min(results_by_seq.keys())
            max_seq = max(results_by_seq.keys())
            if min_seq != 1 or max_seq != live_purge_seq:
                raise ValueError(
                    f"Purge tombstone sequence bounds ({min_seq}..{max_seq}) do not match 1..{live_purge_seq}; "
                    "refusing operation."
                )

        return [results_by_seq[k] for k in sorted(results_by_seq.keys(), reverse=True)]

    def record_purge_tombstone_in_tx(
        self,
        memory_id: int,
        names: list[str],
        content_hash_val: str,
        *,
        content_text: str = "",
        purge_seq: int | None = None,
    ) -> None:
        """Atomically persist an unbounded zero-plaintext SHA-256 tombstone (STRICT raw types & STRICT INSERT!)."""
        # Validate RAW types BEFORE any coercion so bool/float/str can NEVER slip in as positive integers!
        if isinstance(memory_id, bool) or not isinstance(memory_id, int):
            raise ValueError(f"New purge tombstone memory_id must be a strict int (got {type(memory_id).__name__}).")
        if purge_seq is not None:
            if isinstance(purge_seq, bool) or not isinstance(purge_seq, int):
                raise ValueError(f"New purge tombstone purge_seq must be a strict int (got {type(purge_seq).__name__}).")
            seq = purge_seq
        else:
            seq = self.get_purge_seq()
        if seq <= 0:
            raise ValueError(f"Refusing to record purge tombstone with invalid seq={seq}.")
        if content_hash_val is not None and not isinstance(content_hash_val, str):
            raise ValueError("New purge tombstone content_hash must be a string.")
        if content_text is not None and not isinstance(content_text, str):
            raise ValueError("New purge tombstone content_text must be a string.")
        if not isinstance(names, (list, tuple)) or any(not isinstance(n, str) for n in names):
            raise ValueError("New purge tombstone names must be a sequence of strings.")
        hashes = sorted({h for n in names if (h := tombstone_name_hash(n))})
        ve = _validate_tombstone_entry(
            seq=seq,
            memory_id=memory_id,
            name_hashes=hashes,
            content_hash_val=content_hash_val or "",
            body_hash_val=tombstone_body_hash(content_text),
            label="New purge tombstone",
        )
        # Strict INSERT (NO `OR REPLACE`): guarantees a corrupted or regressed counter can NEVER overwrite prior tombstones!
        self.conn.execute(
            "INSERT INTO memory_purge_tombstones "
            "(seq, memory_id, name_hashes, content_hash, body_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                ve["seq"],
                ve["memory_id"],
                json.dumps(ve["name_hashes"], separators=(",", ":")),
                ve["content_hash"],
                ve["body_hash"],
                utc_now(),
            ),
        )

    def bump_db_epoch_in_tx(self) -> str:
        """Rotate `db_restore_epoch` atomically inside an open transaction (backup restore identity change)."""
        new_epoch = uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO memory_kv (key, value) VALUES ('db_restore_epoch', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (new_epoch,),
        )
        return new_epoch

    def bump_db_generation(self, *, min_generation: int | None = None) -> int:
        with begin_immediate(self.conn):
            cur = self.get_db_generation()
            nxt = cur + 1
            if min_generation is not None and int(min_generation) > nxt:
                nxt = int(min_generation)
            self.conn.execute(
                "INSERT INTO memory_kv (key, value) VALUES ('db_generation', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(nxt),),
            )
            self.bump_db_epoch_in_tx()
            return nxt

    def get_index_generation(self) -> int:
        val = self.get_kv("index_generation", "1")
        return int(val) if val.isdigit() else 1

    def bump_index_generation_in_tx(self) -> int:
        cur = self.get_index_generation()
        nxt = cur + 1
        self.conn.execute(
            "INSERT INTO memory_kv (key, value) VALUES ('index_generation', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(nxt),),
        )
        return nxt

    def get_cache_signature(self) -> tuple[str, int, int]:
        """Single fast read returning `(db_uuid, db_generation, index_generation)` for matrix cache validation."""
        rows = self.conn.execute(
            "SELECT key, value FROM memory_kv WHERE key IN ('db_uuid', 'db_generation', 'index_generation')"
        ).fetchall()
        kv = {str(r["key"]): str(r["value"]) for r in rows}
        db_uuid = kv.get("db_uuid", "")
        db_gen = int(kv["db_generation"]) if kv.get("db_generation", "").isdigit() else 1
        idx_gen = int(kv["index_generation"]) if kv.get("index_generation", "").isdigit() else 1
        return db_uuid, db_gen, idx_gen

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
        keys = set(row.keys())
        kind = row["kind"]
        default_auto = 0 if kind == "private" else 1
        return {
            "kind": kind,
            "world": row["world"],
            "source": row["source"],
            "host": row["host"],
            "occurred_at": row["occurred_at"],
            "confidence": row["confidence"],
            "visibility": row["visibility"],
            "importance": row["importance"],
            "revision": int(row["revision"]),
            "archived": bool(row["archived"]),
            "status": str(row["status"]) if "status" in keys and row["status"] else "active",
            "valid_from": row["valid_from"] if "valid_from" in keys else None,
            "valid_until": row["valid_until"] if "valid_until" in keys else None,
            "supersedes_id": int(row["supersedes_id"]) if "supersedes_id" in keys and row["supersedes_id"] is not None else None,
            "last_confirmed_at": row["last_confirmed_at"] if "last_confirmed_at" in keys else None,
            "auto_recall": bool(row["auto_recall"]) if "auto_recall" in keys and row["auto_recall"] is not None else bool(default_auto),
            "recall_hint": str(row["recall_hint"] or "") if "recall_hint" in keys else "",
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
        active_only: bool = False,
        auto_recall_only: bool = False,
        exclude_private: bool = False,
        exclude_boot: bool = False,
        confirmed_only: bool = False,
        as_of_date: str | None = None,
        has_lifecycle_cols: bool = True,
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
        if exclude_private:
            clauses.append("m.kind != 'private'")
        if exclude_boot:
            clauses.append("m.is_boot = 0")
        if confirmed_only:
            clauses.append("m.confidence = 'confirmed'")
        if has_lifecycle_cols:
            if active_only:
                clauses.append("m.status = 'active'")
            if auto_recall_only:
                clauses.append("m.auto_recall = 1")
            if as_of_date:
                cutoff = as_of_date[:10]
                clauses.append("(m.valid_from IS NULL OR m.valid_from = '' OR substr(m.valid_from, 1, 10) <= ?)")
                params.append(cutoff)
                clauses.append("(m.valid_until IS NULL OR m.valid_until = '' OR substr(m.valid_until, 1, 10) >= ?)")
                params.append(cutoff)
        if tag_expr:
            subq, tag_params = parse_tag_filter_sql(tag_expr)
            clauses.append(f"m.id IN ({subq})")
            params.extend(tag_params)
        return (" AND ".join(clauses) if clauses else "1=1"), params

    def match_query_aliases(
        self,
        clean_query: str,
        *,
        where_sql: str,
        where_params: list[Any],
        limit: int = 16,
    ) -> dict[int, tuple[float, str]]:
        """Layer-3 query-side alias matching: match profile-local aliases inside the normalized query without mutating stored data."""
        q_norm = normalize_query_text(clean_query).lower()
        if len(q_norm) < 2:
            return {}
        rows = self.conn.execute(
            f"SELECT a.memory_id, a.alias, a.is_primary "
            f"FROM memory_aliases a "
            f"JOIN memories m ON m.id = a.memory_id "
            f"WHERE ({where_sql})",
            where_params,
        ).fetchall()
        hits: dict[int, tuple[float, str]] = {}
        for r in rows:
            al_raw = str(r["alias"] or "").strip()
            al_norm = normalize_query_text(al_raw).lower()
            if len(al_norm) < 2:
                continue
            if al_norm in q_norm:
                mid = int(r["memory_id"])
                if al_norm == q_norm:
                    sc = 0.68
                elif len(al_norm) >= 4:
                    sc = 0.62
                elif len(al_norm) >= 3:
                    sc = 0.56
                else:
                    sc = 0.46
                prev = hits.get(mid)
                if prev is None or sc > prev[0]:
                    hits[mid] = (sc, al_raw)
        if len(hits) > limit:
            ordered = sorted(hits.items(), key=lambda kv: (-kv[1][0], kv[0]))[:limit]
            return dict(ordered)
        return hits

    def match_query_tags(
        self,
        clean_query: str,
        *,
        where_sql: str,
        where_params: list[Any],
        limit: int = 16,
    ) -> dict[int, tuple[float, str]]:
        """Layer-3 query-side reverse tag matching: detect non-generic profile tags contained in the query."""
        q_raw = normalize_query_text(clean_query)
        q_norm = q_raw.lower()
        if len(q_norm) < 2:
            return {}
        rows = self.conn.execute(
            f"SELECT t.memory_id, t.tag "
            f"FROM memory_tags t "
            f"JOIN memories m ON m.id = t.memory_id "
            f"WHERE ({where_sql})",
            where_params,
        ).fetchall()
        hits: dict[int, tuple[float, str]] = {}
        for r in rows:
            tag_raw = str(r["tag"] or "").strip()
            tag_norm = normalize_query_text(tag_raw).lower()
            if not tag_norm or tag_norm in _GENERIC_AUTO_TAGS or tag_norm in _CJK_WEAK_BIGRAMS:
                continue
            has_cjk = bool(_HAS_CJK_RE.search(tag_norm))
            if has_cjk:
                if len(tag_norm) < 2 or tag_norm not in q_norm:
                    continue
            else:
                if len(tag_norm) < 3 or not _find_boundary_hits(q_raw, q_norm, tag_norm, max_hits=1):
                    continue
            mid = int(r["memory_id"])
            if tag_norm == q_norm:
                sc = 0.62
            elif len(tag_norm) >= 4:
                sc = 0.56
            elif len(tag_norm) == 3:
                sc = 0.50
            else:
                # 2-char CJK tag gives keyword_hit + hybrid boost while remaining < 0.56
                # so semantic-enabled peek_related still enforces min_semantic.
                sc = 0.46
            prev = hits.get(mid)
            if prev is None or sc > prev[0]:
                hits[mid] = (sc, tag_raw)
        if len(hits) > limit:
            ordered = sorted(hits.items(), key=lambda kv: (-kv[1][0], kv[0]))[:limit]
            return dict(ordered)
        return hits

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

            combined_raw = f"{name_s}\n{' '.join(aliases_list)}\n{cue_s}\n{body_s}"
            combined_l = combined_raw.lower()
            combined_alnum = re.sub(r"[_.-]+", "", combined_l)
            def _term_present(t_l: str) -> bool:
                if t_l.isascii() and any(ch.isalnum() for ch in t_l) and len(t_l) >= 2:
                    if _find_boundary_hits(combined_raw, combined_l, t_l, max_hits=1):
                        return True
                    parts = _split_camel_parts(t_l)
                    if len(parts) > 1 and "".join(parts) in combined_alnum:
                        return True
                    return False
                return t_l in combined_l
            if not all(_term_present(t) for t in terms_lower):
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
        norm_q_for_phrases = normalize_query_text(clean_query)
        standalone_phrases = {
            run_m.group(0).lower()
            for seg in _CJK_SPLIT_RE.split(norm_q_for_phrases)
            for run_m in _CJK_RUN_RE.finditer(seg)
            if 2 <= len(run_m.group(0)) <= 4
        }

        scored: list[tuple[float, int, str]] = []
        for r in rows:
            mid = int(r["id"])
            name_l = str(r["name"] or "").lower()
            alias_l = " ".join(aliases_by_id.get(mid, [])).lower()
            cue_l = str(r["cue_text"] or "").lower()
            body_l = str(r["content"] or "").lower()

            matched_tokens: list[str] = []
            title_alias_hits: list[str] = []
            weight_sum = 0.0
            first_match_field = ""
            first_match_tok = ""
            for tok in tokens:
                w = 0.0
                fld = ""
                if tok in name_l or tok in alias_l:
                    w = 2.0
                    fld = "name"
                    title_alias_hits.append(tok)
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

            rescued_title_hit = (
                len(matched_tokens) == 1
                and bool(title_alias_hits)
                and title_alias_hits[0] in standalone_phrases
                and title_alias_hits[0] not in _CJK_WEAK_BIGRAMS
                and title_alias_hits[0] not in _GENERIC_AUTO_TAGS
            )
            if len(matched_tokens) < min_hits and not rescued_title_hit:
                continue

            unique_core = [
                t
                for t in matched_tokens
                if not any(other != t and t in other for other in matched_tokens)
            ]
            if (
                not rescued_title_hit
                and distinct_token_count >= 5
                and len(unique_core) < 2
                and max(len(t) for t in unique_core) < 3
            ):
                continue

            if rescued_title_hit and len(matched_tokens) < min_hits:
                # Single non-weak title/alias token in a long conversational sentence:
                # marks keyword_hit for hybrid boost while staying < 0.56 so peek_related still checks semantics.
                kw_score = 0.45
            else:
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
        active_only: bool = False,
        auto_recall_only: bool = False,
        exclude_private: bool = False,
        exclude_boot: bool = False,
        confirmed_only: bool = False,
        as_of_date: str | None = None,
        limit: int = 40,
    ) -> tuple[dict[int, float], dict[int, str]]:
        """Pre-filtered NFKC exact FTS5 + CJK sentence FTS5 + query-side alias retrieval."""
        norm_query = normalize_query_text(clean_query)
        if not norm_query:
            return {}, {}
        where_sql, where_params = self._build_memory_filter_sql(
            world=world,
            kind=kind,
            include_archived=include_archived,
            tag_expr=tag_expr,
            active_only=active_only,
            auto_recall_only=auto_recall_only,
            exclude_private=exclude_private,
            exclude_boot=exclude_boot,
            confirmed_only=confirmed_only,
            as_of_date=as_of_date,
            has_lifecycle_cols=self.has_v21_lifecycle_columns(),
        )
        kw_scores, kw_snippets = self._run_fts_exact_search(
            norm_query, where_sql=where_sql, where_params=where_params, limit=limit
        )
        if _HAS_CJK_RE.search(norm_query) and len(norm_query) >= 4 and len(kw_scores) < limit:
            fb_scores, fb_snips = self._run_fts_cjk_sentence_search(
                norm_query, where_sql=where_sql, where_params=where_params, limit=limit
            )
            for mid, sc in fb_scores.items():
                if mid not in kw_scores or sc > kw_scores[mid]:
                    kw_scores[mid] = sc
                if mid not in kw_snippets and mid in fb_snips:
                    kw_snippets[mid] = fb_snips[mid]

        # Layer-3 query-side alias & reverse tag matching (zero mutation to stored memory/aliases/tags)
        alias_hits = self.match_query_aliases(
            norm_query, where_sql=where_sql, where_params=where_params, limit=min(limit, 16)
        )
        for mid, (al_sc, al_text) in alias_hits.items():
            if mid not in kw_scores or al_sc > kw_scores[mid]:
                kw_scores[mid] = al_sc
            if mid not in kw_snippets:
                kw_snippets[mid] = al_text

        tag_hits = self.match_query_tags(
            norm_query, where_sql=where_sql, where_params=where_params, limit=min(limit, 16)
        )
        for mid, (tg_sc, tg_text) in tag_hits.items():
            if mid not in kw_scores or tg_sc > kw_scores[mid]:
                kw_scores[mid] = tg_sc
            if mid not in kw_snippets:
                kw_snippets[mid] = tg_text

        return kw_scores, kw_snippets

    # ── Snapshots (Human Review & Atomic Transactional Rollback) ─────────────

    def capture_creation_snapshot_in_tx(
        self,
        memory_id: int,
        memory_name: str,
        *,
        base_revision: int = 1,
        superseded_target_id: int | None = None,
        content: str | None = None,
        cue_text: str | None = None,
    ) -> None:
        now = utc_now()
        has_pv = self.has_snapshot_pending_value_column()
        live_content = content
        live_cue = cue_text
        if has_pv and (live_content is None or live_cue is None):
            row = self.conn.execute(
                "SELECT content, cue_text FROM memories WHERE id = ?", (memory_id,)
            ).fetchone()
            if row is not None:
                if live_content is None:
                    live_content = str(row["content"] or "")
                if live_cue is None:
                    live_cue = str(row["cue_text"] or "")
        for field in ("content", "when_to_read"):
            if has_pv:
                pv = live_content if field == "content" else live_cue
                self.conn.execute(
                    "INSERT OR IGNORE INTO memory_snapshots "
                    "(memory_id, memory_name, field, original_value, pending_value, is_creation, base_revision, created_at) "
                    "VALUES (?, ?, ?, NULL, ?, 1, ?, ?)",
                    (memory_id, memory_name, field, pv, base_revision, now),
                )
            else:
                self.conn.execute(
                    "INSERT OR IGNORE INTO memory_snapshots "
                    "(memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                    "VALUES (?, ?, ?, NULL, 1, ?, ?)",
                    (memory_id, memory_name, field, base_revision, now),
                )
        if superseded_target_id is not None and int(superseded_target_id) > 0:
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_review_meta "
                "(memory_id, original_status, superseded_target_id, created_at) "
                "VALUES (?, NULL, ?, ?)",
                (memory_id, int(superseded_target_id), now),
            )

    def get_pending_review_ids(self, memory_ids: list[int] | None = None) -> set[int]:
        ids: set[int] = set()
        has_v221_meta = self.has_review_meta_v221_columns()
        has_v21 = self.has_v21_lifecycle_columns()
        has_snap_pv = self.has_snapshot_pending_value_column()
        snap_active_filter = (
            " WHERE (s.is_creation = 1 OR s.pending_value IS NULL OR m.id IS NULL "
            "OR (s.field = 'content' AND COALESCE(m.content, '') = s.pending_value) "
            "OR (s.field = 'when_to_read' AND COALESCE(m.cue_text, '') = s.pending_value))"
            if has_snap_pv
            else ""
        )
        meta_active_filter = (
            " AND (rm.pending_status IS NULL OR m.id IS NULL OR m.status = rm.pending_status)"
            if (has_v221_meta and has_v21)
            else ""
        )
        if memory_ids is not None:
            if not memory_ids:
                return ids
            ph = ",".join("?" * len(memory_ids))
            snap_in = (
                f"{snap_active_filter} AND s.memory_id IN ({ph})"
                if snap_active_filter
                else f" WHERE s.memory_id IN ({ph})"
            )
            for r in self.conn.execute(
                f"SELECT DISTINCT s.memory_id FROM memory_snapshots s "
                f"LEFT JOIN memories m ON m.id = s.memory_id{snap_in}",
                memory_ids,
            ).fetchall():
                ids.add(int(r["memory_id"]))
            if self.has_review_meta_table():
                for r in self.conn.execute(
                    f"SELECT DISTINCT rm.memory_id FROM memory_review_meta rm "
                    f"LEFT JOIN memories m ON m.id = rm.memory_id "
                    f"WHERE rm.original_status IS NOT NULL{meta_active_filter} AND rm.memory_id IN ({ph})",
                    memory_ids,
                ).fetchall():
                    ids.add(int(r["memory_id"]))
            return ids
        for r in self.conn.execute(
            f"SELECT DISTINCT s.memory_id FROM memory_snapshots s "
            f"LEFT JOIN memories m ON m.id = s.memory_id{snap_active_filter}"
        ).fetchall():
            ids.add(int(r["memory_id"]))
        if self.has_review_meta_table():
            for r in self.conn.execute(
                f"SELECT DISTINCT rm.memory_id FROM memory_review_meta rm "
                f"LEFT JOIN memories m ON m.id = rm.memory_id "
                f"WHERE rm.original_status IS NOT NULL{meta_active_filter}"
            ).fetchall():
                ids.add(int(r["memory_id"]))
        return ids

    def count_pending_reviews(self) -> int:
        return len(self.get_pending_review_ids())

    def capture_status_snapshot_in_tx(
        self,
        memory_id: int,
        memory_name: str,
        original_status: str,
        *,
        new_status: str | None = None,
        current_cue: str = "",
        base_revision: int = 1,
    ) -> None:
        # Store status review strictly in memory_review_meta WITHOUT inserting fake placeholder rows
        # into memory_snapshots (so rolling back status NEVER clobbers subsequent approved cue edits),
        # while pinning `status_base_revision` and tracking `pending_status` so committed status edits survive.
        _ = (memory_name, current_cue)
        now = utc_now()
        pinned_base = max(1, int(base_revision))
        if self.has_review_meta_v221_columns():
            # If the existing status snapshot is stale/unverified (e.g. legacy upgraded sentinel or already
            # superseded by a committed status change where pending_status != current live status),
            # re-baseline original_status/status_base_revision to THIS edit's pre-edit live state!
            self.conn.execute(
                "INSERT INTO memory_review_meta "
                "(memory_id, original_status, pending_status, status_base_revision, superseded_target_id, created_at) "
                "VALUES (?, ?, ?, ?, NULL, ?) "
                "ON CONFLICT(memory_id) DO UPDATE SET "
                "original_status = CASE "
                "    WHEN memory_review_meta.original_status IS NULL "
                "         OR (memory_review_meta.pending_status IS NOT NULL "
                "             AND memory_review_meta.pending_status IS NOT excluded.original_status) "
                "    THEN excluded.original_status "
                "    ELSE memory_review_meta.original_status "
                "END, "
                "status_base_revision = CASE "
                "    WHEN memory_review_meta.original_status IS NULL "
                "         OR (memory_review_meta.pending_status IS NOT NULL "
                "             AND memory_review_meta.pending_status IS NOT excluded.original_status) "
                "    THEN excluded.status_base_revision "
                "    ELSE COALESCE(memory_review_meta.status_base_revision, excluded.status_base_revision) "
                "END, "
                "created_at = CASE "
                "    WHEN memory_review_meta.original_status IS NULL "
                "         OR (memory_review_meta.pending_status IS NOT NULL "
                "             AND memory_review_meta.pending_status IS NOT excluded.original_status) "
                "    THEN excluded.created_at "
                "    ELSE memory_review_meta.created_at "
                "END, "
                "pending_status = excluded.pending_status",
                (memory_id, str(original_status), str(new_status) if new_status is not None else None, pinned_base, now),
            )
        else:
            self.conn.execute(
                "INSERT INTO memory_review_meta (memory_id, original_status, superseded_target_id, created_at) "
                "VALUES (?, ?, NULL, ?) "
                "ON CONFLICT(memory_id) DO UPDATE SET "
                "original_status = COALESCE(memory_review_meta.original_status, excluded.original_status)",
                (memory_id, str(original_status), now),
            )

    def clear_status_snapshot_in_tx(self, memory_id: int) -> None:
        """Retire any pending status snapshot when a subsequent committed/approved status edit supersedes it."""
        if not self.has_review_meta_table():
            return
        if self.has_review_meta_v221_columns():
            self.conn.execute(
                "UPDATE memory_review_meta "
                "SET original_status = NULL, pending_status = NULL, status_base_revision = NULL "
                "WHERE memory_id = ?",
                (memory_id,),
            )
        else:
            self.conn.execute(
                "UPDATE memory_review_meta SET original_status = NULL WHERE memory_id = ?",
                (memory_id,),
            )
        self.conn.execute(
            "DELETE FROM memory_review_meta "
            "WHERE memory_id = ? AND original_status IS NULL AND superseded_target_id IS NULL",
            (memory_id,),
        )

    def has_pending_creation_snapshot_in_tx(self, memory_id: int) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM memory_snapshots WHERE memory_id = ? AND is_creation = 1 LIMIT 1",
            (memory_id,),
        ).fetchone()
        return row is not None

    def capture_field_snapshot_in_tx(
        self,
        memory_id: int,
        memory_name: str,
        field: str,
        original_value: str | None,
        *,
        pending_value: str | None = None,
        base_revision: int,
    ) -> None:
        if field not in ("content", "when_to_read"):
            return
        if self.has_snapshot_pending_value_column():
            # If an existing non-creation snapshot is stale/unverified (e.g. legacy upgraded sentinel
            # `\x00__LEGACY_UNVERIFIED__` or superseded by a committed edit where live != pending_value),
            # re-baseline original_value/base_revision/created_at to THIS edit's pre-edit live state so
            # rolling back the new pending edit NEVER destroys prior committed changes!
            self.conn.execute(
                "INSERT INTO memory_snapshots "
                "(memory_id, memory_name, field, original_value, pending_value, is_creation, base_revision, created_at) "
                "VALUES (?, ?, ?, ?, ?, 0, ?, ?) "
                "ON CONFLICT(memory_id, field) DO UPDATE SET "
                "memory_name = excluded.memory_name, "
                "original_value = CASE "
                "    WHEN memory_snapshots.pending_value IS NOT NULL "
                "         AND memory_snapshots.pending_value IS NOT excluded.original_value "
                "    THEN excluded.original_value "
                "    ELSE memory_snapshots.original_value "
                "END, "
                "base_revision = CASE "
                "    WHEN memory_snapshots.pending_value IS NOT NULL "
                "         AND memory_snapshots.pending_value IS NOT excluded.original_value "
                "    THEN excluded.base_revision "
                "    ELSE memory_snapshots.base_revision "
                "END, "
                "created_at = CASE "
                "    WHEN memory_snapshots.pending_value IS NOT NULL "
                "         AND memory_snapshots.pending_value IS NOT excluded.original_value "
                "    THEN excluded.created_at "
                "    ELSE memory_snapshots.created_at "
                "END, "
                "pending_value = excluded.pending_value "
                "WHERE memory_snapshots.is_creation = 0",
                (memory_id, memory_name, field, original_value, pending_value, base_revision, utc_now()),
            )
        else:
            self.conn.execute(
                "INSERT OR IGNORE INTO memory_snapshots "
                "(memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                "VALUES (?, ?, ?, ?, 0, ?, ?)",
                (memory_id, memory_name, field, original_value, base_revision, utc_now()),
            )

    def clear_field_snapshot_in_tx(self, memory_id: int, field: str) -> None:
        """Retire a pending non-creation field snapshot when a committed direct edit supersedes that field."""
        if field not in ("content", "when_to_read"):
            return
        self.conn.execute(
            "DELETE FROM memory_snapshots WHERE memory_id = ? AND field = ? AND is_creation = 0",
            (memory_id, field),
        )

    def list_snapshots(self, default_world: str) -> list[dict[str, Any]]:
        has_meta = self.has_review_meta_table()
        has_v221_meta = self.has_review_meta_v221_columns()
        has_v21 = self.has_v21_lifecycle_columns()
        has_snap_pv = self.has_snapshot_pending_value_column()
        status_expr = "m.status AS live_status" if has_v21 else "'active' AS live_status"
        pv_expr = "s.pending_value AS snap_pending_value" if has_snap_pv else "NULL AS snap_pending_value"
        if has_meta:
            if has_v221_meta:
                meta_cols = (
                    "rm.original_status AS meta_orig_status, rm.pending_status AS meta_pending_status, "
                    "rm.status_base_revision AS meta_status_base_rev, rm.superseded_target_id AS meta_sup_target"
                )
            else:
                meta_cols = (
                    "rm.original_status AS meta_orig_status, NULL AS meta_pending_status, "
                    "NULL AS meta_status_base_rev, rm.superseded_target_id AS meta_sup_target"
                )
            meta_join = "LEFT JOIN memory_review_meta rm ON rm.memory_id = s.memory_id"
        else:
            meta_cols = (
                "NULL AS meta_orig_status, NULL AS meta_pending_status, "
                "NULL AS meta_status_base_rev, NULL AS meta_sup_target"
            )
            meta_join = ""
        rows = self.conn.execute(
            f"""
            SELECT s.id AS snap_id, s.memory_id, s.memory_name AS snap_name,
                   s.field, s.original_value, {pv_expr}, s.is_creation, s.base_revision,
                   s.created_at AS snap_created_at,
                   m.id AS live_id, m.name AS live_name, m.content AS live_content,
                   m.cue_text AS live_cue, m.revision AS live_revision,
                   m.world AS live_world, m.kind AS live_kind,
                   {status_expr},
                   {meta_cols}
            FROM memory_snapshots s
            LEFT JOIN memories m ON m.id = s.memory_id
            {meta_join}
            ORDER BY s.memory_id ASC, s.id ASC
            """
        ).fetchall()
        grouped: dict[int, list[sqlite3.Row]] = {}
        for r in rows:
            grouped.setdefault(int(r["memory_id"]), []).append(r)

        items: list[dict[str, Any]] = []
        emitted_ids: set[int] = set()
        for mid, snap_rows in grouped.items():
            first = snap_rows[0]
            is_deleted = first["live_id"] is None
            is_creation = any(int(r["is_creation"]) == 1 for r in snap_rows)
            name = str(first["live_name"]) if not is_deleted else str(first["snap_name"])
            cur_content = str(first["live_content"] or "") if not is_deleted else None
            cur_cue = str(first["live_cue"] or "") if not is_deleted else None
            cur_status = str(first["live_status"] or "active") if not is_deleted else None
            orig_status = first["meta_orig_status"]
            pending_status = first["meta_pending_status"]
            status_still_pending = (
                bool(orig_status)
                and (
                    is_deleted
                    or (
                        cur_status != orig_status
                        and (pending_status is None or cur_status == str(pending_status))
                    )
                )
            )

            changes: list[dict[str, Any]] = []
            for r in snap_rows:
                fld = str(r["field"])
                cur_val = cur_content if fld == "content" else cur_cue
                pv = r["snap_pending_value"]
                if not is_deleted and not is_creation and pv is not None and cur_val != str(pv):
                    continue
                changes.append(
                    {
                        "field": fld,
                        "original_value": r["original_value"],
                        "current_value": cur_val,
                        "created_at": str(r["snap_created_at"]),
                    }
                )
            if status_still_pending:
                changes.append(
                    {
                        "field": "status",
                        "original_value": str(orig_status),
                        "current_value": cur_status,
                        "created_at": str(first["snap_created_at"]),
                    }
                )
            if not changes:
                continue

            base_rev = int(first["base_revision"])
            if status_still_pending and first["meta_status_base_rev"] is not None:
                base_rev = min(base_rev, int(first["meta_status_base_rev"]))

            emitted_ids.add(mid)
            items.append(
                {
                    "concept_id": mid,
                    "concept_name": name,
                    "role": None if is_deleted else "plain",
                    "is_deleted": is_deleted,
                    "is_creation": is_creation,
                    "changes": changes,
                    "created_at": str(first["snap_created_at"]),
                    "revision": int(first["live_revision"]) if not is_deleted else base_rev,
                    "base_revision": base_rev,
                    "world": str(first["live_world"]) if not is_deleted else default_world,
                    "kind": str(first["live_kind"]) if not is_deleted else "episode",
                }
            )

        # Also include status-only reviews stored solely in memory_review_meta (no placeholder row in memory_snapshots)
        if has_meta:
            extra_meta_cols = (
                "rm.pending_status AS meta_pending_status, rm.status_base_revision AS meta_status_base_rev"
                if has_v221_meta
                else "NULL AS meta_pending_status, NULL AS meta_status_base_rev"
            )
            meta_only_rows = self.conn.execute(
                f"""
                SELECT rm.memory_id, rm.original_status, rm.created_at AS meta_created_at,
                       {extra_meta_cols},
                       m.id AS live_id, m.name AS live_name, m.revision AS live_revision,
                       m.world AS live_world, m.kind AS live_kind,
                       {status_expr}
                FROM memory_review_meta rm
                LEFT JOIN memories m ON m.id = rm.memory_id
                WHERE rm.original_status IS NOT NULL
                ORDER BY rm.memory_id ASC
                """
            ).fetchall()
            for mr in meta_only_rows:
                mid = int(mr["memory_id"])
                if mid in emitted_ids:
                    continue
                is_deleted = mr["live_id"] is None
                cur_status = str(mr["live_status"] or "active") if not is_deleted else None
                pending_status = mr["meta_pending_status"]
                if not is_deleted and pending_status is not None and cur_status != str(pending_status):
                    continue
                live_rev = int(mr["live_revision"]) if not is_deleted else 1
                pinned_base_rev = (
                    int(mr["meta_status_base_rev"])
                    if mr["meta_status_base_rev"] is not None
                    else max(1, live_rev - 1)
                )
                items.append(
                    {
                        "concept_id": mid,
                        "concept_name": str(mr["live_name"]) if not is_deleted else f"#{mid}",
                        "role": None if is_deleted else "plain",
                        "is_deleted": is_deleted,
                        "is_creation": False,
                        "changes": [
                            {
                                "field": "status",
                                "original_value": str(mr["original_status"]),
                                "current_value": cur_status,
                                "created_at": str(mr["meta_created_at"]),
                            }
                        ],
                        "created_at": str(mr["meta_created_at"]),
                        "revision": live_rev if not is_deleted else pinned_base_rev,
                        "base_revision": pinned_base_rev,
                        "world": str(mr["live_world"]) if not is_deleted else default_world,
                        "kind": str(mr["live_kind"]) if not is_deleted else "episode",
                    }
                )
        items.sort(key=lambda it: int(it["concept_id"]))
        return items

    def approve_snapshots(
        self, memory_id: int, *, expected_revision: int | None = None
    ) -> tuple[str, str]:
        with begin_immediate(self.conn):
            snap_row = self.conn.execute(
                "SELECT memory_name, base_revision FROM memory_snapshots WHERE memory_id = ? LIMIT 1",
                (memory_id,),
            ).fetchone()
            meta_row = None
            if self.has_review_meta_table():
                meta_sql = (
                    "SELECT original_status, pending_status, status_base_revision "
                    "FROM memory_review_meta WHERE memory_id = ? AND original_status IS NOT NULL"
                    if self.has_review_meta_v221_columns()
                    else "SELECT original_status, NULL AS pending_status, NULL AS status_base_revision "
                    "FROM memory_review_meta WHERE memory_id = ? AND original_status IS NOT NULL"
                )
                meta_row = self.conn.execute(meta_sql, (memory_id,)).fetchone()
            if snap_row is None and meta_row is None:
                raise ValueError(f"No pending snapshots found for memory ID {memory_id}.")
            live_row = self.conn.execute(
                "SELECT revision, name FROM memories WHERE id = ?", (memory_id,)
            ).fetchone()
            fallback_rev = (
                int(snap_row["base_revision"])
                if snap_row is not None
                else (
                    int(meta_row["status_base_revision"])
                    if (meta_row is not None and meta_row["status_base_revision"] is not None)
                    else 1
                )
            )
            current_rev = int(live_row["revision"]) if live_row else fallback_rev
            if expected_revision is not None and int(expected_revision) != current_rev:
                raise ValueError(
                    f"Revision conflict while approving review for memory {memory_id}: "
                    f"expected {expected_revision}, current is {current_rev}."
                )
            cname = str(live_row["name"]) if live_row else (str(snap_row["memory_name"]) if snap_row is not None else f"#{memory_id}")
            self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
            if self.has_review_meta_table():
                self.conn.execute("DELETE FROM memory_review_meta WHERE memory_id = ?", (memory_id,))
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
            pv_col = "pending_value" if self.has_snapshot_pending_value_column() else "NULL AS pending_value"
            snap_rows = self.conn.execute(
                f"SELECT id, memory_name, field, original_value, {pv_col}, is_creation, base_revision "
                f"FROM memory_snapshots WHERE memory_id = ?",
                (memory_id,),
            ).fetchall()
            meta_row = None
            if self.has_review_meta_table():
                meta_sql = (
                    "SELECT original_status, pending_status, status_base_revision, superseded_target_id "
                    "FROM memory_review_meta WHERE memory_id = ?"
                    if self.has_review_meta_v221_columns()
                    else "SELECT original_status, NULL AS pending_status, NULL AS status_base_revision, "
                    "superseded_target_id FROM memory_review_meta WHERE memory_id = ?"
                )
                meta_row = self.conn.execute(meta_sql, (memory_id,)).fetchone()
            orig_status_meta = str(meta_row["original_status"]) if (meta_row and meta_row["original_status"]) else None
            pending_status_meta = (
                str(meta_row["pending_status"])
                if (meta_row and meta_row["pending_status"] is not None)
                else None
            )
            status_base_rev_meta = (
                int(meta_row["status_base_revision"])
                if (meta_row and meta_row["status_base_revision"] is not None)
                else None
            )
            sup_target_meta = int(meta_row["superseded_target_id"]) if (meta_row and meta_row["superseded_target_id"]) else None
            if not snap_rows and orig_status_meta is None:
                raise ValueError(f"No pending snapshots found for memory ID {memory_id}.")

            live = self.conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
            snap_name = (
                str(snap_rows[0]["memory_name"])
                if snap_rows
                else (str(live["name"]) if live is not None else f"#{memory_id}")
            )
            is_creation = any(int(r["is_creation"]) == 1 for r in snap_rows)
            fallback_base_rev = (
                int(snap_rows[0]["base_revision"])
                if snap_rows
                else (status_base_rev_meta if status_base_rev_meta is not None else 1)
            )
            current_rev = int(live["revision"]) if live else fallback_base_rev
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
                if is_creation or not snap_rows:
                    self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
                    if self.has_review_meta_table():
                        self.conn.execute("DELETE FROM memory_review_meta WHERE memory_id = ?", (memory_id,))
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
                    if self.has_review_meta_table():
                        self.conn.execute("DELETE FROM memory_review_meta WHERE memory_id = ?", (memory_id,))
                    final_rev = 1
                    reembed_doc = embedding_document(snap_name, orig_cue, orig_content)
            elif is_creation:
                if self.has_v21_lifecycle_columns():
                    # Only restore superseded target if THIS creation actually transitioned it (recorded in meta)
                    # AND no other active non-archived memory still supersedes it.
                    if sup_target_meta and sup_target_meta != memory_id:
                        self.conn.execute(
                            "UPDATE memories SET status = 'active', revision = revision + 1, updated_at = ? "
                            "WHERE id = ? AND status = 'superseded' "
                            "AND NOT EXISTS ("
                            "  SELECT 1 FROM memories other "
                            "  WHERE other.supersedes_id = memories.id "
                            "    AND other.id != ? "
                            "    AND other.status = 'active' "
                            "    AND other.archived = 0"
                            ")",
                            (now, sup_target_meta, memory_id),
                        )
                    self.conn.execute("UPDATE memories SET supersedes_id = NULL WHERE supersedes_id = ?", (memory_id,))
                self.conn.execute("DELETE FROM memory_fts WHERE rowid = ?", (memory_id,))
                self.conn.execute("DELETE FROM memory_snapshots WHERE memory_id = ?", (memory_id,))
                if self.has_review_meta_table():
                    self.conn.execute("DELETE FROM memory_review_meta WHERE memory_id = ?", (memory_id,))
                self.conn.execute("DELETE FROM memories WHERE id = ?", (memory_id,))
                deleted = True
            else:
                final_name = str(live["name"])
                live_content = str(live["content"] or "")
                live_cue = str(live["cue_text"] or "")
                live_status = str(live["status"] if "status" in live.keys() else "active")
                next_content = live_content
                next_cue = live_cue
                status_superseded = (
                    orig_status_meta is not None
                    and pending_status_meta is not None
                    and live_status != pending_status_meta
                )
                restored_any = False
                if orig_status_meta is not None and not status_superseded:
                    next_status = orig_status_meta
                    restored_any = True
                else:
                    next_status = live_status
                for r in snap_rows:
                    pv = r["pending_value"]
                    if r["field"] == "content":
                        if pv is not None and live_content != str(pv):
                            continue
                        next_content = str(r["original_value"] or "")
                        restored_any = True
                    elif r["field"] == "when_to_read":
                        if pv is not None and live_cue != str(pv):
                            continue
                        next_cue = str(r["original_value"] or "")
                        restored_any = True
                if not restored_any:
                    raise ValueError(
                        f"Memory #{memory_id} fields changed after snapshot capture; "
                        "refusing to overwrite newer committed changes."
                    )
                world = str(live["world"] or default_world)
                final_rev = current_rev + 1
                chash = content_hash(final_name, next_content, world)
                if self.has_v21_lifecycle_columns():
                    cur = self.conn.execute(
                        "UPDATE memories SET content = ?, cue_text = ?, status = ?, revision = ?, "
                        "content_hash = ?, updated_at = ? WHERE id = ? AND revision = ?",
                        (next_content, next_cue, next_status, final_rev, chash, now, memory_id, current_rev),
                    )
                else:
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
                if self.has_review_meta_table():
                    self.conn.execute("DELETE FROM memory_review_meta WHERE memory_id = ?", (memory_id,))
                reembed_doc = embedding_document(final_name, next_cue, next_content)

            self.log_action_in_tx("review_rollback", memory_id=memory_id, memory_name=final_name)
            self.bump_boot_revision_in_tx()
            self.bump_index_generation_in_tx()

        return {
            "concept_name": final_name,
            "deleted": deleted,
            "revision": final_rev,
            "reembed_doc": reembed_doc,
            "message": f"Success. Rolled back changes for memory '{final_name}' (id={memory_id}).",
        }
