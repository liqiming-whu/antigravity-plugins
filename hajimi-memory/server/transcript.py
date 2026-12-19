"""Bounded, role-checked transcript handoff to the shared digest engine."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
import unicodedata
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from persona_memory.bridge import PersonaMemoryBridge

from .path_guard import validate_local
from .policy import PolicyError

_MAX_BYTES = 8 * 1024 * 1024
_MAIN = {"main", "default", "antigravity", "hajimi", "hajimi-persona"}


def _check_identity(value):
    if isinstance(value, list):
        for child in value:
            _check_identity(child)
    if not isinstance(value, dict):
        return
    for key, field in value.items():
        k = re.sub("[^a-z0-9]", "", unicodedata.normalize("NFKC", key).lower())
        if field is None or field == "":
            continue
        _check_identity(field)
        if k == "useragent":
            continue
        if "subagent" in k or "parentagent" in k or k == "iscustomagent":
            if field not in (False, 0, "false", "0"):
                raise PolicyError("Subagent transcript.")
        elif re.search("agent|persona|profile", k):
            ids = [field]
            if isinstance(field, dict):
                ids = [v for name, v in field.items() if re.fullmatch(
                    "id|name|type|slug|key|identifier|displayname|role", re.sub("[_-]", "", name.lower())
                )]
            if not ids or any(not isinstance(v, str) or v.strip().lower() not in _MAIN for v in ids):
                raise PolicyError("Unverified transcript identity.")
        elif k in {"type", "role", "actor", "author"} and isinstance(field, str):
            if re.search(r"(custom|sub|foreign).?agent", field, re.I):
                raise PolicyError("Foreign transcript.")


def _read_checked(path: Path, limit: int) -> bytes:
    validate_local(path, directory=False)
    with path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        if st.st_size > limit or not os.path.samestat(st, path.lstat()):
            raise PolicyError("Invalid transcript file.")
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise PolicyError("Invalid transcript length.")
    return data


def _unique(fields):
    obj = dict(fields)
    if len(obj) != len(fields):
        raise PolicyError("Ambiguous transcript.")
    return obj


@contextmanager
def digest_snapshot(bridge: PersonaMemoryBridge, cid: str | None):
    """Expose one verified immutable input, never the original mutable transcript or fallback sibling."""
    state = bridge.profile.state_dir
    requested = None
    if cid:
        requested = cid if re.fullmatch("sid_[0-9a-f]{16}", cid) else (
            "sid_" + hashlib.sha256(cid.encode()).hexdigest()[:16]
        )
    paths = [validate_local(p, directory=False) for p in state.glob("hook-*.json")]
    for path in sorted(paths, key=lambda p: p.stat().st_mtime_ns, reverse=True):
        reg = json.loads(_read_checked(path, 256 * 1024), object_pairs_hook=_unique)
        handle = reg.get("conversationId")
        cursor = reg.get("transcriptCursor")
        if not cursor or (requested and requested != handle):
            continue
        if not isinstance(handle, str) or not re.fullmatch(r"sid_[0-9a-f]{16}", handle):
            raise PolicyError("Unverified session handle.")
        if path.name != "hook-" + hashlib.sha256(handle.encode()).hexdigest()[:16] + ".json":
            raise PolicyError("Session registration mismatch.")
        target = Path(cursor["path"])
        if cursor.get("pathRedacted") or target.name not in ("transcript.jsonl", "transcript_full.jsonl"):
            raise PolicyError("Invalid transcript registration.")
        data = _read_checked(target, _MAX_BYTES)
        if not secrets.compare_digest(hashlib.sha256(data).hexdigest(), cursor.get("sha256", "")):
            raise PolicyError("Transcript changed after Hook validation.")
        for line in data.decode("utf-8-sig").splitlines():
            if not line.strip():
                continue
            event = json.loads(line, object_pairs_hook=_unique)
            if not isinstance(event, dict):
                raise PolicyError("Invalid transcript event.")
            _check_identity(event)
        # This directory inherits the profile's protected ACL. It is removed even on HTTP failure.
        with tempfile.TemporaryDirectory(prefix="digest-input-", dir=state) as root:
            snapshot = Path(root)
            transcript = snapshot / "transcript.jsonl"
            transcript.write_bytes(data)
            (snapshot / path.name).write_text(json.dumps({
                "conversationId": handle, "transcriptCursor": {"path": str(transcript)},
            }), encoding="utf-8")
            profile = replace(bridge.profile, session_snapshot=snapshot)
            yield PersonaMemoryBridge(profile, shared_embedder=bridge.embedder), handle
        return
    raise PolicyError("No verified Hook registration for this conversation.")
