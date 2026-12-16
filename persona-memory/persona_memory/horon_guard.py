"""Hard offline / local-only isolation guard around upstream Horon.

Prevents Horon's `backend/llm.py` from EVER sending outbound HTTP requests
(including the upstream P0 case where empty API keys still POST plaintext to OpenRouter).
Redirects embedding generation to the profile's local CPU ONNX embedder when
`mode == "local-onnx"`, or disables embedding outright when `mode == "offline"`.
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterator

from .config import ProfileConfig
from .embedder import LocalOnnxEmbedder


class OfflinePolicyError(RuntimeError):
    """Raised whenever code attempts a blocked external/cloud network action."""


_SCRUBBED_ENV_KEYS = (
    "HORON_REMOTE_KEY",
    "HORON_REMOTE_URL",
    "HORON_EMBEDDING_API_KEY",
    "HORON_EMBEDDING_BASE_URL",
    "HORON_NAMER_API_KEY",
    "HORON_NAMER_BASE_URL",
    "HORON_JEV_API_KEY",
    "HORON_JEV_BASE_URL",
    "OPENROUTER_API_KEY",
    "OPENCODE_GO_API_KEY",
)

_ACTIVE_STATE: ContextVar[tuple[ProfileConfig | None, LocalOnnxEmbedder | None]] = ContextVar(
    "persona_memory_active_policy", default=(None, None)
)

_GUARD_INSTALLED = False


def scrub_cloud_env() -> list[str]:
    """Remove any inherited Horon cloud/remote env vars from this process."""
    removed: list[str] = []
    for key in _SCRUBBED_ENV_KEYS:
        if key in os.environ:
            os.environ.pop(key, None)
            removed.append(key)
    return removed


def _blocked_post_json(url: str, payload: dict, api_key: str, timeout: float) -> dict:
    raise OfflinePolicyError(
        f"Blocked outbound HTTP POST to {url!r}: Persona Memory runs strictly offline/local."
    )


def _blocked_ask_jev(state: str, questions: dict[str, Any], timeout: float) -> dict[str, Any]:
    raise OfflinePolicyError("Blocked Jev external call: disabled by Persona Memory local policy.")


def _blocked_complete_text(prompt: str, *, kind: str, timeout: float = 120) -> str:
    raise OfflinePolicyError("Blocked external namer/LLM call: disabled by Persona Memory local policy.")


def _local_embedding_model() -> str:
    profile, _ = _ACTIVE_STATE.get()
    if profile is None or profile.mode == "offline":
        return "local:offline-disabled"
    return profile.embedding_model_id or "local:unnamed"


def _local_embedding_dimensions() -> int | None:
    profile, _ = _ACTIVE_STATE.get()
    if profile is None or profile.mode == "offline":
        return None
    return profile.embedding_dimensions


def _local_fetch_embeddings(texts: list[str], timeout: float = 120) -> list[list[float]]:
    del timeout
    profile, embedder = _ACTIVE_STATE.get()
    if profile is None or profile.mode == "offline" or embedder is None:
        raise OfflinePolicyError(
            "Local embedding is disabled in offline mode; no external request was sent."
        )
    return embedder.embed(texts, is_query=False)


def install_horon_guard(horon_root: Path) -> None:
    """Mount upstream Horon on sys.path and lock `backend.llm` to local-only callbacks.

    Must be called BEFORE importing `backend.db` / `backend.embedding` / `backend._db_query`,
    and also updates already-imported module bindings if present.
    """
    global _GUARD_INSTALLED

    scrub_cloud_env()

    resolved_root = Path(horon_root).resolve()
    if not (resolved_root / "backend" / "db.py").is_file():
        raise FileNotFoundError(f"Horon engine not found at: {resolved_root}")
    if str(resolved_root) not in sys.path:
        sys.path.insert(0, str(resolved_root))

    import backend.llm as horon_llm

    horon_llm._post_json = _blocked_post_json
    horon_llm.ask_jev = _blocked_ask_jev
    horon_llm.complete_text = _blocked_complete_text
    horon_llm.embedding_model = _local_embedding_model
    horon_llm.embedding_dimensions = _local_embedding_dimensions
    horon_llm.fetch_embeddings = _local_fetch_embeddings

    # Also patch modules that may have imported those symbols by value earlier.
    if "backend.embedding" in sys.modules:
        emb_mod = sys.modules["backend.embedding"]
        emb_mod.embedding_model = _local_embedding_model
        emb_mod.embedding_dimensions = _local_embedding_dimensions
        emb_mod.fetch_embeddings = _local_fetch_embeddings
    if "backend._db_query" in sys.modules:
        q_mod = sys.modules["backend._db_query"]
        q_mod.embedding_model = _local_embedding_model
        q_mod.embedding_dimensions = _local_embedding_dimensions

    _GUARD_INSTALLED = True


@contextmanager
def activate_local_policy(
    profile: ProfileConfig,
    embedder: LocalOnnxEmbedder | None,
) -> Iterator[None]:
    """Bind the active profile's offline/local-ONNX policy for the duration of a call."""
    if not _GUARD_INSTALLED:
        install_horon_guard(profile.horon_root)
    token = _ACTIVE_STATE.set((profile, embedder))
    try:
        yield
    finally:
        _ACTIVE_STATE.reset(token)
