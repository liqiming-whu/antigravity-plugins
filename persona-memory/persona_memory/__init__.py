"""Persona Memory v2.0 — Zero-Horon native local long-term memory engine."""

from __future__ import annotations

__version__ = "2.0.0"

from .native_store import ENGINE_NAME, SCHEMA_VERSION, OfflinePolicyError

__all__ = ["ENGINE_NAME", "SCHEMA_VERSION", "OfflinePolicyError", "__version__"]
