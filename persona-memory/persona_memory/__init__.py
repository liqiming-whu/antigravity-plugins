"""Persona Memory v2.0.1 — Zero-Horon native local long-term memory engine."""

from __future__ import annotations

__version__ = "2.2.1"

from .native_store import ENGINE_NAME, SCHEMA_VERSION, OfflinePolicyError

__all__ = ["ENGINE_NAME", "SCHEMA_VERSION", "OfflinePolicyError", "__version__"]
