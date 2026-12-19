"""Dedicated detached external-API auto-digest worker for Hajimi (P0-2 / P0-3 / P0-5).

Unlike `persona-memory/run_cli.py`, this worker constructs `HajimiRuntimeConfig` directly:
  - Never touches `~/.gemini/config/agent-data/persona-memory`.
  - Always enforces `tech_demotion = False` and DB-level `NO PRIVATE` invariants.
  - Verifies the configured external endpoint matches the UI-authorized manifest before sending.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent
PLUGIN_DIR = SERVER_DIR.parent


if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))
from server.path_guard import trusted_package, validate_local

sys.dont_write_bytecode = True
PKG_ROOT = trusted_package(PLUGIN_DIR)
VENV_SITE = validate_local(PKG_ROOT / ".venv" / "Lib" / "site-packages", directory=True)
if VENV_SITE.is_dir():
    sys.path.insert(0, str(VENV_SITE))
sys.path.insert(0, str(PKG_ROOT))

os.environ.setdefault("PYTHONUTF8", "1")

from persona_memory.config import load_digest_config
from server.service import HajimiMemoryService
from server.runtime_config import build_hajimi_runtime_config  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hajimi Isolated External-API Auto-Digest Worker")
    parser.add_argument("--memory-home", default=None, help="Explicit isolated Hajimi memory home")
    parser.add_argument("--conversation-id", default=None, help="Target conversation ID")
    parser.add_argument("--force", action="store_true", help="Force run regardless of turn thresholds")
    args = parser.parse_args(argv)

    runtime = build_hajimi_runtime_config(
        explicit_home=args.memory_home,
        pkg_root=PKG_ROOT,
    )
    service = HajimiMemoryService(runtime)
    if load_digest_config(runtime.profile)["mode"] != "external_api":
        print(json.dumps({"ok": True, "skipped": True, "reason": "digest_disabled"}))
        return 0
    safe_res = service._run_digest_job((args.conversation_id or "").strip() or None, force=args.force)
    print(json.dumps(safe_res, ensure_ascii=False))
    return 0 if safe_res.get("ok") else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print(json.dumps({"ok": False, "error": "digest_failed"}))
        raise SystemExit(1)
