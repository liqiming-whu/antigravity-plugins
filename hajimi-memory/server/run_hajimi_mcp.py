"""Trusted-interpreter launcher for Hajimi's sovereign memory MCP + MCP App server.

Security & isolation invariants:
  - Validates the pinned `persona_memory` package root (`bridge.py` must exist) before attaching
    `.venv/Lib/site-packages`.
  - Constructs `HajimiRuntimeConfig` strictly isolated in `${PLUGIN_DATA}` (never `agent-data`).
  - Starts `HajimiReadOnlyIpcServer` (no `allow_private`, PID-coordinated `ipc.json`) and optional
    background ONNX warmup off the stdio startup critical path, then runs the threaded JSON-RPC loop.
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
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

from server.app_server import HajimiAppServer, serve_stdio_threaded  # noqa: E402
from server.jobs import HajimiReadOnlyIpcServer  # noqa: E402
from server.runtime_config import build_hajimi_runtime_config  # noqa: E402
from server.service import HajimiMemoryService  # noqa: E402


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Hajimi Sovereign Memory MCP + MCP App Server")
    parser.add_argument("--memory-home", default=None, help="Explicit isolated memory home directory")
    parser.add_argument("--models-root", default=None, help="Explicit local ONNX models root")
    parser.add_argument("--mode", choices=["offline", "local-onnx"], default=None, help="Override embedding mode")
    parser.add_argument("--no-ipc", action="store_true", help="Disable local read-only IPC listener")
    args = parser.parse_args(argv)

    runtime = build_hajimi_runtime_config(
        explicit_home=args.memory_home,
        explicit_models_root=args.models_root,
        mode_override=args.mode,
        pkg_root=PKG_ROOT,
    )
    service = HajimiMemoryService(runtime)

    ipc_server: HajimiReadOnlyIpcServer | None = None
    disable_ipc = bool(args.no_ipc) or os.environ.get("HAJIMI_MEMORY_DISABLE_IPC", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if not disable_ipc:
        try:
            ipc_server = HajimiReadOnlyIpcServer(service.bridge, runtime)
            ipc_server.start()
        except Exception:
            print("[hajimi-memory] Local IPC unavailable.", file=sys.stderr)
            ipc_server = None

    # Warm local ONNX off the startup critical path when proactive mode is shadow/inject
    try:
        from persona_memory.config import load_proactive_config

        pro_cfg = load_proactive_config(runtime.profile)
        if pro_cfg.get("mode") in ("shadow", "inject") and service.bridge.semantic_enabled and service.bridge.embedder is not None:
            def _bg_warmup() -> None:
                try:
                    service.bridge.embedder._ensure_loaded()
                except Exception:
                    pass

            threading.Thread(target=_bg_warmup, name="hajimi-onnx-warmup", daemon=True).start()
    except Exception:
        pass

    app = HajimiAppServer(service)
    try:
        serve_stdio_threaded(app)
    finally:
        if ipc_server is not None:
            ipc_server.stop()


if __name__ == "__main__":
    main()
