"""Trusted-interpreter launcher for the local multi-persona Web Console.

Runs under system Python while attaching `.venv/Lib/site-packages` via
`site.addsitedir` so Windows folder controls never block writes to
`~/.gemini/config/agent-data/persona-memory`.
"""

from __future__ import annotations

import argparse
import os
import site
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_SITE = ROOT / ".venv" / "Lib" / "site-packages"
if VENV_SITE.is_dir():
    site.addsitedir(str(VENV_SITE))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PERSONA_MEMORY_MODEL_DIR", str((ROOT / "models").resolve()))

from persona_memory.web_console import run_console_server  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Persona Memory Local Multi-Persona Web Console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8710)
    parser.add_argument("--open", action="store_true", help="Open authenticated URL in default browser")
    args = parser.parse_args()
    run_console_server(host=args.host, port=args.port, open_browser=args.open)


if __name__ == "__main__":
    main()
