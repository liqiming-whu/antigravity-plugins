"""Cross-platform launcher for the loopback-only standalone Web Console."""

from __future__ import annotations

import argparse
import glob
import os
import site
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_win_site = ROOT / ".venv" / "Lib" / "site-packages"
if _win_site.is_dir():
    site.addsitedir(str(_win_site))
for _posix_site in glob.glob(str(ROOT / ".venv" / "lib" / "python*" / "site-packages")):
    if Path(_posix_site).is_dir():
        site.addsitedir(_posix_site)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("PYTHONUTF8", "1")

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
