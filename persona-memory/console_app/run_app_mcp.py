"""Cross-platform trusted-interpreter launcher for the Antigravity sidebar MCP App console."""

from __future__ import annotations

import glob
import os
import site
import sys
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent
PKG_ROOT = Path(os.environ.get("PERSONA_MEMORY_PKG_ROOT", "").strip() or SERVER_DIR.parent).expanduser().resolve()

_win_site = PKG_ROOT / ".venv" / "Lib" / "site-packages"
if _win_site.is_dir():
    site.addsitedir(str(_win_site))
for _posix_site in glob.glob(str(PKG_ROOT / ".venv" / "lib" / "python*" / "site-packages")):
    if Path(_posix_site).is_dir():
        site.addsitedir(_posix_site)
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))
os.environ.setdefault("PYTHONUTF8", "1")

from app_server import main  # noqa: E402

if __name__ == "__main__":
    main()
