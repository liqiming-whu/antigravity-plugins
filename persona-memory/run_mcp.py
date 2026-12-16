"""Cross-platform trusted-interpreter launcher for Persona Memory Bridge MCP Server.

Attaches `.venv` site-packages via `site.addsitedir()` (preserving `.pth` packages
such as `pywin32` on Windows) while running under the system `python` executable.
"""

from __future__ import annotations

import glob
import os
import site
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent


def _attach_venv(root: Path) -> None:
    win_site = root / ".venv" / "Lib" / "site-packages"
    if win_site.is_dir():
        site.addsitedir(str(win_site))
    for posix_site in glob.glob(str(root / ".venv" / "lib" / "python*" / "site-packages")):
        if Path(posix_site).is_dir():
            site.addsitedir(posix_site)


_attach_venv(_ROOT)
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
os.environ.setdefault("PYTHONUTF8", "1")

from persona_memory.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    main()
