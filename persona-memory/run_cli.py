"""Cross-platform trusted-interpreter launcher for Persona Memory Bridge Admin CLI."""

from __future__ import annotations

import glob
import os
import site
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_win_site = _ROOT / ".venv" / "Lib" / "site-packages"
if _win_site.is_dir():
    site.addsitedir(str(_win_site))
for _posix_site in glob.glob(str(_ROOT / ".venv" / "lib" / "python*" / "site-packages")):
    if Path(_posix_site).is_dir():
        site.addsitedir(_posix_site)
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
os.environ.setdefault("PYTHONUTF8", "1")

from persona_memory.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
