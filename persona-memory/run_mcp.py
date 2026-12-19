"""Trusted-interpreter launcher for Persona Memory Bridge MCP Server.

Loads `.venv/Lib/site-packages` via `site.addsitedir()` (preserving `.pth`
packages such as `pywin32`) while running under the trusted system `python`
executable instead of a workspace-local venv launcher `.exe`.
"""

from __future__ import annotations

import site
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_SITE_PACKAGES = _ROOT / ".venv" / "Lib" / "site-packages"
if _SITE_PACKAGES.is_dir():
    site.addsitedir(str(_SITE_PACKAGES))
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from persona_memory.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    main()
