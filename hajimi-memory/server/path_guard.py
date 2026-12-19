"""Local-only lexical and physical checks shared with the pre-import launcher."""

import json
import os
import re
import stat
from pathlib import Path

_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])(?:\..*)?$", re.I)
_SHORT = re.compile(r"~\d+(?:\.|$)", re.I)


class RuntimeConfigError(ValueError):
    """An isolation boundary could not be verified."""


def validate_local(path: Path, *, home: Path | None = None, directory: bool | None = None,
                   disjoint: bool = False) -> Path:
    """Check lexical exclusions first, then existing components from the drive down."""
    forbidden = (home or Path.home()) / ".gemini" / "config" / "agent-data"
    if (not path.is_absolute() or path.drive.startswith("\\\\") or str(path).startswith("//")
            or path.is_relative_to(forbidden) or (disjoint and forbidden.is_relative_to(path))
            or re.search(r"(?i)(?:^|[\\/])\.gemini[\\/]config[\\/]agent-data(?:[\\/]|$)", str(path))):
        raise RuntimeConfigError("Unsafe or overlapping local path.")
    for part in path.parts[1:]:
        if (part.endswith((" ", ".")) or _SHORT.search(part) or _DEVICE.fullmatch(part)
                or re.search(r'[:\x00-\x1f<>|"?*]|\$\{|%[a-zA-Z0-9_]+%', part)):
            raise RuntimeConfigError("Invalid or ambiguous path component.")
    for item in (*reversed(path.parents), path):
        try:
            st = item.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise RuntimeConfigError("Cannot inspect local path.") from exc
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            raise RuntimeConfigError("Links and reparse points are forbidden.")
        if stat.S_ISDIR(st.st_mode):
            if item == path and directory is False:
                raise RuntimeConfigError("Expected a regular file.")
        elif item != path or directory or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise RuntimeConfigError("Unsafe file type or hardlink.")
        if os.name == "nt" and item.resolve(strict=True) != item:
            raise RuntimeConfigError("Non-canonical local path.")
    return path


def _mcp_config_pkg_root(plugin: Path) -> str | None:
    cfg_path = plugin / "mcp_config.json"
    if not cfg_path.is_file():
        return None
    try:
        validate_local(cfg_path, directory=False)
        data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        val = data.get("mcpServers", {}).get("memory", {}).get("env", {}).get("PERSONA_MEMORY_PKG_ROOT")
        if isinstance(val, str) and val.strip() and "${" not in val:
            return val.strip()
    except Exception:
        return None
    return None


def trusted_package(plugin: Path) -> Path:
    env_root = os.environ.get("PERSONA_MEMORY_PKG_ROOT", "").strip()
    if env_root:
        candidate = Path(env_root)
    else:
        sibling = plugin.parent / "persona-memory"
        nested = plugin.parent.parent / "persona-memory"
        if (sibling / "persona_memory" / "bridge.py").is_file():
            candidate = sibling
        elif (nested / "persona_memory" / "bridge.py").is_file():
            candidate = nested
        else:
            from_cfg = _mcp_config_pkg_root(plugin)
            candidate = Path(from_cfg) if from_cfg else sibling
    root = validate_local(candidate, directory=True, disjoint=True)
    bridge = validate_local(root / "persona_memory" / "bridge.py", directory=False)
    if not bridge.is_file():
        raise RuntimeConfigError("Missing trusted persona_memory package.")
    return root
