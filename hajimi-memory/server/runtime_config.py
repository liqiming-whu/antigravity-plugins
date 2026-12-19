"""Zero-fallback runtime configuration, path isolation, ACL/DPAPI helpers, and safe workspace URI resolution.

Invariants (P0-2 / P0-3 / toggle-aux-pane security):
  - `profile_id` is permanently locked to `"hajimi"` with `tech_demotion = False`.
  - `memory_home` NEVER inherits `PERSONA_MEMORY_HOME` / `PERSONA_MEMORY_PROFILES_FILE` and
    NEVER overlaps `~/.gemini/config/agent-data` (verified via realpath + Windows reparse/handle checks).
  - Unexpanded template strings (e.g. `${PLUGIN_DATA}`) or invalid/escaped paths fail closed at startup.
  - Workspace file references extracted from untrusted memory bodies are validated strictly server-side
    against explicit workspace roots (rejecting UNC, device names, ADS, `..`, symlinks/junction escapes).
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote as url_quote, unquote as url_unquote

from persona_memory.config import ProfileConfig, interprocess_file_lock

from .path_guard import RuntimeConfigError, validate_local

HAJIMI_PROFILE_ID = "hajimi"
HAJIMI_DISPLAY_NAME = "哈基米 (Hajimi)"
HAJIMI_QUERY_INSTRUCTION = "根据当前工程开发、创作灵感或日常协作情境检索最相关的哈基米长期记忆"
HAJIMI_DEFAULT_WORLD = "daily"
HAJIMI_MAX_BOOT_CHARS = 10000

_UNEXPANDED_VAR_RE = re.compile(r"\$\{[^}]+\}|%[A-Za-z0-9_]+%")
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    }
)

# Extract plausible file path candidates from markdown links, backticks, or bare paths.
_MD_FILE_URI_RE = re.compile(r"file:///([^\s)\]>\"']+)", re.IGNORECASE)
_WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z]:[\\/][^\s`\"'<>|*?]+)")
_REL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_:/\\])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z0-9]{1,12})(?:#L\d+(?:-L?\d+)?)?"
)


def _get_final_path_windows(path: Path) -> Path | None:
    """Resolve canonical final path on Windows via GetFinalPathNameByHandleW."""
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        CreateFileW = kernel32.CreateFileW
        CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        CreateFileW.restype = wintypes.HANDLE

        GetFinalPathNameByHandleW = kernel32.GetFinalPathNameByHandleW
        GetFinalPathNameByHandleW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        GetFinalPathNameByHandleW.restype = wintypes.DWORD

        CloseHandle = kernel32.CloseHandle
        CloseHandle.argtypes = [wintypes.HANDLE]
        CloseHandle.restype = wintypes.BOOL

        FILE_SHARE_ALL = 0x00000007
        OPEN_EXISTING = 3
        FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        handle = CreateFileW(
            str(path),
            0,  # metadata-only access, works for regular files and directories
            FILE_SHARE_ALL,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if handle == INVALID_HANDLE_VALUE:
            return None
        try:
            buf_len = GetFinalPathNameByHandleW(handle, None, 0, 0)
            if buf_len <= 0:
                return None
            buf = ctypes.create_unicode_buffer(buf_len + 2)
            written = GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
            if written <= 0 or written >= len(buf):
                return None
            raw = buf.value
            if raw.startswith("\\\\?\\UNC\\"):
                return None  # Reject UNC targets
            if raw.startswith("\\\\?\\"):
                raw = raw[4:]
            return Path(raw)
        finally:
            CloseHandle(handle)
    except Exception:
        return None


def canonical_real_path(path: Path) -> Path:
    if os.name == "nt" and path.exists():
        final = _get_final_path_windows(path)
        if final is None or final != path:
            raise RuntimeConfigError("Could not verify canonical path.")
        return final
    return path


def _validate_dir_candidate(raw: str, label: str) -> Path:
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise RuntimeConfigError(f"{label} must not be empty.")
    if _UNEXPANDED_VAR_RE.search(cleaned):
        raise RuntimeConfigError(f"{label} contains unexpanded template variable: {cleaned!r}")
    if any(ord(ch) < 32 for ch in cleaned):
        raise RuntimeConfigError(f"{label} contains control characters.")
    if cleaned.startswith("\\\\") or cleaned.startswith("//"):
        raise RuntimeConfigError(f"{label} must not be a UNC or device path: {cleaned!r}")
    expanded = Path(cleaned).expanduser()
    if not expanded.is_absolute():
        raise RuntimeConfigError(f"{label} must be an absolute path: {cleaned!r}")
    # Check Windows reserved names or ADS in components (excluding drive anchor like C:\)
    for part in expanded.parts[1:]:
        if ":" in part:
            raise RuntimeConfigError(f"{label} contains illegal ':' / ADS component: {part!r}")
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise RuntimeConfigError(f"{label} contains reserved device name: {part!r}")
    return expanded


def default_hajimi_memory_home(home_dir: Path | None = None) -> Path:
    base_home = home_dir or Path.home()
    return (base_home / ".gemini" / "antigravity" / "plugin_data" / "hajimi-memory")


def cli_hajimi_memory_home(home_dir: Path | None = None) -> Path:
    base_home = home_dir or Path.home()
    return (base_home / ".gemini" / "antigravity-cli" / "plugin_data" / "hajimi-memory")


def _matches_cli_default_memory_home(raw: str, chosen: Path, home_dir: Path | None = None) -> bool:
    raw_parts = [p for p in re.split(r"[\\/]+", str(raw or "").strip()) if p]
    if any(p in (".", "..") or p.endswith((" ", ".")) for p in raw_parts):
        return False
    return os.path.normcase(str(chosen)) == os.path.normcase(str(cli_hajimi_memory_home(home_dir)))


def _raise_walk_error(error: OSError) -> None:
    raise RuntimeConfigError("Cannot validate profile tree.") from error


def resolve_hajimi_memory_home(
    *,
    explicit_home: str | Path | None = None,
    env: dict[str, str] | None = None,
    home_dir: Path | None = None,
) -> Path:
    """Resolve and strictly validate Hajimi's isolated memory home (P0-2).

    Priority:
      1. `explicit_home`
      2. `HAJIMI_MEMORY_HOME`
      3. `PLUGIN_DATA` (Antigravity plugin persistent data dir)
      4. `~/.gemini/antigravity/plugin_data/hajimi-memory`

    Persona variables are exclusions only. Never use them as a storage source.
    Fails closed if the candidate overlaps `~/.gemini/config/agent-data` or uses a junction/symlink.
    """
    env_map = env if env is not None else os.environ
    chosen: Path | None = None

    if explicit_home is not None:
        chosen = _validate_dir_candidate(str(explicit_home), "memory_home")
    else:
        raw_env_val = ""
        for key in ("HAJIMI_MEMORY_HOME", "PLUGIN_DATA"):
            val = str(env_map.get(key, "") or "").strip()
            if key in env_map:
                raw_env_val = val
                chosen = _validate_dir_candidate(val, key)
                break
        if chosen is None:
            chosen = default_hajimi_memory_home(home_dir)
        elif _matches_cli_default_memory_home(raw_env_val, chosen, home_dir):
            # Share one canonical Hajimi memory home across Antigravity Desktop and `agy` CLI.
            chosen = default_hajimi_memory_home(home_dir)

    validate_local(chosen, home=home_dir, directory=True, disjoint=True)
    resolved = canonical_real_path(chosen)
    for key in ("PERSONA_MEMORY_HOME", "PERSONA_MEMORY_PROFILES_FILE"):
        other = env_map.get(key)
        if other:
            private = Path(other)
            if key.endswith("_FILE"):
                private = private.parent
            if private.is_absolute() and (resolved.is_relative_to(private) or private.is_relative_to(resolved)):
                raise RuntimeConfigError("Conflicting persona and Hajimi storage paths.")
    profile = resolved / "profiles" / HAJIMI_PROFILE_ID
    for sub in (profile, profile / "state", profile / "backups", profile / "logs"):
        validate_local(sub, home=home_dir, directory=True)
    for leaf in ("profiles.json", "profiles.json.lock"):
        validate_local(resolved / leaf, home=home_dir, directory=False)
    registry = resolved / "profiles.json"
    if registry.is_file():
        raw = json.loads(registry.read_text(encoding="utf-8-sig"))
        profiles = raw.get("profiles", raw) if isinstance(raw, dict) else None
        if not isinstance(profiles, dict) or set(profiles) - {HAJIMI_PROFILE_ID}:
            raise RuntimeConfigError("Refusing a registry shared with another profile.")
    if profile.is_dir():
        for root, dirs, files in os.walk(profile, onerror=_raise_walk_error):
            for name in dirs + files:
                candidate = Path(root) / name
                if os.name != "nt" and candidate.is_socket():
                    continue
                validate_local(candidate, home=home_dir, directory=name in dirs)
    return resolved


def resolve_hajimi_models_root(
    *,
    explicit_models_root: str | Path | None = None,
    pkg_root: Path | None = None,
    env: dict[str, str] | None = None,
    home_dir: Path | None = None,
) -> Path:
    """Resolve local ONNX models root without ever falling back into `~/.gemini/config/agent-data`."""
    env_map = env if env is not None else os.environ
    candidates: list[tuple[str, str]] = []
    if explicit_models_root is not None:
        candidates.append(("models_root", str(explicit_models_root)))
    if env_map.get("HAJIMI_MODEL_DIR", "").strip():
        candidates.append(("HAJIMI_MODEL_DIR", env_map["HAJIMI_MODEL_DIR"].strip()))
    if env_map.get("PERSONA_MEMORY_MODEL_DIR", "").strip():
        candidates.append(("PERSONA_MEMORY_MODEL_DIR", env_map["PERSONA_MEMORY_MODEL_DIR"].strip()))
    if pkg_root is not None:
        candidates.append(("pkg_root/models", str(Path(pkg_root) / "models")))
    # Fallback relative to sibling or nested repo layout: hajimi-memory/server -> ../../persona-memory/models
    sibling_guess = Path(__file__).resolve().parent.parent.parent / "persona-memory" / "models"
    nested_guess = Path(__file__).resolve().parent.parent.parent.parent / "persona-memory" / "models"
    repo_guess = sibling_guess if sibling_guess.is_dir() else nested_guess
    candidates.append(("repo_models", str(repo_guess)))

    # An explicit invalid path is never replaced by a different model.
    label, raw = candidates[0]
    root = validate_local(_validate_dir_candidate(raw, label), home=home_dir, directory=True, disjoint=True)
    model = root / "qwen3-embedding-0.6b-onnx"
    for name in ("model_int8.onnx", "tokenizer.json", "config.json", "tokenizer_config.json", "special_tokens_map.json"):
        validate_local(model / name, home=home_dir, directory=False)
    return canonical_real_path(root)


def resolve_workspace_roots(
    *,
    explicit_roots: list[str | Path] | None = None,
    env: dict[str, str] | None = None,
) -> tuple[Path, ...]:
    """Resolve trusted workspace roots for safe `toggle-aux-pane` file opening."""
    env_map = env if env is not None else os.environ
    raw_items: list[str] = []
    if explicit_roots is not None:
        raw_items.extend(str(r) for r in explicit_roots if str(r).strip())
    else:
        env_raw = str(env_map.get("HAJIMI_WORKSPACE_ROOTS", "") or "").strip()
        if env_raw:
            sep = ";" if os.name == "nt" else os.pathsep
            raw_items.extend(part.strip() for part in env_raw.split(sep) if part.strip())

    roots: list[Path] = []
    seen: set[str] = set()
    for item in raw_items:
        try:
            p = validate_local(_validate_dir_candidate(item, "workspace_root"), directory=True, disjoint=True)
        except RuntimeConfigError:
            continue
        if not p.is_dir() or p == p.parent:
            continue
        real = canonical_real_path(p)
        key = os.path.normcase(str(real))
        if key not in seen:
            seen.add(key)
            roots.append(real)
    return tuple(roots)


@dataclass(frozen=True)
class HajimiRuntimeConfig:
    """Single source of truth shared by Server, Digest Worker, and Policy/Service layers."""

    memory_home: Path
    models_root: Path
    workspace_roots: tuple[Path, ...]
    mode: str  # "local-onnx" or "offline"
    profile: ProfileConfig

    @property
    def profile_dir(self) -> Path:
        return self.profile.profile_dir

    @property
    def state_dir(self) -> Path:
        return self.profile.state_dir

    @property
    def tombstone_log_path(self) -> Path:
        return self.state_dir / "purge-tombstones.json"

    @property
    def auth_manifest_path(self) -> Path:
        return self.state_dir / "hajimi-auth.json"

    @property
    def ipc_owner_lock_path(self) -> Path:
        return self.state_dir / "ipc-owner.lock"

    @property
    def view_state_path(self) -> Path:
        return self.state_dir / "panel-view-state.json"

    @property
    def write_lock_path(self) -> Path:
        return self.state_dir / "hajimi-write.lock"

    def check_live_paths(self, *, backups: bool = False) -> None:
        # DirEntry.stat() on Windows reports a synthetic zero link count.
        root = validate_local(self.memory_home / "profiles" / HAJIMI_PROFILE_ID, directory=True)
        dirs = [root, root / "state", root / "state" / "digest-leases", root / "state" / "digest-jobs"]
        if backups:
            dirs.append(root / "backups")
        for directory in dirs:
            try:
                with os.scandir(directory) as entries:
                    for ent in entries:
                        try:
                            st = os.lstat(ent.path)
                        except FileNotFoundError:  # concurrent atomic replacement
                            continue
                        if (getattr(st, "st_file_attributes", 0) & 0x400 or stat.S_ISLNK(st.st_mode)
                                or (stat.S_ISREG(st.st_mode) and st.st_nlink != 1)):
                            raise RuntimeConfigError("Unsafe runtime entry.")
            except FileNotFoundError:
                if directory in (root, root / "state"):
                    raise

    def ensure_dirs_and_registry(self) -> None:
        resolve_hajimi_memory_home(explicit_home=self.memory_home, env={})
        self.memory_home.mkdir(parents=True, exist_ok=True)
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.profile.backups_dir.mkdir(parents=True, exist_ok=True)
        self.profile.logs_dir.mkdir(parents=True, exist_ok=True)
        resolve_hajimi_memory_home(explicit_home=self.memory_home, env={})
        restrict_secret_file_acl(self.state_dir)
        # Pin the registry directly. Never mutate os.environ, even briefly.
        path = self.memory_home / "profiles.json"
        with interprocess_file_lock(path.with_suffix(".json.lock")):
            if path.is_file():
                existing = json.loads(path.read_text(encoding="utf-8-sig"))
                profiles = existing.get("profiles", existing)
                if not isinstance(profiles, dict) or set(profiles) - {HAJIMI_PROFILE_ID}:
                    raise RuntimeConfigError("Refusing a registry shared with another profile.")
            payload = {"version": 2, "profiles": {HAJIMI_PROFILE_ID: self.profile.to_registry_entry()}}
            tmp = path.with_name(f"profiles.json.tmp.{secrets.token_hex(12)}")
            try:
                tmp.write_text(json.dumps(payload, ensure_ascii=False) + "\n", encoding="utf-8")
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)


def build_hajimi_runtime_config(
    *,
    explicit_home: str | Path | None = None,
    explicit_models_root: str | Path | None = None,
    explicit_workspace_roots: list[str | Path] | None = None,
    mode_override: str | None = None,
    pkg_root: Path | None = None,
    env: dict[str, str] | None = None,
    home_dir: Path | None = None,
) -> HajimiRuntimeConfig:
    """Construct validated HajimiRuntimeConfig with `tech_demotion=False` permanently enforced."""
    memory_home = resolve_hajimi_memory_home(explicit_home=explicit_home, env=env, home_dir=home_dir)
    models_root = resolve_hajimi_models_root(
        explicit_models_root=explicit_models_root,
        pkg_root=pkg_root,
        env=env,
        home_dir=home_dir,
    )
    workspace_roots = resolve_workspace_roots(explicit_roots=explicit_workspace_roots, env=env)

    onnx_expected = models_root / "qwen3-embedding-0.6b-onnx" / "model_int8.onnx"
    if mode_override in ("offline", "local-onnx"):
        mode = mode_override
    elif mode_override is not None:
        raise RuntimeConfigError(f"Unsupported mode_override: {mode_override!r}")
    else:
        mode = "local-onnx" if onnx_expected.is_file() else "offline"

    profile = HajimiProfile(
        profile_id=HAJIMI_PROFILE_ID,
        display_name=HAJIMI_DISPLAY_NAME,
        host="antigravity",
        mode=mode,
        embedding_provider="qwen3" if mode == "local-onnx" else "none",
        embedding_model_id="local:qwen3-embedding-0.6b-int8" if mode == "local-onnx" else "",
        embedding_dimensions=1024 if mode == "local-onnx" else None,
        model_subdir="qwen3-embedding-0.6b-onnx" if mode == "local-onnx" else "",
        model_filename="model_int8.onnx" if mode == "local-onnx" else "",
        query_instruction=HAJIMI_QUERY_INSTRUCTION,
        default_world=HAJIMI_DEFAULT_WORLD,
        tech_demotion=False,  # Permanently disabled for Hajimi
        protect_boot_anchors=False,
        max_boot_chars=HAJIMI_MAX_BOOT_CHARS,
        memory_home=memory_home,
        models_root=models_root,
    )
    return HajimiRuntimeConfig(
        memory_home=memory_home,
        models_root=models_root,
        workspace_roots=workspace_roots,
        mode=mode,
        profile=profile,
    )


# ── Windows User-Only ACL & DPAPI Protection Helpers (P0-3) ────────────────


def restrict_secret_file_acl(path: Path) -> None:
    """Install a protected DACL containing only the process user, or fail."""
    if os.name != "nt":
        path.chmod(0o700 if path.is_dir() else 0o600)
        return
    from ctypes import wintypes as w
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    token = w.HANDLE()
    def check(ok):
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    check(adv.OpenProcessToken(w.HANDLE(-1), 8, ctypes.byref(token)))
    sid = w.LPWSTR()
    sd = ctypes.c_void_p()
    try:
        needed = w.DWORD()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        check(adv.GetTokenInformation(token, 1, buf, needed, ctypes.byref(needed)))
        check(adv.ConvertSidToStringSidW(ctypes.c_void_p.from_buffer(buf), ctypes.byref(sid)))
        inherit = "OICI" if path.is_dir() else ""
        dacl = f"D:P(A;{inherit};FA;;;{sid.value})"
        check(adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(dacl, 1, ctypes.byref(sd), None))
        check(adv.SetFileSecurityW(str(path), w.DWORD(0x80000004), sd))
    finally:
        kernel.CloseHandle(token)
        if sid:
            kernel.LocalFree(sid)
        if sd:
            kernel.LocalFree(sd)


class _SecretPath(type(Path())):
    """The shared settings writer uses with_name(...).write_bytes and os.replace.

    Protect the temporary record before publication, including rollback and
    retired keys. The shared reader consumes the decrypted JSON in memory.
    """

    def write_bytes(self, data: bytes) -> int:
        validate_local(Path(self), directory=False)
        if os.name != "nt":
            return super().write_bytes(data)
        blob = dpapi_protect_bytes(data)
        if not blob:
            raise RuntimeConfigError("DPAPI encryption failed.")
        super().write_bytes(json.dumps({"protected": "dpapi", "dpapi_blob": blob}).encode("ascii"))
        restrict_secret_file_acl(self)
        return len(data)

    def read_bytes(self) -> bytes:
        validate_local(Path(self), directory=False)
        raw = super().read_bytes()
        if os.name != "nt":
            return raw
        obj = json.loads(raw)
        plain = dpapi_unprotect_bytes(obj["dpapi_blob"]) if obj.get("protected") == "dpapi" else None
        if not plain:
            raise RuntimeConfigError("Invalid protected digest credentials.")
        return plain

    def read_text(self, encoding=None, errors=None, newline=None) -> str:
        return self.read_bytes().decode(encoding or "utf-8", errors or "strict")


class _SnapshotState(type(Path())):
    """Redirect only transcript discovery. All live digest locks and cursors stay shared."""

    def glob(self, pattern, **kwargs):
        if pattern == "hook-*.json" and getattr(self, "snapshot", None):
            return self.snapshot.glob(pattern, **kwargs)
        return super().glob(pattern, **kwargs)


@dataclass(frozen=True)
class HajimiProfile(ProfileConfig):
    session_snapshot: Path | None = None

    @property
    def state_dir(self) -> Path:
        if self.session_snapshot is None:
            return super().state_dir
        path = _SnapshotState(super().state_dir)
        path.snapshot = self.session_snapshot
        return path

    @property
    def digest_secrets_path(self) -> Path:
        return _SecretPath(super().digest_secrets_path)

    @property
    def digest_redaction_keys_path(self) -> Path:
        return _SecretPath(super().digest_redaction_keys_path)


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def dpapi_protect_bytes(plaintext: bytes, *, entropy: bytes = b"hajimi-memory-v1") -> str | None:
    """Encrypt bytes with Windows current-user DPAPI; returns base64 string or None if unavailable."""
    if os.name != "nt" or not plaintext:
        return None
    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
        in_blob = _DATA_BLOB(len(plaintext), in_buf)
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = _DATA_BLOB(len(entropy), ent_buf)
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "hajimi-memory",
            ctypes.byref(ent_blob),
            None,
            None,
            0x01,  # CRYPTPROTECT_UI_FORBIDDEN (current user scope)
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            raw = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return base64.b64encode(raw).decode("ascii")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def dpapi_unprotect_bytes(b64_ciphertext: str, *, entropy: bytes = b"hajimi-memory-v1") -> bytes | None:
    """Decrypt Windows current-user DPAPI base64 string; returns plaintext bytes or None."""
    if os.name != "nt" or not b64_ciphertext:
        return None
    try:
        raw = base64.b64decode(b64_ciphertext.encode("ascii"), validate=True)
        if not raw:
            return None
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        in_buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _DATA_BLOB(len(raw), in_buf)
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = _DATA_BLOB(len(entropy), ent_buf)
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            0x01,  # CRYPTPROTECT_UI_FORBIDDEN
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


# ── Safe Server-Side Workspace File Ref Extraction & Verification ──────────


def _canonical_file_uri(path: Path) -> str:
    posix = path.as_posix()
    if not posix.startswith("/"):
        posix = "/" + posix
    # Keep Windows drive colon (e.g. /d:/...) unescaped while encoding spaces & non-ASCII safely.
    parts = posix.split("/")
    encoded_parts: list[str] = []
    for idx, seg in enumerate(parts):
        if idx == 1 and re.fullmatch(r"[A-Za-z]:", seg):
            encoded_parts.append(seg)
        else:
            encoded_parts.append(url_quote(seg, safe="-_.~"))
    return "file://" + "/".join(encoded_parts)


def resolve_verified_workspace_file(
    raw_ref: str,
    workspace_roots: tuple[Path, ...],
) -> dict[str, Any]:
    """Validate a candidate path strictly against `workspace_roots`.

    Returns:
      {
        "raw": str,
        "display": str,
        "openable": bool,
        "uri": str | None,      # canonical file:/// URI ONLY when verified
        "reason": str,
      }
    """
    raw = str(raw_ref or "").strip().strip("`'\"()[]<>")
    if not raw or len(raw) > 512:
        return {"raw": raw, "display": raw[:80], "openable": False, "uri": None, "reason": "empty_or_too_long"}

    # Strip trailing #L123 or #L10-L20 line anchor before path verification
    base_str = re.sub(r"#L?\d+(?:-L?\d+)?$", "", raw, flags=re.IGNORECASE).strip()
    if not base_str:
        return {"raw": raw, "display": raw[:80], "openable": False, "uri": None, "reason": "empty_path"}

    if base_str.lower().startswith("file://"):
        if not base_str.lower().startswith("file:///") or base_str.startswith("file:////"):
            return {"raw": raw, "display": raw[:120], "openable": False, "uri": None, "reason": "unc_or_host_uri"}
        base_str = base_str[8 if os.name == "nt" else 7:]
        if os.name == "nt" and not re.match(r"^[a-zA-Z]:/", base_str):
            return {"raw": raw, "display": raw[:120], "openable": False, "uri": None, "reason": "invalid_drive"}
    if "%" in base_str:
        try:
            if re.search(r"%(?:2e|2f|5c|3a|25|00)|%(?![0-9a-f]{2})", base_str, re.I):
                raise ValueError
            base_str = url_unquote(base_str, errors="strict")
        except ValueError:
            return {"raw": raw, "display": raw[:120], "openable": False, "uri": None, "reason": "encoded_escape"}

    # Reject UNC, device paths, control chars, ADS, reserved names, traversal
    if (
        any(ord(c) < 32 for c in base_str)
        or base_str.startswith("\\\\")
        or base_str.startswith("//")
        or (Path(base_str).anchor and not Path(base_str).is_absolute())
        or ".." in Path(base_str).parts
    ):
        return {"raw": raw, "display": base_str[:120], "openable": False, "uri": None, "reason": "unsafe_syntax"}

    # Reject ADS (`:` anywhere other than Windows drive prefix at index 1)
    colon_check = base_str[2:] if (os.name == "nt" and len(base_str) >= 2 and base_str[1] == ":") else base_str
    if ":" in colon_check:
        return {"raw": raw, "display": base_str[:120], "openable": False, "uri": None, "reason": "ads_forbidden"}

    if not workspace_roots:
        return {"raw": raw, "display": base_str[:120], "openable": False, "uri": None, "reason": "no_workspace_roots"}

    candidate_paths: list[Path] = []
    p = Path(base_str)
    if p.is_absolute():
        candidate_paths.append(p)
    else:
        for root in workspace_roots:
            candidate_paths.append(root / p)

    for cand in candidate_paths:
        for root in workspace_roots:
            if cand == root or not cand.is_relative_to(root):
                continue
            try:
                validate_local(root, directory=True, disjoint=True)
                validate_local(cand, directory=False)
                if not cand.is_file():
                    continue
                real = canonical_real_path(cand)
                root_real = canonical_real_path(root)
            except (OSError, ValueError):
                continue
            if real.is_relative_to(root_real):
                rel_display = str(real.relative_to(root_real)).replace("\\", "/")
                return {
                    "raw": raw,
                    "display": rel_display,
                    "openable": True,
                    "uri": _canonical_file_uri(real),
                    "reason": "verified",
                }

    return {"raw": raw, "display": base_str[:120], "openable": False, "uri": None, "reason": "outside_workspace_or_missing"}


def extract_and_verify_file_refs(
    content: str,
    explicit_refs: list[str] | None,
    workspace_roots: tuple[Path, ...],
    *,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Collect explicit + body-mentioned file paths and verify each server-side."""
    candidates: list[str] = []
    seen_raw: set[str] = set()

    def _add(val: str) -> None:
        clean = str(val or "").strip().strip("`'\"()[]<>,.;:")
        if not clean or clean.lower().startswith(("http://", "https://")):
            return
        k = clean.lower()
        if k not in seen_raw:
            seen_raw.add(k)
            candidates.append(clean)

    for ref in explicit_refs or []:
        _add(ref)

    body = str(content or "")
    for m in _MD_FILE_URI_RE.finditer(body):
        _add("file:///" + m.group(1))
    for m in _WIN_ABS_PATH_RE.finditer(body):
        _add(m.group(1))
    for m in _REL_PATH_RE.finditer(body):
        _add(m.group(1))

    out: list[dict[str, Any]] = []
    seen_uri: set[str] = set()
    for cand in candidates:
        if len(out) >= limit:
            break
        info = resolve_verified_workspace_file(cand, workspace_roots)
        if info["openable"] and info["uri"]:
            uk = info["uri"].lower()
            if uk in seen_uri:
                continue
            seen_uri.add(uk)
            out.append(info)
        elif cand in (explicit_refs or []):
            # Keep explicit refs even if currently missing/outside workspace (openable=False -> copy-only chip)
            out.append(info)
    return out


def stable_short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
