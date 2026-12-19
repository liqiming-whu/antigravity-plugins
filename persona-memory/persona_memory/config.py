"""Profile configuration, path resolution, cross-process locking, and strict isolation helpers."""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlparse, urlunparse

PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
VALID_MODES = frozenset({"offline", "local-onnx"})
VALID_EMBEDDING_PROVIDERS = frozenset({"none", "qwen3", "bge"})
VALID_HOSTS = frozenset({"antigravity", "claude-code", "codex", "dsh", "local"})

PACKAGE_ROOT = Path(__file__).resolve().parent.parent

_LOCK_GUARD = threading.Lock()
_THREAD_HELD_LOCKS: dict[tuple[str, int], int] = {}
_PATH_LOCKS: dict[str, threading.RLock] = {}


def _get_path_rlock(key: str) -> threading.RLock:
    with _LOCK_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock


_LOCK_RANK_BY_NAME: dict[str, int] = {
    "digest-run.lock": 10,
    "digest-candidates.json.lock": 20,
    "digest-jobs.lock": 30,
    "digest-state.json.lock": 40,
    "digest-egress.lock": 50,
    "digest-settings.lock": 60,
    ".db.maintenance.lock": 70,
    "boot-cache.json.lock": 80,
}
_THREAD_LOCK_STACK: dict[int, list[tuple[int, str, str]]] = {}
_THREAD_FORBID_FILE_LOCKS: dict[int, int] = {}


@contextmanager
def forbid_nested_file_locks() -> Iterator[None]:
    """Guard pure-output callbacks (e.g. `deliver_fn`) so caller code can NEVER acquire file locks and invert lock order."""
    tid = threading.get_ident()
    with _LOCK_GUARD:
        _THREAD_FORBID_FILE_LOCKS[tid] = _THREAD_FORBID_FILE_LOCKS.get(tid, 0) + 1
    try:
        yield
    finally:
        with _LOCK_GUARD:
            nxt = _THREAD_FORBID_FILE_LOCKS.get(tid, 1) - 1
            if nxt <= 0:
                _THREAD_FORBID_FILE_LOCKS.pop(tid, None)
            else:
                _THREAD_FORBID_FILE_LOCKS[tid] = nxt


@contextmanager
def interprocess_file_lock(lock_path: Path, *, timeout_sec: float = 15.0) -> Iterator[None]:
    """Cross-platform OS-kernel-enforced exclusive lock with runtime lock-order DAG enforcement."""
    resolved = Path(lock_path).resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    key = str(resolved).lower() if os.name == "nt" else str(resolved)
    tid = threading.get_ident()
    held_key = (key, tid)
    lock_name = resolved.name.lower()
    req_rank = _LOCK_RANK_BY_NAME.get(lock_name)

    with _LOCK_GUARD:
        if _THREAD_FORBID_FILE_LOCKS.get(tid, 0) > 0:
            raise RuntimeError(
                f"Lock-order violation: refusing to acquire file lock {resolved.name!r} inside a pure-output delivery callback."
            )
        depth = _THREAD_HELD_LOCKS.get(held_key, 0)
        if depth > 0:
            _THREAD_HELD_LOCKS[held_key] = depth + 1
            reentered = True
        else:
            if req_rank is not None:
                for held_rank, held_name, held_path_key in _THREAD_LOCK_STACK.get(tid, ()):
                    if held_path_key != key and held_rank >= req_rank:
                        raise RuntimeError(
                            f"Lock-order violation: refusing to acquire {resolved.name!r} (rank {req_rank}) "
                            f"while holding {held_name!r} (rank {held_rank})."
                        )
            reentered = False

    if reentered:
        try:
            yield
        finally:
            with _LOCK_GUARD:
                cur = _THREAD_HELD_LOCKS.get(held_key, 1) - 1
                if cur <= 0:
                    _THREAD_HELD_LOCKS.pop(held_key, None)
                else:
                    _THREAD_HELD_LOCKS[held_key] = cur
        return

    path_rlock = _get_path_rlock(key)
    deadline = time.monotonic() + max(0.1, float(timeout_sec))
    acquired_rlock = path_rlock.acquire(timeout=max(0.1, float(timeout_sec)))
    if not acquired_rlock:
        raise TimeoutError(f"Timed out waiting for in-process lock: {resolved}")

    fd: int | None = None
    os_locked = False
    try:
        fd = os.open(str(resolved), os.O_CREAT | os.O_RDWR)
        if os.fstat(fd).st_size == 0:
            try:
                os.write(fd, b"0")
            except OSError:
                pass

        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os_locked = True
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out waiting for cross-process lock {resolved}: {exc}"
                    ) from exc
                time.sleep(0.025)

        with _LOCK_GUARD:
            _THREAD_HELD_LOCKS[held_key] = 1
            if req_rank is not None:
                _THREAD_LOCK_STACK.setdefault(tid, []).append((req_rank, resolved.name, key))
        try:
            yield
        finally:
            with _LOCK_GUARD:
                _THREAD_HELD_LOCKS.pop(held_key, None)
                if req_rank is not None:
                    stk = _THREAD_LOCK_STACK.get(tid)
                    if stk:
                        for idx in range(len(stk) - 1, -1, -1):
                            if stk[idx][2] == key:
                                stk.pop(idx)
                                break
                        if not stk:
                            _THREAD_LOCK_STACK.pop(tid, None)
    finally:
        if os_locked and fd is not None:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        path_rlock.release()


def default_memory_home() -> Path:
    override = os.environ.get("PERSONA_MEMORY_HOME", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".gemini" / "config" / "agent-data" / "persona-memory").resolve()


def default_models_root() -> Path:
    override = os.environ.get("PERSONA_MEMORY_MODEL_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    pkg_models = PACKAGE_ROOT / "models"
    if pkg_models.exists():
        return pkg_models.resolve()
    return (default_memory_home() / "models").resolve()


def validate_profile_id(profile_id: str) -> str:
    if not isinstance(profile_id, str):
        raise ValueError("profile_id must be a string.")
    cleaned = profile_id.strip().lower()
    if not PROFILE_ID_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid profile_id {profile_id!r}: must match {PROFILE_ID_RE.pattern}."
        )
    return cleaned


def is_within_dir(target: Path, parent: Path) -> bool:
    try:
        target.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class ProfileConfig:
    profile_id: str
    display_name: str
    host: str = "antigravity"
    mode: str = "local-onnx"
    embedding_provider: str = "qwen3"
    embedding_model_id: str = "local:qwen3-embedding-0.6b-int8"
    embedding_dimensions: int | None = 1024
    model_subdir: str = "qwen3-embedding-0.6b-onnx"
    model_filename: str = "model_int8.onnx"
    query_instruction: str = "根据当前对话情境检索最相关的角色长期记忆"
    default_world: str = "daily"
    tech_demotion: bool = True
    protect_boot_anchors: bool = False
    max_boot_chars: int = 8000
    memory_home: Path = field(default_factory=default_memory_home)
    models_root: Path = field(default_factory=default_models_root)

    def __post_init__(self) -> None:
        pid = validate_profile_id(self.profile_id)
        if pid != self.profile_id:
            object.__setattr__(self, "profile_id", pid)
        if self.mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode {self.mode!r}; allowed: {sorted(VALID_MODES)}")
        if self.host not in VALID_HOSTS:
            raise ValueError(f"Unsupported host {self.host!r}; allowed: {sorted(VALID_HOSTS)}")
        if self.embedding_provider not in VALID_EMBEDDING_PROVIDERS:
            raise ValueError(
                f"Unsupported embedding_provider {self.embedding_provider!r}; "
                f"allowed: {sorted(VALID_EMBEDDING_PROVIDERS)}"
            )
        if self.mode == "offline":
            object.__setattr__(self, "embedding_provider", "none")
            object.__setattr__(self, "embedding_model_id", "")
            object.__setattr__(self, "embedding_dimensions", None)
        if self.model_subdir:
            if Path(self.model_subdir).is_absolute() or ".." in Path(self.model_subdir).parts:
                raise ValueError(f"Unsafe model_subdir: {self.model_subdir!r}")
        if self.model_filename:
            if (
                Path(self.model_filename).is_absolute()
                or len(Path(self.model_filename).parts) != 1
                or self.model_filename in (".", "..")
            ):
                raise ValueError(f"Unsafe model_filename: {self.model_filename!r}")

    @property
    def profile_dir(self) -> Path:
        root = (self.memory_home / "profiles").resolve()
        target = (root / self.profile_id).resolve()
        if not is_within_dir(target, root) or target == root:
            raise ValueError(f"Profile path escapes profiles root: {target}")
        return target

    @property
    def db_path(self) -> Path:
        return self.profile_dir / "memory.db"

    @property
    def maintenance_lock_path(self) -> Path:
        return self.profile_dir / ".db.maintenance.lock"

    @property
    def state_dir(self) -> Path:
        return self.profile_dir / "state"

    @property
    def logs_dir(self) -> Path:
        return self.profile_dir / "logs"

    @property
    def backups_dir(self) -> Path:
        return self.profile_dir / "backups"

    @property
    def boot_cache_path(self) -> Path:
        return self.state_dir / "boot-cache.json"

    @property
    def ipc_info_path(self) -> Path:
        return self.state_dir / "ipc.json"

    @property
    def proactive_config_path(self) -> Path:
        return self.state_dir / "proactive-config.json"

    @property
    def shadow_stats_path(self) -> Path:
        return self.state_dir / "shadow-stats.json"

    @property
    def digest_config_path(self) -> Path:
        return self.state_dir / "digest-config.json"

    @property
    def digest_secrets_path(self) -> Path:
        return self.state_dir / "digest-secrets.json"

    @property
    def digest_redaction_keys_path(self) -> Path:
        return self.state_dir / "digest-redaction-keys.json"

    @property
    def digest_state_path(self) -> Path:
        return self.state_dir / "digest-state.json"

    @property
    def digest_candidates_path(self) -> Path:
        return self.state_dir / "digest-candidates.json"

    @property
    def pending_digest_job_path(self) -> Path:
        return self.state_dir / "pending-digest-job.json"

    @property
    def digest_settings_lock_path(self) -> Path:
        return self.state_dir / "digest-settings.lock"

    @property
    def digest_jobs_dir(self) -> Path:
        return self.state_dir / "digest-jobs"

    @property
    def digest_leases_dir(self) -> Path:
        return self.state_dir / "digest-leases"

    @property
    def digest_badge_path(self) -> Path:
        return self.state_dir / "digest-badge.json"

    @property
    def model_dir(self) -> Path | None:
        if self.mode != "local-onnx" or self.embedding_provider == "none" or not self.model_subdir:
            return None
        root = self.models_root.resolve()
        target = (root / self.model_subdir).resolve()
        if not is_within_dir(target, root):
            raise ValueError(f"Model dir escapes models root: {target}")
        return target

    def to_registry_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "profile_id": self.profile_id,
            "display_name": self.display_name,
            "host": self.host,
            "mode": self.mode,
            "embedding_provider": self.embedding_provider,
            "embedding_model_id": self.embedding_model_id,
            "embedding_dimensions": self.embedding_dimensions,
            "model_subdir": self.model_subdir,
            "model_filename": self.model_filename,
            "query_instruction": self.query_instruction,
            "default_world": self.default_world,
            "tech_demotion": self.tech_demotion,
            "max_boot_chars": self.max_boot_chars,
        }
        if self.protect_boot_anchors:
            entry["protect_boot_anchors"] = True
        return entry


def registry_path(memory_home: Path | None = None) -> Path:
    override = os.environ.get("PERSONA_MEMORY_PROFILES_FILE", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    home = (memory_home or default_memory_home()).resolve()
    return home / "profiles.json"


def load_profiles_registry(memory_home: Path | None = None) -> dict[str, dict[str, Any]]:
    path = registry_path(memory_home)
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError(f"profiles registry must be a JSON object: {path}")
    profiles = raw.get("profiles", raw)
    if not isinstance(profiles, dict):
        raise ValueError(f"profiles field must be a JSON object: {path}")
    return profiles


def save_profile_to_registry(profile: ProfileConfig) -> Path:
    path = registry_path(profile.memory_home)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = path.with_name(f"{path.name}.lock")
    with interprocess_file_lock(lock_file, timeout_sec=15.0):
        existing: dict[str, Any] = {}
        if path.is_file():
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                existing = (
                    loaded.get("profiles", loaded)
                    if isinstance(loaded.get("profiles"), dict)
                    else loaded
                )
        existing[profile.profile_id] = profile.to_registry_entry()
        payload = {"version": 2, "profiles": existing}
        tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    return path


def resolve_profile(
    profile_id: str,
    *,
    memory_home: Path | None = None,
    models_root: Path | None = None,
    mode_override: str | None = None,
    allow_unregistered: bool = False,
) -> ProfileConfig:
    """Resolve a profile strictly from the local whitelisted registry."""
    pid = validate_profile_id(profile_id)
    home = (memory_home or default_memory_home()).resolve()
    models = (models_root or default_models_root()).resolve()

    registry = load_profiles_registry(home)
    entry = registry.get(pid)
    if entry is None:
        if not allow_unregistered:
            raise KeyError(
                f"Profile {pid!r} is not registered in {registry_path(home)}. "
                "Register it first with `init-profile`."
            )
        entry = {"profile_id": pid, "display_name": pid}

    if not isinstance(entry, dict):
        raise ValueError(f"Invalid registry entry for profile {pid!r}")

    mode = mode_override or os.environ.get("PERSONA_MEMORY_MODE", "").strip() or entry.get("mode", "local-onnx")
    return ProfileConfig(
        profile_id=pid,
        display_name=str(entry.get("display_name") or pid),
        host=str(entry.get("host") or "antigravity"),
        mode=str(mode),
        embedding_provider=str(entry.get("embedding_provider") or ("none" if mode == "offline" else "qwen3")),
        embedding_model_id=str(
            entry.get("embedding_model_id")
            if entry.get("embedding_model_id") is not None
            else ("" if mode == "offline" else "local:qwen3-embedding-0.6b-int8")
        ),
        embedding_dimensions=entry.get("embedding_dimensions", None if mode == "offline" else 1024),
        model_subdir=str(entry.get("model_subdir") or "qwen3-embedding-0.6b-onnx"),
        model_filename=str(entry.get("model_filename") or "model_int8.onnx"),
        query_instruction=str(
            entry.get("query_instruction") or "根据当前对话情境检索最相关的角色长期记忆"
        ),
        default_world=str(entry.get("default_world") or "daily"),
        tech_demotion=bool(entry.get("tech_demotion", True)),
        protect_boot_anchors=bool(entry.get("protect_boot_anchors", False)),
        max_boot_chars=int(entry.get("max_boot_chars") or 8000),
        memory_home=home,
        models_root=models,
    )


VALID_PROACTIVE_MODES = frozenset({"off", "shadow", "inject"})

DEFAULT_PROACTIVE_CONFIG: dict[str, Any] = {
    "version": 1,
    "mode": "off",
    "min_score": 0.48,
    "min_semantic": 0.43,
    "max_cards": 2,
    "budget_ms": 120,
    "hard_timeout_ms": 200,
    "allow_private": False,
    "default_world": "",
}


def load_proactive_config(profile: ProfileConfig) -> dict[str, Any]:
    """Load per-profile proactive cue-card configuration (defaults strictly to mode='off')."""
    cfg = dict(DEFAULT_PROACTIVE_CONFIG)
    path = profile.proactive_config_path
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                if raw.get("mode") in VALID_PROACTIVE_MODES:
                    cfg["mode"] = str(raw["mode"])
                if isinstance(raw.get("min_score"), (int, float)):
                    cfg["min_score"] = max(0.25, min(0.95, float(raw["min_score"])))
                if isinstance(raw.get("min_semantic"), (int, float)):
                    cfg["min_semantic"] = max(0.20, min(0.95, float(raw["min_semantic"])))
                if isinstance(raw.get("max_cards"), int):
                    cfg["max_cards"] = max(1, min(2, int(raw["max_cards"])))
                if isinstance(raw.get("budget_ms"), int):
                    cfg["budget_ms"] = max(40, min(200, int(raw["budget_ms"])))
                if isinstance(raw.get("hard_timeout_ms"), int):
                    cfg["hard_timeout_ms"] = max(cfg["budget_ms"], min(250, int(raw["hard_timeout_ms"])))
                if isinstance(raw.get("allow_private"), bool):
                    cfg["allow_private"] = raw["allow_private"]
                if isinstance(raw.get("default_world"), str):
                    cfg["default_world"] = raw["default_world"].strip()
        except Exception:
            pass
    return cfg


def save_proactive_config(profile: ProfileConfig, updates: dict[str, Any]) -> dict[str, Any]:
    """Atomically validate and persist per-profile proactive recall configuration."""
    profile.state_dir.mkdir(parents=True, exist_ok=True)
    path = profile.proactive_config_path
    lock_file = path.with_name(f"{path.name}.lock")
    with interprocess_file_lock(lock_file, timeout_sec=10.0):
        cfg = load_proactive_config(profile)
        if "mode" in updates and updates["mode"] is not None:
            mode = str(updates["mode"]).strip().lower()
            if mode not in VALID_PROACTIVE_MODES:
                raise ValueError(f"Unsupported proactive mode {mode!r}; allowed: {sorted(VALID_PROACTIVE_MODES)}")
            cfg["mode"] = mode
        if "min_score" in updates and updates["min_score"] is not None:
            cfg["min_score"] = max(0.25, min(0.95, float(updates["min_score"])))
        if "min_semantic" in updates and updates["min_semantic"] is not None:
            cfg["min_semantic"] = max(0.20, min(0.95, float(updates["min_semantic"])))
        if "max_cards" in updates and updates["max_cards"] is not None:
            cfg["max_cards"] = max(1, min(2, int(updates["max_cards"])))
        if "budget_ms" in updates and updates["budget_ms"] is not None:
            cfg["budget_ms"] = max(40, min(200, int(updates["budget_ms"])))
        if "hard_timeout_ms" in updates and updates["hard_timeout_ms"] is not None:
            cfg["hard_timeout_ms"] = max(cfg["budget_ms"], min(250, int(updates["hard_timeout_ms"])))
        if "allow_private" in updates and updates["allow_private"] is not None:
            cfg["allow_private"] = bool(updates["allow_private"])
        if "default_world" in updates and updates["default_world"] is not None:
            cfg["default_world"] = str(updates["default_world"]).strip()
        tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    return cfg


def _is_pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong(0)
                if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == 259  # STILL_ACTIVE
                return True
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def get_proactive_status(profile: ProfileConfig) -> dict[str, Any]:
    """Read per-profile proactive settings, live IPC readiness, and privacy-safe shadow telemetry."""
    cfg = load_proactive_config(profile)

    ipc_state: dict[str, Any] = {
        "active": False,
        "transport": None,
        "pid": None,
        "started_at": None,
    }
    if profile.ipc_info_path.is_file():
        try:
            raw_ipc = json.loads(profile.ipc_info_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw_ipc, dict) and str(raw_ipc.get("profile_id") or "") == profile.profile_id:
                pid = int(raw_ipc.get("pid") or 0)
                ipc_state = {
                    "active": _is_pid_alive(pid),
                    "transport": raw_ipc.get("transport"),
                    "pid": pid or None,
                    "started_at": raw_ipc.get("started_at"),
                }
        except Exception:
            pass

    shadow_summary: dict[str, Any] = {
        "total_turns": 0,
        "ipc_attempted": 0,
        "would_inject_turns": 0,
        "injected_turns": 0,
        "total_cards": 0,
        "skip_reasons": {},
        "latency_p50_ms": None,
        "latency_p95_ms": None,
        "recent_events": [],
    }
    if profile.shadow_stats_path.is_file():
        try:
            raw_st = json.loads(profile.shadow_stats_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw_st, dict):
                lat = sorted(float(x) for x in (raw_st.get("latencies_ms") or []) if isinstance(x, (int, float)))
                shadow_summary = {
                    "total_turns": int(raw_st.get("total_turns", 0)),
                    "ipc_attempted": int(raw_st.get("ipc_attempted", 0)),
                    "would_inject_turns": int(raw_st.get("would_inject_turns", 0)),
                    "injected_turns": int(raw_st.get("injected_turns", 0)),
                    "total_cards": int(raw_st.get("total_cards", 0)),
                    "skip_reasons": raw_st.get("skip_reasons") if isinstance(raw_st.get("skip_reasons"), dict) else {},
                    "latency_p50_ms": round(lat[len(lat) // 2], 2) if lat else None,
                    "latency_p95_ms": round(lat[min(len(lat) - 1, int(len(lat) * 0.95))], 2) if lat else None,
                    "recent_events": (raw_st.get("recent_events") or [])[-10:],
                }
        except Exception:
            pass

    return {
        "ok": True,
        "profile_id": profile.profile_id,
        "config": cfg,
        "ipc": ipc_state,
        "shadow_stats": shadow_summary,
    }


def reset_shadow_stats(profile: ProfileConfig) -> dict[str, Any]:
    """Delete accumulated privacy-safe shadow telemetry for this profile."""
    profile.shadow_stats_path.unlink(missing_ok=True)
    return {"ok": True, "profile_id": profile.profile_id, "reset": True}


VALID_DIGEST_MODES = frozenset({"off", "external_api", "subagent"})
VALID_SUBAGENT_MODELS = frozenset({"flash", "flash_lite", "inherit"})
MAX_DIGEST_CUSTOM_PROMPT_CHARS = 4000

DEFAULT_DIGEST_CONFIG: dict[str, Any] = {
    "version": 1,
    "mode": "off",
    "trigger_every_turns": 6,
    "min_new_chars": 120,
    "auto_apply": False,
    "direct_write_auto_approve": True,
    "persona_can_review_candidates": True,
    "max_ops_per_run": 4,
    "api_base_url": "",
    "api_model": "",
    "api_timeout_sec": 45,
    "subagent_model": "flash",
    "custom_prompt": "",
}


def parse_strict_bool(value: Any, field_name: str) -> bool:
    """Require an actual JSON boolean (rejects strings like 'false' where bool('false') is True)."""
    if isinstance(value, bool):
        return value
    raise ValueError(f"Field {field_name!r} must be a boolean, got {type(value).__name__}.")


def parse_strict_int(value: Any, field_name: str) -> int:
    """Require an integer (explicitly rejecting bools and arbitrary strings)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Field {field_name!r} must be an integer, got {type(value).__name__}.")
    return int(value)


def normalize_url_origin(raw_url: str | None) -> str:
    """Normalize an HTTP(S) URL into canonical `scheme://host:port` origin (rejects embedded credentials)."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("API 地址仅支持 http:// 或 https:// 协议。")
    if parsed.username or parsed.password:
        raise ValueError("禁止在 API URL 中内嵌账号密码，请使用独立的 API Key 配置栏。")
    if not parsed.hostname:
        raise ValueError("API 地址缺少主机名。")
    host = parsed.hostname.strip().lower().rstrip(".")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    host_fmt = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_fmt}:{port}"


def _clean_stored_api_base_url(raw_url: str) -> str:
    cleaned = str(raw_url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    # Validate scheme/host and reject embedded user:pass before persisting
    normalize_url_origin(cleaned)
    parsed = urlparse(cleaned)
    return urlunparse((parsed.scheme.lower(), parsed.netloc, parsed.path, "", "", "")).rstrip("/")


def _write_json_atomic_locked(path: Path, payload: Any, *, secret_mode: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}")
    raw_bytes = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    try:
        if secret_mode and os.name != "nt":
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, raw_bytes)
            finally:
                os.close(fd)
        else:
            tmp.write_bytes(raw_bytes)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _reject_json_constant(value: str) -> None:
    # Match Node's JSON.parse: NaN and Infinity are not JSON numbers.
    raise ValueError("Invalid JSON number.")


def _read_digest_config_unlocked(profile: ProfileConfig) -> dict[str, Any]:
    cfg = dict(DEFAULT_DIGEST_CONFIG)
    path = profile.digest_config_path
    try:
        if not _stat_regular_file(path, strict=True):
            return cfg
        raw = json.loads(path.read_text(encoding="utf-8-sig"), parse_constant=_reject_json_constant)
        if not isinstance(raw, dict):
            raise ValueError("digest-config.json root must be an object")
    except Exception:
        # Conservative fail-closed fallback on corrupted/unreadable config (never silently re-enable privileges)
        cfg["mode"] = "off"
        cfg["auto_apply"] = False
        cfg["direct_write_auto_approve"] = False
        cfg["persona_can_review_candidates"] = False
        return cfg

    if isinstance(raw.get("mode"), str) and raw["mode"] in VALID_DIGEST_MODES:
        cfg["mode"] = str(raw["mode"])
    if isinstance(raw.get("trigger_every_turns"), int) and not isinstance(raw.get("trigger_every_turns"), bool):
        cfg["trigger_every_turns"] = max(2, min(40, int(raw["trigger_every_turns"])))
    if isinstance(raw.get("min_new_chars"), int) and not isinstance(raw.get("min_new_chars"), bool):
        cfg["min_new_chars"] = max(20, min(2000, int(raw["min_new_chars"])))
    if "auto_apply" in raw:
        cfg["auto_apply"] = raw["auto_apply"] if isinstance(raw["auto_apply"], bool) else False
    if "direct_write_auto_approve" in raw:
        cfg["direct_write_auto_approve"] = (
            raw["direct_write_auto_approve"] if isinstance(raw["direct_write_auto_approve"], bool) else False
        )
    if "persona_can_review_candidates" in raw:
        cfg["persona_can_review_candidates"] = (
            raw["persona_can_review_candidates"] if isinstance(raw["persona_can_review_candidates"], bool) else False
        )
    if isinstance(raw.get("max_ops_per_run"), int) and not isinstance(raw.get("max_ops_per_run"), bool):
        cfg["max_ops_per_run"] = max(1, min(8, int(raw["max_ops_per_run"])))
    if isinstance(raw.get("api_base_url"), str):
        try:
            cfg["api_base_url"] = _clean_stored_api_base_url(raw["api_base_url"])
        except ValueError:
            cfg["api_base_url"] = ""
    if isinstance(raw.get("api_model"), str):
        cfg["api_model"] = raw["api_model"].strip()
    if isinstance(raw.get("api_timeout_sec"), int) and not isinstance(raw.get("api_timeout_sec"), bool):
        cfg["api_timeout_sec"] = max(10, min(120, int(raw["api_timeout_sec"])))
    if isinstance(raw.get("subagent_model"), str) and raw["subagent_model"] in VALID_SUBAGENT_MODELS:
        cfg["subagent_model"] = str(raw["subagent_model"])
    if isinstance(raw.get("custom_prompt"), str):
        cfg["custom_prompt"] = (
            raw["custom_prompt"]
            .replace("\r\n", "\n")
            .replace("\r", "\n")
            .strip()[:MAX_DIGEST_CUSTOM_PROMPT_CHARS]
        )
    return cfg


def _scrub_secret_from_prompt_text(text: str, secrets_list: list[str]) -> str:
    """Scrub rotated/cleared literal secrets (including single/double URL-encoded variants) from stored `custom_prompt`."""
    out = str(text or "")
    if not out or not secrets_list:
        return out
    for raw_s in secrets_list:
        s = str(raw_s or "").strip()
        if not s:
            continue
        variants = [s]
        q_strict = quote(s, safe="")
        q_plus = quote_plus(s)
        for qv in (q_strict, q_plus, quote(q_strict, safe=""), quote(q_plus, safe="")):
            if qv and qv not in variants:
                variants.append(qv)
        variants.sort(key=len, reverse=True)
        for v in variants:
            if len(v) >= 4:
                if v in out:
                    out = out.replace(v, "[REDACTED_SECRET]")
            else:
                out = re.sub(rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])", "[REDACTED_SECRET]", out)
        if "%" in out or ("+" in out and " " in s):
            for dec_fn in (unquote, unquote_plus):
                try:
                    cur = out
                    for _ in range(2):
                        dec = dec_fn(cur)
                        if dec == cur:
                            break
                        cur = dec
                        if len(s) >= 4:
                            if s in cur:
                                out = cur.replace(s, "[REDACTED_SECRET]")
                                break
                        elif re.search(rf"(?<![A-Za-z0-9]){re.escape(s)}(?![A-Za-z0-9])", cur):
                            out = re.sub(rf"(?<![A-Za-z0-9]){re.escape(s)}(?![A-Za-z0-9])", "[REDACTED_SECRET]", cur)
                            break
                except Exception:
                    continue
    return out


def _stat_regular_file(path: Path, *, strict: bool = False) -> bool:
    """Return True if `path` is a regular file, False if strictly absent (`FileNotFoundError`), or fail closed on errors.

    Unlike Python 3.14 `Path.exists()`/`Path.is_file()` (which silently swallow `PermissionError`/`OSError` and
    return `False`), using `os.stat()` directly guarantees inaccessible/directory secret files ALWAYS raise when `strict=True`.
    """
    try:
        # A dangling link must never look like an absent (default-on) settings file.
        st = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError:
        if strict:
            raise
        return False
    if not stat.S_ISREG(st.st_mode):
        if strict:
            raise IsADirectoryError(f"{path.name} 不是普通文件（{path}），拒绝降级。")
        return False
    return True


def _read_digest_secret_record_unlocked(
    profile: ProfileConfig,
    *,
    strict: bool = False,
) -> tuple[str, str, list[str]]:
    """Read `(api_key, bound_origin, legacy_pending_keys)`; fails closed if path is a directory/unreadable/corrupt."""
    path = profile.digest_secrets_path
    if not _stat_regular_file(path, strict=strict):
        return "", "", []
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"), parse_constant=_reject_json_constant)
    except Exception:
        if strict:
            raise
        return "", "", []
    if not isinstance(raw, dict) or not isinstance(raw.get("api_key"), str):
        if strict:
            raise ValueError("digest-secrets.json 格式损坏，无法安全读取已配置密钥。")
        return "", "", []
    key = raw["api_key"].strip()
    version = raw.get("version", 1)
    origin = raw.get("bound_origin", "")
    bound = origin.strip() if isinstance(origin, str) else ""
    if strict:
        if type(version) is not int or version < 1:
            raise ValueError("digest-secrets.json version 必须为正整数。")
        if not isinstance(origin, str):
            raise ValueError("digest-secrets.json bound_origin 必须为字符串。")
        if version >= 2 and (not key or not bound):
            raise ValueError("digest-secrets.json v2 及以上版本必须包含非空 api_key 和 bound_origin。")
    pending_raw = raw.get("pending_redaction_keys", [])
    pending: list[str] = []
    if isinstance(pending_raw, list):
        for item in pending_raw:
            if strict and not isinstance(item, str):
                raise ValueError("digest-secrets.json pending_redaction_keys 列表包含非字符串元素。")
            if isinstance(item, str) and item.strip() and item.strip() not in pending:
                pending.append(item.strip())
    elif strict:
        raise ValueError("digest-secrets.json pending_redaction_keys 字段格式损坏。")
    return key, bound, pending


def _read_digest_redaction_keys_unlocked(profile: ProfileConfig, *, strict: bool = False) -> list[str]:
    """Read permanently retained retired/rotated redaction keys from `0600` `digest-redaction-keys.json`."""
    path = profile.digest_redaction_keys_path
    if not _stat_regular_file(path, strict=strict):
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"), parse_constant=_reject_json_constant)
    except Exception:
        if strict:
            raise
        return []
    if (not isinstance(raw, dict) or not isinstance(raw.get("keys"), list)
            or type(raw.get("version", 1)) is not int or raw.get("version", 1) < 1):
        if strict:
            raise ValueError("digest-redaction-keys.json 格式损坏，无法安全读取历史脱敏密钥集。")
        return []
    out: list[str] = []
    for item in raw["keys"]:
        if isinstance(item, str):
            clean = item.strip()
            if clean and clean not in out:
                out.append(clean)
        elif strict:
            raise ValueError("digest-redaction-keys.json keys 列表包含非字符串元素。")
    return out


def _persist_retired_redaction_keys_unlocked(profile: ProfileConfig, retired_keys: list[str]) -> None:
    """Persist ALL unique retired/rotated redaction keys (unbounded, NEVER pruned on scrub, NEVER used for HTTP auth)."""
    unique = list(dict.fromkeys(str(k).strip() for k in retired_keys if str(k or "").strip()))
    if not unique:
        return
    _write_json_atomic_locked(
        profile.digest_redaction_keys_path,
        {"version": 1, "keys": unique},
        secret_mode=True,
    )


def _read_digest_secret_unlocked(profile: ProfileConfig, *, strict: bool = False) -> tuple[str, str]:
    key, bound, _pending = _read_digest_secret_record_unlocked(profile, strict=strict)
    return key, bound


def load_digest_raw_secret(profile: ProfileConfig, *, strict: bool = False) -> str:
    """Read the raw stored API key (even if origin-unbound) under `digest_settings_lock_path` for redaction."""
    if not _stat_regular_file(profile.digest_secrets_path, strict=strict):
        return ""
    profile.state_dir.mkdir(parents=True, exist_ok=True)
    with interprocess_file_lock(profile.digest_settings_lock_path, timeout_sec=10.0):
        key, _bound, _pending = _read_digest_secret_record_unlocked(profile, strict=strict)
        return key


def load_digest_redaction_secrets(profile: ProfileConfig, *, strict: bool = False) -> list[str]:
    """Read ALL secrets requiring redaction/approval-blocking (active key + ALL permanently retired rotated keys)."""
    has_sec = _stat_regular_file(profile.digest_secrets_path, strict=strict)
    has_ret = _stat_regular_file(profile.digest_redaction_keys_path, strict=strict)
    if not has_sec and not has_ret:
        return []
    profile.state_dir.mkdir(parents=True, exist_ok=True)
    with interprocess_file_lock(profile.digest_settings_lock_path, timeout_sec=10.0):
        key, _bound, legacy_pending = _read_digest_secret_record_unlocked(profile, strict=strict)
        retired = _read_digest_redaction_keys_unlocked(profile, strict=strict)
        out: list[str] = []
        if key:
            out.append(key)
        for pk in (*legacy_pending, *retired):
            if pk and pk not in out:
                out.append(pk)
        return out


def _finalize_rotated_secret_scrub(profile: ProfileConfig, candidate_keys: list[str]) -> None:
    """OUTSIDE settings_lock: best-effort scrub rotated keys from clean disk files.

    Retired keys are NEVER removed from `digest-redaction-keys.json` after scrubbing so continuous inputs
    (host-supplied CID/transcript paths, read-only transcripts, display_name) remain permanently protected!
    """
    unique_keys = list(dict.fromkeys(str(k).strip() for k in candidate_keys if str(k or "").strip()))
    if not unique_keys:
        return
    try:
        from .digest import scrub_rotated_secret_artifacts

        for k in unique_keys:
            try:
                scrub_rotated_secret_artifacts(profile, k)
            except Exception:
                pass
    except Exception:
        return


def load_digest_config(profile: ProfileConfig) -> dict[str, Any]:
    """Load per-profile v2.2 auto-digest & direct-write approval policy (consistent under settings lock)."""
    with interprocess_file_lock(profile.digest_settings_lock_path, timeout_sec=10.0):
        return _read_digest_config_unlocked(profile)


def load_digest_settings_snapshot(
    profile: ProfileConfig,
    *,
    strict_secrets: bool = False,
) -> tuple[dict[str, Any], str, str]:
    """Atomically read `(config, api_key, bound_origin)` under one lock; strictly requires non-empty bound origin.

    When `strict_secrets=True`, any unreadable or corrupted `digest-secrets.json` raises instead of
    silently degrading to an anonymous request without redacting the stored secret!
    """
    profile.state_dir.mkdir(parents=True, exist_ok=True)
    with interprocess_file_lock(profile.digest_settings_lock_path, timeout_sec=10.0):
        cfg = _read_digest_config_unlocked(profile)
        key, bound = _read_digest_secret_unlocked(profile, strict=strict_secrets)
        if not key:
            return cfg, "", ""
        cur_origin = ""
        if cfg.get("api_base_url"):
            try:
                cur_origin = normalize_url_origin(cfg["api_base_url"])
            except ValueError:
                cur_origin = ""
        # Fail closed: never return an unbound key or a key whose bound_origin disagrees with cur_origin
        if not bound or not cur_origin or cur_origin != bound:
            return cfg, "", ""
        return cfg, key, bound


def save_digest_settings_atomic(
    profile: ProfileConfig,
    updates: dict[str, Any] | None = None,
    *,
    api_key: str | None = None,
    clear_api_key: bool = False,
) -> dict[str, Any]:
    """Atomically validate and persist digest config + origin-bound API key under one cross-process lock."""
    profile.state_dir.mkdir(parents=True, exist_ok=True)
    upd = updates or {}
    keys_to_scrub: list[str] = []
    with interprocess_file_lock(profile.digest_settings_lock_path, timeout_sec=10.0):
        cfg = _read_digest_config_unlocked(profile)
        prev_key_before_save, prev_bound_before_save, prev_pending_keys = _read_digest_secret_record_unlocked(
            profile, strict=True
        )
        prev_retired_keys = _read_digest_redaction_keys_unlocked(profile, strict=True)
        merged_retired = list(dict.fromkeys([*prev_retired_keys, *prev_pending_keys]))
        old_origin = ""
        if cfg.get("api_base_url"):
            try:
                old_origin = normalize_url_origin(cfg["api_base_url"])
            except ValueError:
                old_origin = ""

        if "mode" in upd and upd["mode"] is not None:
            mode = str(upd["mode"]).strip().lower()
            if mode not in VALID_DIGEST_MODES:
                raise ValueError(f"Unsupported digest mode {mode!r}; allowed: {sorted(VALID_DIGEST_MODES)}")
            cfg["mode"] = mode
        if "trigger_every_turns" in upd and upd["trigger_every_turns"] is not None:
            val = parse_strict_int(upd["trigger_every_turns"], "trigger_every_turns")
            cfg["trigger_every_turns"] = max(2, min(40, val))
        if "min_new_chars" in upd and upd["min_new_chars"] is not None:
            val = parse_strict_int(upd["min_new_chars"], "min_new_chars")
            cfg["min_new_chars"] = max(20, min(2000, val))
        if "auto_apply" in upd and upd["auto_apply"] is not None:
            cfg["auto_apply"] = parse_strict_bool(upd["auto_apply"], "auto_apply")
        if "direct_write_auto_approve" in upd and upd["direct_write_auto_approve"] is not None:
            cfg["direct_write_auto_approve"] = parse_strict_bool(
                upd["direct_write_auto_approve"], "direct_write_auto_approve"
            )
        if "persona_can_review_candidates" in upd:
            cfg["persona_can_review_candidates"] = parse_strict_bool(
                upd["persona_can_review_candidates"], "persona_can_review_candidates"
            )
        if "max_ops_per_run" in upd and upd["max_ops_per_run"] is not None:
            val = parse_strict_int(upd["max_ops_per_run"], "max_ops_per_run")
            cfg["max_ops_per_run"] = max(1, min(8, val))
        if "api_base_url" in upd and upd["api_base_url"] is not None:
            if not isinstance(upd["api_base_url"], str):
                raise ValueError("Field 'api_base_url' must be a string.")
            cfg["api_base_url"] = _clean_stored_api_base_url(upd["api_base_url"])
        if "api_model" in upd and upd["api_model"] is not None:
            if not isinstance(upd["api_model"], str):
                raise ValueError("Field 'api_model' must be a string.")
            cfg["api_model"] = upd["api_model"].strip()
        if "api_timeout_sec" in upd and upd["api_timeout_sec"] is not None:
            val = parse_strict_int(upd["api_timeout_sec"], "api_timeout_sec")
            cfg["api_timeout_sec"] = max(10, min(120, val))
        if "subagent_model" in upd and upd["subagent_model"] is not None:
            sm = str(upd["subagent_model"]).strip().lower()
            if sm not in VALID_SUBAGENT_MODELS:
                raise ValueError(f"Unsupported subagent_model {sm!r}; allowed: {sorted(VALID_SUBAGENT_MODELS)}")
            cfg["subagent_model"] = sm
        if upd.get("reset_custom_prompt"):
            if not isinstance(upd.get("reset_custom_prompt"), bool):
                raise ValueError("Field 'reset_custom_prompt' must be a boolean.")
            cfg["custom_prompt"] = ""
        elif "custom_prompt" in upd and upd["custom_prompt"] is not None:
            if not isinstance(upd["custom_prompt"], str):
                raise ValueError("Field 'custom_prompt' must be a string.")
            cleaned_prompt = upd["custom_prompt"].replace("\r\n", "\n").replace("\r", "\n").strip()
            if len(cleaned_prompt) > MAX_DIGEST_CUSTOM_PROMPT_CHARS:
                raise ValueError(
                    f"自定义整理提示词超过 {MAX_DIGEST_CUSTOM_PROMPT_CHARS} 字上限（当前 {len(cleaned_prompt)} 字），请精简后保存。"
                )
            cfg["custom_prompt"] = cleaned_prompt

        new_origin = ""
        if cfg.get("api_base_url"):
            new_origin = normalize_url_origin(cfg["api_base_url"])

        clean_new_key = str(api_key).strip() if (api_key is not None and str(api_key).strip()) else ""
        if clear_api_key and clean_new_key:
            raise ValueError("不能同时指定清除密钥（clear_api_key）与写入新密钥（api_key）。")
        if clean_new_key and len(clean_new_key) < 6:
            raise ValueError("API Key 长度过短（至少 6 个字符），请检查后重新输入。")
        if clean_new_key and not new_origin:
            raise ValueError("保存 API Key 前必须先填写有效的 API 地址（api_base_url），以严格绑定目标域名源。")

        # Safe ordering across the two files so a mid-save failure NEVER activates a mismatched key:
        # - Deleting/clearing/switching-away keys: write digest-config.json FIRST, then remove secret file.
        # - Writing a new key: write secret (bound to new_origin) FIRST, then write digest-config.json;
        #   if config write fails, roll back secret file cleanly (never swallow rollback failure or leave .rb files).
        origin_changed = bool(old_origin) and old_origin != new_origin
        sec_path = profile.digest_secrets_path
        prev_sec_bytes: bytes | None = sec_path.read_bytes() if sec_path.is_file() else None

        if clean_new_key:
            next_retired = list(merged_retired)
            if prev_key_before_save and prev_key_before_save != clean_new_key:
                if prev_key_before_save not in next_retired:
                    next_retired.append(prev_key_before_save)
                keys_to_scrub.append(prev_key_before_save)
            for pk in next_retired:
                if pk != clean_new_key and pk not in keys_to_scrub:
                    keys_to_scrub.append(pk)
            if keys_to_scrub and cfg.get("custom_prompt"):
                cfg["custom_prompt"] = _scrub_secret_from_prompt_text(cfg["custom_prompt"], keys_to_scrub)
            if next_retired:
                _persist_retired_redaction_keys_unlocked(profile, next_retired)
            sec_doc: dict[str, Any] = {"version": 2, "api_key": clean_new_key, "bound_origin": new_origin}
            _write_json_atomic_locked(sec_path, sec_doc, secret_mode=True)
            try:
                _write_json_atomic_locked(profile.digest_config_path, cfg, secret_mode=False)
            except Exception as cfg_exc:
                tmp_rb: Path | None = None
                try:
                    if prev_sec_bytes is None:
                        sec_path.unlink(missing_ok=True)
                    else:
                        tmp_rb = sec_path.with_name(f"{sec_path.name}.rb.{os.getpid()}.{time.time_ns()}")
                        if os.name == "nt":
                            tmp_rb.write_bytes(prev_sec_bytes)
                        else:
                            fd_rb = os.open(str(tmp_rb), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                            with os.fdopen(fd_rb, "wb") as f_rb:
                                f_rb.write(prev_sec_bytes)
                        os.replace(tmp_rb, sec_path)
                        tmp_rb = None
                except Exception as rb_exc:
                    if tmp_rb is not None:
                        try:
                            tmp_rb.unlink(missing_ok=True)
                        except OSError:
                            pass
                    raise RuntimeError(
                        f"保存整理配置失败（{cfg_exc}）且回滚密钥文件也失败（{rb_exc}），请重新保存或清除密钥。"
                    ) from cfg_exc
                raise
        else:
            need_remove_secret = False
            if clear_api_key or origin_changed or (not new_origin and sec_path.is_file()):
                need_remove_secret = sec_path.is_file()
            elif sec_path.is_file():
                if prev_key_before_save and (not prev_bound_before_save or prev_bound_before_save != new_origin):
                    need_remove_secret = True
            next_retired = list(merged_retired)
            if need_remove_secret and prev_key_before_save:
                if prev_key_before_save not in next_retired:
                    next_retired.append(prev_key_before_save)
            if need_remove_secret:
                for pk in next_retired:
                    if pk not in keys_to_scrub:
                        keys_to_scrub.append(pk)
                if keys_to_scrub and cfg.get("custom_prompt"):
                    cfg["custom_prompt"] = _scrub_secret_from_prompt_text(cfg["custom_prompt"], keys_to_scrub)
                if next_retired:
                    _persist_retired_redaction_keys_unlocked(profile, next_retired)
            _write_json_atomic_locked(profile.digest_config_path, cfg, secret_mode=False)
            if need_remove_secret:
                sec_path.unlink(missing_ok=True)

        # Use the same writer as candidate publication. It only re-enters settings (rank 60).
        from .digest import _write_badge_cache

        _write_badge_cache(profile)
    # OUTSIDE settings_lock (preserves strict global lock order!): scrub rotated/cleared keys & prune only verified-clean ones!
    if keys_to_scrub:
        _finalize_rotated_secret_scrub(profile, keys_to_scrub)
    return cfg


def save_digest_config(profile: ProfileConfig, updates: dict[str, Any]) -> dict[str, Any]:
    """Atomically validate and persist per-profile v2.2 digest settings."""
    return save_digest_settings_atomic(profile, updates)


def load_digest_api_key(
    profile: ProfileConfig,
    *,
    target_url: str | None = None,
    strict_secrets: bool = False,
) -> str:
    """Read per-profile external LLM API key; strictly requires a non-empty bound_origin matching `target_url`."""
    if not _stat_regular_file(profile.digest_secrets_path, strict=strict_secrets):
        return ""
    profile.state_dir.mkdir(parents=True, exist_ok=True)
    with interprocess_file_lock(profile.digest_settings_lock_path, timeout_sec=10.0):
        cfg = _read_digest_config_unlocked(profile)
        key, bound = _read_digest_secret_unlocked(profile, strict=strict_secrets)
        if not key or not bound:
            return ""
        effective_url = target_url if target_url is not None else cfg.get("api_base_url", "")
        if not effective_url:
            return ""
        try:
            target_origin = normalize_url_origin(effective_url)
        except ValueError:
            return ""
        return key if (target_origin and target_origin == bound) else ""


def save_digest_api_key(
    profile: ProfileConfig, api_key: str, *, bound_url: str | None = None
) -> None:
    """Persist or clear per-profile external LLM API key atomically under the shared digest settings lock."""
    profile.state_dir.mkdir(parents=True, exist_ok=True)
    keys_to_scrub: list[str] = []
    with interprocess_file_lock(profile.digest_settings_lock_path, timeout_sec=10.0):
        path = profile.digest_secrets_path
        prev_key, _prev_bound, prev_pending = _read_digest_secret_record_unlocked(profile, strict=True)
        prev_retired = _read_digest_redaction_keys_unlocked(profile, strict=True)
        merged_retired = list(dict.fromkeys([*prev_retired, *prev_pending]))
        clean = str(api_key or "").strip()
        cfg = _read_digest_config_unlocked(profile)
        if not clean:
            next_retired = list(merged_retired)
            if prev_key and prev_key not in next_retired:
                next_retired.append(prev_key)
            keys_to_scrub.extend(next_retired)
            if keys_to_scrub and cfg.get("custom_prompt"):
                cleaned_p = _scrub_secret_from_prompt_text(cfg["custom_prompt"], keys_to_scrub)
                if cleaned_p != cfg["custom_prompt"]:
                    cfg["custom_prompt"] = cleaned_p
                    _write_json_atomic_locked(profile.digest_config_path, cfg, secret_mode=False)
            if next_retired:
                _persist_retired_redaction_keys_unlocked(profile, next_retired)
            path.unlink(missing_ok=True)
        else:
            if len(clean) < 6:
                raise ValueError("API Key 长度过短（至少 6 个字符），请检查后重新输入。")
            ref_url = bound_url if bound_url is not None else cfg.get("api_base_url", "")
            bound_origin = normalize_url_origin(ref_url) if ref_url else ""
            if not bound_origin:
                raise ValueError("保存 API Key 必须绑定有效的 API 地址（api_base_url），不允许写入未绑定源的密钥。")
            next_retired = list(merged_retired)
            if prev_key and prev_key != clean and prev_key not in next_retired:
                next_retired.append(prev_key)
            keys_to_scrub.extend([k for k in next_retired if k != clean])
            if keys_to_scrub and cfg.get("custom_prompt"):
                cleaned_p = _scrub_secret_from_prompt_text(cfg["custom_prompt"], keys_to_scrub)
                if cleaned_p != cfg["custom_prompt"]:
                    cfg["custom_prompt"] = cleaned_p
                    _write_json_atomic_locked(profile.digest_config_path, cfg, secret_mode=False)
            if next_retired:
                _persist_retired_redaction_keys_unlocked(profile, next_retired)
            sec_doc: dict[str, Any] = {"version": 2, "api_key": clean, "bound_origin": bound_origin}
            _write_json_atomic_locked(path, sec_doc, secret_mode=True)
    if keys_to_scrub:
        _finalize_rotated_secret_scrub(profile, keys_to_scrub)
