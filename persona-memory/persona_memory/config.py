"""Profile configuration, path resolution, and strict isolation helpers."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
VALID_MODES = frozenset({"offline", "local-onnx"})
VALID_EMBEDDING_PROVIDERS = frozenset({"none", "qwen3", "bge"})
VALID_HOSTS = frozenset({"antigravity", "claude-code", "codex", "dsh", "local"})

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def default_memory_home() -> Path:
    override = os.environ.get("PERSONA_MEMORY_HOME", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".gemini" / "config" / "agent-data" / "persona-memory").resolve()


def default_horon_root() -> Path:
    override = os.environ.get("PERSONA_MEMORY_HORON_ROOT", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    # Portable discovery order:
    # 1. <plugin_root>/vendor/horon (recommended self-contained layout)
    # 2. <plugin_root>/../horon
    # 3. <plugin_root>/../../horon
    candidates = [
        PACKAGE_ROOT / "vendor" / "horon",
        PACKAGE_ROOT.parent / "horon",
        PACKAGE_ROOT.parent.parent / "horon",
    ]
    for cand in candidates:
        if (cand / "backend" / "db.py").is_file():
            return cand.resolve()
    return candidates[0].resolve()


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
    max_boot_chars: int = 8000
    memory_home: Path = field(default_factory=default_memory_home)
    models_root: Path = field(default_factory=default_models_root)
    horon_root: Path = field(default_factory=default_horon_root)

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
    def model_dir(self) -> Path | None:
        if self.mode != "local-onnx" or self.embedding_provider == "none" or not self.model_subdir:
            return None
        root = self.models_root.resolve()
        target = (root / self.model_subdir).resolve()
        if not is_within_dir(target, root):
            raise ValueError(f"Model dir escapes models root: {target}")
        return target

    def to_registry_entry(self) -> dict[str, Any]:
        return {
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
    existing: dict[str, Any] = {}
    if path.is_file():
        loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(loaded, dict):
            existing = loaded.get("profiles", loaded) if isinstance(loaded.get("profiles"), dict) else loaded
    existing[profile.profile_id] = profile.to_registry_entry()
    payload = {"version": 1, "profiles": existing}
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def resolve_profile(
    profile_id: str,
    *,
    memory_home: Path | None = None,
    models_root: Path | None = None,
    horon_root: Path | None = None,
    mode_override: str | None = None,
    allow_unregistered: bool = False,
) -> ProfileConfig:
    """Resolve a profile strictly from the local whitelisted registry.

    If `allow_unregistered=True` (for controlled bootstrap/first-run init),
    constructs a safe default profile locked inside `<memory_home>/profiles/<profile_id>`.
    """
    pid = validate_profile_id(profile_id)
    home = (memory_home or default_memory_home()).resolve()
    models = (models_root or default_models_root()).resolve()
    horon = (horon_root or default_horon_root()).resolve()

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

    mode = (mode_override or os.environ.get("PERSONA_MEMORY_MODE", "").strip() or entry.get("mode", "local-onnx"))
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
        max_boot_chars=int(entry.get("max_boot_chars") or 8000),
        memory_home=home,
        models_root=models,
        horon_root=horon,
    )
