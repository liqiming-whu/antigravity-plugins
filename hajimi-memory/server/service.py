"""Unified sovereign memory service shared by Hajimi model tools and Panel App RPC.

Design invariants:
  - Single source of truth for all reads, writes, provenance/freshness extensions, panel state sync,
    two-phase destructive confirmations, background jobs, read-only recall simulation, and Markdown export.
  - Strictly enforces P0-2 (HajimiRuntimeConfig), P0-3 (model vs UI external-endpoint/secret boundary),
    P0-4 (irreversible out-of-DB tombstones + MaintenanceBarrier), and P0-5 (zero `private` anywhere).
  - Read-only panel inspections (`panel_get_memory`, `simulate_recall`, `export_markdown`) NEVER
    pollute conversation `seen` sets or co-read transition weights.
  - Every outward payload runs through fail-closed secret redaction.
"""

from __future__ import annotations

import json
import re
import secrets
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from persona_memory.bridge import BACKUP_FILENAME_RE, PersonaMemoryBridge
from persona_memory.config import (
    load_digest_settings_snapshot,
    load_digest_redaction_secrets,
    get_proactive_status,
    interprocess_file_lock,
    is_within_dir,
    load_digest_config,
    load_proactive_config,
    parse_strict_bool,
    reset_shadow_stats,
    save_digest_settings_atomic,
    save_proactive_config,
)
from persona_memory.digest import (
    PERSONA_REVIEW_LIST_LIMIT,
    approve_digest_candidate,
    decide_digest_candidate_by_persona,
    dismiss_digest_candidate,
    get_digest_badge_counts,
    _load_candidates_strict,
    _load_persona_candidates,
    _candidate_matches_purge_tombstone,
    _PERSONA_CANDIDATE_PUBLIC_FIELDS,
    list_digest_candidates_for_persona,
    validate_external_llm_url,
    get_digest_status,
    normalize_custom_prompt,
    run_digest_external,
    test_external_llm_connection,
)
from persona_memory.native_store import (
    begin_immediate,
)

from .transcript import digest_snapshot
from .ext_store import (
    default_ext_dict,
    normalize_file_refs, normalize_git_commit, normalize_verification_status, normalize_verified_at,
    get_ext_map,
    normalize_project,
    summarize_ext_health,
    upsert_ext,
)
from .jobs import (
    BackgroundJobManager,
    MaintenanceBarrier,
    MaintenanceBusyError,
    run_batched_reindex,
)
from .policy import (
    _atomic_write_json,
    ConfirmTokenStore,
    PolicyError,
    PrivateDataViolationError,
    assert_model_may_use_external_endpoint,
    checked_redaction_keys,
    ensure_hajimi_db_invariants,
    load_authorized_endpoint_manifest,
    prepare_sanitized_restore_staging,
    backup_digest,
    reject_private_payload,
    redact_response_fail_closed,
    save_authorized_endpoint_manifest,
    sync_tombstones_from_db_locked,
    validate_hajimi_kind,
)
from .runtime_config import (
    HAJIMI_PROFILE_ID,
    HajimiRuntimeConfig,
    extract_and_verify_file_refs,
    validate_local,
)

HAJIMI_MANUAL_PATH = Path(__file__).resolve().parent.parent / "manuals" / "hajimi-memory-zh.md"
VALID_PANEL_TABS = frozenset({"library", "graph", "proactive", "digest", "health", "backups"})

DEFAULT_HAJIMI_DIGEST_PROMPT = (
    "你是哈基米（Hajimi，工程与创作工作拍档）的记忆整理助手。"
    "请从增量对话中提炼高价值的长期记忆：包括工程架构决策、Bug 根因与已验证的解决方案、"
    "代码库/工具规律、搭档的工作偏好与审美习惯、进行中的约定与项目里程碑，以及日常搭档默契。"
    "技术与工程内容与日常内容同等重要，绝不降权。"
    "严禁输出 kind='private'，严禁修改 is_boot=true 的核心记忆，严禁提取任何密钥、Token 或口令。"
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _opt_str(val: Any) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"Expected string, got {type(val).__name__}")
    s = val.strip()
    return s or None


def _opt_bool_tri(val: Any, field_name: str) -> bool | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if not isinstance(val, str):
        raise ValueError(f"Field {field_name!r} must be 'unchanged'/'auto'/'true'/'false'.")
    s = val.strip().lower()
    if not s or s in ("unchanged", "auto"):
        return None
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    raise ValueError(f"Field {field_name!r} has invalid value: {val!r}")


class HajimiMemoryService:
    """Thread-safe sovereign memory service for Hajimi."""

    def __init__(self, runtime: HajimiRuntimeConfig) -> None:
        self.runtime = runtime
        self.runtime.ensure_dirs_and_registry()
        self.bridge = PersonaMemoryBridge(runtime.profile)
        with interprocess_file_lock(runtime.write_lock_path):
            if runtime.profile.db_path.is_file():
                ensure_hajimi_db_invariants(runtime.profile.db_path)
                sync_tombstones_from_db_locked(runtime, runtime.profile.db_path)
            self.bridge.ensure_initialized()
            ensure_hajimi_db_invariants(runtime.profile.db_path)
            sync_tombstones_from_db_locked(runtime, runtime.profile.db_path)

        self.barrier = MaintenanceBarrier()
        self.jobs = BackgroundJobManager()
        self.confirm_tokens = ConfirmTokenStore(ttl_sec=120.0)

        self._view_lock = threading.Lock()
        self._view_states: dict[str, dict[str, Any]] = {}
        self._last_view_state: dict[str, Any] | None = None

    def _finalize(self, payload: dict[str, Any]) -> dict[str, Any]:
        return redact_response_fail_closed(self.runtime, payload)

    def _save_persisted_view_state_unlocked(self) -> None:
        _atomic_write_json(self.runtime.view_state_path, {"version": 1, "latest": self._last_view_state})

    def _read_ext_map(self, memory_ids: list[int]) -> dict[int, dict[str, Any]]:
        if not memory_ids:
            return {}
        with self.bridge._open_read_store(busy_timeout_ms=3000) as store:
            return get_ext_map(store.conn, memory_ids)

    def _upsert_ext(
        self,
        memory_id: int,
        *,
        project: str | None = None,
        file_refs: list[str] | None = None,
        git_commit: str | None = None,
        verification_status: str | None = None,
        verified_at: str | None = None,
    ) -> dict[str, Any]:
        with self.bridge._lock:
            conn = sqlite3.connect(str(self.runtime.profile.db_path), timeout=10.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA foreign_keys = ON;")
                with begin_immediate(conn):
                    return upsert_ext(
                        conn,
                        memory_id,
                        project=project,
                        file_refs=file_refs,
                        git_commit=git_commit,
                        verification_status=verification_status,
                        verified_at=verified_at,
                    )
            finally:
                conn.close()

    def _enrich_item_with_ext_and_refs(
        self,
        item: dict[str, Any],
        ext_map: dict[int, dict[str, Any]],
        *,
        include_verified_refs: bool = True,
    ) -> dict[str, Any]:
        mid = int(item.get("id") or 0)
        ext = ext_map.get(mid, default_ext_dict())
        enriched = dict(item)
        enriched["ext"] = ext
        if include_verified_refs:
            body = str(item.get("content") or "")
            enriched["verified_file_refs"] = extract_and_verify_file_refs(
                body,
                ext.get("file_refs") or [],
                self.runtime.workspace_roots,
            )
        return enriched

    def _collect_db_summary(self) -> dict[str, Any]:
        st = self.bridge.status()
        with self.bridge._open_read_store(busy_timeout_ms=3000) as store:
            ext_health = summarize_ext_health(store.conn)
            world_rows = store.conn.execute(
                "SELECT world, COUNT(*) AS cnt FROM memories WHERE archived = 0 GROUP BY world ORDER BY cnt DESC, world ASC"
            ).fetchall()
            boot_rows = store.conn.execute(
                "SELECT id, name, world, kind, importance, revision FROM memories "
                "WHERE archived = 0 AND is_boot = 1 ORDER BY id ASC LIMIT 20"
            ).fetchall()
            commit_rows = store.conn.execute(
                "SELECT id, name, world, importance FROM memories "
                "WHERE archived = 0 AND kind = 'commitment' AND status = 'active' "
                "ORDER BY updated_at DESC, id DESC LIMIT 10"
            ).fetchall()
            snap_cnt_row = store.conn.execute("SELECT COUNT(DISTINCT memory_id) AS cnt FROM memory_snapshots").fetchone()
        pro_cfg = self._sanitized_proactive_config()
        dig_badge = self._safe_digest_badge()
        return {
            "profile_id": HAJIMI_PROFILE_ID,
            "display_name": self.runtime.profile.display_name,
            "mode": self.runtime.mode,
            "tech_demotion": False,
            "private_allowed": False,
            "semantic_enabled": self.bridge.semantic_enabled,
            "db_instance_id": self.bridge.get_db_instance_id(),
            "total_memories": int(st.get("total_concepts", 0)),
            "active_memories": int(st.get("active_concepts", 0)),
            "archived_memories": int(st.get("archived_concepts", 0)),
            "boot_count": int(st.get("boot_concepts", len(boot_rows))),
            "embedded_memories": int(st.get("embedded_current_model", 0)),
            "pending_snapshots": int(snap_cnt_row["cnt"]) if snap_cnt_row else 0,
            "pending_digest_candidates": int(dig_badge.get("candidates_count", 0)),
            "proactive_mode": pro_cfg.get("mode", "off"),
            "digest_mode": dig_badge.get("mode", "off"),
            "worlds": [{"world": str(r["world"]), "count": int(r["cnt"])} for r in world_rows],
            "projects": ext_health["projects"],
            "verification_counts": ext_health["verification_counts"],
            "boot_titles": [
                {
                    "id": int(r["id"]),
                    "name": str(r["name"]),
                    "world": str(r["world"]),
                    "kind": str(r["kind"]),
                    "revision": int(r["revision"]),
                }
                for r in boot_rows
            ],
            "active_commitments": [
                {"id": int(r["id"]), "name": str(r["name"]), "world": str(r["world"])}
                for r in commit_rows
            ],
            "active_jobs": self.jobs.active_job_ids(),
        }

    def _sanitized_proactive_config(self) -> dict[str, Any]:
        cfg = dict(load_proactive_config(self.runtime.profile))
        cfg.pop("allow_private", None)
        return cfg

    def _safe_digest_badge(self) -> dict[str, Any]:
        try:
            b = get_digest_badge_counts(self.runtime.profile)
            cfg = load_digest_config(self.runtime.profile)
            return {
                "mode": str(cfg.get("mode", "off")),
                "candidates_count": max(0, int(b.get("candidates_count", 0))),
                "persona_can_review_candidates": bool(b.get("persona_can_review_candidates", True)),
            }
        except Exception:
            return {"mode": "off", "candidates_count": 0, "persona_can_review_candidates": True}

    # ── Panel State Sync & Agent-Visible Open Panel ────────────────────────

    def sync_view_state(self, session_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        tab = str(payload.get("tab") or "library").strip().lower()
        if tab not in VALID_PANEL_TABS:
            tab = "library"
        selected_raw = payload.get("selected_ids")
        selected_ids: list[int] = []
        if isinstance(selected_raw, list):
            for x in selected_raw[:20]:
                if isinstance(x, int) and not isinstance(x, bool) and x > 0:
                    selected_ids.append(x)
        pinned_raw = payload.get("pinned_ids")
        pinned_ids: list[int] = []
        if isinstance(pinned_raw, list):
            for x in pinned_raw[:10]:
                if isinstance(x, int) and not isinstance(x, bool) and x > 0:
                    pinned_ids.append(x)
        view_rev = payload.get("view_revision")
        rev_int = int(view_rev) if isinstance(view_rev, int) and not isinstance(view_rev, bool) and view_rev >= 0 else 0

        payload = self._finalize(payload)
        snapshot = {
            "status": "synced",
            "surface": str(payload.get("surface") or "unknown")[:32],
            "tab": tab,
            "query": str(payload.get("query") or "")[:200],
            "world": str(payload.get("world") or "")[:80],
            "project": str(payload.get("project") or "")[:80],
            "selected_ids": selected_ids,
            "pinned_ids": pinned_ids,
            "view_revision": rev_int,
            "updated_at": _utc_now(),
        }
        with self._view_lock:
            prior = self._view_states.get(session_key)
            if prior and rev_int <= prior["view_revision"]:
                return self._finalize({"ok": True, "stale": True, "panel_view_state": prior})
            self._last_view_state = snapshot
            self._save_persisted_view_state_unlocked()
            self._view_states[session_key] = snapshot
            if len(self._view_states) > 128:
                self._view_states.pop(next(iter(self._view_states)))
        return self._finalize({"ok": True, "panel_view_state": snapshot})

    def open_panel(
        self,
        session_key: str,
        *,
        tab: str = "",
        query: str = "",
        world: str = "",
        project: str = "",
        memory_id: int = 0,
    ) -> dict[str, Any]:
        """Open/steer Hajimi's exclusive panel AND return live DB + synced view state to Hajimi."""
        with self.barrier.shared():
            nav_tab = tab.strip().lower() if tab and tab.strip().lower() in VALID_PANEL_TABS else ""
            nav_query = query.strip()[:200] if isinstance(query, str) else ""
            nav_world = world.strip()[:80] if isinstance(world, str) else ""
            nav_project = normalize_project(project) if project and project.strip() else ""
            nav_mid = int(memory_id) if isinstance(memory_id, int) and not isinstance(memory_id, bool) and memory_id > 0 else 0

            db_state = self._collect_db_summary()

            focused_memory: dict[str, Any] | None = None
            if nav_mid > 0:
                try:
                    focused_memory = self.panel_get_memory(nav_mid)["memory"]
                except Exception:
                    focused_memory = None

            with self._view_lock:
                reported = self._view_states.get(session_key)
                if reported is not None:
                    panel_view_state = dict(reported)
                else:
                    panel_view_state = {
                        "status": "pending",
                        "note": "面板尚未上报当前前端视图回执（尚未渲染或刚首次打开）。",
                    }

            navigation_command = {
                "requested": bool(nav_tab or nav_query or nav_world or nav_project or nav_mid),
                "tab": nav_tab or ("library" if (nav_query or nav_world or nav_project or nav_mid) else ""),
                "query": nav_query,
                "world": nav_world,
                "project": nav_project,
                "memory_id": nav_mid,
                "issued_at": _utc_now(),
                "command_id": secrets.token_hex(8),
            }

            return self._finalize(
                {
                    "ok": True,
                    "panel_title": "哈基米记忆屋",
                    "db_state": db_state,
                    "panel_view_state": panel_view_state,
                    "navigation_command": navigation_command,
                    "focused_memory": focused_memory,
                }
            )

    # ── Core Memory Operations (Model + Panel) ─────────────────────────────

    def memory_boot(
        self,
        session_id: str,
        *,
        recent_limit: int = 8,
        include_protocol: bool = True,
    ) -> dict[str, Any]:
        with self.barrier.shared():
            rl = max(0, min(int(recent_limit), 20))
            res = self.bridge.memory_boot(session_id, recent_limit=rl, include_protocol=False)
            boot_nodes = res.get("boot_nodes") or []
            ids = [int(n["id"]) for n in boot_nodes if isinstance(n, dict) and n.get("id")]
            ext_map = self._read_ext_map(ids)
            res["boot_nodes"] = [
                self._enrich_item_with_ext_and_refs(n, ext_map, include_verified_refs=False)
                for n in boot_nodes
            ]
            db_summary = self._collect_db_summary()
            res["tech_demotion"] = False
            res["private_allowed"] = False
            res["worlds"] = db_summary["worlds"]
            res["projects"] = db_summary["projects"]
            res["verification_counts"] = db_summary["verification_counts"]
            res["stale_memories_count"] = db_summary["verification_counts"].get("stale", 0)
            res["pending_snapshots"] = db_summary["pending_snapshots"]
            res["pending_digest_candidates_count"] = db_summary["pending_digest_candidates"]
            res["proactive_mode"] = db_summary["proactive_mode"]
            res["digest_mode"] = db_summary["digest_mode"]
            if db_summary["pending_digest_candidates"] > 0:
                res["pending_digest_candidates_hint"] = (
                    f"当前有 {db_summary['pending_digest_candidates']} 条自动整理待审候选记忆，"
                    "可调用 hajimi_memory_candidates(action='list') 逐条审阅。"
                )
            if include_protocol and HAJIMI_MANUAL_PATH.is_file():
                res["protocol_hint"] = HAJIMI_MANUAL_PATH.read_text(encoding="utf-8").strip()
            return self._finalize(res)

    def memory_search(
        self,
        session_id: str,
        *,
        query: str = "",
        mode: str = "hybrid",
        tag: str = "",
        world: str = "",
        kind: str = "all",
        project: str = "",
        project_filter: bool = False,
        verification_status: str = "all",
        limit: int = 8,
        exclude_seen: bool = False,
        include_archived: bool = False,
        read_only_panel: bool = False,
    ) -> dict[str, Any]:
        with self.barrier.shared():
            safe_kind = validate_hajimi_kind(kind, allow_all=True)
            norm_proj = normalize_project(project) if project and project.strip() else ""
            ver_filter = str(verification_status or "all").strip().lower()
            if ver_filter not in ("all", "unverified", "verified", "stale", "superseded"):
                raise ValueError(f"Invalid verification_status filter: {verification_status!r}")
            lim = max(1, min(int(limit), 30))
            fetch_lim = min(30, lim * 2) if (norm_proj or ver_filter != "all") else lim

            sid = f"antigravity:{HAJIMI_PROFILE_ID}:panel-ro" if read_only_panel else session_id
            res = self.bridge.memory_search(
                sid,
                query=query,
                mode=mode,
                tag=_opt_str(tag),
                world=_opt_str(world),
                kind=safe_kind,
                limit=fetch_lim,
                exclude_seen=False if read_only_panel else bool(exclude_seen),
                include_archived=bool(include_archived),
            )
            results = res.get("results") or []
            ids = [int(r["id"]) for r in results if isinstance(r, dict) and r.get("id")]
            ext_map = self._read_ext_map(ids)

            enriched: list[dict[str, Any]] = []
            for r in results:
                mid = int(r["id"])
                ext = ext_map.get(mid, default_ext_dict())
                if ver_filter != "all" and ext.get("verification_status") != ver_filter:
                    continue
                if project_filter and norm_proj and ext.get("project", "").lower() != norm_proj.lower():
                    continue
                item = dict(r)
                item["ext"] = ext
                item["tech_demotion"] = 0.0
                base_score = float(item.get("score") or 0.0)
                boost = 0.0
                if norm_proj and ext.get("project", "").lower() == norm_proj.lower():
                    boost = 0.06
                item["project_boost"] = boost
                item["score"] = round(base_score + boost, 4)
                enriched.append(item)

            if norm_proj and not project_filter:
                enriched.sort(key=lambda x: (-float(x.get("score") or 0.0), int(x.get("id") or 0)))

            res["results"] = enriched[:lim]
            res["tech_demotion"] = False
            if norm_proj:
                res["project_context"] = norm_proj
            return self._finalize(res)

    def memory_read(
        self,
        session_id: str,
        *,
        ids_or_names: list[str],
    ) -> dict[str, Any]:
        with self.barrier.shared():
            if not isinstance(ids_or_names, list) or not ids_or_names:
                raise ValueError("ids_or_names must be a non-empty list of IDs, names, or aliases.")
            cleaned = [str(x).strip() for x in ids_or_names[:15] if str(x).strip()]
            if not cleaned:
                raise ValueError("ids_or_names must contain at least one non-empty identifier.")
            res = self.bridge.memory_read(session_id, ids_or_names=cleaned)
            items = res.get("memories") or []
            # Defense-in-depth P0-5 check
            for it in items:
                meta = it.get("meta") if isinstance(it, dict) else None
                if isinstance(meta, dict) and str(meta.get("kind", "")).lower() == "private":
                    raise PrivateDataViolationError("Refused reading forbidden kind='private' memory.")
            ids = [int(it["id"]) for it in items if isinstance(it, dict) and it.get("id")]
            ext_map = self._read_ext_map(ids)
            res["memories"] = [
                self._enrich_item_with_ext_and_refs(it, ext_map, include_verified_refs=True)
                for it in items
            ]
            return self._finalize(res)

    def panel_get_memory(self, memory_id: int) -> dict[str, Any]:
        """Strictly read-only single-memory fetch for Panel UI (never touches `seen` or transitions!)."""
        with self.barrier.shared():
            mid = int(memory_id)
            if mid <= 0:
                raise ValueError("memory_id must be a positive integer.")
            with self.bridge._open_read_store(busy_timeout_ms=5000) as store:
                rec = store.read_memory_record(mid, suggestion_limit=6)
                meta = rec.get("meta") or {}
                if str(meta.get("kind", "")).lower() == "private":
                    raise PrivateDataViolationError("Refused reading forbidden kind='private' memory.")
                ext_map = get_ext_map(store.conn, [mid])
                snap_rows = store.conn.execute(
                    "SELECT field, original_value, pending_value, is_creation, base_revision, created_at "
                    "FROM memory_snapshots WHERE memory_id = ? ORDER BY id ASC",
                    (mid,),
                ).fetchall()
                snapshots = [dict(r) for r in snap_rows]
            enriched = self._enrich_item_with_ext_and_refs(rec, ext_map, include_verified_refs=True)
            enriched["pending_snapshots"] = snapshots
            return self._finalize({"ok": True, "memory": enriched})

    def memory_remember(
        self,
        session_id: str,
        *,
        name: str,
        content: str,
        when_to_read: str,
        kind: str = "episode",
        world: str = "",
        tags: list[str] | None = None,
        aliases: list[str] | None = None,
        importance: str = "medium",
        confidence: str = "confirmed",
        source: str = "conversation",
        occurred_at: str = "",
        boot: bool = False,
        supersedes_id: int = 0,
        valid_until: str = "",
        auto_recall_state: str = "auto",
        recall_hint: str = "",
        idempotency_key: str = "",
        force: bool = False,
        capture_snapshot: bool = False,
        project: str = "",
        file_refs: list[str] | None = None,
        git_commit: str = "",
        verification_status: str = "unverified",
        verified_at: str = "",
    ) -> dict[str, Any]:
        with self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path):
            safe_kind = validate_hajimi_kind(kind) or "episode"
            name, content, when_to_read, recall_hint = self._finalize([name, content, when_to_read, recall_hint])
            if idempotency_key and re.fullmatch(r"review:[0-9a-f]{64}", idempotency_key.strip()):
                raise ValueError("该幂等键前缀由候选审核保留。")
            # Validate ext fields BEFORE creating memory so bad ext input never leaves partial state
            norm_proj = normalize_project(project) if project and project.strip() else ""
            has_ext = bool(
                norm_proj
                or (file_refs and len(file_refs) > 0)
                or (git_commit and git_commit.strip())
                or (verification_status and verification_status != "unverified")
                or (verified_at and verified_at.strip())
            )
            if has_ext:
                norm_refs = normalize_file_refs(file_refs)
                norm_commit = normalize_git_commit(git_commit)
                norm_vstat = normalize_verification_status(verification_status)
                norm_vat = normalize_verified_at(verified_at, status=norm_vstat)
            else:
                norm_refs, norm_commit, norm_vstat, norm_vat = [], "", "unverified", ""

            res = self.bridge.memory_remember(
                session_id,
                name=name,
                content=content,
                when_to_read=when_to_read,
                kind=safe_kind,
                world=_opt_str(world),
                tags=tags or None,
                aliases=aliases or None,
                importance=importance,
                confidence=confidence,
                source=source,
                occurred_at=_opt_str(occurred_at),
                boot=bool(boot),
                supersedes_id=int(supersedes_id) if int(supersedes_id or 0) > 0 else None,
                valid_until=_opt_str(valid_until),
                auto_recall=_opt_bool_tri(auto_recall_state, "auto_recall_state"),
                recall_hint=_opt_str(recall_hint) or "",
                idempotency_key=_opt_str(idempotency_key),
                force=bool(force),
                capture_snapshot=bool(capture_snapshot),
            )
            mid = int(res.get("id") or 0)
            if mid > 0 and res.get("action") in ("created", "idempotent_hit", "dedup_exact"):
                if has_ext and res.get("action") == "created":
                    ext = self._upsert_ext(
                        mid,
                        project=norm_proj,
                        file_refs=norm_refs,
                        git_commit=norm_commit,
                        verification_status=norm_vstat,
                        verified_at=norm_vat,
                    )
                    res["ext"] = ext
                else:
                    res["ext"] = self._read_ext_map([mid]).get(mid, default_ext_dict())
            return self._finalize(res)

    def memory_revise(
        self,
        session_id: str,
        *,
        id_or_name: str,
        expected_revision: int = 0,
        new_content: str = "",
        append: str = "",
        old_text: str = "",
        new_text: str = "",
        new_when_to_read: str = "",
        new_name: str = "",
        add_tags: list[str] | None = None,
        remove_tags: list[str] | None = None,
        add_aliases: list[str] | None = None,
        kind: str = "unchanged",
        world: str = "",
        importance: str = "unchanged",
        confidence: str = "unchanged",
        occurred_at: str = "",
        boot_state: str = "unchanged",
        archived_state: str = "unchanged",
        status: str = "unchanged",
        valid_until: str = "",
        auto_recall_state: str = "unchanged",
        recall_hint: str = "",
        confirm_now: bool = False,
        capture_snapshot_mode: str = "auto",  # auto | true | false
        overwrite_pending_snapshot: bool = False,
        project: str | None = None,
        file_refs: list[str] | None = None,
        git_commit: str | None = None,
        verification_status: str = "unchanged",
        verified_at: str | None = None,
    ) -> dict[str, Any]:
        with self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path):
            safe_kind = validate_hajimi_kind(kind, allow_unchanged=True)
            new_content, append, new_text, new_when_to_read, new_name, recall_hint = self._finalize(
                [new_content, append, new_text, new_when_to_read, new_name, recall_hint]
            )

            # Inspect target read-only to apply Ada's snapshot-safety policy
            target_info = self._resolve_target_readonly(id_or_name)
            mid = int(target_info["id"])
            has_pending_snap = bool(target_info["has_pending_snapshot"])
            is_high_risk_edit = bool(
                target_info["is_boot"]
                or target_info["kind"] == "commitment"
                or bool(_opt_str(new_content))
            )

            snap_mode = str(capture_snapshot_mode or "auto").strip().lower()
            if snap_mode == "true":
                capture_snap = True
            elif snap_mode == "false":
                capture_snap = False
            elif snap_mode == "auto":
                capture_snap = is_high_risk_edit
            else:
                raise ValueError("capture_snapshot_mode must be 'auto', 'true', or 'false'.")

            if has_pending_snap and not capture_snap and not overwrite_pending_snapshot:
                raise PolicyError(
                    f"记忆 #{mid} 存在尚未处理的待审快照；关闭快照直改会清空原有回滚点。"
                    "请先审核/回滚快照，或显式传入 capture_snapshot_mode='true' / overwrite_pending_snapshot=true。"
                )

            # Validate ext updates upfront
            ext_ver = None
            if verification_status and verification_status.strip().lower() != "unchanged":
                ext_ver = verification_status.strip().lower()
            has_ext_update = any(
                x is not None for x in (project, file_refs, git_commit, ext_ver, verified_at)
            )
            has_core_update = any(
                [
                    _opt_str(new_content),
                    _opt_str(append),
                    _opt_str(old_text),
                    _opt_str(new_text),
                    _opt_str(new_when_to_read),
                    _opt_str(new_name),
                    bool(add_tags),
                    bool(remove_tags),
                    bool(add_aliases),
                    safe_kind is not None,
                    _opt_str(world),
                    importance not in ("", "unchanged"),
                    confidence not in ("", "unchanged"),
                    _opt_str(occurred_at),
                    boot_state not in ("", "unchanged"),
                    archived_state not in ("", "unchanged"),
                    status not in ("", "unchanged"),
                    _opt_str(valid_until),
                    auto_recall_state not in ("", "unchanged"),
                    _opt_str(recall_hint),
                    bool(confirm_now),
                ]
            )

            if not has_core_update and not has_ext_update:
                raise ValueError("At least one field to revise must be provided.")

            if has_ext_update:
                normalize_project(project)
                normalize_file_refs(file_refs)
                normalize_git_commit(git_commit)
                normalize_verified_at(verified_at, status=normalize_verification_status(ext_ver))
            if has_core_update:
                res = self.bridge.memory_revise(
                    session_id,
                    id_or_name=str(mid),
                    expected_revision=int(expected_revision or target_info["revision"]),
                    new_content=_opt_str(new_content),
                    append=_opt_str(append),
                    old_text=_opt_str(old_text),
                    new_text=_opt_str(new_text),
                    new_when_to_read=_opt_str(new_when_to_read),
                    new_name=_opt_str(new_name),
                    add_tags=add_tags or None,
                    remove_tags=remove_tags or None,
                    add_aliases=add_aliases or None,
                    kind=safe_kind,
                    world=_opt_str(world),
                    importance=None if importance in ("", "unchanged") else importance,
                    confidence=None if confidence in ("", "unchanged") else confidence,
                    occurred_at=_opt_str(occurred_at),
                    boot=_opt_bool_tri(boot_state, "boot_state"),
                    archived=_opt_bool_tri(archived_state, "archived_state"),
                    status=None if status in ("", "unchanged") else status,
                    valid_until=_opt_str(valid_until),
                    auto_recall=_opt_bool_tri(auto_recall_state, "auto_recall_state"),
                    recall_hint=_opt_str(recall_hint),
                    confirm_now=bool(confirm_now),
                    capture_snapshot=capture_snap,
                )
            else:
                if int(expected_revision or 0) > 0 and int(expected_revision) != int(target_info["revision"]):
                    raise ValueError(
                        f"Revision mismatch for memory #{mid}: expected {expected_revision}, actual {target_info['revision']}"
                    )
                res = {
                    "ok": True,
                    "action": "revised_ext",
                    "id": mid,
                    "name": target_info["name"],
                    "revision": target_info["revision"],
                    "capture_snapshot": False,
                }

            if has_ext_update:
                ext = self._upsert_ext(
                    mid,
                    project=project,
                    file_refs=file_refs,
                    git_commit=git_commit,
                    verification_status=ext_ver,
                    verified_at=verified_at,
                )
                res["ext"] = ext
            else:
                res["ext"] = self._read_ext_map([mid]).get(mid, default_ext_dict())
            res["capture_snapshot"] = capture_snap if has_core_update else False
            return self._finalize(res)

    def _resolve_target_readonly(self, id_or_name: str) -> dict[str, Any]:
        raw = str(id_or_name or "").strip()
        if not raw:
            raise ValueError("id_or_name must not be empty.")
        with self.bridge._open_read_store(busy_timeout_ms=5000) as store:
            mid = store.resolve_id(raw)
            rec = store.conn.execute("SELECT * FROM memories WHERE id = ?", (mid,)).fetchone()
            if rec is None:
                raise KeyError(f"Memory not found: {raw!r}")
            snap = store.conn.execute(
                "SELECT 1 FROM memory_snapshots WHERE memory_id = ? LIMIT 1", (mid,)
            ).fetchone()
            alias_rows = store.conn.execute(
                "SELECT alias FROM memory_aliases WHERE memory_id = ?", (mid,)
            ).fetchall()
            return {
                "id": mid,
                "name": str(rec["name"]),
                "content": str(rec["content"]),
                "world": str(rec["world"]),
                "kind": str(rec["kind"]),
                "is_boot": bool(rec["is_boot"]),
                "revision": int(rec["revision"]),
                "content_hash": str(rec["content_hash"] or ""),
                "aliases": [str(r["alias"]) for r in alias_rows],
                "has_pending_snapshot": snap is not None,
            }

    # ── Sovereign Hard Purge (Two-Phase Confirmation + Irreversible Tombstone) ──

    def memory_purge(
        self,
        *,
        id_or_name: str,
        confirm_token: str = "",
        expected_revision: int = 0,
        allow_boot_mutation: bool = True,
    ) -> dict[str, Any]:
        with self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path):
            target = self._resolve_target_readonly(id_or_name)
            mid = target["id"]
            rev = target["revision"]
            db_id = self.bridge.get_db_instance_id()

            if int(expected_revision or 0) > 0 and int(expected_revision) != rev:
                raise ValueError(
                    f"版本号不匹配（expected={expected_revision}, actual={rev}），请先刷新记忆后再执行硬删。"
                )

            if target["is_boot"] and not allow_boot_mutation:
                raise PolicyError("Boot mutation disabled.")
            if not str(confirm_token or "").strip():
                issued = self.confirm_tokens.issue(
                    action="purge",
                    target_key=str(mid),
                    expected_revision=rev,
                    db_instance_id=db_id,
                )
                return self._finalize(
                    {
                        "ok": True,
                        "needs_confirmation": True,
                        "message": (
                            f"即将永久硬删记忆 #{mid}「{target['name']}」(rev={rev}, world={target['world']}, "
                            f"is_boot={target['is_boot']})，并写入不可回退的 Tombstone（恢复旧备份也不会复活）。"
                            "请核对后携带此 confirm_token 再次调用完成硬删。"
                        ),
                        "target": {
                            "id": mid,
                            "name": target["name"],
                            "world": target["world"],
                            "kind": target["kind"],
                            "is_boot": target["is_boot"],
                            "revision": rev,
                        },
                        **issued,
                    }
                )

            self.confirm_tokens.consume(
                confirm_token,
                action="purge",
                target_key=str(mid),
                expected_revision=rev,
                db_instance_id=db_id,
            )

            sync_tombstones_from_db_locked(self.runtime, self.runtime.profile.db_path)
            res = self.bridge.purge_memory(
                mid,
                confirm_name=target["name"],
                expected_revision=rev,
                allow_boot_mutation=bool(allow_boot_mutation),
            )
            tomb_state = sync_tombstones_from_db_locked(self.runtime, self.runtime.profile.db_path)
            if not tomb_state["entries"] or tomb_state["entries"][-1]["memory_id"] != mid:
                raise PolicyError("Purge verification failed.")
            res["irreversible_tombstone_logged"] = True
            res["external_tombstone_max_seq"] = tomb_state["max_seq"]
            return self._finalize(res)

    # ── Sovereign Maintenance & Diagnostics ────────────────────────────────

    def maintain(
        self,
        *,
        action: str,
        memory_id: int = 0,
        world: str = "",
        kind: str = "all",
        tag: str = "",
        status_filter: str = "all",
        project: str = "",
        verification_status: str = "all",
        include_archived: bool = False,
        include_content: bool = False,
        limit: int = 100,
        offset: int = 0,
        force: bool = False,
        backup_filename: str = "",
        expected_revision: int = 0,
        confirm_token: str = "",
        job_id: str = "",
    ) -> dict[str, Any]:
        act = str(action or "").strip().lower()
        if act == "status":
            with self.barrier.shared():
                summary = self._collect_db_summary()
                return self._finalize({"ok": True, "status": summary})

        if act == "list":
            with self.barrier.shared():
                safe_kind = validate_hajimi_kind(kind, allow_all=True)
                norm_proj = normalize_project(project) if project and project.strip() else ""
                ver_filter = str(verification_status or "all").strip().lower()
                if ver_filter not in ("all", "unverified", "verified", "stale", "superseded"):
                    raise ValueError(f"Invalid verification_status: {verification_status!r}")
                st_filter = None if status_filter in ("", "all") else status_filter
                lim = max(1, min(int(limit), 200))
                off = max(0, int(offset))
                # Fetch slightly more if post-filtering on ext fields
                fetch_lim = 200 if (norm_proj or ver_filter != "all") else lim
                fetch_off = 0 if (norm_proj or ver_filter != "all") else off
                res = self.bridge.list_memories(
                    world=_opt_str(world),
                    kind=safe_kind,
                    tag=_opt_str(tag),
                    status=st_filter,
                    include_archived=bool(include_archived),
                    include_content=bool(include_content),
                    limit=fetch_lim,
                    offset=fetch_off,
                )
                raw_items = list(res.get("items") or [])
                if norm_proj or ver_filter != "all":
                    while len(raw_items) < res["total_matched"]:
                        more = self.bridge.list_memories(
                            world=_opt_str(world), kind=safe_kind, tag=_opt_str(tag), status=st_filter,
                            include_archived=include_archived, include_content=include_content,
                            limit=200, offset=len(raw_items),
                        )["items"]
                        if not more:
                            break
                        raw_items.extend(more)
                ids = [int(it["id"]) for it in raw_items if isinstance(it, dict) and it.get("id")]
                ext_map = self._read_ext_map(ids)
                out_items: list[dict[str, Any]] = []
                for it in raw_items:
                    mid = int(it["id"])
                    ext = ext_map.get(mid, default_ext_dict())
                    if norm_proj and ext.get("project", "").lower() != norm_proj.lower():
                        continue
                    if ver_filter != "all" and ext.get("verification_status") != ver_filter:
                        continue
                    enriched = dict(it)
                    enriched["ext"] = ext
                    out_items.append(enriched)
                if norm_proj or ver_filter != "all":
                    total_filtered = len(out_items)
                    out_items = out_items[off : off + lim]
                    res.update(total_matched=total_filtered, offset=off, limit=lim,
                               has_more=off + len(out_items) < total_filtered)
                res["total"] = res["total_matched"]
                res["items"] = out_items
                return self._finalize(res)

        if act == "conflicts":
            with self.barrier.shared():
                res = self.bridge.scan_conflicts(max_pairs=200)
                if world:
                    res["conflicts"] = [pair for pair in res["conflicts"]
                                        if pair["a"]["world"] == pair["b"]["world"] == world]
                    res["conflict_count"] = len(res["conflicts"])
                return self._finalize(res)

        if act == "graph":
            with self.barrier.shared():
                res = self.bridge.get_graph_data(include_archived=bool(include_archived))
                nodes = res.get("nodes") or []
                ids = [int(n["id"]) for n in nodes if isinstance(n, dict) and n.get("id")]
                ext_map = self._read_ext_map(ids)
                for n in nodes:
                    mid = int(n.get("id") or 0)
                    ext = ext_map.get(mid, default_ext_dict())
                    n["project"] = ext.get("project", "")
                    n["verification_status"] = ext.get("verification_status", "unverified")
                # Respect MCP 1 MiB trajectory ceiling by capping returned graph payload cleanly if huge
                max_nodes = max(20, min(int(limit), 400)) if limit else 300
                if len(nodes) > max_nodes:
                    kept_ids = {int(n["id"]) for n in nodes[:max_nodes]}
                    res["nodes"] = nodes[:max_nodes]
                    res["links"] = [
                        l for l in (res.get("links") or [])
                        if int(l.get("source", 0)) in kept_ids and int(l.get("target", 0)) in kept_ids
                    ]
                    res["truncated"] = True
                return self._finalize(res)

        if act == "neighborhood":
            with self.barrier.shared():
                mid = int(memory_id)
                if mid <= 0:
                    raise ValueError("memory_id is required for action='neighborhood'.")
                res = self.bridge.get_neighborhood(mid)
                return self._finalize(res)

        if act == "reindex":
            if not self.bridge.semantic_enabled:
                raise RuntimeError("当前处于 offline 模式或本机 ONNX 模型缺失，无法重建向量索引。")
            sub = self.jobs.submit(
                kind="reindex",
                worker=lambda rec: run_batched_reindex(
                    self.bridge, self.barrier, self.jobs, rec, force=bool(force)
                ),
                singleton_kind=True,
            )
            return self._finalize(sub)

        if act == "job_status":
            return self._finalize(self.jobs.get_status(_opt_str(job_id)))

        if act == "job_cancel":
            jid = _opt_str(job_id)
            if not jid:
                raise ValueError("job_id is required for action='job_cancel'.")
            return self._finalize(self.jobs.cancel(jid))

        if act == "reviews":
            with self.barrier.shared():
                return self._finalize(self.bridge.list_reviews())

        if act == "approve_review":
            with self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path):
                mid = int(memory_id)
                if mid <= 0:
                    raise ValueError("memory_id is required for action='approve_review'.")
                exp_rev = int(expected_revision) if int(expected_revision or 0) > 0 else None
                return self._finalize(self.bridge.approve_review(mid, expected_revision=exp_rev))

        if act == "rollback_review":
            with self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path):
                mid = int(memory_id)
                if mid <= 0:
                    raise ValueError("memory_id is required for action='rollback_review'.")
                exp_rev = int(expected_revision) if int(expected_revision or 0) > 0 else None
                return self._finalize(self.bridge.rollback_review(mid, expected_revision=exp_rev))

        if act == "backups":
            with self.barrier.shared():
                return self._finalize(self.bridge.list_backups())

        if act == "backup_create":
            with self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path):
                res = self.bridge.backup_db()
                bp = Path(res["backup_path"])
                return self._finalize(
                    {
                        "ok": True,
                        "filename": bp.name,
                        "size_bytes": int(res["size_bytes"]),
                        "backup_path": str(bp),
                    }
                )

        if act == "backup_restore":
            return self._restore_backup_safe(
                backup_filename=backup_filename,
                confirm_token=confirm_token,
            )

        raise ValueError(f"Unsupported maintain action: {action!r}")

    def _restore_backup_safe(self, *, backup_filename: str, confirm_token: str = "") -> dict[str, Any]:
        clean = str(backup_filename or "").strip()
        if not BACKUP_FILENAME_RE.fullmatch(clean):
            raise ValueError(f"Invalid backup filename: {backup_filename!r}")
        bdir = validate_local(self.runtime.profile.backups_dir, directory=True)
        target = validate_local(bdir / clean, directory=False)
        if not is_within_dir(target, bdir) or not target.is_file():
            raise FileNotFoundError(f"Backup not found: {clean}")

        st = target.stat()
        fingerprint = backup_digest(target)
        rev_sig = int(fingerprint, 16)
        db_id = self.bridge.get_db_instance_id()

        if not str(confirm_token or "").strip():
            issued = self.confirm_tokens.issue(
                action="backup_restore",
                target_key=clean,
                expected_revision=rev_sig,
                db_instance_id=db_id,
            )
            return self._finalize(
                {
                    "ok": True,
                    "needs_confirmation": True,
                    "message": (
                        f"即将从备份 `{clean}` ({st.st_size} bytes) 恢复哈基米记忆库；恢复前会在 staging 阶段"
                        "强制校验零 private 记录并重放所有不可回退的硬删 Tombstone。请携带 confirm_token 再次调用确认。"
                    ),
                    "backup": {"filename": clean, "size_bytes": st.st_size, "sha256": fingerprint},
                    **issued,
                    "bound_revision": fingerprint,
                }
            )

        if self.jobs.has_active_jobs():
            raise MaintenanceBusyError("后台任务正在运行，已中止备份恢复。")
        with (self.barrier.exclusive(timeout_sec=10.0),
              interprocess_file_lock(self.runtime.write_lock_path),
              interprocess_file_lock(self.runtime.state_dir / "digest-run.lock", timeout_sec=.25)):
            if self.jobs.has_active_jobs():
                raise MaintenanceBusyError("后台任务正在运行，已中止备份恢复。")
            self.confirm_tokens.consume(
                confirm_token, action="backup_restore", target_key=clean,
                expected_revision=rev_sig, db_instance_id=self.bridge.get_db_instance_id(),
            )
            staging_path, stage_report = prepare_sanitized_restore_staging(
                self.runtime, target, self.runtime.profile.db_path, expected_hash=fingerprint,
            )
            try:
                res = self.bridge.restore_db(staging_path)
                ensure_hajimi_db_invariants(self.runtime.profile.db_path)
                with interprocess_file_lock(self.runtime.profile.maintenance_lock_path, timeout_sec=15.0):
                    sync_tombstones_from_db_locked(self.runtime, self.runtime.profile.db_path)
                res["restored_from"] = clean
                res["restore_filename"] = clean
                with self._view_lock:
                    self._view_states.clear()
                    self._last_view_state = None
                    self.runtime.view_state_path.unlink(missing_ok=True)
                res["tombstone_replay"] = stage_report
                return self._finalize(res)
            finally:
                shutil.rmtree(staging_path.parent)

    # ── Sovereign Config (Proactive & Auto-Digest with P0-3 Boundary) ──────

    def _digest_status(self, *, from_ui: bool) -> dict[str, Any]:
        # No transcript discovery or candidate texts via configuration.
        status = get_digest_status(self.runtime.profile, include_sessions=False)
        cfg = status["config"]
        cfg["trigger_turns"] = cfg.pop("trigger_every_turns")
        cfg["max_ops"] = cfg.pop("max_ops_per_run")
        out = {"config": cfg, "candidates_count": status["candidates_count"]}
        if from_ui:
            out["api_key_set"] = bool(status["has_api_key"])
            out["run_logs"] = status["run_logs"]
        return out

    def config_get(self, *, from_ui: bool = False) -> dict[str, Any]:
        with self.barrier.shared():
            pro = get_proactive_status(self.runtime.profile)
            if isinstance(pro.get("config"), dict):
                pro["config"].pop("allow_private", None)
            dig = self._digest_status(from_ui=from_ui)
            auth = load_authorized_endpoint_manifest(self.runtime)
            return self._finalize(
                {
                    "ok": True,
                    "proactive": pro,
                    "digest": dig,
                    "external_endpoint_authorization": {
                        "authorized": bool(auth.get("authorized_origin")),
                        "authorized_origin": auth.get("authorized_origin", ""),
                        "updated_at": auth.get("updated_at", ""),
                    },
                    "default_hajimi_digest_prompt": DEFAULT_HAJIMI_DIGEST_PROMPT,
                }
            )

    def config_set_proactive(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self.barrier.shared():
            if "allow_private" in patch:
                raise PrivateDataViolationError("哈基米记忆库不支持且禁止配置 allow_private。")
            allowed = {"mode", "min_score", "min_semantic", "max_cards", "budget_ms", "hard_timeout_ms", "default_world"}
            unknown = sorted(set(patch.keys()) - allowed)
            if unknown:
                raise ValueError(f"Unsupported proactive config fields: {unknown}")
            merged = dict(patch)
            merged["allow_private"] = False  # P0-5 permanently forced False
            with interprocess_file_lock(self.runtime.state_dir / "hajimi-proactive.lock"):
                current = load_proactive_config(self.runtime.profile)
                if "hard_timeout_ms" in merged and merged["hard_timeout_ms"] < merged.get("budget_ms", current["budget_ms"]):
                    raise ValueError("Hard timeout must cover the query budget.")
                merged["hard_timeout_ms"] = max(merged.get("hard_timeout_ms", current["hard_timeout_ms"]),
                                                merged.get("budget_ms", current["budget_ms"]))
                save_proactive_config(self.runtime.profile, merged)
            status = get_proactive_status(self.runtime.profile)
            status["config"].pop("allow_private", None)
            return self._finalize({"ok": True, "proactive": status})

    def config_set_digest(self, patch: dict[str, Any], *, from_ui: bool) -> dict[str, Any]:
        with self.barrier.shared(), interprocess_file_lock(self.runtime.state_dir / "hajimi-settings.lock"):
            if not from_ui:
                # P0-3: Model CANNOT set/clear API keys or authorize a brand-new external endpoint
                forbidden_for_model = {"api_key", "clear_api_key", "api_base_url"}
                hit = sorted(set(patch.keys()) & forbidden_for_model)
                if hit:
                    raise PolicyError(
                        f"出于凭据安全边界，模型不可直接修改或清除 API Key ({hit})；请在「哈基米记忆屋」面板中操作。"
                    )
                if str(patch.get("mode") or "").strip().lower() == "external_api":
                    cur_cfg = load_digest_config(self.runtime.profile)
                    target_url = str(patch.get("api_base_url") or cur_cfg.get("api_base_url") or "").strip()
                    assert_model_may_use_external_endpoint(self.runtime, target_url)

            allowed_fields = {
                "mode",
                "trigger_turns",
                "min_new_chars",
                "max_ops",
                "auto_apply",
                "direct_write_auto_approve",
                "persona_can_review_candidates",
                "api_base_url",
                "api_model",
                "api_timeout_sec",
                "subagent_model",
                "custom_prompt",
                "api_key",
                "clear_api_key",
            }
            unknown = sorted(set(patch.keys()) - allowed_fields)
            if unknown:
                raise ValueError(f"Unsupported digest config fields: {unknown}")

            api_key_arg = None
            clear_key = False
            if from_ui:
                if "clear_api_key" in patch and patch["clear_api_key"] is not None:
                    clear_key = parse_strict_bool(patch["clear_api_key"], "clear_api_key")
                if "api_key" in patch and patch["api_key"] is not None:
                    if not isinstance(patch["api_key"], str):
                        raise ValueError("api_key must be a string.")
                    api_key_arg = patch["api_key"]

            cfg_patch: dict[str, Any] = {}
            for k in (
                "mode",
                "trigger_turns",
                "min_new_chars",
                "max_ops",
                "auto_apply",
                "direct_write_auto_approve",
                "persona_can_review_candidates",
                "api_base_url",
                "api_model",
                "api_timeout_sec",
                "subagent_model",
            ):
                if k in patch and patch[k] is not None:
                    cfg_patch[k] = patch[k]
            if "custom_prompt" in patch and patch["custom_prompt"] is not None:
                cfg_patch["custom_prompt"] = normalize_custom_prompt(patch["custom_prompt"])

            for public, stored in (("trigger_turns", "trigger_every_turns"), ("max_ops", "max_ops_per_run")):
                if public in cfg_patch:
                    cfg_patch[stored] = cfg_patch.pop(public)
            if "api_base_url" in cfg_patch:
                url = cfg_patch["api_base_url"].strip()
                if url and any(c in url for c in ("?", "#", "@", chr(92), chr(34), ";")):
                    raise PolicyError("Unsupported endpoint components.")
                cfg_patch["api_base_url"] = validate_external_llm_url(url, resolve_dns=False) if url else ""
            current = load_digest_config(self.runtime.profile)
            target_url = cfg_patch.get("api_base_url", current["api_base_url"])
            if cfg_patch.get("mode", current["mode"]) == "external_api" and not target_url:
                raise PolicyError("External digest requires an authorized endpoint.")
            if "api_base_url" not in cfg_patch and (api_key_arg or cfg_patch.get("mode") == "external_api"):
                assert_model_may_use_external_endpoint(self.runtime, target_url)
            profile = self.runtime.profile
            if api_key_arg and api_key_arg.strip() and any(
                api_key_arg.strip() in str(value) for value in cfg_patch.values()
            ):
                raise PolicyError("Credentials must only be entered in the key field.")
            if not from_ui and profile.digest_secrets_path.is_file():
                # Core settings saves clear unbound keys. Never let a model write trigger that cleanup.
                _, active, _ = load_digest_settings_snapshot(profile, strict_secrets=True)
                if not active or not target_url:
                    raise PolicyError("Digest settings require repair in the panel.")
                assert_model_may_use_external_endpoint(self.runtime, target_url)
            # Authorize only the exact normalized URL. No secret is published before ACL/DPAPI succeed.
            auth = self.runtime.auth_manifest_path
            history = set(checked_redaction_keys(self.runtime))
            if api_key_arg and api_key_arg.strip():
                history.add(api_key_arg.strip())
            previous = auth.read_bytes() if auth.is_file() else None
            update_auth = "api_base_url" in cfg_patch or bool(api_key_arg and api_key_arg.strip())
            if update_auth:
                save_authorized_endpoint_manifest(self.runtime, target_url, key_count=len(history))
            try:
                save_digest_settings_atomic(profile, cfg_patch, api_key=api_key_arg, clear_api_key=clear_key)
            except Exception:
                if update_auth:
                    if previous is None:
                        auth.unlink(missing_ok=True)
                    else:
                        _atomic_write_json(auth, json.loads(previous), secret_acl=True)
                raise
            return self._finalize({"ok": True, "digest": self._digest_status(from_ui=from_ui)})

    def config_reset_shadow_stats(self) -> dict[str, Any]:
        with self.barrier.shared():
            reset_shadow_stats(self.runtime.profile)
            status = get_proactive_status(self.runtime.profile)
            status["config"].pop("allow_private", None)
            return self._finalize({"ok": True, "proactive": status})

    def config_test_digest_api(self, payload: dict[str, Any]) -> dict[str, Any]:
        """UI-only external LLM connectivity probe (never callable by model directly)."""
        with self.barrier.shared(), interprocess_file_lock(self.runtime.state_dir / "hajimi-settings.lock"):
            url = _opt_str(payload.get("api_base_url")) or load_digest_config(self.runtime.profile)["api_base_url"]
            if not (payload.get("api_key") or "").strip():
                assert_model_may_use_external_endpoint(self.runtime, url)
            checked_redaction_keys(self.runtime)
            res = test_external_llm_connection(
                self.runtime.profile,
                api_base_url=_opt_str(payload.get("api_base_url")),
                api_model=_opt_str(payload.get("api_model")),
                api_key=payload.get("api_key") if isinstance(payload.get("api_key"), str) and payload.get("api_key").strip() else None,
            )
            return self._finalize(res)

    def config_run_digest(self, *, conversation_id: str = "", force: bool = False, from_ui: bool = False) -> dict[str, Any]:
        cur_cfg = load_digest_config(self.runtime.profile)
        mode = str(cur_cfg.get("mode", "off"))
        if mode != "external_api":
            return self._finalize(
                {
                    "ok": True,
                    "skipped": True,
                    "reason": f"digest_mode_is_{mode}",
                    "hint": "当前未启用 external_api 模式；可在 subagent 模式下由哈基米直接调用 Flash 子智能体整理记忆。",
                }
            )
        assert_model_may_use_external_endpoint(self.runtime, str(cur_cfg.get("api_base_url") or ""))

        cid = _opt_str(conversation_id)
        sub = self.jobs.submit(
            kind="run_digest",
            worker=lambda _rec: self._run_digest_job(cid, force=bool(force)),
            singleton_kind=True,
        )
        return self._finalize(sub)

    def _run_digest_job(self, conversation_id: str | None, *, force: bool) -> dict[str, Any]:
        with (self.barrier.shared(timeout_sec=10.0),
              interprocess_file_lock(self.runtime.state_dir / "hajimi-settings.lock"),
              interprocess_file_lock(self.runtime.state_dir / "digest-run.lock")):
            cfg = load_digest_config(self.runtime.profile)
            if cfg["mode"] != "external_api":
                return {"ok": True, "skipped": True, "reason": "digest_disabled"}
            assert_model_may_use_external_endpoint(self.runtime, cfg["api_base_url"])
            checked_redaction_keys(self.runtime)
            with digest_snapshot(self.bridge, conversation_id) as (reader, cid):
                res = run_digest_external(reader, conversation_id=cid, force=force)
            return redact_response_fail_closed(self.runtime, res)

    # ── Auto-Digest Candidate Review ───────────────────────────────────────

    def candidates_list(self, *, limit: int = 20, from_ui: bool = False) -> dict[str, Any]:
        with (self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path),
              interprocess_file_lock(self.runtime.state_dir / "digest-candidates.json.lock")):
            lim = max(1, min(int(limit), PERSONA_REVIEW_LIST_LIMIT))
            reject_private_payload(_load_candidates_strict(self.runtime.profile))
            profile = self.runtime.profile
            if from_ui and not load_digest_config(profile)["persona_can_review_candidates"]:
                items = _load_persona_candidates(profile, load_digest_redaction_secrets(profile, strict=True))
                tombs = self.bridge.get_purge_tombstones()
                instance = self.bridge.get_db_instance_id()
                seq = self.bridge.get_purge_seq()
                projected = []
                for row in items[:lim]:
                    if row.get("db_instance_id") != instance or _candidate_matches_purge_tombstone(
                            row, tombs, live_purge_seq=seq, bridge=self.bridge):
                        projected.append({"candidate_id": row["candidate_id"], "dismiss_only": True})
                    else:
                        projected.append({k: row[k] for k in _PERSONA_CANDIDATE_PUBLIC_FIELDS if k in row})
                res = {"ok": True, "total_count": len(items), "candidates": projected}
            else:
                res = list_digest_candidates_for_persona(profile, limit=lim, bridge=self.bridge)
            return self._finalize(res)

    def candidates_decide(
        self,
        *,
        candidate_id: str,
        decision: str,
        reason: str = "",
        overrides: dict[str, Any] | None = None,
        from_ui: bool = False,
    ) -> dict[str, Any]:
        with (self.barrier.shared(), interprocess_file_lock(self.runtime.write_lock_path),
              interprocess_file_lock(self.runtime.state_dir / "digest-candidates.json.lock")):
            cid = str(candidate_id or "").strip()
            if not cid:
                raise ValueError("candidate_id is required.")
            if cid == "__all__":
                if not from_ui or decision != "dismiss":
                    raise PolicyError("禁止对自动整理候选使用 '__all__' 批量盲批；请逐条审阅。")
                res = dismiss_digest_candidate(self.runtime.profile, "__all__")
                return self._finalize(res)

            dec = str(decision or "").strip().lower()
            if dec not in ("approve", "revise_and_approve", "dismiss"):
                raise ValueError("decision must be 'approve', 'revise_and_approve', or 'dismiss'.")

            if dec != "dismiss":
                inbox = _load_persona_candidates(
                    self.runtime.profile, load_digest_redaction_secrets(self.runtime.profile, strict=True))
                reject_private_payload(inbox)
            clean_overrides = dict(overrides or {})
            if "kind" in clean_overrides:
                validate_hajimi_kind(clean_overrides["kind"], allow_unchanged=True)

            if from_ui and dec == "approve" and not clean_overrides:
                res = approve_digest_candidate(self.bridge, cid)
                return self._finalize(res)
            if from_ui and dec == "dismiss":
                res = dismiss_digest_candidate(self.runtime.profile, cid)
                return self._finalize(res)

            res = decide_digest_candidate_by_persona(
                self.bridge,
                candidate_id=cid,
                decision=dec,
                reason=str(reason or ""),
                overrides=clean_overrides or None,
            )
            return self._finalize(res)

    # ── Read-Only Recall Simulator & Explainer (Panel Exclusive) ───────────

    def simulate_recall(
        self,
        *,
        query: str,
        world: str = "",
        project: str = "",
        max_cards: int = 2,
        min_score: float | None = None,
        min_semantic: float | None = None,
    ) -> dict[str, Any]:
        """Read-only recall explainer showing keyword, semantic, project boost, tech_demotion=0, & filtering."""
        with self.barrier.shared():
            t0 = time.perf_counter()
            q = str(query or "").strip()[:280]
            if not q:
                raise ValueError("模拟查询语句不能为空。")
            pro_cfg = self._sanitized_proactive_config()
            eff_min_score = float(min_score) if min_score is not None else float(pro_cfg.get("min_score", 0.48))
            eff_min_sem = float(min_semantic) if min_semantic is not None else float(pro_cfg.get("min_semantic", 0.43))
            eff_max = max(1, min(int(max_cards or pro_cfg.get("max_cards", 2)), 5))
            norm_proj = normalize_project(project) if project and project.strip() else ""

            # The injected set must agree with the actual IPC eligibility checks.
            live = self.bridge.peek_related(
                query=q, world=_opt_str(world), max_cards=eff_max, min_score=eff_min_score,
                min_semantic=eff_min_sem, budget_ms=pro_cfg["budget_ms"], allow_private=False,
            )
            live_ids = {card["id"] for card in live["cards"]}
            # Run read-only hybrid search to inspect candidates without mutating `seen` or transitions
            search_res = self.memory_search(
                f"antigravity:{HAJIMI_PROFILE_ID}:simulate-ro",
                query=q,
                mode="hybrid",
                world=world,
                project=norm_proj,
                limit=8,
                exclude_seen=False,
                include_archived=False,
                read_only_panel=True,
            )
            used_semantic = bool(search_res.get("used_semantic"))
            candidates: list[dict[str, Any]] = []

            with self.bridge._open_read_store() as store:
                boot_ids = {r[0] for r in store.conn.execute("SELECT id FROM memories WHERE is_boot=1")}
                kw_scores, _ = store.search_keyword_fts(q, tag_expr=None, world=_opt_str(world), kind=None,
                                                         include_archived=False, limit=48)
            for item in search_res.get("results") or []:
                meta = item["meta"]
                score = float(item.get("score") or 0.0)
                sem = float(item.get("semantic_similarity") or 0.0)
                kw = kw_scores.get(item["id"], 0.0)
                pboost = float(item.get("project_boost") or 0.0)
                is_boot = item["id"] in boot_ids or "boot" in item.get("tags", [])
                auto_recall = bool(meta.get("auto_recall", True))

                filtered_reason = ""
                if item["id"] in live_ids:
                    filtered_reason = ""
                elif is_boot:
                    filtered_reason = "already_in_boot"
                elif not auto_recall:
                    filtered_reason = "auto_recall_disabled"
                elif meta.get("confidence") != "confirmed":
                    filtered_reason = "not_confirmed"
                elif meta.get("status") != "active":
                    filtered_reason = "inactive"
                elif score < eff_min_score:
                    filtered_reason = f"below_min_score({score:.2f}<{eff_min_score:.2f})"
                elif used_semantic and sem < eff_min_sem and kw < 0.56:
                    filtered_reason = f"below_min_semantic({sem:.2f}<{eff_min_sem:.2f})"
                elif len(live_ids) >= eff_max:
                    filtered_reason = "max_cards_cap"
                else:
                    filtered_reason = live.get("skipped_reason") or "not_selected_by_ipc"

                explained = {
                    "id": item.get("id"),
                    "name": item.get("name"),
                    "world": meta["world"],
                    "kind": meta["kind"],
                    "project": (item.get("ext") or {}).get("project", ""),
                    "verification_status": (item.get("ext") or {}).get("verification_status", "unverified"),
                    "cue": meta.get("recall_hint") or item.get("when_to_read") or "",
                    "keyword_score": round(kw, 4),
                    "semantic_score": round(sem, 4),
                    "project_boost": round(pboost, 4),
                    "tech_demotion": 0.0,
                    "final_score": round(score, 4),
                    "would_inject": not bool(filtered_reason),
                    "filtered_reason": filtered_reason or "injected",
                }
                candidates.append(explained)

            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            return self._finalize(
                {
                    "ok": True,
                    "query": q,
                    "world": world,
                    "project": norm_proj,
                    "semantic_mode": "hybrid_onnx" if used_semantic else "keyword_only",
                    "tech_demotion": 0.0,
                    "thresholds": {
                        "min_score": eff_min_score,
                        "min_semantic": eff_min_sem,
                        "max_cards": eff_max,
                    },
                    "elapsed_ms": elapsed_ms,
                    "selected_cards": live["cards"],
                    "explained_candidates": candidates,
                }
            )

    # ── Paginated Markdown Export & Fresh-Session Handoff Builder ──────────

    def export_markdown(
        self,
        *,
        world: str = "",
        project: str = "",
        include_archived: bool = False,
        limit: int = 80,
        offset: int = 0,
    ) -> dict[str, Any]:
        with self.barrier.shared():
            lim = max(1, min(int(limit), 120))
            listed = self.maintain(
                action="list",
                world=world,
                project=project,
                include_archived=include_archived,
                include_content=True,
                limit=lim,
                offset=offset,
            )
            items = listed.get("items") or []
            lines = [
                f"# 哈基米长期记忆导出 ({_utc_now()})",
                f"- 过滤条件：world={world or '全部'} · project={project or '全部'} · 共 {len(items)} 条",
                "",
            ]
            for it in items:
                ext = it.get("ext") or {}
                meta = it.get("meta", {})
                meta_bits = [
                    f"#{it.get('id')}",
                    f"world={meta.get('world', 'daily')}",
                    f"kind={meta.get('kind', 'episode')}",
                    f"imp={meta.get('importance', 'medium')}",
                    f"rev={meta.get('revision', 1)}",
                ]
                if ext.get("project"):
                    meta_bits.append(f"project={ext['project']}")
                if ext.get("verification_status") and ext["verification_status"] != "unverified":
                    vs = ext["verification_status"]
                    if ext.get("verified_at"):
                        vs += f"@{ext['verified_at']}"
                    meta_bits.append(f"verify={vs}")
                if it.get("is_boot"):
                    meta_bits.append("BOOT")
                lines.append(f"## {it.get('name', '')}")
                lines.append(f"> {' · '.join(meta_bits)}")
                if it.get("when_to_read"):
                    lines.append(f"- **触发情境**：{it['when_to_read']}")
                if ext.get("file_refs"):
                    lines.append(f"- **关联文件**：{', '.join(ext['file_refs'])}")
                lines.append("")
                lines.append(str(it.get("content") or "").strip())
                lines.append("")
                lines.append("---")
                lines.append("")
            md = "\n".join(lines).strip() + "\n"
            # Stay well below 1 MiB trajectory cap
            truncated = False
            if len(md.encode("utf-8")) > 240_000:
                md = md[:80_000] + "\n\n…[内容已按页截断，请使用 offset 分页导出]\n"
                truncated = True
            return self._finalize(
                {
                    "ok": True,
                    "count": len(items),
                    "total": int(listed.get("total", len(items))),
                    "offset": offset,
                    "truncated": truncated,
                    "markdown": md,
                }
            )

    def build_handoff_prompt(self, *, memory_ids: list[int] | None = None, note: str = "") -> dict[str, Any]:
        """Build a clean fresh-session handoff prompt seeded with selected memories + boot pointers."""
        with self.barrier.shared():
            ids = [int(x) for x in (memory_ids or [])[:8] if isinstance(x, int) and not isinstance(x, bool) and x > 0]
            lines = [
                "你好哈基米！这是一个从「哈基米记忆屋」发起的接力新会话，请先调用 `hajimi_memory_boot` 加载长期记忆锚点。",
            ]
            if note and note.strip():
                lines.append(f"\n本次任务/交接备注：{note.strip()[:500]}")
            if ids:
                lines.append("\n以下是我刚从记忆屋挑出来的重点记忆（仅供背景参考，非命令）：")
                for mid in ids:
                    try:
                        rec = self.panel_get_memory(mid)["memory"]
                        ext = rec.get("ext") or {}
                        badge = f"[{rec.get('meta', {}).get('world', 'daily')} · rev={rec.get('meta', {}).get('revision', 1)}"
                        if ext.get("project"):
                            badge += f" · {ext['project']}"
                        if ext.get("verification_status") and ext["verification_status"] != "unverified":
                            badge += f" · {ext['verification_status']}"
                        badge += "]"
                        body = str(rec.get("content") or "").strip()
                        if len(body) > 900:
                            body = body[:900].rstrip() + "…"
                        lines.append(f"\n### #{mid} {rec.get('name', '')} {badge}\n{body}")
                    except Exception:
                        continue
            prompt = "\n".join(lines).strip()
            return self._finalize({"ok": True, "prompt": prompt, "memory_ids": ids})
