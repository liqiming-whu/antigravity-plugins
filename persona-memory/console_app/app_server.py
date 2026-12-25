"""SEP-1865 MCP App stdio JSON-RPC server for Antigravity sidebar/aux-pane Persona Memory Console.

Privacy & isolation invariants:
  - Only ONE model-visible tool (`pm_open_console`), taking zero parameters and returning
    zero character memory text — it only opens the isolated UI panel.
  - All 27 data/management actions are multiplexed behind ONE app-only dispatcher tool
    (`pm_app_rpc`, `_meta: {"ui": {"visibility": ["app"]}}`), keeping the MCP server at
    strictly 2 tools total (far below Antigravity's 20-tool-per-server auto-enable cap)
    while remaining completely hidden from LLMs and callable ONLY by the isolated `ui://` iframe.
  - Offline by default (zero outbound HTTP unless the user explicitly enables `external_api`
    auto-digest for a profile); per-profile isolated SQLite DBs & RLocks;
    reuses one read-only stateless CPU ONNX embedder instance across profiles.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from typing import Any

from persona_memory.bridge import PersonaMemoryBridge
from persona_memory.config import (
    default_memory_home,
    default_models_root,
    get_proactive_status,
    load_profiles_registry,
    parse_strict_bool,
    reset_shadow_stats,
    resolve_profile,
    save_digest_settings_atomic,
    save_proactive_config,
    validate_profile_id,
)
from persona_memory.digest import (
    approve_digest_candidate,
    build_subagent_copy_command,
    copy_text_to_clipboard,
    dismiss_digest_candidate,
    get_digest_badge_counts,
    get_digest_status,
    normalize_custom_prompt,
    redact_digest_payload_for_profile,
    redact_secrets,
    run_digest_external,
    test_external_llm_connection,
)
from persona_memory.embedder import LocalOnnxEmbedder

SERVER_NAME = "persona-memory-console"
SERVER_VERSION = "2.2.1"
PANEL_APP_URI = "ui://persona-memory-console/panel.html"
PANEL_APP_MIME_TYPE = "text/html;profile=mcp-app"
MCP_APPS_EXTENSION_ID = "io.modelcontextprotocol/ui"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-06-18", "2025-11-25")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[-1]

DEFAULT_PANEL_HTML_PATH = Path(__file__).resolve().parent / "panel.html"

META_PANEL: dict[str, Any] = {
    "ui": {"resourceUri": PANEL_APP_URI},
    "ui/resourceUri": PANEL_APP_URI,
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "记忆控制台", "hideFloatingComposer": True},
            {"type": "global", "title": "记忆控制台"},
        ]
    },
}

META_APP_ONLY: dict[str, Any] = {
    "ui": {"visibility": ["app"]},
}


def _obj_schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
    }
    if required:
        schema["required"] = required
    return schema


PUBLIC_TOOLS_WITH_UI: list[dict[str, Any]] = [
    {
        "name": "pm_open_console",
        "title": "记忆控制台",
        "description": (
            "打开本地多角色长期记忆控制台面板（左侧边栏全页或右侧辅助栏），用于浏览/检索隔离角色记忆、"
            "查看概念星图、审校待审核快照、扫描冲突、彻底遗忘以及执行 WAL 在线备份恢复。"
        ),
        "inputSchema": _obj_schema({}),
        "_meta": META_PANEL,
    }
]

PUBLIC_TOOLS_NO_UI: list[dict[str, Any]] = [
    {
        **{k: v for k, v in t.items() if k != "_meta"},
        "description": "查询记忆控制台的离线策略。当前客户端不支持 UI，无法打开控制台。",
    }
    for t in PUBLIC_TOOLS_WITH_UI
]

APP_RPC_ACTIONS: tuple[str, ...] = (
    "pm_app_list_profiles",
    "pm_app_status",
    "pm_app_list_memories",
    "pm_app_search",
    "pm_app_get_memory",
    "pm_app_create_memory",
    "pm_app_revise_memory",
    "pm_app_purge_memory",
    "pm_app_graph",
    "pm_app_conflicts",
    "pm_app_reviews",
    "pm_app_approve_review",
    "pm_app_rollback_review",
    "pm_app_reindex",
    "pm_app_list_backups",
    "pm_app_create_backup",
    "pm_app_restore_backup",
    "pm_app_get_proactive_settings",
    "pm_app_update_proactive_settings",
    "pm_app_reset_shadow_stats",
    "pm_app_get_digest_status",
    "pm_app_update_digest_settings",
    "pm_app_test_digest_api",
    "pm_app_run_digest_now",
    "pm_app_approve_digest_candidate",
    "pm_app_dismiss_digest_candidate",
    "pm_app_prepare_compact",
)
APP_RPC_ACTION_SET = frozenset(APP_RPC_ACTIONS)

APP_ONLY_TOOLS: list[dict[str, Any]] = [
    {
        "name": "pm_app_rpc",
        "title": "Console RPC Dispatch (App Only)",
        "description": (
            "App-only multiplexed dispatcher for local Persona Memory Console actions "
            "(profile status, memories, search, graph, reviews, conflicts, backups, and proactive settings)."
        ),
        "inputSchema": _obj_schema(
            {
                "action": {
                    "type": "string",
                    "enum": list(APP_RPC_ACTIONS),
                    "description": "Allowlisted console action name.",
                },
                "payload": {
                    "type": "object",
                    "additionalProperties": True,
                    "description": "Action-specific arguments object.",
                },
            },
            ["action"],
        ),
        "_meta": META_APP_ONLY,
    }
]

ALL_TOOLS_WITH_UI = [*PUBLIC_TOOLS_WITH_UI, *APP_ONLY_TOOLS]
APP_ONLY_NAMES = frozenset(t["name"] for t in APP_ONLY_TOOLS)


def detect_client_ui_support(params: Any) -> bool:
    if not isinstance(params, dict):
        return False
    caps = params.get("capabilities")
    if not isinstance(caps, dict):
        return False
    exts = caps.get("extensions")
    if not isinstance(exts, dict):
        return False
    ui_ext = exts.get(MCP_APPS_EXTENSION_ID)
    if not isinstance(ui_ext, dict):
        return False
    mime_types = ui_ext.get("mimeTypes")
    return isinstance(mime_types, list) and PANEL_APP_MIME_TYPE in mime_types


class PersonaConsoleAppServer:
    """In-process SEP-1865 JSON-RPC dispatcher backed by isolated PersonaMemoryBridges."""

    def __init__(
        self,
        *,
        memory_home: Path | None = None,
        models_root: Path | None = None,
        panel_html_path: Path | None = None,
    ) -> None:
        self.memory_home = (memory_home or default_memory_home()).resolve()
        self.models_root = (models_root or default_models_root()).resolve()
        self.panel_html_path = (panel_html_path or DEFAULT_PANEL_HTML_PATH).resolve()

        self._lock = threading.RLock()
        self._bridges: dict[str, PersonaMemoryBridge] = {}
        self._embedders: dict[tuple[Any, ...], LocalOnnxEmbedder] = {}
        self._initialized = False
        self._client_supports_ui = False

    def _get_shared_embedder(self, profile) -> LocalOnnxEmbedder | None:
        if profile.mode != "local-onnx" or profile.embedding_provider == "none":
            return None
        model_dir = profile.model_dir
        if model_dir is None:
            return None
        key = (
            profile.embedding_provider,
            str(model_dir),
            profile.model_filename,
            profile.embedding_model_id,
            profile.embedding_dimensions,
            profile.query_instruction,
        )
        with self._lock:
            emb = self._embedders.get(key)
            if emb is None:
                emb = LocalOnnxEmbedder(
                    provider=profile.embedding_provider,
                    model_dir=model_dir,
                    model_id=profile.embedding_model_id,
                    model_filename=profile.model_filename,
                    dimensions=profile.embedding_dimensions,
                    query_instruction=profile.query_instruction,
                )
                self._embedders[key] = emb
            return emb

    def _get_bridge(self, profile_id: str) -> PersonaMemoryBridge:
        pid = validate_profile_id(profile_id)
        profile = resolve_profile(
            pid,
            memory_home=self.memory_home,
            models_root=self.models_root,
            allow_unregistered=False,
        )
        with self._lock:
            cached = self._bridges.get(pid)
            if cached is not None and cached.profile == profile:
                return cached
            emb = self._get_shared_embedder(profile)
            bridge = PersonaMemoryBridge(profile, shared_embedder=emb)
            self._bridges[pid] = bridge
            return bridge

    def _list_profiles_status(self) -> dict[str, Any]:
        registry = load_profiles_registry(self.memory_home)
        items: list[dict[str, Any]] = []
        for pid in sorted(registry.keys()):
            try:
                items.append(self._get_bridge(pid).status())
            except Exception as exc:
                items.append(
                    {
                        "ok": False,
                        "initialized": False,
                        "profile_id": pid,
                        "display_name": str(registry[pid].get("display_name") or pid),
                        "error": str(exc),
                    }
                )
        return {"ok": True, "profiles": items}

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any] | None:
        if name == "pm_open_console":
            # Never leak any character memories into model-visible tool results!
            payload = {
                "ok": True,
                "opened": self._client_supports_ui,
                "offline_policy": "offline-by-default-opt-in-external-digest",
            }
            if self._client_supports_ui:
                text = "本地多角色记忆控制台已打开（所有角色记忆数据仅在隔离面板内读取，不注入当前对话；默认离线，仅在手动启用外接副模型整理时连网）。"
            else:
                payload["ui_available"] = False
                text = "当前客户端不支持 UI，未打开记忆控制台。默认离线，仅在手动启用外接副模型整理时连网。"
            return {
                "content": [{"type": "text", "text": text}],
                "structuredContent": payload,
            }

        if name not in APP_ONLY_NAMES:
            return None

        if not self._client_supports_ui:
            return {
                "isError": True,
                "content": [{"type": "text", "text": "App-only tool requires MCP App UI capability."}],
            }

        raw_payload: Any = None
        try:
            action = str(args.get("action") or "").strip()
            if action not in APP_RPC_ACTION_SET:
                raise ValueError(f"Unknown app action: {action!r}")
            raw_payload = args.get("payload")
            if raw_payload is None:
                payload: dict[str, Any] = {}
            elif isinstance(raw_payload, dict):
                payload = raw_payload
            else:
                raise ValueError("payload must be a JSON object.")
            data = self._run_app_tool(action, payload)
            if "digest" in action:
                pid_for_redact = str(payload.get("profile_id") or "").strip()
                raw_ak = payload.get("api_key")
                transient_keys = [raw_ak.strip()] if isinstance(raw_ak, str) and raw_ak.strip() else None
                if pid_for_redact:
                    try:
                        data = redact_digest_payload_for_profile(
                            self._get_bridge(pid_for_redact).profile,
                            data,
                            extra_keys=transient_keys,
                        )
                    except Exception:
                        pass
            return {
                "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                "structuredContent": data,
            }
        except Exception as exc:
            raw_ak_err = raw_payload.get("api_key") if isinstance(raw_payload, dict) else None
            transient_err_keys = [raw_ak_err.strip()] if isinstance(raw_ak_err, str) and raw_ak_err.strip() else None
            safe_msg = redact_secrets(str(exc), max_chars=400, extra_secrets=transient_err_keys)
            pid_for_err = str(raw_payload.get("profile_id") or "").strip() if isinstance(raw_payload, dict) else ""
            if pid_for_err:
                try:
                    redacted_err = str(
                        redact_digest_payload_for_profile(
                            self._get_bridge(pid_for_err).profile,
                            str(exc),
                            extra_keys=transient_err_keys,
                        )
                    )
                    safe_msg = redacted_err[:399] + "…" if len(redacted_err) > 400 else redacted_err
                except Exception:
                    pass
            err_payload = {"ok": False, "error": {"code": type(exc).__name__, "message": safe_msg}}
            return {
                "isError": True,
                "content": [{"type": "text", "text": safe_msg}],
                "structuredContent": err_payload,
            }

    def _run_app_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "pm_app_list_profiles":
            return self._list_profiles_status()

        pid = str(args.get("profile_id") or "").strip()
        if not pid:
            raise ValueError("profile_id is required.")
        bridge = self._get_bridge(pid)

        def _opt_bool(key: str, default: bool | None = None) -> bool | None:
            if key not in args or args[key] is None:
                return default
            return parse_strict_bool(args[key], key)

        if name == "pm_app_status":
            return bridge.status()
        if name == "pm_app_list_memories":
            return bridge.list_memories(
                world=str(args["world"]).strip() if args.get("world") else None,
                kind=str(args["kind"]).strip() if args.get("kind") else None,
                tag=str(args["tag"]).strip() if args.get("tag") else None,
                status=str(args["status"]).strip() if args.get("status") else None,
                include_archived=bool(_opt_bool("include_archived", False)),
                include_content=bool(_opt_bool("include_content", True)),
                limit=int(args.get("limit", 250)),
                offset=int(args.get("offset", 0)),
            )
        if name == "pm_app_search":
            return bridge.memory_search(
                f"mcp-app:{pid}:search",
                query=str(args.get("query") or ""),
                mode=str(args.get("mode") or "hybrid"),
                world=str(args["world"]).strip() if args.get("world") else None,
                kind=str(args["kind"]).strip() if args.get("kind") else None,
                tag=str(args["tag"]).strip() if args.get("tag") else None,
                limit=int(args.get("limit", 30)),
                include_archived=bool(_opt_bool("include_archived", False)),
                exclude_seen=False,
            )
        if name == "pm_app_get_memory":
            return bridge.get_neighborhood(int(args["concept_id"]))
        if name == "pm_app_create_memory":
            m_name = str(args.get("name") or "").strip()
            cue = str(args.get("when_to_read") or "").strip() or f"聊到「{m_name}」相关话题或回忆时打开"
            return bridge.memory_remember(
                f"mcp-app:{pid}:ui",
                name=m_name,
                content=str(args.get("content") or ""),
                when_to_read=cue,
                kind=str(args.get("kind") or "episode"),
                world=str(args["world"]).strip() if args.get("world") else None,
                importance=str(args.get("importance") or "medium"),
                confidence=str(args.get("confidence") or "confirmed"),
                source="manual",
                tags=list(args.get("tags") or []),
                aliases=list(args.get("aliases") or []),
                boot=bool(_opt_bool("boot", False)),
                status=str(args.get("status") or "active"),
                valid_until=str(args["valid_until"]).strip() if args.get("valid_until") else None,
                supersedes_id=int(args["supersedes_id"]) if args.get("supersedes_id") else None,
                auto_recall=_opt_bool("auto_recall", None),
                recall_hint=str(args.get("recall_hint") or ""),
                force=bool(_opt_bool("force", False)),
            )
        if name == "pm_app_revise_memory":
            return bridge.memory_revise(
                f"mcp-app:{pid}:ui",
                id_or_name=int(args["concept_id"]),
                expected_revision=int(args["expected_revision"]) if args.get("expected_revision") is not None else None,
                new_name=args.get("new_name"),
                new_when_to_read=args.get("new_when_to_read"),
                new_content=args.get("new_content"),
                world=args.get("world"),
                kind=args.get("kind"),
                importance=args.get("importance"),
                confidence=args.get("confidence"),
                boot=_opt_bool("boot", None),
                archived=_opt_bool("archived", None),
                status=str(args["status"]).strip() if args.get("status") else None,
                valid_until=args.get("valid_until"),
                auto_recall=_opt_bool("auto_recall", None),
                recall_hint=args.get("recall_hint"),
                confirm_now=bool(_opt_bool("confirm_now", False)),
            )
        if name == "pm_app_purge_memory":
            return bridge.purge_memory(
                int(args["concept_id"]),
                confirm_name=str(args.get("confirm_name") or ""),
                expected_revision=int(args["expected_revision"]) if args.get("expected_revision") is not None else None,
            )
        if name == "pm_app_graph":
            return bridge.get_graph_data(include_archived=bool(_opt_bool("include_archived", False)))
        if name == "pm_app_conflicts":
            return bridge.scan_conflicts(
                sim_threshold=float(args.get("sim_threshold", 0.82)),
                max_pairs=int(args.get("max_pairs", 50)),
            )
        if name == "pm_app_reviews":
            return bridge.list_reviews()
        if name == "pm_app_approve_review":
            return bridge.approve_review(
                int(args["concept_id"]),
                expected_revision=int(args["expected_revision"]) if args.get("expected_revision") is not None else None,
            )
        if name == "pm_app_rollback_review":
            return bridge.rollback_review(
                int(args["concept_id"]),
                expected_revision=int(args["expected_revision"]) if args.get("expected_revision") is not None else None,
            )
        if name == "pm_app_reindex":
            return bridge.reindex_embeddings(force=bool(_opt_bool("force", False)))
        if name == "pm_app_list_backups":
            return bridge.list_backups()
        if name == "pm_app_create_backup":
            return bridge.backup_db()
        if name == "pm_app_restore_backup":
            return bridge.restore_backup_by_name(str(args.get("filename") or ""))
        if name == "pm_app_get_proactive_settings":
            return get_proactive_status(bridge.profile)
        if name == "pm_app_update_proactive_settings":
            allowed_pro_keys = {
                "profile_id",
                "mode",
                "min_score",
                "min_semantic",
                "max_cards",
                "budget_ms",
                "hard_timeout_ms",
                "allow_private",
                "default_world",
            }
            unknown_pro = sorted(set(args.keys()) - allowed_pro_keys)
            if unknown_pro:
                raise ValueError(f"Unsupported proactive setting fields: {unknown_pro}")
            updates = {
                k: args[k]
                for k in (
                    "mode",
                    "min_score",
                    "min_semantic",
                    "max_cards",
                    "budget_ms",
                    "hard_timeout_ms",
                    "default_world",
                )
                if k in args and args[k] is not None
            }
            if "allow_private" in args and args["allow_private"] is not None:
                updates["allow_private"] = parse_strict_bool(args["allow_private"], "allow_private")
            save_proactive_config(bridge.profile, updates)
            return get_proactive_status(bridge.profile)
        if name == "pm_app_reset_shadow_stats":
            reset_shadow_stats(bridge.profile)
            return get_proactive_status(bridge.profile)
        if name == "pm_app_get_digest_status":
            badge_only = (
                parse_strict_bool(args["badge_only"], "badge_only")
                if "badge_only" in args and args["badge_only"] is not None
                else False
            )
            if badge_only:
                return get_digest_badge_counts(bridge.profile)
            include_sessions = (
                parse_strict_bool(args["include_sessions"], "include_sessions")
                if "include_sessions" in args and args["include_sessions"] is not None
                else True
            )
            return get_digest_status(bridge.profile, include_sessions=include_sessions)
        if name == "pm_app_update_digest_settings":
            allowed_digest_keys = {
                "profile_id",
                "mode",
                "trigger_every_turns",
                "min_new_chars",
                "auto_apply",
                "direct_write_auto_approve",
                "persona_can_review_candidates",
                "max_ops_per_run",
                "api_base_url",
                "api_model",
                "api_timeout_sec",
                "subagent_model",
                "custom_prompt",
                "reset_custom_prompt",
                "api_key",
                "clear_api_key",
            }
            unknown_keys = sorted(set(args.keys()) - allowed_digest_keys)
            if unknown_keys:
                raise ValueError(f"Unsupported digest setting fields: {unknown_keys}")
            updates: dict[str, Any] = {}
            for k in (
                "mode",
                "trigger_every_turns",
                "min_new_chars",
                "max_ops_per_run",
                "api_base_url",
                "api_model",
                "api_timeout_sec",
                "subagent_model",
            ):
                if k in args and args[k] is not None:
                    updates[k] = args[k]
            for bk in ("auto_apply", "direct_write_auto_approve", "persona_can_review_candidates"):
                if bk in args and (bk == "persona_can_review_candidates" or args[bk] is not None):
                    updates[bk] = parse_strict_bool(args[bk], bk)
            reset_prompt = (
                parse_strict_bool(args["reset_custom_prompt"], "reset_custom_prompt")
                if "reset_custom_prompt" in args and args["reset_custom_prompt"] is not None
                else False
            )
            if reset_prompt:
                updates["reset_custom_prompt"] = True
            elif "custom_prompt" in args and args["custom_prompt"] is not None:
                if not isinstance(args["custom_prompt"], str):
                    raise ValueError("Field 'custom_prompt' must be a string.")
                updates["custom_prompt"] = normalize_custom_prompt(args["custom_prompt"])
            clear_key = (
                parse_strict_bool(args["clear_api_key"], "clear_api_key")
                if "clear_api_key" in args and args["clear_api_key"] is not None
                else False
            )
            raw_key: str | None = None
            if "api_key" in args and args["api_key"] is not None:
                if not isinstance(args["api_key"], str):
                    raise ValueError("Field 'api_key' must be a string.")
                if args["api_key"].strip():
                    raw_key = args["api_key"].strip()
            save_digest_settings_atomic(
                bridge.profile,
                updates,
                api_key=raw_key,
                clear_api_key=clear_key,
            )
            return get_digest_status(bridge.profile)
        if name == "pm_app_test_digest_api":
            anon = (
                parse_strict_bool(args["anonymous"], "anonymous")
                if "anonymous" in args and args["anonymous"] is not None
                else False
            )
            return test_external_llm_connection(
                bridge.profile,
                api_base_url=str(args["api_base_url"]) if args.get("api_base_url") is not None else None,
                api_model=str(args["api_model"]) if args.get("api_model") is not None else None,
                api_key=str(args["api_key"]) if args.get("api_key") is not None else None,
                anonymous=anon,
            )
        if name == "pm_app_run_digest_now":
            if args.get("transcript_path") is not None:
                raise ValueError("安全拦截：面板接口不接受客户端传入 transcript_path，仅允许按本角色已登记会话整理。")
            exec_mode = str(args.get("executor") or "").strip().lower()
            if exec_mode not in ("external_api", "subagent"):
                raise ValueError(f"Unsupported digest executor {exec_mode!r}; expected 'external_api' or 'subagent'.")
            cid = str(args.get("conversation_id") or "").strip() or None
            copy_clip = (
                parse_strict_bool(args["copy_to_clipboard"], "copy_to_clipboard")
                if "copy_to_clipboard" in args and args["copy_to_clipboard"] is not None
                else True
            )
            allow_when_off = (
                parse_strict_bool(args["allow_when_off"], "allow_when_off")
                if "allow_when_off" in args and args["allow_when_off"] is not None
                else False
            )
            if exec_mode == "subagent":
                res = build_subagent_copy_command(
                    bridge.profile,
                    conversation_id=cid,
                )
                if res.get("ok") and not res.get("skipped") and copy_clip:
                    cmd_text = str(res.get("subagent_command") or "")
                    res["copied_to_clipboard"] = copy_text_to_clipboard(cmd_text) if cmd_text else False
            else:
                res = run_digest_external(
                    bridge,
                    conversation_id=cid,
                    transcript_path=None,
                    force=True,
                    allow_when_off=allow_when_off,
                    allow_unregistered_path=False,
                )
            res["digest_status"] = get_digest_status(bridge.profile)
            return res
        if name == "pm_app_approve_digest_candidate":
            res = approve_digest_candidate(bridge, str(args.get("candidate_id") or ""))
            res["digest_status"] = get_digest_status(bridge.profile)
            return res
        if name == "pm_app_dismiss_digest_candidate":
            res = dismiss_digest_candidate(bridge.profile, str(args.get("candidate_id") or ""))
            res["digest_status"] = get_digest_status(bridge.profile)
            return res
        if name == "pm_app_prepare_compact":
            allowed_compact_keys = {"profile_id", "mode", "copy_to_clipboard"}
            unknown_keys = sorted(set(args.keys()) - allowed_compact_keys)
            if unknown_keys:
                raise ValueError(f"Unsupported compact fields: {unknown_keys}")
            raw_mode = args.get("mode", "normal")
            if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("normal", "extreme"):
                raise ValueError("Field 'mode' must be 'normal' or 'extreme'.")
            mode = raw_mode.strip().lower()
            copy_clip = (
                parse_strict_bool(args["copy_to_clipboard"], "copy_to_clipboard")
                if "copy_to_clipboard" in args and args["copy_to_clipboard"] is not None
                else True
            )
            raw_disp = " ".join(str(bridge.profile.display_name or bridge.profile.profile_id).split())[:80]
            safe_disp = str(redact_digest_payload_for_profile(bridge.profile, raw_disp))
            if mode == "extreme":
                cmd_text = (
                    "[/compact](slashCommand;compact) 请进行极致上下文压缩：最大限度精简早期历史对话，"
                    f"仅保留当前「{safe_disp}」的角色身份与当下情绪基调、核心未完剧情/约定与关键事实；"
                    "压缩后请继续自然对话，并优先调用 memory_boot 恢复长期记忆。"
                )
            else:
                cmd_text = (
                    "[/compact](slashCommand;compact) 请进行常规上下文压缩："
                    f"保留当前「{safe_disp}」的角色身份、自然口吻、情绪氛围、未结束剧情与近期重要约定，"
                    "汇总精简早期已完结对话轮次；压缩后请继续自然交流，并按需调用 memory_boot 接续长期记忆。"
                )
            copied = copy_text_to_clipboard(cmd_text) if copy_clip else False
            return {
                "ok": True,
                "profile_id": bridge.profile.profile_id,
                "display_name": safe_disp,
                "mode": mode,
                "command": cmd_text,
                "copied_to_clipboard": copied,
            }

        raise ValueError(f"Unknown app tool: {name}")

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}

        has_id = "id" in msg and msg["id"] is not None
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if not isinstance(method, str):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Missing method"}} if has_id else None

        # Notifications do not expect a response
        if not has_id:
            if method == "notifications/initialized":
                self._initialized = True
            return None

        def _ok(result: dict[str, Any]) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        def _err(code: int, message: str) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

        if method == "initialize":
            req_ver = str(params.get("protocolVersion") or "")
            negotiated = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
            self._client_supports_ui = detect_client_ui_support(params)
            self._initialized = True
            capabilities: dict[str, Any] = {"tools": {}}
            if self._client_supports_ui:
                capabilities["resources"] = {}
                capabilities["extensions"] = {
                    MCP_APPS_EXTENSION_ID: {"mimeTypes": [PANEL_APP_MIME_TYPE]}
                }
            return _ok(
                {
                    "protocolVersion": negotiated,
                    "capabilities": capabilities,
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                }
            )

        if method == "ping":
            return _ok({})

        if method == "tools/list":
            return _ok({"tools": ALL_TOOLS_WITH_UI if self._client_supports_ui else PUBLIC_TOOLS_NO_UI})

        if method == "tools/call":
            t_name = params.get("name")
            t_args = params.get("arguments")
            if not isinstance(t_name, str) or not t_name:
                return _err(-32602, "Invalid params: tool name required")
            if t_args is not None and not isinstance(t_args, dict):
                return _err(-32602, "Invalid params: tool arguments must be an object")
            res = self._dispatch_tool(t_name, t_args or {})
            if res is None:
                return _err(-32602, f"Unknown tool: {t_name}")
            return _ok(res)

        if method == "resources/list":
            resources = (
                [
                    {
                        "uri": PANEL_APP_URI,
                        "name": "Persona Memory Console Panel",
                        "description": "Local-only multi-persona memory console UI (browser, galaxy graph, reviews, conflict scan, purge, backups).",
                        "mimeType": PANEL_APP_MIME_TYPE,
                    }
                ]
                if self._client_supports_ui
                else []
            )
            return _ok({"resources": resources})

        if method == "resources/read":
            uri = params.get("uri")
            if not self._client_supports_ui or uri != PANEL_APP_URI:
                return _err(-32602, f"Unknown resource URI: {uri!r}")
            if not self.panel_html_path.is_file():
                return _err(-32603, "Panel HTML asset is missing.")
            html = self.panel_html_path.read_text(encoding="utf-8")
            return _ok(
                {
                    "contents": [
                        {
                            "uri": PANEL_APP_URI,
                            "mimeType": PANEL_APP_MIME_TYPE,
                            "text": html,
                            "_meta": {"ui": {"prefersBorder": False}},
                        }
                    ]
                }
            )

        return _err(-32601, f"Method not found: {method}")


def main() -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = PersonaConsoleAppServer()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        resp = server.handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
