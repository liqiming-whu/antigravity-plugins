"""SEP-1865 MCP App stdio JSON-RPC server for Antigravity sidebar/aux-pane Persona Memory Console.

Privacy & isolation invariants:
  - Only ONE model-visible tool (`pm_open_console`), taking zero parameters and returning
    zero character memory text — it only opens the isolated UI panel.
  - All 16 data/management tools carry `_meta: {"ui": {"visibility": ["app"]}}`, so they
    are strictly hidden from LLMs and callable ONLY by the isolated `ui://` panel iframe.
  - Strictly offline (zero outbound HTTP); per-profile isolated SQLite DBs & RLocks;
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
    default_horon_root,
    default_memory_home,
    default_models_root,
    load_profiles_registry,
    resolve_profile,
    validate_profile_id,
)
from persona_memory.embedder import LocalOnnxEmbedder
from persona_memory.horon_guard import scrub_cloud_env

SERVER_NAME = "persona-memory-console"
SERVER_VERSION = "1.0.0"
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
    {k: v for k, v in t.items() if k != "_meta"} for t in PUBLIC_TOOLS_WITH_UI
]

APP_ONLY_TOOLS: list[dict[str, Any]] = [
    {
        "name": "pm_app_list_profiles",
        "title": "List Profiles (App Only)",
        "description": "App-only: list all registered local persona memory profiles with health status.",
        "inputSchema": _obj_schema({}),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_status",
        "title": "Profile Status (App Only)",
        "description": "App-only: get detailed status for one profile.",
        "inputSchema": _obj_schema({"profile_id": {"type": "string"}}, ["profile_id"]),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_list_memories",
        "title": "List Memories (App Only)",
        "description": "App-only: list memories with facets for one profile.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "world": {"type": "string"},
                "kind": {"type": "string"},
                "tag": {"type": "string"},
                "include_archived": {"type": "boolean"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
            },
            ["profile_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_search",
        "title": "Search Memories (App Only)",
        "description": "App-only: run hybrid/semantic/keyword search inside one profile.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "query": {"type": "string"},
                "mode": {"type": "string", "enum": ["hybrid", "semantic", "keyword"]},
                "world": {"type": "string"},
                "kind": {"type": "string"},
                "tag": {"type": "string"},
                "include_archived": {"type": "boolean"},
                "limit": {"type": "integer"},
            },
            ["profile_id", "query"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_get_memory",
        "title": "Get Memory Detail (App Only)",
        "description": "App-only: get one memory detail with co-read and local semantic neighbors.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "concept_id": {"type": "integer"},
            },
            ["profile_id", "concept_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_create_memory",
        "title": "Create Memory (App Only)",
        "description": "App-only: create a new memory entry inside one profile.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "name": {"type": "string"},
                "content": {"type": "string"},
                "when_to_read": {"type": "string"},
                "kind": {"type": "string"},
                "world": {"type": "string"},
                "importance": {"type": "string"},
                "confidence": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "aliases": {"type": "array", "items": {"type": "string"}},
                "boot": {"type": "boolean"},
                "force": {"type": "boolean"},
            },
            ["profile_id", "name", "content"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_revise_memory",
        "title": "Revise Memory (App Only)",
        "description": "App-only: revise an existing memory with optimistic revision lock.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "concept_id": {"type": "integer"},
                "expected_revision": {"type": "integer"},
                "new_name": {"type": "string"},
                "new_when_to_read": {"type": "string"},
                "new_content": {"type": "string"},
                "world": {"type": "string"},
                "kind": {"type": "string"},
                "importance": {"type": "string"},
                "confidence": {"type": "string"},
                "boot": {"type": "boolean"},
                "archived": {"type": "boolean"},
            },
            ["profile_id", "concept_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_purge_memory",
        "title": "Hard Purge Memory (App Only)",
        "description": "App-only: permanently purge a memory across content, embeddings, snapshots, and audit logs.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "concept_id": {"type": "integer"},
                "confirm_name": {"type": "string"},
                "expected_revision": {"type": "integer"},
            },
            ["profile_id", "concept_id", "confirm_name"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_graph",
        "title": "Graph Data (App Only)",
        "description": "App-only: fetch Galaxy graph nodes and links for one profile.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "include_archived": {"type": "boolean"},
            },
            ["profile_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_conflicts",
        "title": "Scan Conflicts (App Only)",
        "description": "App-only: scan local duplicates, alias collisions, contradictions, and embedding hygiene.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "sim_threshold": {"type": "number"},
                "max_pairs": {"type": "integer"},
            },
            ["profile_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_reviews",
        "title": "List Reviews (App Only)",
        "description": "App-only: list pending snapshot reviews for one profile.",
        "inputSchema": _obj_schema({"profile_id": {"type": "string"}}, ["profile_id"]),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_approve_review",
        "title": "Approve Review (App Only)",
        "description": "App-only: approve pending snapshots with optimistic revision guard.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "concept_id": {"type": "integer"},
                "expected_revision": {"type": "integer"},
            },
            ["profile_id", "concept_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_rollback_review",
        "title": "Rollback Review (App Only)",
        "description": "App-only: roll back pending snapshots with optimistic revision guard.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "concept_id": {"type": "integer"},
                "expected_revision": {"type": "integer"},
            },
            ["profile_id", "concept_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_reindex",
        "title": "Reindex Embeddings (App Only)",
        "description": "App-only: recompute missing or all local CPU ONNX embeddings offline.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "force": {"type": "boolean"},
            },
            ["profile_id"],
        ),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_list_backups",
        "title": "List Backups (App Only)",
        "description": "App-only: list validated backup files for one profile.",
        "inputSchema": _obj_schema({"profile_id": {"type": "string"}}, ["profile_id"]),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_create_backup",
        "title": "Create Backup (App Only)",
        "description": "App-only: create an atomic WAL-safe online SQLite backup for one profile.",
        "inputSchema": _obj_schema({"profile_id": {"type": "string"}}, ["profile_id"]),
        "_meta": META_APP_ONLY,
    },
    {
        "name": "pm_app_restore_backup",
        "title": "Restore Backup (App Only)",
        "description": "App-only: verify and restore a validated backup filename for one profile.",
        "inputSchema": _obj_schema(
            {
                "profile_id": {"type": "string"},
                "filename": {"type": "string"},
            },
            ["profile_id", "filename"],
        ),
        "_meta": META_APP_ONLY,
    },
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
        horon_root: Path | None = None,
        panel_html_path: Path | None = None,
    ) -> None:
        scrub_cloud_env()
        self.memory_home = (memory_home or default_memory_home()).resolve()
        self.models_root = (models_root or default_models_root()).resolve()
        self.horon_root = (horon_root or default_horon_root()).resolve()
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
            horon_root=self.horon_root,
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
                "opened": True,
                "offline_policy": "strict-local-zero-egress",
            }
            return {
                "content": [
                    {
                        "type": "text",
                        "text": "本地多角色记忆控制台已打开（所有角色记忆数据仅在隔离面板内读取，不注入当前对话）。",
                    }
                ],
                "structuredContent": payload,
            }

        if name not in APP_ONLY_NAMES:
            return None

        if not self._client_supports_ui:
            return {
                "isError": True,
                "content": [{"type": "text", "text": "App-only tool requires MCP App UI capability."}],
            }

        try:
            data = self._run_app_tool(name, args)
            return {
                "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                "structuredContent": data,
            }
        except Exception as exc:
            err_payload = {"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)}}
            return {
                "isError": True,
                "content": [{"type": "text", "text": str(exc)}],
                "structuredContent": err_payload,
            }

    def _run_app_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "pm_app_list_profiles":
            return self._list_profiles_status()

        pid = str(args.get("profile_id") or "").strip()
        if not pid:
            raise ValueError("profile_id is required.")
        bridge = self._get_bridge(pid)

        if name == "pm_app_status":
            return bridge.status()
        if name == "pm_app_list_memories":
            return bridge.list_memories(
                world=str(args["world"]).strip() if args.get("world") else None,
                kind=str(args["kind"]).strip() if args.get("kind") else None,
                tag=str(args["tag"]).strip() if args.get("tag") else None,
                include_archived=bool(args.get("include_archived", False)),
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
                include_archived=bool(args.get("include_archived", False)),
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
                boot=bool(args.get("boot", False)),
                force=bool(args.get("force", False)),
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
                boot=args.get("boot"),
                archived=args.get("archived"),
            )
        if name == "pm_app_purge_memory":
            return bridge.purge_memory(
                int(args["concept_id"]),
                confirm_name=str(args.get("confirm_name") or ""),
                expected_revision=int(args["expected_revision"]) if args.get("expected_revision") is not None else None,
            )
        if name == "pm_app_graph":
            return bridge.get_graph_data(include_archived=bool(args.get("include_archived", False)))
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
            return bridge.reindex_embeddings(force=bool(args.get("force", False)))
        if name == "pm_app_list_backups":
            return bridge.list_backups()
        if name == "pm_app_create_backup":
            return bridge.backup_db()
        if name == "pm_app_restore_backup":
            return bridge.restore_backup_by_name(str(args.get("filename") or ""))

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
