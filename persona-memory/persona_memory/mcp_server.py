"""Resident per-profile MCP Server (MCP SDK 2.x stdio).

Launch with:
    python -m persona_memory.mcp_server --profile <profile_id>

Security & isolation invariants:
  - Profile is fixed at startup via CLI `--profile`; tools NEVER accept db_path or persona_id.
  - Session ID is extracted strictly from Antigravity `_meta["antigravity.google/conversation_id"]`
    and namespaced as `<host>:<profile_id>:<conversation_id>` (never hijacked by inherited env vars).
  - All errors return spec-compliant MCP `CallToolResult(is_error=True, ...)` JSON so the model
    never mistakes a failed write for a successful one.
  - Zero outbound HTTP calls (`horon_guard` scrubs cloud keys and blocks `backend.llm._post_json`).
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from typing import Any, Literal

from mcp import types as mcp_types
from mcp.server.mcpserver import Context, MCPServer
from pydantic import Field

from .bridge import PersonaMemoryBridge
from .config import load_profiles_registry, resolve_profile, save_profile_to_registry
from .horon_guard import scrub_cloud_env

_PROCESS_FALLBACK_ID = uuid.uuid4().hex[:12]


def _extract_session_id(ctx: Context | None, host: str, profile_id: str) -> tuple[str, str]:
    """Extract Antigravity conversation ID strictly from request `_meta`.

    Returns `(session_id, source)` where `source` is `"meta"` or `"ephemeral"`.
    """
    raw_cid: str | None = None
    try:
        meta = ctx.request_context.meta if ctx and ctx.request_context else None
        if meta is not None:
            dumped = meta.model_dump() if hasattr(meta, "model_dump") else dict(meta)
            val = dumped.get("antigravity.google/conversation_id") or dumped.get("conversation_id")
            if isinstance(val, str) and val.strip():
                raw_cid = val.strip()
    except Exception:
        raw_cid = None

    if raw_cid:
        return f"{host}:{profile_id}:{raw_cid}", "meta"
    return f"{host}:{profile_id}:ephemeral-{_PROCESS_FALLBACK_ID}", "ephemeral"


def _ok_result(payload: dict[str, Any]) -> mcp_types.CallToolResult:
    return mcp_types.CallToolResult(
        content=[mcp_types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False, indent=2))],
        is_error=False,
    )


def _err_result(code: str, message: str, **extra: Any) -> mcp_types.CallToolResult:
    body: dict[str, Any] = {"ok": False, "error": {"code": code, "message": message}}
    if extra:
        body["error"].update(extra)
    return mcp_types.CallToolResult(
        content=[mcp_types.TextContent(type="text", text=json.dumps(body, ensure_ascii=False, indent=2))],
        is_error=True,
    )


def _opt_str(val: str) -> str | None:
    cleaned = val.strip() if isinstance(val, str) else ""
    return cleaned or None


def _opt_enum(val: str) -> str | None:
    cleaned = val.strip() if isinstance(val, str) else ""
    if not cleaned or cleaned.lower() in ("all", "unchanged"):
        return None
    return cleaned


def _opt_bool_tri(val: str) -> bool | None:
    cleaned = val.strip().lower() if isinstance(val, str) else ""
    if not cleaned or cleaned == "unchanged":
        return None
    if cleaned in ("true", "1", "yes"):
        return True
    if cleaned in ("false", "0", "no"):
        return False
    raise ValueError(f"Expected 'unchanged', 'true', or 'false', got {val!r}.")


def build_mcp_server(bridge: PersonaMemoryBridge, server_name: str | None = None) -> MCPServer:
    profile = bridge.profile
    mcp = MCPServer(
        name=server_name or f"memory-{profile.profile_id}",
        instructions=(
            f"Private local long-term memory server locked to profile '{profile.profile_id}'. "
            "Always inspect tool results and confirm `ok: true` before claiming a memory was saved."
        ),
    )

    @mcp.tool(
        name="memory_boot",
        description=(
            "加载当前角色的长期记忆启动摘要（boot 核心记忆、进行中的约定、最近更新的记忆标题与简明使用守则）。"
            "每次新对话开场或上下文 /compact 压缩后优先调用一次。"
        ),
        structured_output=False,
    )
    def memory_boot(
        ctx: Context,
        recent_limit: int = Field(default=8, description="附带返回的最近修改记忆条数（0-20，默认 8）。"),
        include_protocol: bool = Field(default=True, description="是否附带简明中文记忆使用守则（默认 true）。"),
    ) -> mcp_types.CallToolResult:
        try:
            sid, sid_src = _extract_session_id(ctx, profile.host, profile.profile_id)
            res = bridge.memory_boot(sid, recent_limit=recent_limit, include_protocol=include_protocol)
            res["session_scope"] = sid_src
            return _ok_result(res)
        except Exception as exc:
            return _err_result(type(exc).__name__, str(exc))

    @mcp.tool(
        name="memory_search",
        description=(
            "按自然语言情境、关键词、Tag、world（如 daily / novel:<书名> / work）或 kind 检索当前角色的长期记忆。"
            "默认采用混合检索（关键词 + 本机离线 Qwen3-Embedding 语义召回），自动温和降低已常驻 boot 锚点与无关技术噪音权重，让深层档案优先浮出。"
        ),
        structured_output=False,
    )
    def memory_search(
        ctx: Context,
        query: str = Field(default="", description="自然语言情境描述或关键词（可用大白话，不必精确匹配原词）。"),
        mode: Literal["hybrid", "keyword", "semantic"] = Field(
            default="hybrid",
            description="检索模式，允许值：'hybrid'（混合，默认）| 'keyword'（仅关键词）| 'semantic'（仅语义）。",
        ),
        tag: str = Field(default="", description="可选 Tag 过滤表达式（如 '小说' 或 'A & B'），留空不限。"),
        world: str = Field(default="", description="可选世界线过滤（如 'daily'、'novel:<书名>'、'work'），留空不限。"),
        kind: Literal["all", "preference", "relationship", "episode", "creative", "commitment", "reflection", "private"] = Field(
            default="all",
            description="可选记忆类型过滤，默认 'all'（不限）；可选 'preference' | 'relationship' | 'episode' | 'creative' | 'commitment' | 'reflection' | 'private'。",
        ),
        limit: int = Field(default=8, description="返回条数上限（1-30，默认 8）。"),
        exclude_seen: bool = Field(default=False, description="是否优先排除本会话已读过的记忆（全部排除时会自动兜底返回）。"),
        include_archived: bool = Field(default=False, description="是否包含已归档记忆（默认 false）。"),
    ) -> mcp_types.CallToolResult:
        try:
            sid, sid_src = _extract_session_id(ctx, profile.host, profile.profile_id)
            res = bridge.memory_search(
                sid,
                query=query,
                mode=mode,
                tag=_opt_str(tag),
                world=_opt_str(world),
                kind=_opt_enum(kind),
                limit=limit,
                exclude_seen=exclude_seen,
                include_archived=include_archived,
            )
            res["session_scope"] = sid_src
            return _ok_result(res)
        except Exception as exc:
            return _err_result(type(exc).__name__, str(exc))

    @mcp.tool(
        name="memory_read",
        description=(
            "批量读取一条或多条记忆的完整正文、元数据及关联推荐（you_may_also_need）。"
            "传入记忆名称、别名或数字 ID 字符串列表；要同时查阅的几条记忆请合并在一次调用中传入。"
        ),
        structured_output=False,
    )
    def memory_read(
        ctx: Context,
        ids_or_names: list[str] = Field(description="待读取的记忆名称、别名或数字 ID 字符串列表（最多 15 条）。"),
    ) -> mcp_types.CallToolResult:
        try:
            sid, sid_src = _extract_session_id(ctx, profile.host, profile.profile_id)
            res = bridge.memory_read(sid, ids_or_names=list(ids_or_names))
            res["session_scope"] = sid_src
            return _ok_result(res)
        except Exception as exc:
            return _err_result(type(exc).__name__, str(exc))

    @mcp.tool(
        name="memory_remember",
        description=(
            "保存一条新的长期记忆（自动执行三级防重复检查与本机离线向量化）。"
            "请明确区分 kind 与 world，并用自然第一人称简明书写；仅当返回 ok=true 且 action 为 created/idempotent_hit/dedup_exact 时才算写入成功。"
        ),
        structured_output=False,
    )
    def memory_remember(
        ctx: Context,
        name: str = Field(description="记忆标题（简洁唯一，看标题就能知道装着什么）。"),
        content: str = Field(description="记忆正文（建议用第一人称自然提炼核心事实与上下文）。"),
        when_to_read: str = Field(description="一句话触发情境书腰（写清什么话题/情境下需要唤起这条记忆，用于语义召回）。"),
        kind: Literal["preference", "relationship", "episode", "creative", "commitment", "reflection", "private"] = Field(
            default="episode",
            description="记忆类型，允许值：'preference'（偏好）| 'relationship'（关系）| 'episode'（经历）| 'creative'（创作设定）| 'commitment'（约定）| 'reflection'（思考感受）| 'private'（私密事项）。",
        ),
        world: str = Field(default="", description="所属世界线/分区（如 'daily'、'novel:<作品名>'、'work'；留空使用默认 'daily'）。"),
        tags: list[str] = Field(default_factory=list, description="可选标签列表（不含 → & : |）。"),
        aliases: list[str] = Field(default_factory=list, description="可选别名列表，方便按其他称呼检索。"),
        importance: Literal["high", "medium", "low"] = Field(
            default="medium",
            description="重要度，允许值：'high' | 'medium'（默认）| 'low'。",
        ),
        confidence: Literal["confirmed", "inferred", "tentative"] = Field(
            default="confirmed",
            description="确信度，允许值：'confirmed'（对方明确表达/已证实，默认）| 'inferred'（自行理解/推断）| 'tentative'（暂定待确认）。",
        ),
        source: Literal["user_explicit", "conversation", "migration", "manual"] = Field(
            default="conversation",
            description="记忆来源分类（固定枚举，不可填文件路径），允许值：'user_explicit'（对方明确要求记住）| 'conversation'（日常对话提炼，默认）| 'migration'（从历史文档/旧记录迁移）| 'manual'（人工录入）。具体文档来源可写在正文中。",
        ),
        occurred_at: str = Field(default="", description="可选事件发生日期（如 '2026-12-16'），留空不填。"),
        boot: bool = Field(default=False, description="是否标记为 boot 开场核心记忆（建议仅保留 3-8 条最关键锚点）。"),
        idempotency_key: str = Field(default="", description="可选幂等键，重复提交同键时直接返回已有记忆不重复创建。"),
        force: bool = Field(default=False, description="设为 true 可在确认非重复时跳过相似度拦截强制新建。"),
    ) -> mcp_types.CallToolResult:
        try:
            sid, sid_src = _extract_session_id(ctx, profile.host, profile.profile_id)
            res = bridge.memory_remember(
                sid,
                name=name,
                content=content,
                when_to_read=when_to_read,
                kind=kind,
                world=_opt_str(world),
                tags=tags or None,
                aliases=aliases or None,
                importance=importance,
                confidence=confidence,
                source=source,
                occurred_at=_opt_str(occurred_at),
                boot=boot,
                idempotency_key=_opt_str(idempotency_key),
                force=force,
            )
            res["session_scope"] = sid_src
            return _ok_result(res)
        except Exception as exc:
            return _err_result(type(exc).__name__, str(exc))

    @mcp.tool(
        name="memory_revise",
        description=(
            "修订、追加、重新命名、调整 boot/归档状态或更新触发书腰（when_to_read）。"
            "支持传入 expected_revision（>0）防止并发覆盖，并自动保留修改前快照供审核回滚。"
        ),
        structured_output=False,
    )
    def memory_revise(
        ctx: Context,
        id_or_name: str = Field(description="要修订的记忆名称、别名或数字 ID 字符串。"),
        expected_revision: int = Field(default=0, description="可选乐观锁版本号（>0 时与当前版本不符将报错；0 表示不校验）。"),
        new_content: str = Field(default="", description="整篇替换正文（与 append、old_text/new_text 三选一）。"),
        append: str = Field(default="", description="在正文末尾追加的新内容（与 new_content、old_text/new_text 三选一）。"),
        old_text: str = Field(default="", description="局部替换时的原片段（须与 new_text 配对且唯一命中）。"),
        new_text: str = Field(default="", description="局部替换后的新片段（须与 old_text 配对）。"),
        new_when_to_read: str = Field(default="", description="更新触发情境书腰并重新计算本地向量。"),
        new_name: str = Field(default="", description="重命名记忆标题。"),
        add_tags: list[str] = Field(default_factory=list, description="要新增的标签列表。"),
        remove_tags: list[str] = Field(default_factory=list, description="要移除的标签列表。"),
        add_aliases: list[str] = Field(default_factory=list, description="要新增的别名列表。"),
        kind: Literal["unchanged", "preference", "relationship", "episode", "creative", "commitment", "reflection", "private"] = Field(
            default="unchanged",
            description="可选修改记忆类型，默认 'unchanged'（保持不变）。",
        ),
        world: str = Field(default="", description="可选修改世界线/分区，留空不变。"),
        importance: Literal["unchanged", "high", "medium", "low"] = Field(
            default="unchanged",
            description="可选修改重要度，默认 'unchanged'（保持不变）。",
        ),
        confidence: Literal["unchanged", "confirmed", "inferred", "tentative"] = Field(
            default="unchanged",
            description="可选修改确信度，默认 'unchanged'（保持不变）。",
        ),
        occurred_at: str = Field(default="", description="可选更新事件日期，留空不变。"),
        boot_state: Literal["unchanged", "true", "false"] = Field(
            default="unchanged",
            description="是否调整 boot 常驻状态：'unchanged'（不变，默认）| 'true'（加入 boot）| 'false'（移出 boot）。",
        ),
        archived_state: Literal["unchanged", "true", "false"] = Field(
            default="unchanged",
            description="是否调整归档状态：'unchanged'（不变，默认）| 'true'（归档隐藏）| 'false'（取消归档）。",
        ),
    ) -> mcp_types.CallToolResult:
        try:
            sid, sid_src = _extract_session_id(ctx, profile.host, profile.profile_id)
            res = bridge.memory_revise(
                sid,
                id_or_name=id_or_name,
                expected_revision=expected_revision if expected_revision > 0 else None,
                new_content=_opt_str(new_content),
                append=_opt_str(append),
                old_text=_opt_str(old_text),
                new_text=_opt_str(new_text),
                new_when_to_read=_opt_str(new_when_to_read),
                new_name=_opt_str(new_name),
                add_tags=add_tags or None,
                remove_tags=remove_tags or None,
                add_aliases=add_aliases or None,
                kind=_opt_enum(kind),
                world=_opt_str(world),
                importance=_opt_enum(importance),
                confidence=_opt_enum(confidence),
                occurred_at=_opt_str(occurred_at),
                boot=_opt_bool_tri(boot_state),
                archived=_opt_bool_tri(archived_state),
            )
            res["session_scope"] = sid_src
            return _ok_result(res)
        except Exception as exc:
            return _err_result(type(exc).__name__, str(exc))

    return mcp


def main(argv: list[str] | None = None) -> None:
    scrub_cloud_env()

    parser = argparse.ArgumentParser(description="Persona Memory Bridge MCP Server (stdio)")
    parser.add_argument("--profile", required=True, help="Registered profile_id to lock this server to")
    parser.add_argument("--display-name", default=None, help="Optional display name when using --auto-init")
    parser.add_argument("--server-name", default=None, help="Optional MCP server display name")
    parser.add_argument("--mode", choices=["offline", "local-onnx"], default=None, help="Override profile mode")
    parser.add_argument(
        "--auto-init",
        action="store_true",
        help="Initialize profile & DB on startup if not yet initialized (never crosses profile boundaries)",
    )
    args = parser.parse_args(argv)

    profile = resolve_profile(
        args.profile,
        mode_override=args.mode,
        allow_unregistered=args.auto_init,
    )
    if args.auto_init:
        existing_registry = load_profiles_registry(profile.memory_home)
        needs_save = profile.profile_id not in existing_registry
        if args.display_name and profile.display_name == profile.profile_id:
            from dataclasses import replace

            profile = replace(profile, display_name=args.display_name.strip())
            needs_save = True
        if needs_save:
            save_profile_to_registry(profile)

    bridge = PersonaMemoryBridge(profile)
    bridge.ensure_initialized()

    mcp = build_mcp_server(bridge, server_name=args.server_name)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
