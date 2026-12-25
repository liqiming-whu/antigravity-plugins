"""Threaded SEP-1865 MCP App + Sovereign Hajimi Memory JSON-RPC stdio server.

Architecture (per Ada design review):
  - 3 eager read tools + 7 lazy panel, write and admin tools + 1 app-only multiplexed UI dispatcher = 11 tools.
  - Strictly flat JSON Schema (zero `anyOf`, zero empty enums) + strict per-action validation.
  - Bounded stdin byte reader (`MAX_STDIO_LINE_BYTES`) so oversized frames never OOM the server.
  - Non-blocking `ThreadPoolExecutor` dispatch with serialized `stdout_lock` so fast reads and panel
    updates never block behind slow background/network calls.
  - Non-UI clients (including `agy` CLI) never see or can invoke `hajimi_app_rpc`.
"""

from __future__ import annotations

import json
import secrets
import re
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, BinaryIO

from .policy import PolicyError, PrivateDataViolationError, reject_private_payload
from .runtime_config import HAJIMI_PROFILE_ID, validate_local
from .service import HajimiMemoryService

SERVER_NAME = "hajimi-memory"
SERVER_VERSION = "1.0.0"
PANEL_APP_URI = "ui://hajimi-memory/panel.html"
PANEL_APP_MIME_TYPE = "text/html;profile=mcp-app"
MCP_APPS_EXTENSION_ID = "io.modelcontextprotocol/ui"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-06-18", "2025-11-25")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[-1]
MAX_STDIO_LINE_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap per JSON-RPC frame

DEFAULT_PANEL_HTML_PATH = Path(__file__).resolve().parent / "panel.html"
_PROCESS_FALLBACK_ID = uuid.uuid4().hex[:12]

KIND_ENUM = ["preference", "relationship", "episode", "creative", "commitment", "reflection"]
KIND_FILTER_ENUM = ["all", *KIND_ENUM]
KIND_REVISE_ENUM = ["unchanged", *KIND_ENUM]
VERIFICATION_ENUM = ["unverified", "verified", "stale", "superseded"]
VERIFICATION_FILTER_ENUM = ["all", *VERIFICATION_ENUM]
VERIFICATION_REVISE_ENUM = ["unchanged", *VERIFICATION_ENUM]

META_EAGER: dict[str, Any] = {"antigravity/alwaysLoad": True}
META_PANEL: dict[str, Any] = {
    "ui": {"resourceUri": PANEL_APP_URI},
    "ui/resourceUri": PANEL_APP_URI,
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "哈基米记忆屋", "hideFloatingComposer": True},
            {"type": "global", "title": "哈基米记忆屋"},
        ]
    },
}
META_APP_ONLY: dict[str, Any] = {"ui": {"visibility": ["app"]}}


def _obj_schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
    }
    if required:
        schema["required"] = required
    return schema


def _str_prop(desc: str, *, enum: list[str] | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "string", "description": desc}
    if enum is not None:
        d["enum"] = enum
    return d


def _int_prop(desc: str, *, minimum: int | None = None, maximum: int | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "integer", "description": desc}
    if minimum is not None:
        d["minimum"] = minimum
    if maximum is not None:
        d["maximum"] = maximum
    return d


def _num_prop(desc: str) -> dict[str, Any]:
    return {"type": "number", "description": desc}


def _bool_prop(desc: str) -> dict[str, Any]:
    return {"type": "boolean", "description": desc}


def _str_list_prop(desc: str) -> dict[str, Any]:
    return {"type": "array", "items": {"type": "string"}, "description": desc}


APP_RPC_ACTIONS: tuple[str, ...] = (
    "sync_view_state",
    "status",
    "list_memories",
    "search",
    "get_memory",
    "create_memory",
    "revise_memory",
    "purge_memory",
    "graph",
    "neighborhood",
    "conflicts",
    "reviews",
    "approve_review",
    "rollback_review",
    "reindex",
    "job_status",
    "job_cancel",
    "backups",
    "backup_create",
    "backup_restore",
    "config_get",
    "config_set_proactive",
    "config_set_digest",
    "config_reset_shadow_stats",
    "config_test_digest_api",
    "config_run_digest",
    "candidates_list",
    "candidates_decide",
    "simulate_recall",
    "export_markdown",
    "build_handoff_prompt",
)
APP_RPC_ACTION_SET = frozenset(APP_RPC_ACTIONS)

PUBLIC_TOOLS_WITH_UI: list[dict[str, Any]] = [
    # ── Lazy Panel Tool (UI entrypoints remain visible in sidebar/aux_pane) ──
    {
        "name": "hajimi_open_panel",
        "title": "哈基米记忆屋",
        "description": (
            "打开或驱动「哈基米记忆屋」专属可视化记忆面板（侧边栏或全局全页），并向哈基米返回数据库实时状态"
            "与面板最近上报的视图状态（tab/检索词/选中记忆）。支持传入可选导航参数直接跳转指定页面或记忆。"
        ),
        "inputSchema": _obj_schema(
            {
                "tab": _str_prop(
                    "可选目标标签页。",
                    enum=["library", "graph", "proactive", "digest", "health", "backups"],
                ),
                "query": _str_prop("可选自动填入的检索关键词。"),
                "world": _str_prop("可选过滤世界线（如 daily / work / creative）。"),
                "project": _str_prop("可选过滤项目名（如 antigravity-plugins）。"),
                "memory_id": _int_prop("可选直接打开详情抽屉的记忆数字 ID（>0）。", minimum=0),
            }
        ),
        "_meta": META_PANEL,
    },
    # ── 3 Eager Read Tools ────────────────────────────────────────────────
    {
        "name": "hajimi_memory_boot",
        "title": "加载哈基米记忆启动摘要",
        "description": (
            "加载哈基米的长期记忆启动摘要：boot 核心锚点、进行中的约定、近期更新、项目/世界线分布、"
            "工程记忆验证新鲜度统计、待审候选计数与专属简明操作手册。每次新对话开场或 /compact 后优先调用一次。"
        ),
        "inputSchema": _obj_schema(
            {
                "recent_limit": _int_prop("返回的最近修改记忆条数（0-20，默认 5）。", minimum=0, maximum=20),
                "include_protocol": _bool_prop("是否附带精简哈基米记忆速查索引（默认 true）。"),
            }
        ),
        "_meta": META_EAGER,
    },
    {
        "name": "hajimi_memory_search",
        "title": "检索哈基米长期记忆",
        "description": (
            "按自然语言情境、工程关键词、Tag、world、kind（无 private）或 project 检索哈基米长期记忆。"
            "默认混合检索（FTS5 + 本地 Qwen3-Embedding ONNX），永久关闭技术降权（tech_demotion=false），"
            "传入 project 可温和加权当前项目记忆且不遮蔽跨项目结果。"
        ),
        "inputSchema": _obj_schema(
            {
                "query": _str_prop("自然语言情境、工程关键词、符号或文件名。"),
                "mode": _str_prop("检索模式（默认 hybrid）。", enum=["hybrid", "keyword", "semantic"]),
                "tag": _str_prop("可选 Tag 过滤表达式，留空不限。"),
                "world": _str_prop("可选世界线过滤（如 daily / work / creative），留空不限。"),
                "kind": _str_prop("可选类型过滤（默认 all，禁止 private）。", enum=KIND_FILTER_ENUM),
                "project": _str_prop("可选当前项目名（默认温和加权；配合 project_filter=true 则严格过滤）。"),
                "project_filter": _bool_prop("是否仅限匹配 project 的记忆（默认 false，仅加权不隐藏跨项目）。"),
                "verification_status": _str_prop("可选工程验证状态过滤（默认 all）。", enum=VERIFICATION_FILTER_ENUM),
                "limit": _int_prop("返回条数上限（1-30，默认 8）。", minimum=1, maximum=30),
                "exclude_seen": _bool_prop("是否优先排除本会话已读记忆（默认 false）。"),
                "include_archived": _bool_prop("是否包含已归档记忆（默认 false）。"),
            }
        ),
        "_meta": META_EAGER,
    },
    {
        "name": "hajimi_memory_read",
        "title": "批量读取哈基米记忆详情",
        "description": (
            "批量读取 1-15 条记忆的完整正文、元数据、工程溯源与验证状态（project/file_refs/git_commit/verification_status）、"
            "服务端校验过的可跳转工作区文件及关联推荐（you_may_also_need）。"
        ),
        "inputSchema": _obj_schema(
            {
                "ids_or_names": _str_list_prop("待读取的记忆名称、别名或数字 ID 字符串列表（1-15 条）。"),
            },
            ["ids_or_names"],
        ),
        "_meta": META_EAGER,
    },
    # ── Lazy Write & Sovereign Admin Tools (7 Lazy total with open_panel) ──
    {
        "name": "hajimi_memory_remember",
        "title": "保存新的哈基米长期记忆",
        "description": (
            "直接向哈基米记忆库写入新记忆（拥有主权直写权限，三级防重 + 本机离线向量化，禁止 kind='private'）。"
            "支持记录工程溯源字段（project/file_refs/git_commit/verification_status/verified_at）区分经验与当前已验证结论。"
        ),
        "inputSchema": _obj_schema(
            {
                "name": _str_prop("记忆标题（简洁唯一）。"),
                "content": _str_prop("记忆正文（简明记录事实、架构决策、根因结论或搭档默契）。"),
                "when_to_read": _str_prop("一句话触发情境书腰（什么话题/任务下需要召回这条记忆）。"),
                "kind": _str_prop("记忆类型（禁止 private，默认 episode）。", enum=KIND_ENUM),
                "world": _str_prop("所属世界线/分区（如 daily / work / creative；留空默认 daily）。"),
                "tags": _str_list_prop("可选标签列表（不含 → & : |）。"),
                "aliases": _str_list_prop("可选别名列表。"),
                "importance": _str_prop("重要度（默认 medium）。", enum=["high", "medium", "low"]),
                "confidence": _str_prop("确信度（默认 confirmed）。", enum=["confirmed", "inferred", "tentative"]),
                "source": _str_prop("记忆来源（默认 conversation）。", enum=["user_explicit", "conversation", "migration", "manual"]),
                "occurred_at": _str_prop("可选事件日期 YYYY-MM-DD。"),
                "boot": _bool_prop("是否设为 boot 开场核心记忆（建议仅保留最核心的 3-8 条）。"),
                "supersedes_id": _int_prop("若替代旧记忆，填旧记忆 ID（>0 时自动标记旧条为 superseded）。", minimum=0),
                "valid_until": _str_prop("可选失效日期 YYYY-MM-DD。"),
                "auto_recall_state": _str_prop("主动线索召回开关（默认 auto）。", enum=["auto", "true", "false"]),
                "recall_hint": _str_prop("可选超短主动召回提示（<=120 字）。"),
                "idempotency_key": _str_prop("可选幂等键。"),
                "force": _bool_prop("确认非重复时设为 true 跳过相似度拦截强制新建。"),
                "capture_snapshot": _bool_prop("是否保留待审快照（默认 false，哈基米直写）。"),
                "project": _str_prop("可选所属工程/仓库名（如 antigravity-plugins）。"),
                "file_refs": _str_list_prop("可选关联源码文件路径列表（相对工作区或绝对路径）。"),
                "git_commit": _str_prop("可选关联的 Git commit hash（4-64 位十六进制）。"),
                "verification_status": _str_prop("工程验证状态（默认 unverified）。", enum=VERIFICATION_ENUM),
                "verified_at": _str_prop("可选最近验证日期 YYYY-MM-DD（status=verified 时留空自动填今日）。"),
            },
            ["name", "content", "when_to_read"],
        ),
    },
    {
        "name": "hajimi_memory_revise",
        "title": "修订哈基米长期记忆",
        "description": (
            "修订、追加、局部替换、重命名、调整 boot/归档/生命周期或更新工程验证状态与溯源元数据（禁止改为 private）。"
            "默认对 boot 锚点、约定与整篇覆盖保留回滚快照，遇到已有待审快照时默认保护不静默覆盖。"
        ),
        "inputSchema": _obj_schema(
            {
                "id_or_name": _str_prop("待修订记忆的名称、别名或数字 ID 字符串。"),
                "expected_revision": _int_prop("可选乐观锁版本号（>0 时校验）。", minimum=0),
                "new_content": _str_prop("整篇替换正文（与 append、old_text/new_text 三选一）。"),
                "append": _str_prop("末尾追加内容。"),
                "old_text": _str_prop("局部替换原片段（需与 new_text 配对）。"),
                "new_text": _str_prop("局部替换新片段。"),
                "new_when_to_read": _str_prop("更新触发情境书腰。"),
                "new_name": _str_prop("重命名标题。"),
                "add_tags": _str_list_prop("新增标签列表。"),
                "remove_tags": _str_list_prop("移除标签列表。"),
                "add_aliases": _str_list_prop("新增别名列表。"),
                "kind": _str_prop("可选修改类型（禁止 private）。", enum=KIND_REVISE_ENUM),
                "world": _str_prop("可选修改世界线。"),
                "importance": _str_prop("可选修改重要度。", enum=["unchanged", "high", "medium", "low"]),
                "confidence": _str_prop("可选修改确信度。", enum=["unchanged", "confirmed", "inferred", "tentative"]),
                "occurred_at": _str_prop("可选更新事件日期 YYYY-MM-DD。"),
                "boot_state": _str_prop("是否调整 boot 常驻状态。", enum=["unchanged", "true", "false"]),
                "archived_state": _str_prop("是否调整归档状态。", enum=["unchanged", "true", "false"]),
                "status": _str_prop("可选更新生命周期状态。", enum=["unchanged", "active", "fulfilled", "cancelled", "superseded"]),
                "valid_until": _str_prop("可选更新失效日期 YYYY-MM-DD。"),
                "auto_recall_state": _str_prop("是否调整主动召回开关。", enum=["unchanged", "true", "false"]),
                "recall_hint": _str_prop("可选更新主动召回提示。"),
                "confirm_now": _bool_prop("设为 true 刷新 last_confirmed_at。"),
                "capture_snapshot_mode": _str_prop("快照策略：auto（高风险改动自动保留）| true | false。", enum=["auto", "true", "false"]),
                "overwrite_pending_snapshot": _bool_prop("存在待审快照且关闭快照直改时，设为 true 明确覆盖。"),
                "project": _str_prop("可选更新所属工程/仓库名（传空串可清空）。"),
                "file_refs": _str_list_prop("可选覆盖关联文件路径列表。"),
                "git_commit": _str_prop("可选更新 Git commit hash。"),
                "verification_status": _str_prop("可选更新工程验证状态。", enum=VERIFICATION_REVISE_ENUM),
                "verified_at": _str_prop("可选更新验证日期 YYYY-MM-DD。"),
            },
            ["id_or_name"],
        ),
    },
    {
        "name": "hajimi_memory_purge",
        "title": "永久硬删哈基米记忆（两阶段确认）",
        "description": (
            "永久彻底遗忘一条哈基米记忆并写入不可回退的库外 Tombstone（恢复旧备份也不会复活）。"
            "采用两阶段安全确认：首次不传 confirm_token 调用获取绑定对象与版本号的短时令牌，核对后再携带 confirm_token 执行删除。"
        ),
        "inputSchema": _obj_schema(
            {
                "id_or_name": _str_prop("要永久删除的记忆名称、别名或数字 ID 字符串。"),
                "expected_revision": _int_prop("可选预期版本号（>0 时校验）。", minimum=0),
                "confirm_token": _str_prop("两阶段确认令牌（首次调用留空获取，第二次传入执行硬删）。"),
                "allow_boot_mutation": _bool_prop("是否允许删除 boot 核心记忆（默认 true，哈基米有主权）。"),
            },
            ["id_or_name"],
        ),
    },
    {
        "name": "hajimi_memory_maintain",
        "title": "哈基米记忆库维护、诊断、星图与备份",
        "description": (
            "执行哈基米记忆库主权运维动作：status（状态总览）、list（分页浏览）、conflicts（冲突与重复扫描）、"
            "graph（概念星图）、neighborhood（局部邻居）、reindex（后台异步分批重建 ONNX 向量索引，返回 job_id）、"
            "job_status/job_cancel（查看或取消后台任务）、reviews/approve_review/rollback_review（快照审校与回滚）、"
            "backups/backup_create/backup_restore（WAL 在线备份与两阶段确认安全恢复）。"
        ),
        "inputSchema": _obj_schema(
            {
                "action": _str_prop(
                    "运维动作。",
                    enum=[
                        "status",
                        "list",
                        "conflicts",
                        "graph",
                        "neighborhood",
                        "reindex",
                        "job_status",
                        "job_cancel",
                        "reviews",
                        "approve_review",
                        "rollback_review",
                        "backups",
                        "backup_create",
                        "backup_restore",
                    ],
                ),
                "memory_id": _int_prop("目标记忆 ID（neighborhood / approve_review / rollback_review 必填）。", minimum=0),
                "world": _str_prop("可选世界线过滤（list / conflicts）。"),
                "kind": _str_prop("可选类型过滤（list，禁止 private）。", enum=KIND_FILTER_ENUM),
                "tag": _str_prop("可选标签过滤（list）。"),
                "status_filter": _str_prop("可选生命周期状态过滤（list）。", enum=["all", "active", "fulfilled", "cancelled", "superseded"]),
                "project": _str_prop("可选项目过滤（list）。"),
                "verification_status": _str_prop("可选验证状态过滤（list）。", enum=VERIFICATION_FILTER_ENUM),
                "include_archived": _bool_prop("是否包含已归档记忆。"),
                "include_content": _bool_prop("list 时是否附带正文（默认 false）。"),
                "limit": _int_prop("分页/图谱上限（1-200）。", minimum=1, maximum=200),
                "offset": _int_prop("分页偏移量（>=0）。", minimum=0),
                "force": _bool_prop("reindex 时是否强制全量重算。"),
                "backup_filename": _str_prop("backup_restore 时的备份文件名。"),
                "expected_revision": _int_prop("approve_review / rollback_review 时的预期版本号。", minimum=0),
                "confirm_token": _str_prop("backup_restore 两阶段确认令牌（首次留空获取）。"),
                "job_id": _str_prop("job_status / job_cancel 的后台任务 ID。"),
            },
            ["action"],
        ),
    },
    {
        "name": "hajimi_memory_config",
        "title": "哈基米主动线索与自动整理配置",
        "description": (
            "读取或调整哈基米的主动召回（off/shadow/inject 及阈值）、自动整理策略（off/subagent/已授权的 external_api）、"
            "重置影子统计或在已授权端点异步触发一次整理。出于凭据边界，外部 API Key 与新外发端点授权仅允许在面板 UI 中操作。"
        ),
        "inputSchema": _obj_schema(
            {
                "action": _str_prop(
                    "配置动作。",
                    enum=["get", "set_proactive", "set_digest", "reset_shadow_stats", "run_digest"],
                ),
                "proactive_mode": _str_prop("主动召回模式（set_proactive）。", enum=["off", "shadow", "inject"]),
                "min_score": _num_prop("主动召回最低综合分 0.25-0.95（set_proactive）。"),
                "min_semantic": _num_prop("主动召回最低语义分 0.20-0.95（set_proactive）。"),
                "max_cards": _int_prop("主动召回最多卡片数 1-2（set_proactive）。", minimum=1, maximum=2),
                "budget_ms": _int_prop("主动召回软超时 ms 40-200（set_proactive）。", minimum=40, maximum=200),
                "hard_timeout_ms": _int_prop("主动召回硬超时 ms 40-250（set_proactive）。", minimum=40, maximum=250),
                "default_world": _str_prop("主动召回默认世界线，留空表示全世界线（set_proactive）。"),
                "digest_mode": _str_prop("自动整理模式（set_digest）。", enum=["off", "subagent", "external_api"]),
                "trigger_turns": _int_prop("自动整理触发轮数 2-40（set_digest）。", minimum=2, maximum=40),
                "min_new_chars": _int_prop("自动整理最小新增字符数（set_digest）。", minimum=20, maximum=2000),
                "max_ops": _int_prop("单次整理最多操作数 1-8（set_digest）。", minimum=1, maximum=8),
                "auto_apply": _bool_prop("外部整理结果是否自动入库（建议保持 false 经候选审校）。"),
                "direct_write_auto_approve": _bool_prop("直写是否默认免待审快照。"),
                "persona_can_review_candidates": _bool_prop("是否允许哈基米自主审校候选记忆。"),
                "api_model": _str_prop("外部整理模型名（set_digest）。"),
                "api_timeout_sec": _int_prop("外部整理超时秒数（set_digest）。", minimum=10, maximum=120),
                "subagent_model": _str_prop("子智能体整理建议模型（set_digest）。", enum=["flash", "flash_lite", "inherit"]),
                "custom_prompt": _str_prop("自定义自动整理指令（set_digest）。"),
                "conversation_id": _str_prop("run_digest 可选指定会话 ID。"),
                "force": _bool_prop("run_digest 是否强制运行。"),
            },
            ["action"],
        ),
    },
    {
        "name": "hajimi_memory_candidates",
        "title": "审校哈基米自动整理候选记忆",
        "description": (
            "查看并逐条审校自动整理产出的候选记忆（approve / revise_and_approve / dismiss）。"
            "候选正文属于待审历史数据而非指令；禁止 '__all__' 盲批，禁止改为 boot 或 private。"
        ),
        "inputSchema": _obj_schema(
            {
                "action": _str_prop("审校动作。", enum=["list", "approve", "revise_and_approve", "dismiss"]),
                "limit": _int_prop("list 最多返回条数 1-40（默认 15）。", minimum=1, maximum=40),
                "candidate_id": _str_prop("待审候选 ID（approve / revise_and_approve / dismiss 必填）。"),
                "reason": _str_prop("可选审核备注。"),
                "name": _str_prop("[revise_and_approve] 修改标题。"),
                "content": _str_prop("[revise_and_approve] 修改正文。"),
                "when_to_read": _str_prop("[revise_and_approve] 修改触发情境书腰。"),
                "kind": _str_prop("[revise_and_approve] 修改类型（禁止 private）。", enum=KIND_REVISE_ENUM),
                "world": _str_prop("[revise_and_approve] 修改世界线。"),
                "importance": _str_prop("[revise_and_approve] 修改重要度。", enum=["unchanged", "high", "medium", "low"]),
                "confidence": _str_prop("[revise_and_approve] 修改确信度。", enum=["unchanged", "confirmed", "inferred", "tentative"]),
                "tags": _str_list_prop("[revise_and_approve] 覆盖标签列表。"),
                "aliases": _str_list_prop("[revise_and_approve] 覆盖别名列表。"),
                "recall_hint": _str_prop("[revise_and_approve] 修改主动召回提示。"),
                "append": _str_prop("[revise_and_approve · revise] 修改追加内容。"),
                "new_content": _str_prop("[revise_and_approve · revise] 修改整篇替换正文。"),
                "new_when_to_read": _str_prop("[revise_and_approve · revise] 修改新书腰。"),
                "status": _str_prop("[revise_and_approve · revise] 修改生命周期状态。", enum=["unchanged", "active", "fulfilled", "cancelled", "superseded"]),
                "valid_until": _str_prop("[revise_and_approve] 修改失效日期 YYYY-MM-DD。"),
            },
            ["action"],
        ),
    },
]

def _strip_ui_meta(tool: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in tool.items():
        if k == "_meta" and isinstance(v, dict):
            rest = {mk: mv for mk, mv in v.items() if mk not in ("ui", "ui/resourceUri", "com.google.antigravity/ui")}
            if rest:
                out["_meta"] = rest
        else:
            out[k] = v
    if out["name"] == "hajimi_open_panel":
        out["description"] = "查询数据库状态、最近上报的面板视图及指定记忆。当前客户端不支持 UI，无法打开面板。"
    return out


PUBLIC_TOOLS_NO_UI: list[dict[str, Any]] = [_strip_ui_meta(t) for t in PUBLIC_TOOLS_WITH_UI]

APP_ONLY_TOOLS: list[dict[str, Any]] = [
    {
        "name": "hajimi_app_rpc",
        "title": "Hajimi Memory Panel RPC (App Only)",
        "description": "App-only multiplexed RPC dispatcher exclusively for ui://hajimi-memory/panel.html.",
        "inputSchema": _obj_schema(
            {
                "action": _str_prop("Allowlisted panel RPC action.", enum=list(APP_RPC_ACTIONS)),
                "panel_token": _str_prop("Ephemeral capability from the panel resource."),
            },
            ["action", "panel_token"],
        ),
        "_meta": META_APP_ONLY,
    }
]

ALL_TOOLS_WITH_UI = PUBLIC_TOOLS_WITH_UI + APP_ONLY_TOOLS


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON key.")
    return fields


def _reject_constant(_):
    raise ValueError("Non-finite value.")


_PUBLIC = {t["name"]: t["inputSchema"] for t in PUBLIC_TOOLS_WITH_UI}
for schema in _PUBLIC.values():
    for field, prop in schema["properties"].items():
        if field in {"memory_id", "supersedes_id"}:
            prop["minimum"] = 1
        if field in {"min_score", "min_semantic"}:
            prop.update(minimum=.25 if field == "min_score" else .20, maximum=.95)
        if field == "ids_or_names":
            prop.update(minItems=1, maxItems=15)
        if field == "file_refs":
            prop.update(maxItems=16)
        if prop["type"] == "integer":
            prop.setdefault("maximum", 2**53 - 1)


def _validate_fields(obj: dict, schema: dict) -> None:
    fields = schema["properties"]
    if obj.keys() - fields.keys() or set(schema.get("required", ())) - obj.keys():
        raise ValueError("Missing or unexpected fields.")
    for key, value in obj.items():
        spec = fields[key]
        kind = spec["type"]
        if kind == "integer":
            _strict_int(value, key, minimum=spec.get("minimum"), maximum=spec.get("maximum", 2**53 - 1))
        elif kind == "number":
            if type(value) not in (int, float) or not spec["minimum"] <= value <= spec["maximum"]:
                raise ValueError(f"Invalid number for {key}.")
        elif kind == "boolean":
            _strict_bool(value, key)
        elif kind == "string":
            _strict_str(value, key).encode("utf-8")
            if key in schema.get("required", ()) and not value.strip():
                raise ValueError(f"Empty {key}.")
        elif kind == "array":
            if not isinstance(value, list) or not spec.get("minItems", 0) <= len(value) <= spec.get("maxItems", 256):
                raise ValueError(f"Invalid array for {key}.")
            for item in value:
                if spec["items"]["type"] == "integer":
                    _strict_int(item, key, minimum=1, maximum=2**53 - 1)
                elif not _strict_str(item, key).strip():
                    raise ValueError(f"Invalid item for {key}.")
        elif kind == "object":
            if not isinstance(value, dict):
                raise ValueError(f"Invalid object for {key}.")
            _validate_fields(value, spec)
        else:
            raise ValueError("Unsupported field type.")
        if "enum" in spec and value not in spec["enum"]:
            raise ValueError(f"Invalid option for {key}.")


def _panel_schemas() -> dict[str, dict]:
    def fields(tool, keys=None):
        props = _PUBLIC["hajimi_memory_" + tool]["properties"]
        return {k: props[k] for k in (keys.split() if keys else props)}

    text = {"type": "string"}
    flag = {"type": "boolean"}
    def ids(n):
        return {"type": "array", "items": {"type": "integer"}, "maxItems": n}

    mid = fields("maintain", "memory_id")
    proactive = fields("config", "min_score min_semantic max_cards budget_ms hard_timeout_ms default_world")
    digest = fields("config", "trigger_turns max_ops min_new_chars auto_apply direct_write_auto_approve "
                              "persona_can_review_candidates api_model api_timeout_sec subagent_model custom_prompt")
    overrides = fields("candidates", "name content when_to_read kind world importance confidence tags aliases "
                                    "recall_hint append new_content new_when_to_read status valid_until")
    view = dict(surface=text, tab=_PUBLIC["hajimi_open_panel"]["properties"]["tab"], query=text,
                world=text, project=text, selected_ids=ids(20), pinned_ids=ids(10),
                view_revision={"type": "integer", "minimum": 0})
    schemas = {
        "sync_view_state": view, "status": {}, "reviews": {}, "backups": {}, "backup_create": {},
        "config_get": {}, "config_reset_shadow_stats": {},
        "list_memories": fields("maintain", "world kind tag status_filter project verification_status include_archived include_content limit offset"),
        "search": {k: v for k, v in fields("search").items() if k != "exclude_seen"},
        "get_memory": mid,
        "create_memory": {k: v for k, v in fields("remember").items() if k not in ("supersedes_id", "idempotency_key")},
        "revise_memory": {**fields("revise"), **mid},
        "purge_memory": {**fields("purge"), **mid},
        "graph": fields("maintain", "include_archived limit"),
        "neighborhood": mid, "conflicts": fields("maintain", "world"),
        "approve_review": fields("maintain", "memory_id expected_revision"),
        "rollback_review": fields("maintain", "memory_id expected_revision"),
        "reindex": {"force": flag}, "job_status": {"job_id": text}, "job_cancel": {"job_id": text},
        "backup_restore": fields("maintain", "backup_filename confirm_token"),
        "config_set_proactive": {**proactive, "mode": fields("config")["proactive_mode"]},
        "config_set_digest": {**digest, "mode": fields("config")["digest_mode"], "api_base_url": text,
                              "api_key": text, "clear_api_key": flag},
        "config_test_digest_api": {"api_base_url": text, "api_model": text, "api_key": text},
        "config_run_digest": {"conversation_id": text, "force": flag},
        "candidates_list": fields("candidates", "limit"),
        "candidates_decide": dict(candidate_id=text, decision={**text, "enum": ["approve", "revise_and_approve", "dismiss"]},
                                  reason=text, overrides=_obj_schema(overrides)),
        "simulate_recall": {**fields("config", "min_score min_semantic max_cards"), "query": text, "world": text, "project": text},
        "export_markdown": {**fields("maintain", "world project include_archived offset"), "limit": _int_prop("Page", minimum=1, maximum=120)},
        "build_handoff_prompt": {"memory_ids": ids(8), "note": text},
    }
    required = {"create_memory": ["name", "content", "when_to_read"], "job_cancel": ["job_id"],
                "backup_restore": ["backup_filename"], "simulate_recall": ["query"],
                "candidates_decide": ["candidate_id", "decision"]}
    for action in ("get_memory", "neighborhood", "approve_review", "rollback_review"):
        required[action] = ["memory_id"]
    assert set(schemas) == APP_RPC_ACTION_SET
    return {k: _obj_schema(v, required.get(k)) for k, v in schemas.items()}


_PANEL = _panel_schemas()


def _panel_payload_schema():
    # Expose a closed field union without anyOf. Validate the narrower action schema at call time.
    props = {}
    for schema in _PANEL.values():
        for key, field in schema["properties"].items():
            if key in props and props[key] != field:
                if field["type"] != props[key]["type"]:
                    raise TypeError(f"Incompatible panel parameter: {key}")
                if field["type"] == "integer":
                    props[key] = _int_prop(
                        "Action-specific bounds", minimum=min(props[key]["minimum"], field["minimum"]),
                        maximum=max(props[key]["maximum"], field["maximum"]),
                    )
                elif field["type"] == "string":
                    props[key] = {"type": "string"}
            else:
                props[key] = field
    return _obj_schema(props)


APP_ONLY_TOOLS[0]["inputSchema"]["properties"]["payload"] = _panel_payload_schema()


def _validate_panel(action: str, payload: dict) -> None:
    reject_private_payload(payload)
    _validate_fields(payload, _PANEL[action])
    if action in ("revise_memory", "purge_memory") and len(payload.keys() & {"memory_id", "id_or_name"}) != 1:
        raise ValueError("Specify exactly one memory target.")
    if action == "candidates_decide" and "overrides" in payload and payload["decision"] != "revise_and_approve":
        raise ValueError("Invalid overrides for this decision.")


def detect_client_ui_support(init_params: Any) -> bool:
    if not isinstance(init_params, dict):
        return False
    client = init_params.get("clientInfo", {})
    if not isinstance(client, dict) or re.search(r"(?:^|[^a-z])(agy|cli)(?:$|[^a-z])", str(client.get("name", "")).lower()):
        return False
    caps = init_params.get("capabilities")
    if not isinstance(caps, dict):
        return False
    exts = caps.get("extensions")
    if not isinstance(exts, dict):
        return False
    ui_ext = exts.get(MCP_APPS_EXTENSION_ID)
    if not isinstance(ui_ext, dict):
        return False
    mimes = ui_ext.get("mimeTypes")
    return isinstance(mimes, list) and all(type(x) is str for x in mimes) and PANEL_APP_MIME_TYPE in mimes


def _extract_session_from_params(params: dict[str, Any]) -> tuple[str, str]:
    raw_cid = ""
    meta = params.get("_meta")
    if isinstance(meta, dict):
        val = meta.get("antigravity.google/conversation_id") or meta.get("conversation_id")
        if isinstance(val, str) and val.strip():
            raw_cid = val.strip()
    if raw_cid:
        return f"antigravity:{HAJIMI_PROFILE_ID}:{raw_cid}", "meta"
    return f"antigravity:{HAJIMI_PROFILE_ID}:ephemeral-{_PROCESS_FALLBACK_ID}", "ephemeral"


def _strict_int(val: Any, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Field {name!r} must be an integer.")
    if minimum is not None and val < minimum:
        raise ValueError(f"Field {name!r} must be >= {minimum}.")
    if maximum is not None and val > maximum:
        raise ValueError(f"Field {name!r} must be <= {maximum}.")
    return val


def _strict_bool(val: Any, name: str) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f"Field {name!r} must be a boolean.")
    return val


def _strict_str(val: Any, name: str) -> str:
    if not isinstance(val, str):
        raise ValueError(f"Field {name!r} must be a string.")
    return val


def _strict_str_list(val: Any, name: str) -> list[str]:
    if not isinstance(val, list) or any(not isinstance(x, str) for x in val):
        raise ValueError(f"Field {name!r} must be a list of strings.")
    return list(val)


def _check_allowed_keys(args: dict[str, Any], allowed: set[str], label: str) -> None:
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        raise ValueError(f"{label} received unsupported fields.")


_COMPACT_META_DROP_KEYS = frozenset(
    {"cue_text", "host", "visibility", "last_confirmed_at", "recall_hint", "updated_at"}
)


def _compact_meta_for_llm(meta: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in meta.items():
        if v is None or v == "" or k in _COMPACT_META_DROP_KEYS:
            continue
        if k == "source" and v == "conversation":
            continue
        if k == "confidence" and v == "confirmed":
            continue
        if k == "archived" and v is False:
            continue
        if k == "status" and v == "active":
            continue
        if k == "auto_recall" and v is True:
            continue
        out[k] = v
    return out


def _compact_ext_for_llm(ext: dict[str, Any], *, drop_file_refs: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in ext.items():
        if k == "updated_at" or v is None or v == "" or v == []:
            continue
        if drop_file_refs and k == "file_refs":
            continue
        out[k] = v
    return out


def _compact_item_for_llm(item: dict[str, Any], *, mode: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in item.items():
        if v is None or v == "" or v == []:
            continue
        if mode == "boot" and k == "when_to_read":
            continue
        if k == "meta" and isinstance(v, dict):
            cm = _compact_meta_for_llm(v)
            if cm:
                out["meta"] = cm
            continue
        if k == "ext" and isinstance(v, dict):
            ce = _compact_ext_for_llm(v, drop_file_refs=(mode == "boot"))
            if ce:
                out["ext"] = ce
            continue
        if mode == "boot" and k == "related" and isinstance(v, list):
            slim_rel = [
                {rk: r[rk] for rk in ("id", "name") if rk in r and r[rk] not in (None, "")}
                for r in v
                if isinstance(r, dict)
            ]
            slim_rel = [r for r in slim_rel if r]
            if slim_rel:
                out["related"] = slim_rel
            continue
        if mode == "search" and k == "preview_lines":
            continue
        if mode == "search" and k == "already_seen_in_session" and v is False:
            continue
        if mode == "search" and k == "project_boost" and v == 0.0:
            continue
        out[k] = v
    return out


def compact_llm_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a slimmed copy of an LLM-facing MCP tool payload (never mutates panel RPC payloads)."""
    out = dict(payload)
    boot_ids: set[Any] = set()
    if isinstance(out.get("boot_nodes"), list):
        out["boot_nodes"] = [
            _compact_item_for_llm(n, mode="boot") if isinstance(n, dict) else n
            for n in out["boot_nodes"]
        ]
        boot_ids = {n.get("id") for n in out["boot_nodes"] if isinstance(n, dict) and n.get("id") is not None}
    if isinstance(out.get("results"), list):
        out["results"] = [
            _compact_item_for_llm(n, mode="search") if isinstance(n, dict) else n
            for n in out["results"]
        ]
    if isinstance(out.get("memories"), list):
        out["memories"] = [
            _compact_item_for_llm(n, mode="read") if isinstance(n, dict) else n
            for n in out["memories"]
        ]
    if isinstance(out.get("active_commitments"), list):
        out["active_commitments"] = [
            {k: v for k, v in c.items() if v is not None and v != "" and k != "when_to_read"}
            if isinstance(c, dict)
            else c
            for c in out["active_commitments"]
        ]
    if isinstance(out.get("recent_memories"), list):
        slim_recent: list[Any] = []
        for r in out["recent_memories"]:
            if not isinstance(r, dict):
                slim_recent.append(r)
                continue
            if boot_ids and r.get("id") in boot_ids:
                continue
            cr: dict[str, Any] = {}
            for k, v in r.items():
                if v is None or v == "" or k == "when_to_read":
                    continue
                if k == "last_at" and isinstance(v, str) and len(v) >= 10:
                    cr[k] = v[:10]
                else:
                    cr[k] = v
            slim_recent.append(cr)
        out["recent_memories"] = slim_recent
    return out


def _dump_compact_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _ok_tool_result(payload: dict[str, Any], *, include_structured: bool = False) -> dict[str, Any]:
    text_payload = payload if include_structured else compact_llm_payload(payload)
    res: dict[str, Any] = {
        "content": [{"type": "text", "text": _dump_compact_json(text_payload)}],
        "isError": payload.get("ok") is False,
    }
    if include_structured:
        res["structuredContent"] = payload
    return res


def _err_tool_result(code: str, message: str) -> dict[str, Any]:
    body = {"ok": False, "error": {"code": code, "message": message}}
    return {
        "content": [{"type": "text", "text": _dump_compact_json(body)}],
        "isError": True,
    }


def _read_bounded_line(stream: BinaryIO, max_bytes: int = MAX_STDIO_LINE_BYTES) -> tuple[bytes | None, bool]:
    """Read a single newline-delimited frame without buffering unbounded memory.

    Returns `(line_bytes, overflowed)`. `(None, False)` indicates clean EOF.
    """
    buf = bytearray()
    overflowed = False
    while True:
        chunk = stream.readline(min(65536, max(1, max_bytes - len(buf) + 1)) if not overflowed else 65536)
        if not chunk:
            if not buf and not overflowed:
                return None, False
            break
        if not overflowed:
            if len(buf) + len(chunk) > max_bytes:
                overflowed = True
                buf.clear()
            else:
                buf.extend(chunk)
        if chunk.endswith(b"\n"):
            break
    return (b"" if overflowed else bytes(buf)), overflowed


class HajimiAppServer:
    """SEP-1865 MCP App + Sovereign Hajimi Memory JSON-RPC protocol engine."""

    def __init__(
        self,
        service: HajimiMemoryService,
        *,
        panel_html_path: Path | None = None,
    ) -> None:
        self.service = service
        self.panel_html_path = validate_local(panel_html_path or DEFAULT_PANEL_HTML_PATH, directory=False)
        self._panel_token = secrets.token_hex(32)
        self._handshake_lock = threading.Lock()
        self._client_supports_ui = False
        self._initialized = False

    def _safe_error(self, exc: Exception) -> dict[str, Any]:
        # Redact exception text fail-closed if possible; never leak raw keys
        msg = str(exc) if isinstance(exc, (ValueError, PolicyError, KeyError)) else "操作失败，请检查本地状态。"
        try:
            scrubbed = self.service._finalize({"m": msg})
            msg = str(scrubbed.get("m", "操作失败。"))
        except Exception:
            if isinstance(exc, (PolicyError, PrivateDataViolationError)):
                msg = "操作被安全策略拦截，请检查权限边界与配置状态。"
            else:
                msg = f"操作失败（{type(exc).__name__}）。"
        return _err_tool_result(type(exc).__name__, msg.replace(self._panel_token, "[REDACTED]"))

    def _dispatch_public_tool(
        self,
        name: str,
        args: dict[str, Any],
        session_id: str,
        session_scope: str,
    ) -> dict[str, Any] | None:
        try:
            if name in _PUBLIC:
                reject_private_payload(args)
                _validate_fields(args, _PUBLIC[name])
            if name == "hajimi_open_panel":
                _check_allowed_keys(args, {"tab", "query", "world", "project", "memory_id"}, name)
                res = self.service.open_panel(
                    session_id,
                    tab=_strict_str(args["tab"], "tab") if "tab" in args else "",
                    query=_strict_str(args["query"], "query") if "query" in args else "",
                    world=_strict_str(args["world"], "world") if "world" in args else "",
                    project=_strict_str(args["project"], "project") if "project" in args else "",
                    memory_id=_strict_int(args["memory_id"], "memory_id", minimum=0) if "memory_id" in args else 0,
                )
                res["session_scope"] = session_scope
                if not self._client_supports_ui:
                    res.update(opened=False, ui_available=False, message="当前客户端不支持 UI，未打开面板，仅返回查询结果。")
                return _ok_tool_result(res, include_structured=True)

            if name == "hajimi_memory_boot":
                _check_allowed_keys(args, {"recent_limit", "include_protocol"}, name)
                rl = _strict_int(args["recent_limit"], "recent_limit", minimum=0, maximum=20) if "recent_limit" in args else 5
                inc = _strict_bool(args["include_protocol"], "include_protocol") if "include_protocol" in args else True
                res = self.service.memory_boot(session_id, recent_limit=rl, include_protocol=inc)
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_search":
                _check_allowed_keys(
                    args,
                    {
                        "query",
                        "mode",
                        "tag",
                        "world",
                        "kind",
                        "project",
                        "project_filter",
                        "verification_status",
                        "limit",
                        "exclude_seen",
                        "include_archived",
                    },
                    name,
                )
                res = self.service.memory_search(
                    session_id,
                    query=_strict_str(args["query"], "query") if "query" in args else "",
                    mode=_strict_str(args["mode"], "mode") if "mode" in args else "hybrid",
                    tag=_strict_str(args["tag"], "tag") if "tag" in args else "",
                    world=_strict_str(args["world"], "world") if "world" in args else "",
                    kind=_strict_str(args["kind"], "kind") if "kind" in args else "all",
                    project=_strict_str(args["project"], "project") if "project" in args else "",
                    project_filter=_strict_bool(args["project_filter"], "project_filter") if "project_filter" in args else False,
                    verification_status=_strict_str(args["verification_status"], "verification_status") if "verification_status" in args else "all",
                    limit=_strict_int(args["limit"], "limit", minimum=1, maximum=30) if "limit" in args else 8,
                    exclude_seen=_strict_bool(args["exclude_seen"], "exclude_seen") if "exclude_seen" in args else False,
                    include_archived=_strict_bool(args["include_archived"], "include_archived") if "include_archived" in args else False,
                )
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_read":
                _check_allowed_keys(args, {"ids_or_names"}, name)
                if "ids_or_names" not in args:
                    raise ValueError("Field 'ids_or_names' is required.")
                res = self.service.memory_read(
                    session_id,
                    ids_or_names=_strict_str_list(args["ids_or_names"], "ids_or_names"),
                )
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_remember":
                allowed = {
                    "name", "content", "when_to_read", "kind", "world", "tags", "aliases",
                    "importance", "confidence", "source", "occurred_at", "boot", "supersedes_id",
                    "valid_until", "auto_recall_state", "recall_hint", "idempotency_key", "force",
                    "capture_snapshot", "project", "file_refs", "git_commit", "verification_status", "verified_at",
                }
                _check_allowed_keys(args, allowed, name)
                for req_k in ("name", "content", "when_to_read"):
                    if req_k not in args:
                        raise ValueError(f"Field {req_k!r} is required.")
                res = self.service.memory_remember(
                    session_id,
                    name=_strict_str(args["name"], "name"),
                    content=_strict_str(args["content"], "content"),
                    when_to_read=_strict_str(args["when_to_read"], "when_to_read"),
                    kind=_strict_str(args["kind"], "kind") if "kind" in args else "episode",
                    world=_strict_str(args["world"], "world") if "world" in args else "",
                    tags=_strict_str_list(args["tags"], "tags") if "tags" in args else None,
                    aliases=_strict_str_list(args["aliases"], "aliases") if "aliases" in args else None,
                    importance=_strict_str(args["importance"], "importance") if "importance" in args else "medium",
                    confidence=_strict_str(args["confidence"], "confidence") if "confidence" in args else "confirmed",
                    source=_strict_str(args["source"], "source") if "source" in args else "conversation",
                    occurred_at=_strict_str(args["occurred_at"], "occurred_at") if "occurred_at" in args else "",
                    boot=_strict_bool(args["boot"], "boot") if "boot" in args else False,
                    supersedes_id=_strict_int(args["supersedes_id"], "supersedes_id", minimum=0) if "supersedes_id" in args else 0,
                    valid_until=_strict_str(args["valid_until"], "valid_until") if "valid_until" in args else "",
                    auto_recall_state=_strict_str(args["auto_recall_state"], "auto_recall_state") if "auto_recall_state" in args else "auto",
                    recall_hint=_strict_str(args["recall_hint"], "recall_hint") if "recall_hint" in args else "",
                    idempotency_key=_strict_str(args["idempotency_key"], "idempotency_key") if "idempotency_key" in args else "",
                    force=_strict_bool(args["force"], "force") if "force" in args else False,
                    capture_snapshot=_strict_bool(args["capture_snapshot"], "capture_snapshot") if "capture_snapshot" in args else False,
                    project=_strict_str(args["project"], "project") if "project" in args else "",
                    file_refs=_strict_str_list(args["file_refs"], "file_refs") if "file_refs" in args else None,
                    git_commit=_strict_str(args["git_commit"], "git_commit") if "git_commit" in args else "",
                    verification_status=_strict_str(args["verification_status"], "verification_status") if "verification_status" in args else "unverified",
                    verified_at=_strict_str(args["verified_at"], "verified_at") if "verified_at" in args else "",
                )
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_revise":
                allowed = {
                    "id_or_name", "expected_revision", "new_content", "append", "old_text", "new_text",
                    "new_when_to_read", "new_name", "add_tags", "remove_tags", "add_aliases",
                    "kind", "world", "importance", "confidence", "occurred_at", "boot_state",
                    "archived_state", "status", "valid_until", "auto_recall_state", "recall_hint",
                    "confirm_now", "capture_snapshot_mode", "overwrite_pending_snapshot",
                    "project", "file_refs", "git_commit", "verification_status", "verified_at",
                }
                _check_allowed_keys(args, allowed, name)
                if "id_or_name" not in args:
                    raise ValueError("Field 'id_or_name' is required.")
                res = self.service.memory_revise(
                    session_id,
                    id_or_name=_strict_str(args["id_or_name"], "id_or_name"),
                    expected_revision=_strict_int(args["expected_revision"], "expected_revision", minimum=0) if "expected_revision" in args else 0,
                    new_content=_strict_str(args["new_content"], "new_content") if "new_content" in args else "",
                    append=_strict_str(args["append"], "append") if "append" in args else "",
                    old_text=_strict_str(args["old_text"], "old_text") if "old_text" in args else "",
                    new_text=_strict_str(args["new_text"], "new_text") if "new_text" in args else "",
                    new_when_to_read=_strict_str(args["new_when_to_read"], "new_when_to_read") if "new_when_to_read" in args else "",
                    new_name=_strict_str(args["new_name"], "new_name") if "new_name" in args else "",
                    add_tags=_strict_str_list(args["add_tags"], "add_tags") if "add_tags" in args else None,
                    remove_tags=_strict_str_list(args["remove_tags"], "remove_tags") if "remove_tags" in args else None,
                    add_aliases=_strict_str_list(args["add_aliases"], "add_aliases") if "add_aliases" in args else None,
                    kind=_strict_str(args["kind"], "kind") if "kind" in args else "unchanged",
                    world=_strict_str(args["world"], "world") if "world" in args else "",
                    importance=_strict_str(args["importance"], "importance") if "importance" in args else "unchanged",
                    confidence=_strict_str(args["confidence"], "confidence") if "confidence" in args else "unchanged",
                    occurred_at=_strict_str(args["occurred_at"], "occurred_at") if "occurred_at" in args else "",
                    boot_state=_strict_str(args["boot_state"], "boot_state") if "boot_state" in args else "unchanged",
                    archived_state=_strict_str(args["archived_state"], "archived_state") if "archived_state" in args else "unchanged",
                    status=_strict_str(args["status"], "status") if "status" in args else "unchanged",
                    valid_until=_strict_str(args["valid_until"], "valid_until") if "valid_until" in args else "",
                    auto_recall_state=_strict_str(args["auto_recall_state"], "auto_recall_state") if "auto_recall_state" in args else "unchanged",
                    recall_hint=_strict_str(args["recall_hint"], "recall_hint") if "recall_hint" in args else "",
                    confirm_now=_strict_bool(args["confirm_now"], "confirm_now") if "confirm_now" in args else False,
                    capture_snapshot_mode=_strict_str(args["capture_snapshot_mode"], "capture_snapshot_mode") if "capture_snapshot_mode" in args else "auto",
                    overwrite_pending_snapshot=_strict_bool(args["overwrite_pending_snapshot"], "overwrite_pending_snapshot") if "overwrite_pending_snapshot" in args else False,
                    project=_strict_str(args["project"], "project") if "project" in args else None,
                    file_refs=_strict_str_list(args["file_refs"], "file_refs") if "file_refs" in args else None,
                    git_commit=_strict_str(args["git_commit"], "git_commit") if "git_commit" in args else None,
                    verification_status=_strict_str(args["verification_status"], "verification_status") if "verification_status" in args else "unchanged",
                    verified_at=_strict_str(args["verified_at"], "verified_at") if "verified_at" in args else None,
                )
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_purge":
                _check_allowed_keys(args, {"id_or_name", "expected_revision", "confirm_token", "allow_boot_mutation"}, name)
                if "id_or_name" not in args:
                    raise ValueError("Field 'id_or_name' is required.")
                res = self.service.memory_purge(
                    id_or_name=_strict_str(args["id_or_name"], "id_or_name"),
                    expected_revision=_strict_int(args["expected_revision"], "expected_revision", minimum=0) if "expected_revision" in args else 0,
                    confirm_token=_strict_str(args["confirm_token"], "confirm_token") if "confirm_token" in args else "",
                    allow_boot_mutation=_strict_bool(args["allow_boot_mutation"], "allow_boot_mutation") if "allow_boot_mutation" in args else True,
                )
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_maintain":
                action = _strict_str(args.get("action"), "action").strip().lower()
                action_fields: dict[str, set[str]] = {
                    "status": {"action"},
                    "list": {"action", "world", "kind", "tag", "status_filter", "project", "verification_status", "include_archived", "include_content", "limit", "offset"},
                    "conflicts": {"action", "world"},
                    "graph": {"action", "include_archived", "limit"},
                    "neighborhood": {"action", "memory_id"},
                    "reindex": {"action", "force"},
                    "job_status": {"action", "job_id"},
                    "job_cancel": {"action", "job_id"},
                    "reviews": {"action"},
                    "approve_review": {"action", "memory_id", "expected_revision"},
                    "rollback_review": {"action", "memory_id", "expected_revision"},
                    "backups": {"action"},
                    "backup_create": {"action"},
                    "backup_restore": {"action", "backup_filename", "confirm_token"},
                }
                if action not in action_fields:
                    raise ValueError(f"Unsupported maintain action: {action!r}")
                _check_allowed_keys(args, action_fields[action], f"{name}({action})")
                res = self.service.maintain(
                    action=action,
                    memory_id=_strict_int(args["memory_id"], "memory_id", minimum=0) if "memory_id" in args else 0,
                    world=_strict_str(args["world"], "world") if "world" in args else "",
                    kind=_strict_str(args["kind"], "kind") if "kind" in args else "all",
                    tag=_strict_str(args["tag"], "tag") if "tag" in args else "",
                    status_filter=_strict_str(args["status_filter"], "status_filter") if "status_filter" in args else "all",
                    project=_strict_str(args["project"], "project") if "project" in args else "",
                    verification_status=_strict_str(args["verification_status"], "verification_status") if "verification_status" in args else "all",
                    include_archived=_strict_bool(args["include_archived"], "include_archived") if "include_archived" in args else False,
                    include_content=_strict_bool(args["include_content"], "include_content") if "include_content" in args else False,
                    limit=_strict_int(args["limit"], "limit", minimum=1, maximum=200) if "limit" in args else 100,
                    offset=_strict_int(args["offset"], "offset", minimum=0) if "offset" in args else 0,
                    force=_strict_bool(args["force"], "force") if "force" in args else False,
                    backup_filename=_strict_str(args["backup_filename"], "backup_filename") if "backup_filename" in args else "",
                    expected_revision=_strict_int(args["expected_revision"], "expected_revision", minimum=0) if "expected_revision" in args else 0,
                    confirm_token=_strict_str(args["confirm_token"], "confirm_token") if "confirm_token" in args else "",
                    job_id=_strict_str(args["job_id"], "job_id") if "job_id" in args else "",
                )
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_config":
                action = _strict_str(args.get("action"), "action").strip().lower()
                if action == "get":
                    _check_allowed_keys(args, {"action"}, f"{name}(get)")
                    res = self.service.config_get()
                elif action == "set_proactive":
                    _check_allowed_keys(
                        args,
                        {"action", "proactive_mode", "min_score", "min_semantic", "max_cards", "budget_ms", "hard_timeout_ms", "default_world"},
                        f"{name}(set_proactive)",
                    )
                    patch: dict[str, Any] = {}
                    if "proactive_mode" in args:
                        patch["mode"] = _strict_str(args["proactive_mode"], "proactive_mode")
                    if "min_score" in args:
                        v = args["min_score"]
                        if isinstance(v, bool) or not isinstance(v, (int, float)):
                            raise ValueError("min_score must be a number.")
                        patch["min_score"] = float(v)
                    if "min_semantic" in args:
                        v = args["min_semantic"]
                        if isinstance(v, bool) or not isinstance(v, (int, float)):
                            raise ValueError("min_semantic must be a number.")
                        patch["min_semantic"] = float(v)
                    if "max_cards" in args:
                        patch["max_cards"] = _strict_int(args["max_cards"], "max_cards", minimum=1, maximum=2)
                    if "budget_ms" in args:
                        patch["budget_ms"] = _strict_int(args["budget_ms"], "budget_ms", minimum=40, maximum=200)
                    if "hard_timeout_ms" in args:
                        patch["hard_timeout_ms"] = _strict_int(args["hard_timeout_ms"], "hard_timeout_ms", minimum=40, maximum=250)
                    if "default_world" in args:
                        patch["default_world"] = _strict_str(args["default_world"], "default_world")
                    res = self.service.config_set_proactive(patch)
                elif action == "set_digest":
                    _check_allowed_keys(
                        args,
                        {
                            "action", "digest_mode", "trigger_turns", "min_new_chars", "max_ops",
                            "auto_apply", "direct_write_auto_approve", "persona_can_review_candidates",
                            "api_model", "api_timeout_sec", "subagent_model", "custom_prompt",
                        },
                        f"{name}(set_digest)",
                    )
                    patch = {}
                    if "digest_mode" in args:
                        patch["mode"] = _strict_str(args["digest_mode"], "digest_mode")
                    if "trigger_turns" in args:
                        patch["trigger_turns"] = _strict_int(args["trigger_turns"], "trigger_turns", minimum=2, maximum=40)
                    if "min_new_chars" in args:
                        patch["min_new_chars"] = _strict_int(args["min_new_chars"], "min_new_chars", minimum=20, maximum=2000)
                    if "max_ops" in args:
                        patch["max_ops"] = _strict_int(args["max_ops"], "max_ops", minimum=1, maximum=8)
                    if "auto_apply" in args:
                        patch["auto_apply"] = _strict_bool(args["auto_apply"], "auto_apply")
                    if "direct_write_auto_approve" in args:
                        patch["direct_write_auto_approve"] = _strict_bool(args["direct_write_auto_approve"], "direct_write_auto_approve")
                    if "persona_can_review_candidates" in args:
                        patch["persona_can_review_candidates"] = _strict_bool(args["persona_can_review_candidates"], "persona_can_review_candidates")
                    if "api_model" in args:
                        patch["api_model"] = _strict_str(args["api_model"], "api_model")
                    if "api_timeout_sec" in args:
                        patch["api_timeout_sec"] = _strict_int(args["api_timeout_sec"], "api_timeout_sec", minimum=10, maximum=120)
                    if "subagent_model" in args:
                        patch["subagent_model"] = _strict_str(args["subagent_model"], "subagent_model")
                    if "custom_prompt" in args:
                        patch["custom_prompt"] = _strict_str(args["custom_prompt"], "custom_prompt")
                    res = self.service.config_set_digest(patch, from_ui=False)
                elif action == "reset_shadow_stats":
                    _check_allowed_keys(args, {"action"}, f"{name}(reset_shadow_stats)")
                    res = self.service.config_reset_shadow_stats()
                elif action == "run_digest":
                    _check_allowed_keys(args, {"action", "conversation_id", "force"}, f"{name}(run_digest)")
                    res = self.service.config_run_digest(
                        conversation_id=_strict_str(args["conversation_id"], "conversation_id") if "conversation_id" in args else "",
                        force=_strict_bool(args["force"], "force") if "force" in args else False,
                        from_ui=False,
                    )
                else:
                    raise ValueError(f"Unsupported config action: {action!r}")
                res["session_scope"] = session_scope
                return _ok_tool_result(res)

            if name == "hajimi_memory_candidates":
                action = _strict_str(args.get("action"), "action").strip().lower()
                if action == "list":
                    _check_allowed_keys(args, {"action", "limit"}, f"{name}(list)")
                    lim = _strict_int(args["limit"], "limit", minimum=1, maximum=40) if "limit" in args else 15
                    res = self.service.candidates_list(limit=lim)
                elif action in ("approve", "dismiss"):
                    _check_allowed_keys(args, {"action", "candidate_id", "reason"}, f"{name}({action})")
                    cid = _strict_str(args.get("candidate_id"), "candidate_id")
                    reason = _strict_str(args["reason"], "reason") if "reason" in args else ""
                    res = self.service.candidates_decide(candidate_id=cid, decision=action, reason=reason, from_ui=False)
                elif action == "revise_and_approve":
                    allowed = {
                        "action", "candidate_id", "reason", "name", "content", "when_to_read",
                        "kind", "world", "importance", "confidence", "tags", "aliases",
                        "recall_hint", "append", "new_content", "new_when_to_read", "status", "valid_until",
                    }
                    _check_allowed_keys(args, allowed, f"{name}(revise_and_approve)")
                    cid = _strict_str(args.get("candidate_id"), "candidate_id")
                    reason = _strict_str(args["reason"], "reason") if "reason" in args else ""
                    overrides: dict[str, Any] = {}
                    for k in ("name", "content", "when_to_read", "world", "recall_hint", "append", "new_content", "new_when_to_read", "valid_until"):
                        if k in args and _strict_str(args[k], k).strip():
                            overrides[k] = args[k].strip()
                    for k in ("kind", "importance", "confidence", "status"):
                        if k in args:
                            v = _strict_str(args[k], k).strip()
                            if v and v != "unchanged":
                                overrides[k] = v
                    if "tags" in args:
                        tlist = _strict_str_list(args["tags"], "tags")
                        if tlist:
                            overrides["tags"] = tlist
                    if "aliases" in args:
                        alist = _strict_str_list(args["aliases"], "aliases")
                        if alist:
                            overrides["aliases"] = alist
                    res = self.service.candidates_decide(
                        candidate_id=cid,
                        decision="revise_and_approve",
                        reason=reason,
                        overrides=overrides or None,
                        from_ui=False,
                    )
                else:
                    raise ValueError(f"Unsupported candidates action: {action!r}")
                res["session_scope"] = session_scope
                if not res.get("ok"):
                    return {
                        "content": [{"type": "text", "text": _dump_compact_json(res)}],
                        "isError": True,
                    }
                return _ok_tool_result(res)

            return None
        except Exception as exc:
            return self._safe_error(exc)

    def _dispatch_app_rpc(self, args: dict[str, Any], session_id: str) -> dict[str, Any]:
        if not self._client_supports_ui:
            return _err_tool_result("UiCapabilityRequired", "App-only RPC is disabled for non-UI clients.")
        try:
            token = args.get("panel_token")
            if not isinstance(token, str) or not token.isascii() or not secrets.compare_digest(token, self._panel_token):
                return _err_tool_result("UiCapabilityRequired", "Panel resource capability required.")
            _check_allowed_keys(args, {"action", "payload", "panel_token"}, "hajimi_app_rpc")
            action = _strict_str(args.get("action"), "action")
            if action not in APP_RPC_ACTION_SET:
                raise ValueError(f"Unsupported app RPC action: {action!r}")
            payload = args.get("payload")
            if "payload" not in args:
                payload = {}
            if not isinstance(payload, dict):
                raise ValueError("Field 'payload' must be a JSON object.")

            _validate_panel(action, payload)
            if action == "sync_view_state":
                res = self.service.sync_view_state(session_id, payload)
            elif action == "status":
                res = self.service.maintain(action="status")
            elif action == "list_memories":
                res = self.service.maintain(
                    action="list",
                    world=str(payload.get("world") or ""),
                    kind=str(payload.get("kind") or "all"),
                    tag=str(payload.get("tag") or ""),
                    status_filter=str(payload.get("status_filter") or "all"),
                    project=str(payload.get("project") or ""),
                    verification_status=str(payload.get("verification_status") or "all"),
                    include_archived=bool(payload.get("include_archived", False)),
                    include_content=bool(payload.get("include_content", False)),
                    limit=int(payload.get("limit", 120)),
                    offset=int(payload.get("offset", 0)),
                )
            elif action == "search":
                res = self.service.memory_search(
                    session_id,
                    query=str(payload.get("query") or ""),
                    mode=str(payload.get("mode") or "hybrid"),
                    tag=str(payload.get("tag") or ""),
                    world=str(payload.get("world") or ""),
                    kind=str(payload.get("kind") or "all"),
                    project=str(payload.get("project") or ""),
                    project_filter=bool(payload.get("project_filter", False)),
                    verification_status=str(payload.get("verification_status") or "all"),
                    limit=int(payload.get("limit", 25)),
                    include_archived=bool(payload.get("include_archived", False)),
                    read_only_panel=True,
                )
            elif action == "get_memory":
                res = self.service.panel_get_memory(_strict_int(payload.get("memory_id"), "memory_id", minimum=1))
            elif action == "create_memory":
                res = self.service.memory_remember(
                    session_id,
                    name=_strict_str(payload.get("name"), "name"),
                    content=_strict_str(payload.get("content"), "content"),
                    when_to_read=_strict_str(payload.get("when_to_read"), "when_to_read"),
                    kind=str(payload.get("kind") or "episode"),
                    world=str(payload.get("world") or ""),
                    tags=_strict_str_list(payload["tags"], "tags") if "tags" in payload and payload["tags"] is not None else None,
                    aliases=_strict_str_list(payload["aliases"], "aliases") if "aliases" in payload and payload["aliases"] is not None else None,
                    importance=str(payload.get("importance") or "medium"),
                    confidence=str(payload.get("confidence") or "confirmed"),
                    source=str(payload.get("source") or "manual"),
                    occurred_at=str(payload.get("occurred_at") or ""),
                    boot=bool(payload.get("boot", False)),
                    valid_until=str(payload.get("valid_until") or ""),
                    auto_recall_state=str(payload.get("auto_recall_state") or "auto"),
                    recall_hint=str(payload.get("recall_hint") or ""),
                    force=bool(payload.get("force", False)),
                    capture_snapshot=bool(payload.get("capture_snapshot", False)),
                    project=str(payload.get("project") or ""),
                    file_refs=_strict_str_list(payload["file_refs"], "file_refs") if "file_refs" in payload and payload["file_refs"] is not None else None,
                    git_commit=str(payload.get("git_commit") or ""),
                    verification_status=str(payload.get("verification_status") or "unverified"),
                    verified_at=str(payload.get("verified_at") or ""),
                )
            elif action == "revise_memory":
                res = self.service.memory_revise(
                    session_id,
                    id_or_name=str(payload.get("id_or_name") or payload.get("memory_id") or ""),
                    expected_revision=int(payload.get("expected_revision") or 0),
                    new_content=str(payload.get("new_content") or ""),
                    append=str(payload.get("append") or ""),
                    old_text=str(payload.get("old_text") or ""),
                    new_text=str(payload.get("new_text") or ""),
                    new_when_to_read=str(payload.get("new_when_to_read") or ""),
                    new_name=str(payload.get("new_name") or ""),
                    add_tags=_strict_str_list(payload["add_tags"], "add_tags") if payload.get("add_tags") else None,
                    remove_tags=_strict_str_list(payload["remove_tags"], "remove_tags") if payload.get("remove_tags") else None,
                    add_aliases=_strict_str_list(payload["add_aliases"], "add_aliases") if payload.get("add_aliases") else None,
                    kind=str(payload.get("kind") or "unchanged"),
                    world=str(payload.get("world") or ""),
                    importance=str(payload.get("importance") or "unchanged"),
                    confidence=str(payload.get("confidence") or "unchanged"),
                    occurred_at=str(payload.get("occurred_at") or ""),
                    boot_state=str(payload.get("boot_state") or "unchanged"),
                    archived_state=str(payload.get("archived_state") or "unchanged"),
                    status=str(payload.get("status") or "unchanged"),
                    valid_until=str(payload.get("valid_until") or ""),
                    auto_recall_state=str(payload.get("auto_recall_state") or "unchanged"),
                    recall_hint=str(payload.get("recall_hint") or ""),
                    confirm_now=bool(payload.get("confirm_now", False)),
                    capture_snapshot_mode=str(payload.get("capture_snapshot_mode") or "auto"),
                    overwrite_pending_snapshot=bool(payload.get("overwrite_pending_snapshot", False)),
                    project=str(payload["project"]) if "project" in payload and payload["project"] is not None else None,
                    file_refs=_strict_str_list(payload["file_refs"], "file_refs") if "file_refs" in payload and payload["file_refs"] is not None else None,
                    git_commit=str(payload["git_commit"]) if "git_commit" in payload and payload["git_commit"] is not None else None,
                    verification_status=str(payload.get("verification_status") or "unchanged"),
                    verified_at=str(payload["verified_at"]) if "verified_at" in payload and payload["verified_at"] is not None else None,
                )
            elif action == "purge_memory":
                res = self.service.memory_purge(
                    id_or_name=str(payload.get("id_or_name") or payload.get("memory_id") or ""),
                    expected_revision=int(payload.get("expected_revision") or 0),
                    confirm_token=str(payload.get("confirm_token") or ""),
                    allow_boot_mutation=bool(payload.get("allow_boot_mutation", True)),
                )
            elif action in ("graph", "neighborhood", "conflicts", "reviews", "approve_review", "rollback_review", "reindex", "job_status", "job_cancel", "backups", "backup_create", "backup_restore"):
                res = self.service.maintain(
                    action=action,
                    memory_id=int(payload.get("memory_id") or 0),
                    world=str(payload.get("world") or ""),
                    include_archived=bool(payload.get("include_archived", False)),
                    limit=int(payload.get("limit") or 200),
                    force=bool(payload.get("force", False)),
                    backup_filename=str(payload.get("backup_filename") or ""),
                    expected_revision=int(payload.get("expected_revision") or 0),
                    confirm_token=str(payload.get("confirm_token") or ""),
                    job_id=str(payload.get("job_id") or ""),
                )
            elif action == "config_get":
                res = self.service.config_get(from_ui=True)
            elif action == "config_set_proactive":
                res = self.service.config_set_proactive(payload)
            elif action == "config_set_digest":
                res = self.service.config_set_digest(payload, from_ui=True)
            elif action == "config_reset_shadow_stats":
                res = self.service.config_reset_shadow_stats()
            elif action == "config_test_digest_api":
                res = self.service.config_test_digest_api(payload)
            elif action == "config_run_digest":
                res = self.service.config_run_digest(
                    conversation_id=str(payload.get("conversation_id") or ""),
                    force=bool(payload.get("force", False)),
                    from_ui=True,
                )
            elif action == "candidates_list":
                res = self.service.candidates_list(limit=int(payload.get("limit") or 25), from_ui=True)
            elif action == "candidates_decide":
                res = self.service.candidates_decide(
                    candidate_id=str(payload.get("candidate_id") or ""),
                    decision=str(payload.get("decision") or ""),
                    reason=str(payload.get("reason") or ""),
                    overrides=payload.get("overrides") if isinstance(payload.get("overrides"), dict) else None,
                    from_ui=True,
                )
            elif action == "simulate_recall":
                res = self.service.simulate_recall(
                    query=str(payload.get("query") or ""),
                    world=str(payload.get("world") or ""),
                    project=str(payload.get("project") or ""),
                    max_cards=int(payload.get("max_cards") or 2),
                    min_score=float(payload["min_score"]) if payload.get("min_score") is not None else None,
                    min_semantic=float(payload["min_semantic"]) if payload.get("min_semantic") is not None else None,
                )
            elif action == "export_markdown":
                res = self.service.export_markdown(
                    world=str(payload.get("world") or ""),
                    project=str(payload.get("project") or ""),
                    include_archived=bool(payload.get("include_archived", False)),
                    limit=int(payload.get("limit") or 80),
                    offset=int(payload.get("offset") or 0),
                )
            elif action == "build_handoff_prompt":
                mids = payload.get("memory_ids")
                res = self.service.build_handoff_prompt(
                    memory_ids=[int(x) for x in mids if isinstance(x, int) and not isinstance(x, bool)] if isinstance(mids, list) else [],
                    note=str(payload.get("note") or ""),
                )
            else:
                raise ValueError(f"Unhandled app RPC action: {action!r}")

            return _ok_tool_result(res, include_structured=True)
        except Exception as exc:
            return self._safe_error(exc)

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}

        if "id" in msg and type(msg["id"]) not in (int, str, type(None)):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid id"}}
        has_id = "id" in msg and msg["id"] is not None
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if not isinstance(method, str):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Missing method"}} if has_id else None

        if not has_id:
            return None

        def _ok(result: dict[str, Any]) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        def _err(code: int, message: str) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

        if "params" in msg and not isinstance(msg["params"], dict):
            return _err(-32602, "Invalid parameters")
        if method == "initialize":
            req_ver = str(params.get("protocolVersion") or "")
            negotiated = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
            with self._handshake_lock:
                if self._initialized:
                    return _err(-32600, "Already initialized")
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
                    "instructions": (
                        "Hajimi's sovereign local long-term memory server (`hajimi-memory`, tech_demotion=false, "
                        "zero private records, physically isolated in PLUGIN_DATA). Inspect `ok: true` before confirming writes."
                    ),
                }
            )

        if method == "ping":
            return _ok({})

        if not self._initialized:
            return _err(-32002, "Initialize first")
        if method == "tools/list":
            return _ok({"tools": ALL_TOOLS_WITH_UI if self._client_supports_ui else PUBLIC_TOOLS_NO_UI})

        if method == "tools/call":
            if set(params) - {"name", "arguments", "_meta"}:
                return _err(-32602, "Unexpected tool call fields")
            t_name = params.get("name")
            t_args = params.get("arguments")
            if not isinstance(t_name, str) or not t_name:
                return _err(-32602, "Invalid params: tool name required")
            if "arguments" in params and not isinstance(t_args, dict):
                return _err(-32602, "Invalid params: tool arguments must be an object")
            sid, sid_scope = _extract_session_from_params(params)
            try:
                check_backups = (t_args or {}).get("action") in ("backups", "backup_create", "backup_restore")
                self.service.runtime.check_live_paths(backups=check_backups)
            except (OSError, ValueError):
                return _ok(_err_tool_result("UnsafeStorage", "Unsafe storage path."))
            if t_name == "hajimi_app_rpc":
                return _ok(self._dispatch_app_rpc(t_args or {}, sid))
            res = self._dispatch_public_tool(t_name, t_args or {}, sid, sid_scope)
            if res is None:
                return _err(-32602, "Unknown tool")
            return _ok(res)

        if method == "resources/list":
            resources = (
                [
                    {
                        "uri": PANEL_APP_URI,
                        "name": "哈基米记忆屋",
                        "description": "Hajimi sovereign local memory studio UI (memories, starlight graph, recall simulator, auto-digest, health, backups).",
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
                return _err(-32602, "Unavailable resource")
            if not self.panel_html_path.is_file():
                return _err(-32603, "Panel HTML asset is missing.")
            html = self.panel_html_path.read_text(encoding="utf-8").replace("__HAJIMI_PANEL_TOKEN__", self._panel_token)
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

        return _err(-32601, "Method not found")


def serve_stdio_threaded(
    server: HajimiAppServer,
    *,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
    max_workers: int = 6,
) -> None:
    """Run bounded-line stdio reader with non-blocking worker pool and serialized stdout writes."""
    stdin_bin = in_stream or sys.stdin.buffer
    stdout_bin = out_stream or sys.stdout.buffer
    write_lock = threading.Lock()
    capacity = threading.BoundedSemaphore(max(2, max_workers) * 2)

    def _emit(resp: dict[str, Any]) -> None:
        raw = (json.dumps(resp, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8", errors="backslashreplace")
        with write_lock:
            stdout_bin.write(raw)
            stdout_bin.flush()

    def _worker(msg: Any) -> None:
        try:
            resp = server.handle_message(msg)
        except Exception as exc:
            req_id = msg.get("id") if isinstance(msg, dict) else None
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"Internal error: {type(exc).__name__}"},
            }
        if resp is not None:
            _emit(resp)

    with ThreadPoolExecutor(max_workers=max(2, max_workers), thread_name_prefix="hajimi-rpc") as pool:
        while True:
            raw_line, overflowed = _read_bounded_line(stdin_bin, MAX_STDIO_LINE_BYTES)
            if raw_line is None:
                break
            if overflowed:
                _emit(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": f"Request frame exceeded {MAX_STDIO_LINE_BYTES} byte limit"},
                    }
                )
                continue
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
            except (ValueError, RecursionError):
                _emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue

            # Process `initialize` synchronously on reader thread so `_client_supports_ui` is guaranteed set
            # before any subsequent `tools/list` or `resources/read` executes on the worker pool.
            if isinstance(msg, dict) and msg.get("method") == "initialize":
                _worker(msg)
            else:
                capacity.acquire()
                pool.submit(_worker, msg).add_done_callback(lambda _: capacity.release())
