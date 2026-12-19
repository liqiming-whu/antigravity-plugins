---
name: hajimi-memory
description: Manage Hajimi's sovereign local long-term memory system and Starlight Memory Panel: open/steer the panel, consolidate engineering & daily memories (including via Flash subagent), audit stale engineering memories, resolve conflicts, reindex ONNX embeddings, and run WAL-safe backups/restores.
---

# 哈基米记忆屋运维与深度整理技能 (`hajimi-memory`)

当需要执行深度记忆整理、排查过时工程记忆、清理冲突、打开/驱动「哈基米记忆屋」面板，或执行重建索引/备份恢复时，按本技能流程处理。

## 1. 打开并感知「哈基米记忆屋」
- 调用 `hajimi_open_panel(tab?, query?, world?, project?, memory_id?)`：
  - `tab` 可选：`library` | `graph` | `proactive` | `digest` | `health` | `backups`。
  - 返回结构严格区分：
    - `db_state`：数据库实时统计、世界线/项目分布、待审与待复核数；
    - `panel_view_state`：面板前端最近上报状态（`status: "synced"` 或 `"pending"`）；
    - `navigation_command`：本次下发给面板的跳转指令。
  - 仅在 `panel_view_state.status === "synced"` 时向用户描述面板当前选中的条目。

## 2. 工程记忆复核与深度整理
1. **检查待复核与冲突**：
   - 调用 `hajimi_memory_maintain(action="list", verification_status="stale", limit=30)` 找出过时工程记忆。
   - 调用 `hajimi_memory_maintain(action="conflicts")` 扫描重复或矛盾记忆。
2. **原生子智能体增量归档（推荐用于长会话）**：
   - 当本会话积累大量工程决策、Bug 根因或约定尚未归档时，可调用主智能体原生 `invoke_subagent(TypeName="research", Model="flash", ...)` 或直接提炼当前对话的关键结论，再用 `hajimi_memory_remember` / `hajimi_memory_revise` 写入（附带 `project`、`file_refs`、`git_commit`、`verification_status="verified"`）。
3. **清理与替代**：
   - 旧结论已被新方案取代：优先在新建记忆时传入 `supersedes_id=<旧ID>`，或将旧条目 `verification_status="superseded"`。
   - 确认完全错误或无价值的记忆：走 `hajimi_memory_purge` 两阶段 `confirm_token` 永久硬删（自动写入不可回退 Tombstone）。

## 3. 后台向量重建与 WAL 安全备份
- **非阻塞重建索引**：调用 `hajimi_memory_maintain(action="reindex", force=true)` 获得 `job_id`，通过 `hajimi_memory_maintain(action="job_status", job_id=...)` 查看进度，必要时用 `job_cancel` 取消。
- **备份与安全恢复**：
  - 重大重构前先调用 `hajimi_memory_maintain(action="backup_create")`。
  - 恢复备份严格走两阶段确认：`backup_restore(backup_filename=...)` 获取 `confirm_token` → 核对后再传入 `confirm_token` 执行（自动在 staging 阶段重放全部不可回退硬删 Tombstone 并校验零 `private` 记录）。

## 4. 主动线索与候选审校
- 查看配置：`hajimi_memory_config(action="get")`。
- 切换主动召回：`hajimi_memory_config(action="set_proactive", proactive_mode="inject" | "shadow" | "off", ...)`。
- 审校自动整理候选：`hajimi_memory_candidates(action="list")` → 逐条调用 `approve` / `revise_and_approve` / `dismiss`。
