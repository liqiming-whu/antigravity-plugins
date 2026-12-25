# 哈基米记忆屋 (`hajimi-memory`)

**哈基米（Hajimi）在 Google Antigravity 主智能体上的专属本地主权长期记忆系统与可视化 MCP App 面板。**

> 配合同仓库 [`persona-memory`](../persona-memory) v2.2 原生 SQLite FTS5 + 纯 CPU ONNX 内核运行，零外部云依赖、零硬编码本机路径，开箱支持 Antigravity 桌面端与 `agy` CLI 共享同一份主库。

## 核心设计特点

- **无技术降权 (`tech_demotion = False`)**：工程架构决策、Bug 根因、源码路径、工具经验与日常搭档默契同等一等召回。
- **无私密区 (`NO PRIVATE`)**：从工具 Schema、服务策略、只读 IPC 到 SQLite `BEFORE INSERT/UPDATE` 触发器全链路禁止 `kind="private"`。
- **彻底物理隔离 + 桌面端/CLI 共享主库**：
  - 数据独立存放在 `${PLUGIN_DATA}`（`~/.gemini/antigravity/plugin_data/hajimi-memory`），严禁与 `~/.gemini/config/agent-data/` 下其他分角色记忆库重叠；
  - `agy` CLI 启动时自动将默认 `~/.gemini/antigravity-cli/plugin_data/hajimi-memory` 词法安全归一化至桌面端规范主库（不依赖符号链接 / NTFS Junction，完整保留重解析点防护、WAL 与跨进程锁）；
  - Hook 在落盘前先执行自定义 Agent 身份守卫，绝不污染独立 Custom Agent 会话。
- **哈基米最高主权**：3 个常驻读工具 + 7 个按需写/面板/运维工具 + 1 个 `app`-only 面板调度器，支持直写、修订快照保护、两阶段确认永久硬删（不可回退库外 Tombstone，旧备份恢复自动重放防复活）、冲突扫描、概念星图、后台分批非阻塞 ONNX 重建索引、WAL 在线备份与安全恢复。
- **专属可见面板「哈基米记忆屋」**：
  - `hajimi_open_panel` 既可驱动面板跳转，也通过 `sync_view_state` 明确反馈面板实时状态与数据库状态；
  - 工程记忆溯源（`project` / `file_refs` / `git_commit` / `verification_status` / `verified_at`）+ 服务端路径校验的 `toggle-aux-pane` 一键打开工作区源码；
  - 上下文胶囊托盘（`ui/update-model-context` 附到下条消息、`ui/message` 发起复盘或 `target: "new"` 带记忆开启新会话）；
  - 实时只读召回模拟器 & 评分解释器（展示关键词分、语义分、项目加权、`tech_demotion = 0.0` 与过滤原因）。

## 快速安装（Windows / macOS / Linux）

### 第 1 步：准备共享内核 `persona-memory`

先按 [`../persona-memory/README.md`](../persona-memory/README.md) 将 `persona-memory` 复制到 `~/.gemini/config/plugins/persona-memory` 并建好 `.venv`（如需语义向量检索，可按说明放入本地 CPU ONNX 模型 `models/qwen3-embedding-0.6b-onnx/`；不放模型则自动以纯 FTS5 `offline` 模式运行）。

### 第 2 步：安装 `hajimi-memory`

将本目录复制到与 `persona-memory` 同级的 `~/.gemini/config/plugins/hajimi-memory`：

```powershell
# Windows (PowerShell，在 antigravity-plugins 仓库根目录执行)
$dst = "$env:USERPROFILE\.gemini\config\plugins\hajimi-memory"
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item -Recurse -Force ".\hajimi-memory\*" $dst
```

```bash
# macOS / Linux
mkdir -p ~/.gemini/config/plugins/hajimi-memory
cp -R ./hajimi-memory/. ~/.gemini/config/plugins/hajimi-memory/
```

安装到同级目录后，`hajimi-memory` 会自动发现 `../persona-memory` 及其 `.venv` 与 `models/`，无需修改任何路径配置。

### 第 3 步：（可选）启用面板「一键打开源码」

如需在「哈基米记忆屋」详情抽屉里直接点击源码路径并在 Antigravity 辅助栏打开文件，在 `~/.gemini/config/plugins/hajimi-memory/mcp_config.json` 的 `env` 中按本机路径补充可信工作区根目录（Windows 用 `;` 分隔，POSIX 用 `:` 分隔）：

```json
"HAJIMI_WORKSPACE_ROOTS": "/path/to/your/workspace"
```

重启或刷新 Antigravity 插件后，即可在左侧栏或右侧辅助栏打开 **哈基米记忆屋**，或在对话中直接调用 `hajimi_memory_boot`。

## 本地运行测试

在 `antigravity-plugins` 仓库根目录（需先为 `persona-memory/.venv` 安装 `requirements.txt`）：

```powershell
# Windows (PowerShell)
.\persona-memory\.venv\Scripts\python.exe -B -m unittest discover -s .\hajimi-memory\tests -p "test_*.py" -v
node --test .\hajimi-memory\tests\memory-hook.test.mjs
node --test .\hajimi-memory\tests\panel-browser.mjs
```

```bash
# macOS / Linux
./persona-memory/.venv/bin/python -B -m unittest discover -s ./hajimi-memory/tests -p "test_*.py" -v
node --test ./hajimi-memory/tests/memory-hook.test.mjs
node --test ./hajimi-memory/tests/panel-browser.mjs
```
