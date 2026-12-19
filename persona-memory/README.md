# Persona Memory v2.2 · 分角色本地离线长期记忆系统与侧边栏控制台

面向 **Google Antigravity Custom Agents** 的零外部上游依赖、本地优先（Local-First）分角色长期记忆引擎与原生侧边栏 MCP App 控制台（同时作为 [`../hajimi-memory`](../hajimi-memory) 哈基米专属记忆屋的共享存储内核）。

> **v2.2 架构说明**：基于 Python 标准库 `sqlite3`（原生 **FTS5 中文 2-gram + ASCII 倒排索引**）与可选纯 CPU ONNX（`Qwen3-Embedding-0.6B` / `BGE`）自研原生存储内核，新增低延迟只读 IPC 主动线索召回（`shadow` / `inject`）、可选自动整理候选队列（`subagent` / 本机 Ollama / 外置 API）、单通道防漂移 MCP App 控制台 RPC 与精简 LLM 线缆载荷。
>
> **开源发布说明**：本目录为完整脱敏后的公开版本（移除了个人角色设定与本机路径依赖），便于社区复用与参考。

---

## 核心特性

1. **零外部上游依赖与单事务 ACID（Zero External Engine）**
   - 原生精简 SQLite Schema（`memories` / `memory_aliases` / `memory_tags` / `memory_fts` / `memory_embeddings` / `memory_transitions` / `memory_snapshots` / `memory_idempotency` / `memory_sessions` / `memory_kv` / `memory_audit_log`）。
   - 每次新建、修订、审校回滚或彻底遗忘（Hard Purge）均在**单一 SQLite 事务**中同步主表、别名、标签、FTS5 全文索引、向量、快照与审计日志，彻底杜绝半残孤儿记录。
   - 每个角色 profile 拥有独立 SQLite 数据库（默认位于 `~/.gemini/config/agent-data/persona-memory/profiles/<profile_id>/memory.db`，可通过 `PERSONA_MEMORY_HOME` 自定义）与独立 MCP 服务名（`--profile <profile_id>`），对话工具绝不暴露 `db_path` 或 `persona_id` 参数。
2. **架构级零外网请求（Zero Outbound HTTP）**
   - 引擎内部不存在任何第三方远程 LLM / Embedding / 遥测 HTTP 客户端，且不落盘原始对话用户/助手消息。
   - 仅支持 `local-onnx`（纯本地 CPU 单次向量推理）或 `offline`（纯 FTS5 / 别名 / Tag / 共读检索），引擎自身不向任何外部服务发送网络请求。
   - *隐私边界说明*：对话中由面向模型的 `memory_*` MCP 工具或 `session-hook.mjs` 返回给宿主的记忆摘要会正常进入宿主模型的对话上下文；而侧边栏控制台的 17 个 `visibility: ["app"]` 数据 RPC 仅在本地 UI 面板内流转，绝不暴露给任何 LLM。
3. **原生 SQLite FTS5 + 可插拔纯 CPU ONNX 混合检索（0 GPU 显存占用）**
   - 词法层采用 SQLite FTS5 `unicode61` 配合确定性中文 2-gram 与 ASCII 分词，无空格中文长句与精确词组均走 O(log N) 倒排索引。
   - 桌面端语义层推荐 **`Qwen3-Embedding-0.6B` INT8 ONNX**（`CPUExecutionProvider`，EOS + last-token pooling，0 显卡显存占用，单次写库严格仅计算一次富文本向量，中文评测 Top-1 100%、中位延迟约 43 ms）。
   - 同时内置 **`bge`** provider（适配 `BAAI/bge-base-zh-v1.5` / `bge-small-zh-v1.5` 等轻量模型），配合单调混合融合与按 `world` + `kind` + 技术词密度分层的防噪音降权（工作日志在日常闲聊时降权，日常情感感悟顺嘴提及写代码/开源零误伤）。
4. **缓存友好的轻量 Hook（`hooks/session-hook.mjs`）**
   - 纯零依赖 Node.js 脚本（~15 ms，不拉起 Python，不落盘原始聊天记录，不做强制续写）。
   - 仅在 `SessionStart`（新会话）或检测到 Antigravity `/compact` 生成新 `CHECKPOINT` 时注入一次轻提醒，所有普通回合返回 `{}`，保护 Prompt Cache 前缀命中率。
5. **原生 Antigravity 侧边栏 MCP App 控制台（零端口、模型隐身）**
   - 直接挂载至 Antigravity 左侧导航栏（`global`）与右侧辅助栏 `+` 菜单（`aux_pane`）。
   - 仅向模型暴露 1 个 0 参数入口工具 `pm_open_console`（绝不向对话上下文回传任何角色记忆正文），全部 17 个多角色数据读写、星图、冲突检查、快照审批/回滚、彻底遗忘（Hard Purge）与 WAL 在线备份恢复 RPC 均标 `visibility: ["app"]`，**对所有 AI 模型完全隐身**。
   - 另附独立本地回环 Web 控制台 `run_console.py`（仅监听 `127.0.0.1`，带随机一次性令牌 + `HttpOnly SameSite=Strict` Cookie + `X-CSRF-Token` + Host 白名单防 DNS Rebinding）。

---

## 快速安装（Windows / macOS / Linux）

### 第 1 步：复制到 Antigravity 插件目录

将本 `persona-memory` 目录复制到 `~/.gemini/config/plugins/persona-memory`：

```powershell
# Windows (PowerShell，在 antigravity-plugins 仓库根目录执行)
$dst = "$env:USERPROFILE\.gemini\config\plugins\persona-memory"
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item -Recurse -Force ".\persona-memory\*" $dst
```

```bash
# macOS / Linux
mkdir -p ~/.gemini/config/plugins/persona-memory
cp -R ./persona-memory/. ~/.gemini/config/plugins/persona-memory/
```

### 第 2 步：安装 Python 依赖（Python 3.12+ / 3.14，无需克隆任何外部仓库）

```powershell
cd "$env:USERPROFILE\.gemini\config\plugins\persona-memory"

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary :all: -r requirements.txt
# macOS / Linux: ./.venv/bin/python -m pip install -r requirements.txt
```

> **Windows 说明**：所有 `run_*.py` 启动器均由系统 `python` 执行并通过 `site.addsitedir()` 挂载 `.venv/Lib/site-packages`，可避免部分 Windows 文件夹安全策略拦截虚拟环境 `python.exe` 写入 `~/.gemini/config/agent-data/`。

### 第 3 步：（可选）下载本地 CPU ONNX 向量模型

- **离线零模型模式**：如果你暂不下载向量权重，初始化角色时传 `--mode offline` 即可直接启用原生 SQLite FTS5 中文全文检索、别名、Tag、`boot` 锚点与共读关联检索。
- **推荐语义模式（`local-onnx`）**：将 `Qwen3-Embedding-0.6B` ONNX INT8 权重（`model_int8.onnx`、`tokenizer.json`、`config.json`、`tokenizer_config.json`、`special_tokens_map.json`）放入 `~/.gemini/config/plugins/persona-memory/models/qwen3-embedding-0.6b-onnx/`（或通过 `PERSONA_MEMORY_MODEL_DIR` 指向你的本地模型目录）。

### 第 4 步：初始化角色记忆库并挂载到 Custom Agent

```powershell
# 初始化一个隔离角色记忆库（如不使用向量模型，把 local-onnx 改为 offline）
python run_cli.py init-profile --profile example-companion --display-name "示例角色" --mode local-onnx
```

> **从 v1.x 升级？** 内置无损迁移工具会自动生成并校验 `pre-v2-migration-*.db` 备份后再逐行核验升级：
> ```powershell
> python run_cli.py migrate-v1-to-v2 --all --dry-run
> python run_cli.py migrate-v1-to-v2 --all
> ```

参考 [`examples/agent.md`](./examples/agent.md) 与 [`examples/hooks.json`](./examples/hooks.json) 将 `memory-<profile>` 和 `session-hook.mjs` 挂载到你自己的 `~/.gemini/config/agents/<name>/` 即可。

刷新 Antigravity 的 **Plugins / MCP Servers**（或重启一次桌面端），即可在左侧导航栏或右侧辅助栏 `+` 菜单直接打开 **记忆控制台**。

---

## 常用维护命令与评测

```powershell
# 查看状态、FTS5 索引数与 SQLite 完整性
python run_cli.py status --profile <profile_id>

# WAL 安全在线备份与恢复（支持自动升级旧版 v1 备份）
python run_cli.py backup --profile <profile_id>
python run_cli.py restore --profile <profile_id> --from <backup.db>

# 本地扫描重复、别名撞车与潜在偏好矛盾
python run_cli.py conflicts --profile <profile_id>

# 离线重算向量（--force 为全量重算）或重建 FTS5 全文索引
python run_cli.py reindex-embeddings --profile <profile_id> --force
python run_cli.py rebuild-fts --profile <profile_id>

# 彻底遗忘某条记忆（单事务清除正文、别名、FTS5、向量、快照及审计表残留）
python run_cli.py purge --profile <profile_id> --id <id> --confirm-name "<精确标题>"

# 备用：独立本机回环浏览器控制台（127.0.0.1）
python run_console.py --port 8710 --open

# 运行离线中文情境召回评测基准（需已放置 ONNX 模型）
python eval/chinese_recall_eval.py
```

## 运行测试

```powershell
python -c "import os, site, sys, unittest; site.addsitedir('.venv/Lib/site-packages'); sys.path.insert(0, '.'); sys.exit(not unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.discover('tests')).wasSuccessful())"
node --test tests/session-hook.test.mjs
```
