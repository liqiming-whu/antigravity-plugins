# Persona Memory · 分角色本地离线长期记忆系统与侧边栏控制台

面向 **Google Antigravity Custom Agents** 的分角色、本地优先（Local-First）长期记忆引擎与原生侧边栏 MCP App 控制台。

> **Upstream Attribution**：本产品使用 [Horon](https://github.com/Dataojitori/horon)（Apache-2.0，含归属要求）作为只读上游概念图谱与 SQLite 存储引擎，详见 [`NOTICE`](./NOTICE)。
>
> **开源发布说明**：本目录为完整脱敏后的公开快照版（移除了个人角色设定与本机路径依赖），便于社区复用与参考；日常新特性与实验主要在作者私有环境迭代，后续按需同步公开版。

---

## 核心特性

1. **物理级多角色隔离（Zero Cross-Persona Leakage）**
   - 每个角色 profile 拥有独立 SQLite 数据库（默认位于 `~/.gemini/config/agent-data/persona-memory/profiles/<profile_id>/memory.db`，可通过 `PERSONA_MEMORY_HOME` 自定义）与独立 MCP 服务名（`--profile <profile_id>`）。
   - 对话工具绝不暴露 `db_path` 或 `persona_id` 参数；支持单进程并发锁（`RLock` + SQLite WAL + `busy_timeout=10000`）。
2. **硬隔离零外网请求（Zero Outbound HTTP）**
   - `persona_memory/horon_guard.py` 启动时自动清理继承的远程/云端环境变量（`HORON_REMOTE_KEY`、`HORON_*_API_KEY` 等），并拦截 Horon 内部所有外部 LLM/Embedding HTTP 路径。
   - 仅支持 `local-onnx`（纯本地 CPU 向量推理）或 `offline`（纯词法/别名/Tag/共读检索），零数据外发。
3. **可插拔纯 CPU ONNX 本地向量（0 GPU 显存占用）**
   - 桌面端推荐 **`Qwen3-Embedding-0.6B` INT8 ONNX**（`CPUExecutionProvider`，EOS + last-token pooling，不抢占本地 ComfyUI 等 GPU 显存，单次检索中位延迟约 40–65 ms）。
   - 同时内置 **`bge`** provider（适配 `BAAI/bge-base-zh-v1.5` / `bge-small-zh-v1.5` 等轻量模型）。
   - 向量编码自动融合「标题 + 触发书腰 + 正文前 360 字」；结合中文无空格长句实词补强、单调混合融合公式、以及按 `world` + `kind` + 技术词密度分层的防噪音降权（工作区日志在日常闲聊时降权，但日常感悟顺嘴提及写代码/开源绝不误伤）。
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

### 第 2 步：准备只读上游 Horon 与 Python 依赖（Python 3.12+ / 3.14）

```powershell
cd "$env:USERPROFILE\.gemini\config\plugins\persona-memory"

# 1) 浅克隆只读上游 Horon 到 vendor/horon（无需修改上游代码）
git clone --depth 1 https://github.com/Dataojitori/horon.git vendor/horon

# 2) 创建虚拟环境并安装依赖
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary :all: -r requirements.txt
# macOS / Linux: ./.venv/bin/python -m pip install -r requirements.txt
```

> **Windows 说明**：所有 `run_*.py` 启动器均由系统 `python` 执行并通过 `site.addsitedir()` 挂载 `.venv/Lib/site-packages`，可避免部分 Windows 文件夹安全策略拦截虚拟环境 `python.exe` 写入 `~/.gemini/config/agent-data/`。

### 第 3 步：（可选）下载本地 CPU ONNX 向量模型

- **离线零模型模式**：如果你暂不下载向量权重，初始化角色时传 `--mode offline` 即可直接启用关键词、无空格中文实词、别名、Tag、`boot` 锚点与共读关联检索。
- **推荐语义模式（`local-onnx`）**：将 `Qwen3-Embedding-0.6B` ONNX INT8 权重（`model_int8.onnx`、`tokenizer.json`、`config.json`、`tokenizer_config.json`、`special_tokens_map.json`）放入 `~/.gemini/config/plugins/persona-memory/models/qwen3-embedding-0.6b-onnx/`（或通过 `PERSONA_MEMORY_MODEL_DIR` 指向你的本地模型目录）。

### 第 4 步：初始化角色记忆库并挂载到 Custom Agent

```powershell
# 初始化一个隔离角色记忆库（如不使用向量模型，把 local-onnx 改为 offline）
python run_cli.py init-profile --profile example-companion --display-name "示例角色" --mode local-onnx
```

参考 [`examples/agent.md`](./examples/agent.md) 与 [`examples/hooks.json`](./examples/hooks.json) 将 `memory-<profile>` 和 `session-hook.mjs` 挂载到你自己的 `~/.gemini/config/agents/<name>/` 即可。

刷新 Antigravity 的 **Plugins / MCP Servers**（或重启一次桌面端），即可在左侧导航栏或右侧辅助栏 `+` 菜单直接打开 **记忆控制台**。

---

## 常用维护命令与评测

```powershell
# 查看状态与 SQLite 完整性
python run_cli.py status --profile <profile_id>

# WAL 安全在线备份与恢复
python run_cli.py backup --profile <profile_id>
python run_cli.py restore --profile <profile_id> --from <backup.db>

# 本地扫描重复、别名撞车与潜在偏好矛盾
python run_cli.py conflicts --profile <profile_id>

# 离线重算向量（--force 为全量重算）
python run_cli.py reindex-embeddings --profile <profile_id> --force

# 彻底遗忘某条记忆（清除正文、别名、向量、快照及审计表残留）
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
