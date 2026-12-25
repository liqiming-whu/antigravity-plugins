# 留声匣 · Voice Mailbox (Antigravity 多角色语音信箱)

为 **Google Antigravity** 打造的零依赖本地多角色语音插件。每个角色绑定一种专属声音，直连六类语音服务，在对话中直接渲染**内联语音波形播放器卡片**，并在左侧导航栏与右侧辅助栏提供原生 **SEP-1865 MCP App 留声匣面板**（收藏、按角色/分组筛选、全文检索、本地录音导入、中文译文与 Windows DPAPI 本机密钥加密）。

---

## 核心特性

- **一角一声 · 多角色音色管理**：为每个角色配置一种专属音色 ID（按服务商分别记住音色与可选独立模型，切换全局默认服务不串音、不丢配置）；支持一键扫描并选择导入本机已安装的 `*-persona` 人设插件（读取 `plugin.json` 的名称字段）与主角色 Custom Agent（仅读取 `agents/<name>/agent.md` 与 `agents/<name>.md` 的 YAML frontmatter 头部元数据，不读取提示词正文，不触碰对话日志或记忆库）。
- **对话原地内联播放**：调用 `voice_speak` 合成语音后，支持 MCP App 的客户端会在对话流中原地渲染紧凑波形语音卡片（播放/暂停、±15s、倍速、单条循环、收藏、下载、可折叠文字稿与语气标签显隐），音频通过 App-only RPC 分片加载，**零音频体积进入大模型上下文**；非 UI 客户端（如 `agy` CLI）则直接返回本地音频路径。
- **原生侧边栏留声匣 + 本机浏览器兜底**：在 Antigravity 左侧栏或右侧辅助栏 `+` 菜单直接打开「留声匣」全功能界面（松林 / 海盐 / 陶土 / 藤花 / 夜幕五套主题，未手选时自动跟随宿主深浅色），也支持通过 `node src/cli.mjs open` / `serve` 在本机浏览器打开。
- **Desktop 与 `agy` CLI 共享主库**：自动将 `agy` CLI 默认的 `${PLUGIN_DATA}` 路径归一化至桌面端规范目录（`~/.gemini/antigravity/plugin_data/voice-mailbox`），角色配置、语音记录与加密密钥两端互通。
- **零 npm 依赖与纵深安全边界**：基于 Node.js 22.13+ 内置 `node:sqlite`、`http/https`、`WebSocket` 实现；音频容器逐帧/逐块校验；跨站与非回环请求均执行 IANA IPv4/IPv6 连接期公网 DNS 校验防 SSRF；SQLite 活跃租约锁 + 失败不确定状态拦截降低并发重复计费风险（绝不自动重试计费请求）；单角色锁定（`VOICE_MAILBOX_ALLOWED_CHARACTER`）在 MCP、App RPC、HTTP 与 CLI 共享业务层统一强制执行。

---

## 密钥存储与安全边界说明

- **Windows DPAPI 加密落盘**：通过当前用户 DPAPI 加密后存入本机 SQLite，绝不以明文入库、绝不出现在命令行参数、URL 或公开接口响应中。
- **更换服务地址/区域自动停用旧凭据**：修改自定义/兼容/翻译服务地址或 MiniMax/千问区域与业务空间时，不仅清除已存加密密钥，还会自动暂停对应服务的环境变量自动回退，直到你明确保存新密钥或勾选重新允许当前地址使用环境变量。
- **输入渠道选择**：
  - 在 Antigravity 侧边栏 MCP App 面板中保存密钥时，密钥经由本机宿主 `app`-only RPC 通道传给本地 MCP 进程加密保存（对大模型隐藏）。
  - 若希望对长期密钥实现**零宿主桥接经手**，可直接配置对应服务环境变量，或运行 `node src/cli.mjs open` 通过带随机会话令牌的纯本机 HTTP 设置页保存。

---

## 安装

需要本地 **Node.js 22.13+**（推荐当前 LTS），无需执行 `npm install`。

将本目录复制到 Antigravity 全局插件目录 `~/.gemini/config/plugins/voice-mailbox/`：

```powershell
# Windows (PowerShell)
New-Item -ItemType Directory -Force "$env:USERPROFILE\.gemini\config\plugins" | Out-Null
Copy-Item -Recurse -Force ".\voice-mailbox" "$env:USERPROFILE\.gemini\config\plugins\voice-mailbox"
```

```bash
# macOS / Linux
mkdir -p ~/.gemini/config/plugins
cp -R ./voice-mailbox ~/.gemini/config/plugins/voice-mailbox
```

重启或刷新 MCP 服务后，即可在左侧栏 / 右侧辅助栏看到「**留声匣**」，或在对话中说「打开留声匣」。

---

## 支持的六类语音服务与翻译服务

| 服务 | 默认模型与接入方式 | 环境变量 |
| :--- | :--- | :--- |
| **ElevenLabs** | 默认 `eleven_v4_turbo`（Text to Dialogue WebSocket）；`eleven_v4` / `eleven_v3` 等走标准 HTTP | `ELEVENLABS_API_KEY` |
| **MiniMax** | `speech-2.8-hd`，同步接口，支持中国大陆与国际站，解码十六进制音频 | `MINIMAX_API_KEY` |
| **通义千问** | `qwen3-tts-flash`，默认音色 `Cherry`，可选百炼业务空间 ID（单条 ≤ 600 字符） | `DASHSCOPE_API_KEY` |
| **MOSS** | `moss-tts-1.5-flash`，单人语音接口，通过音频 URL 交付 | `MOSS_TTS_API_KEY` |
| **OpenAI 兼容** | 填写完整 `/v1/audio/speech` 类地址，可直连免密本机回环 TTS 服务 | `VOICE_MAILBOX_COMPAT_KEY` |
| **自定义 HTTP** | 自填 HTTPS/本机 HTTP 地址、GET/POST、JSON 模板（参数值含 `$text`，可选 `$voice` / `$model`）、鉴权头与返回路径（`binary` / `url` / `base64` / `hex`） | `VOICE_MAILBOX_HTTP_KEY` |
| **中文翻译（可选）** | 兼容 OpenAI Chat Completions 接口，支持固定译名表与原文缓存 | `VOICE_MAILBOX_TRANSLATE_KEY` |

---

## 独立 Custom Agent 单角色隔离（可选）

为独立角色在 `mcpServers` 中启动单独的留声匣实例，并设置以下环境变量。该实例只允许访问指定角色的记录，省略 `character` 时自动使用锁定 ID，指定其他角色或修改全局服务配置都会被拒绝。

```yaml
env:
  VOICE_MAILBOX_ALLOWED_CHARACTER: "your-character-id"
```

锁定实例默认复用全局插件的本地语音库、音色和密钥，保留面板和内联播放器，自动隐藏重复的侧边栏入口。锁定只约束该实例。启用 `inheritMcp: true` 时，请在角色指令中明确只调用独立实例，禁止调用继承的全局服务。

---

## 命令行与测试

在 `voice-mailbox/` 目录下可运行：

```sh
node src/cli.mjs help
node src/cli.mjs status
node src/cli.mjs characters
node src/cli.mjs open
node src/cli.mjs serve
node src/cli.mjs import "sample.mp3" --character default --title "示例录音" --favorite
node src/cli.mjs speak --character default --text "你好，欢迎使用留声匣。"
```

运行全量自动化测试（全部使用本地夹具与回环模拟服务，不消耗任何付费额度）：

```sh
node --test test/voice-mailbox.test.mjs
```

---

## 许可

[MIT](LICENSE)
