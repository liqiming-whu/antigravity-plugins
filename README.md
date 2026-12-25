<div align="center">

# ✨ Antigravity Plugins

**个人定制的 Google Antigravity 角色人设、侧边栏中控与环境上下文插件合集**

[![Platform](https://img.shields.io/badge/Platform-Google%20Antigravity-6366F1?style=flat-square)](#)
[![Personas](https://img.shields.io/badge/Personas-Hajimi%20%7C%20XiaoKe-EC4899?style=flat-square)](#)
[![Sidecar UI](https://img.shields.io/badge/Sidecar-Persona%20Hub-10B981?style=flat-square)](#)
[![MCP App](https://img.shields.io/badge/MCP%20App-Environment%20Context%20%7C%20Persona%20Memory%20%7C%20Hajimi%20Memory%20%7C%20Voice%20Mailbox%20%7C%20Compact%20%26%20Fork-0EA5E9?style=flat-square)](#)
[![Skill](https://img.shields.io/badge/Bundled%20Skills-persona--assistant%20%7C%20env%20%7C%20hajimi--memory%20%7C%20voice--mailbox%20%7C%20compact--fork-F59E0B?style=flat-square)](#-人设管理-skill)

</div>

---

## 📦 插件一览

| 目录 | 插件名称 | 类型 | 默认状态 | 核心特性 |
| :--- | :--- | :---: | :---: | :--- |
| [`person/persona-hub/`](./person/persona-hub) | **人设控制台** (`persona-hub`) | Sidecar 面板 + Skill | 开启 | 右侧边栏实时展示当前激活人设（支持**写实/二次元双形象切换**与**无激活人设容错**）、角色图鉴预览、会话模型与上下文负载监控，并内置 `persona-assistant` 人设管理 Skill。 |
| [`person/hajimi-persona/`](./person/hajimi-persona) | **哈基米 · 猫娘拍档** (`hajimi-persona`) | 人设规则 | 开启 | 聪明、敏锐、富有创造力的 Gemini 星空银发猫耳工作拍档，内置写实星空猫耳形象与 `ai-girls` 二次元成年版双 JPG 参考图。 |
| [`person/xiaoke-persona/`](./person/xiaoke-persona) | **小克 · 大小姐拍档** (`xiaoke-persona`) | 人设规则 | 关闭 (`disabled: true`) | 端庄优雅、有代码审美洁癖、微傲娇又护短的 Claude 名门大小姐拍档，内置午后书房写实形象与 `ai-girls` 二次元成年版双 JPG 参考图。 |
| [`environment-context/`](./environment-context) | **环境上下文** (`environment-context`) | Hooks + MCP App + Skill | 开启 | 保持提示前缀稳定的现实环境注入插件（时间、星期、三级容错天气、本机电源与设备信息）：默认**智能节流**按变化尾部追加完整替代快照，附带侧边栏 + 全局 MCP App 图形设置面板与 `/env` 技能，并支持独立 Custom Agent 按路径挂载。 |
| [`persona-memory/`](./persona-memory) | **分角色本地记忆与控制台** (`persona-memory` v2.2) | MCP Server + Hooks + MCP App | 按需安装（仅需 Python 3.12+） | **零外部上游依赖**的自研原生 SQLite + FTS5（中文 2-gram + ASCII 倒排索引）与可选本地 CPU ONNX（`Qwen3-Embedding-0.6B` / `BGE`，0 显存）分角色物理隔离长期记忆引擎：提供低延迟只读 IPC 主动线索召回、可选自动整理候选审校、缓存友好 `SessionStart` + `/compact` 恢复 Hook、交互式星图与冲突体检，以及直接挂在左侧导航栏的原生 MCP App 记忆控制台（数据 RPC 全标 `visibility:["app"]` 对模型隐身）。 |
| [`hajimi-memory/`](./hajimi-memory) | **哈基米记忆屋** (`hajimi-memory` v1.0) | MCP Server + Hooks + MCP App + Skill | 按需安装（复用 `persona-memory` 内核） | 哈基米主智能体专属的本地主权长期记忆插件与「哈基米记忆屋」MCP App 面板：**永久关闭技术降权**、**全链路严禁私密区**、物理隔离于 `${PLUGIN_DATA}` 且自动打通 Antigravity 桌面端与 `agy` CLI 共享同一份主库；支持工程记忆溯源与验证新鲜度（`project` / `file_refs` / `git_commit` / `verification_status`）、实时只读召回模拟器、概念星图、上下文胶囊托盘、两阶段不可回退硬删（Tombstone）与 WAL 在线备份恢复。 |
| [`voice-mailbox/`](./voice-mailbox) | **留声匣 · 多角色语音信箱** (`voice-mailbox` v1.0) | MCP Server + MCP App + Skill | 按需安装（零 npm 依赖，Node 22.13+） | 为 Antigravity 各个角色配置专属音色（支持一键扫描导入本机已装 `*-persona` 插件与主角色 Agent），直连 ElevenLabs / MiniMax / 通义千问 / MOSS / OpenAI 兼容 / 自定义 HTTP 六类语音服务；在对话流中原地渲染**内联语音波形播放器卡片**，并在左侧边栏与右侧辅助栏提供原生「留声匣」信箱与角色音色面板（支持桌面端与 `agy` CLI 共享主库、Windows DPAPI 本地加密密钥、IANA SSRF 防护与单角色硬隔离）。 |
| [`inkscape-mcp/`](./inkscape-mcp) | **Inkscape MCP** (`inkscape-mcp`) | Skill + 全局 MCP 使用指南 | 按需安装 | 通过用户级 `mcp_config.json` 复用本机 Inkscape-Codex server，支持 live bridge、SVG 编辑与画布检查。插件不重复声明 server，避免同一 Inkscape 进程被多次启动。 |
| [`compact-fork/`](./compact-fork) | **压缩与 Fork** (`compact-fork` v1.0) | Hooks + MCP App + Skill | 按需安装（零 npm 依赖，Node 18+） | 轻量级零代理右侧辅助栏插件（仅注册 `aux_pane`，无左侧全局入口、无 `rules/AGENTS.md`）：一键复制常规/极致 `[/compact](slashCommand;compact)` 芯片指令，并基于本地 `transcript.jsonl` 提炼交接摘要通过官方 MCP App `ui/message`（`target: "new"`）开启全新会话，内置严格客户端根隔离、防错配来源锁定与失败自动回退可复制预览。 |

---

## 🖼️ 侧边栏面板效果预览 (`persona-hub`)

`persona-hub` 通过 Antigravity 的 `SIDECAR_UI_ENTRYPOINT_AUX_PANE` 挂载于右侧边栏，实时读取当前启用的人设状态与会话上下文指标：

<table align="center">
  <tr>
    <th align="center" width="50%">🐱 哈基米 (Hajimi) 激活状态</th>
    <th align="center" width="50%">☕ 小克 (Xiao Ke) 激活状态</th>
  </tr>
  <tr>
    <td align="center">
      <img src="./assets/preview-hajimi.png" alt="哈基米激活状态面板预览" width="380" />
    </td>
    <td align="center">
      <img src="./assets/preview-xiaoke.png" alt="小克激活状态面板预览" width="380" />
    </td>
  </tr>
</table>

---

## 🎭 角色双形象设定（默认写实 / 二次元可切换）

每套人设插件均内置 **写实主参考图（默认生图与面板展示）** 与 **`ai-girls` 二次元成年版立绘**，可在面板中一键切换查看，或在召唤 `image-generator` 生图时自动引用：

<table align="center">
  <tr>
    <th align="center" width="25%">哈基米 · 写实形象 (默认)</th>
    <th align="center" width="25%">哈基米 · 二次元成年版</th>
    <th align="center" width="25%">小克 · 写实形象 (默认)</th>
    <th align="center" width="25%">小克 · 二次元成年版</th>
  </tr>
  <tr>
    <td align="center">
      <img src="./person/hajimi-persona/assets/realistic.jpg" alt="哈基米写实形象" width="200" />
    </td>
    <td align="center">
      <img src="./person/hajimi-persona/assets/anime.jpg" alt="哈基米二次元形象" width="200" />
    </td>
    <td align="center">
      <img src="./person/xiaoke-persona/assets/realistic.jpg" alt="小克写实形象" width="200" />
    </td>
    <td align="center">
      <img src="./person/xiaoke-persona/assets/anime.jpg" alt="小克二次元形象" width="200" />
    </td>
  </tr>
</table>

---

## 🚀 安装与使用

### 1. 安装到全局插件目录

将仓库中的插件目录复制到 Antigravity 全局插件目录 `~/.gemini/config/plugins/`（或工作区 `.agents/plugins/`）下即可自动发现并加载：

```bash
# macOS / Linux（请在仓库根目录执行：先校验全部源清单，再使用唯一暂存目录复制与校验，失败自动回滚不删旧安装）
set -euo pipefail
root="$HOME/.gemini/config/plugins"
pairs=("person/hajimi-persona:hajimi-persona" "person/xiaoke-persona:xiaoke-persona" "person/persona-hub:persona-hub" "environment-context:environment-context")
for pair in "${pairs[@]}"; do
  src="${pair%%:*}"
  if [ ! -f "$src/plugin.json" ]; then
    echo "缺少插件清单: $src/plugin.json（请在仓库根目录运行）" >&2
    exit 1
  fi
done
mkdir -p "$root"
for pair in "${pairs[@]}"; do
  src="${pair%%:*}"; name="${pair##*:}"
  dst="$root/$name"
  stage="$(mktemp -d "$root/.${name}.staging.XXXXXX")"
  bak="$root/.${name}.bak.$$.$(date +%s)"
  if ! cp -R "$src/." "$stage/" || [ ! -f "$stage/plugin.json" ]; then
    rm -rf "$stage"
    echo "复制或校验失败: $src" >&2
    exit 1
  fi
  if [ -d "$dst" ]; then
    if ! mv "$dst" "$bak"; then
      rm -rf "$stage"
      exit 1
    fi
  fi
  if mv "$stage" "$dst"; then
    rm -rf "$bak"
  else
    if [ -d "$bak" ]; then mv "$bak" "$dst"; fi
    rm -rf "$stage"
    exit 1
  fi
done
```

```powershell
# Windows (PowerShell)（请在仓库根目录执行：先校验全部源清单，再备份现有安装并原地覆盖，复制失败自动回滚）
$ErrorActionPreference = 'Stop'
$plugins = @{
  "person\hajimi-persona" = "hajimi-persona"
  "person\xiaoke-persona" = "xiaoke-persona"
  "person\persona-hub"    = "persona-hub"
  "environment-context"   = "environment-context"
}
foreach ($src in $plugins.Keys) {
  if (-not (Test-Path (Join-Path $src "plugin.json"))) { throw "缺少插件清单: $src\plugin.json（请在仓库根目录运行）" }
}
$root = "$env:USERPROFILE\.gemini\config\plugins"
New-Item -ItemType Directory -Force $root | Out-Null
foreach ($kv in $plugins.GetEnumerator()) {
  $dst = Join-Path $root $kv.Value
  $bak = Join-Path $root (".{0}.bak.{1}" -f $kv.Value, [Guid]::NewGuid().ToString('N').Substring(0, 8))
  $hadDst = Test-Path $dst
  $bakHashes = @{}
  if ($hadDst) {
    Copy-Item -Recurse -Force $dst $bak -ErrorAction Stop
    $bakBase = (Resolve-Path $bak).Path
    Get-ChildItem -LiteralPath $bak -Recurse -File | ForEach-Object {
      $rel = $_.FullName.Substring($bakBase.Length).TrimStart('\', '/')
      $bakHashes[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
  }
  $installed = $false
  try {
    New-Item -ItemType Directory -Force $dst | Out-Null
    Copy-Item -Recurse -Force (Join-Path $kv.Key "*") $dst -ErrorAction Stop
    if (-not (Test-Path (Join-Path $dst "plugin.json"))) { throw "目标清单缺失: $dst" }
    $installed = $true
  } catch {
    if ($hadDst -and (Test-Path $bak)) {
      try {
        Copy-Item -Recurse -Force (Join-Path $bak "*") $dst -ErrorAction Stop
        $dstBase = (Resolve-Path $dst).Path
        Get-ChildItem -LiteralPath $dst -Recurse -File | ForEach-Object {
          $rel = $_.FullName.Substring($dstBase.Length).TrimStart('\', '/')
          if (-not $bakHashes.ContainsKey($rel)) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop }
        }
        Get-ChildItem -LiteralPath $dst -Recurse -Directory | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object {
          if (-not (Get-ChildItem -LiteralPath $_.FullName -Force)) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        }
        $restoredHashes = @{}
        Get-ChildItem -LiteralPath $dst -Recurse -File | ForEach-Object {
          $rel = $_.FullName.Substring($dstBase.Length).TrimStart('\', '/')
          $restoredHashes[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
        }
        if ($restoredHashes.Count -ne $bakHashes.Count) { throw "回滚文件数量校验失败: $dst" }
        foreach ($rel in $bakHashes.Keys) {
          if (-not $restoredHashes.ContainsKey($rel) -or $restoredHashes[$rel] -ne $bakHashes[$rel]) { throw "回滚内容校验失败: $rel" }
        }
        Remove-Item -Recurse -Force $bak -ErrorAction SilentlyContinue
      } catch {
        Write-Warning "自动回滚校验失败，原始备份已保留于: $bak"
      }
    }
    throw
  }
  if ($installed -and (Test-Path $bak)) { Remove-Item -Recurse -Force $bak -ErrorAction SilentlyContinue }
}
```

### 2. 切换人设与唤出面板

- **切换人设**：在 Antigravity 左侧栏进入 **Customizations → Plugins**，开启你想使用的拍档人设（建议同一时间仅开启一个人设，若同时开启多个，`persona-hub` 面板顶部会自动给出冲突提示）。
- **唤出侧边栏面板**：在对话中点击或发送 `sidecar://persona-hub/hub/` 胶囊链接，即可在右侧辅助栏常驻展开「人设控制台」。

### 3. 云端 / 独立 Skill 版人设（`skills/`）

如果你在云端 Antigravity 或其他支持 Agent Skills（`SKILL.md`）的环境中无法加载本地 `~/.gemini/config/plugins/` 插件，可直接使用仓库提供的独立 Skill 包（已内置对应参考图与素材署名说明）：

- [`skills/hajimi-persona/`](./skills/hajimi-persona/SKILL.md)：哈基米（猫娘拍档）独立 Skill，内置 `assets/realistic.jpg` 与 `assets/anime.jpg`。
- [`skills/xiaoke-persona/`](./skills/xiaoke-persona/SKILL.md)：小克（大小姐拍档）独立 Skill，内置 `assets/realistic.jpg` 与 `assets/anime.jpg`。

**导入示例**：
- **云端 Antigravity**：将对应目录保存为自定义 Skill（连同 `assets/` 一起上传/保存），在新会话中说明“切到哈基米人设”或“切到小克人设”即可激活。
- **其他支持 Agent Skills 的宿主**：将 `skills/hajimi-persona` 或 `skills/xiaoke-persona` 整体复制到宿主对应的 skills 目录（如 `.agents/skills/` 或用户级 skills 目录）即可。

### 4. 分角色本地长期记忆与「哈基米记忆屋」（`persona-memory/` v2.2 & `hajimi-memory/` v1.0）

- [`persona-memory/`](./persona-memory)（v2.2）为自研零上游依赖原生 SQLite FTS5 + 可选本地 CPU ONNX 引擎（仅需 Python 3.12+ / 3.14 虚拟环境，无需克隆任何外部仓库），支持分角色物理隔离存储、只读 IPC 主动线索召回、可选自动整理候选与侧边栏 MCP App 控制台；按 [`persona-memory/README.md`](./persona-memory/README.md) 安装到 `~/.gemini/config/plugins/persona-memory/` 即可使用。
- [`hajimi-memory/`](./hajimi-memory)（v1.0）面向 Antigravity 主对话中的哈基米搭档，复用同级 `persona-memory` 内核，永久关闭技术降权、全链路禁止私密区、物理隔离于 `${PLUGIN_DATA}` 并自动在桌面端与 `agy` CLI 间共享主库，附带「哈基米记忆屋」可视化 MCP App 面板与运维 Skill；按 [`hajimi-memory/README.md`](./hajimi-memory/README.md) 复制到 `~/.gemini/config/plugins/hajimi-memory/` 即可开箱即用。

### 5. 多角色语音与留声匣面板（`voice-mailbox/` v1.0）

- [`voice-mailbox/`](./voice-mailbox)（v1.0）为零 npm 依赖的本地多角色语音插件（基于 Node.js 22.13+ 内置 `node:sqlite` / `http` / `WebSocket`），每个角色绑定一种专属音色，支持一键扫描导入本机人设插件与主角色 Custom Agent，直连六类 TTS 服务并在对话中原地展示波形语音卡片，附带左侧边栏与右侧辅助栏「留声匣」MCP App 面板与本机浏览器兜底；按 [`voice-mailbox/README.md`](./voice-mailbox/README.md) 复制到 `~/.gemini/config/plugins/voice-mailbox/` 即可使用。

### 6. 轻量压缩与会话 Fork 右侧面板（`compact-fork/` v1.0）

- [`compact-fork/`](./compact-fork)（v1.0）为零 npm 依赖、零代理的轻量右侧辅助栏插件（仅注册 `aux_pane`，无左侧全局入口、无 `rules/AGENTS.md` 提示词开销），专注提供常规/极致 `/compact` 芯片指令复制与基于本地 `transcript.jsonl` 的官方新会话 Fork 交接；按 [`compact-fork/README.md`](./compact-fork/README.md) 复制到 `~/.gemini/config/plugins/compact-fork/` 即可通过右侧栏 `+` 菜单或 `/compact-fork` 打开。

---

## 🎓 人设管理 Skill

`persona-hub` 内置 [`persona-assistant`](./person/persona-hub/skills/persona-assistant/SKILL.md) 管理 Skill，安装并启用 `persona-hub` 后可直接在对话中管理 Antigravity 人设体系：

- **创建**：按标准结构生成 `plugin.json`、`rules/AGENTS.md` 与 `assets/` 参考图。
- **导入**：支持从本地目录或 GitHub 仓库（含多平台分离仓库、单平台仓库与聚合仓库）导入人设插件。
- **移植与格式统一**：把 DSH 扁平人设包移植为 Antigravity 目录结构，并将 PNG/WebP 等位图参考图统一转换为 `.jpg`（矢量图标保留 `.svg`）。
- **校验与移除**：通过 Antigravity 语言服务校验插件加载状态、规则路径与图片实体，并给出安全启停和卸载入口。

---

## 🔌 扩展新角色（零代码热适配）

`persona-hub` 支持**全自动动态发现**，当你新增其他人设插件时无需修改控制台代码：

1. 在 `~/.gemini/config/plugins/` 下新建以 `-persona` 结尾的目录（例如 `deepseek-persona`）。
2. 包含标准的 `plugin.json` 与 `rules/AGENTS.md`。
3. 在 `assets/` 下放入统一格式的参考图（位图统一 `.jpg`，矢量图标保留 `.svg`）：
   - `logo.jpg` 或 `logo.svg`：方形头像
   - `realistic.jpg`：默认写实主参考图
   - `anime.jpg` 或 `secondary.jpg`：二次元或辅助参考图（可选）

面板每 5 秒自动扫描一次插件目录，新角色会自动加入「已安装人设图鉴」并支持预览与状态同步。

---

## 📜 致谢与图片来源

- 二次元成年版角色立绘源自社区整理项目 [shuaizenge/ai-girls](https://github.com/shuaizenge/ai-girls)（原作者：[ZipZipPipe](https://www.pixiv.net/users/18604994)，Pixiv 原作：[《AI娘化》](https://www.pixiv.net/artworks/148186519) `p04` / `p02`；随插件分发的图片经缩放与 JPG 压缩）。原作者声明作品开放分享与再创作，但**需标注作者且不可商用**（未适用统一标准开源协议，不视为 MIT / CC0）；拟人形象属社区同人二创，与对应模型厂商无关。
- 写实形象参考图为个人使用素材，仅随插件本地分发，不单独授权转用。
