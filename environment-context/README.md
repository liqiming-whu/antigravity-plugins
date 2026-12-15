# 环境上下文 · Environment Context for Antigravity

为 Google Antigravity 提供**保持提示前缀稳定**的现实环境上下文注入：本地时间、时区、星期、天气（手动城市 + 三级提供方自动容错）、本机电量/电源状态与设备信息，附带**交互式 MCP App 设置面板**（侧边栏 + 左侧全局页）与 `/env` 技能命令。

移植并适配自 MIT 开源项目 [`dsh-environment-context`](https://github.com/liqiming-whu/dsh-environment-context) 与 [`claude-code-plugins/plugins/environment-context`](https://github.com/liqiming-whu/claude-code-plugins)。零第三方依赖，纯 Node.js ESM，即装即用。

---

## 核心特性

### 1. 保持前缀稳定的尾部追加注入（方案 A：智能节流）

- **不改写 `rules/AGENTS.md` / System Prompt**：所有环境快照均通过 `hooks.json` 的 `SessionStart` 与 `PreInvocation` (`invocationNum === 0`) 钩子，以 **append-only** 方式追加在会话轨迹末尾，避免高频改动已有系统提示前缀（实际 Prompt Cache 命中率由宿主与模型服务端决定）。
- **幂等去重与同轮保护**：显式消费首轮去重状态，严格跳过 `invocationNum > 0` 的工具循环子步骤，并对同一配置与自然日内已见步骤（采用区间压缩存储，支持任意长度连续步骤与最多 512 段非连续区间）的重复事件保持幂等。
- **完整替代快照语义**：每次有效更新均输出当前全部已启用字段的完整状态，并标注「以下为当前完整状态，取代此前的环境快照」；已写入对话历史的内容无法由插件撤回，但在后续更新中会以最新完整快照覆盖语义。
- **三种注入策略（面板随时切换）**：
  - **智能节流（`smart`，默认推荐）**：新会话 `SessionStart` 注入一次完整快照；后续仅当**天气变化、气温变化 ≥ 1.0°C、电源状态切换、电量变化 ≥ 5%（低电量 ≤ 20% 时 ≥ 3%）、数据可用性/新鲜度变化、跨自然日、配置更新**，或**距上次注入超过设定间隔（5–180 分钟，默认 15 分钟）**时才按变化触发完整快照，减少连续密集对话中的重复注入。
  - **每轮必注（`every_turn`）**：每条用户消息后追加完整环境快照。
  - **仅会话首轮（`session_start_only`）**：仅在新会话启动时注入一次，后续不再自动注入；中途可随时通过侧边栏「附加到下条消息」或调用 `env_get_snapshot` 按需读取。
- **非阻塞 Hook 与跨进程一致性**：`hook.mjs` 只读本地分离缓存（`weather-cache.json` / `system-cache.json`）；配置文件与缓存写入均使用跨进程排他锁、刷新代次与纯原子替换（损坏配置时保守静默，避免意外恢复启用）。

### 2. 跨平台采集与严格新鲜度语义

- **天气与地理编码**：Open-Meteo Geocoding + `Open-Meteo → MET Norway → wttr.in` 顺序容错（手动指定提供方时绝不静默切换）；超时与 1 MiB 体积上限覆盖完整流式读取过程；相同地点已有有效坐标时，地理编码失败不阻断天气刷新。
- **本机电量与设备**：
  - **Windows**：单次 PowerShell CIM（`Win32_ComputerSystem` / `Win32_OperatingSystem` / `Win32_Battery` / `TimeZoneInfo`），显式 UTF-8 并大小写不敏感地清除代理环境变量；保守区分充电中、已充满、已接通交流电源、部分充电、未充电与未知状态；
  - **macOS**：`pmset -g batt`、`scutil --get ComputerName`、`sysctl -n hw.model`；
  - **Linux**：读取 `/sys/class/power_supply/BAT*` 与主机信息（`Not charging` 不误标为充电中）。
- **过期不冒充现值**：天气超过 `weatherRefreshMinutes + 10 分钟`、电量超过 `15 分钟` 或出现超容差未来时间戳即视为过期并隐藏，在末尾注明「数据状态」；刷新失败但尚在宽限期内的天气标注「旧缓存」；电量采集失败绝不沿用旧值。

### 3. 交互式 MCP App 设置面板与隐私边界

- 通过 MCP App（SEP-1865 `ui://environment-context/panel.html`）同时提供右侧边栏（`aux_pane`）与左侧全局页（`global`），在支持 `updateModelContext` 的会话中支持一键附加最新快照。
- 严格区分**模型可见输出**与**面板私有视图**：`env_open_panel`、`env_get_snapshot`、`env_update_settings` 仅返回按开关过滤后的字段，绝不暴露已关闭的地点、设备或本机数据目录；4 个 `env_app_*` 面板工具仅对支持 MCP Apps 扩展的 UI 宿主注册并标记 `visibility: ["app"]`。

---

## 安装与升级

请在仓库根目录（或包含 `environment-context/plugin.json` 的目录）执行以下安全安装/升级命令：先校验源目录与清单、创建父目录，再通过暂存或原地安全覆盖部署，**绝不在确认新版本可用前删除旧安装**（无需 `npm install`）。

```powershell
# Windows (PowerShell)：先校验源清单并备份旧安装，再原地覆盖（兼容运行中目录占用），失败自动回滚
$ErrorActionPreference = 'Stop'
$src = "environment-context"
if (-not (Test-Path (Join-Path $src "plugin.json"))) { throw "请在包含 environment-context/plugin.json 的目录运行" }
$root = "$env:USERPROFILE\.gemini\config\plugins"
$dst = Join-Path $root "environment-context"
$bak = Join-Path $root (".environment-context.bak." + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $root | Out-Null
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
  Copy-Item -Recurse -Force (Join-Path $src "*") $dst -ErrorAction Stop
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
```

```bash
# macOS / Linux：先校验源清单，复制到唯一暂存目录校验通过后再备份切换，失败自动回滚不删旧安装
set -euo pipefail
src="environment-context"
if [ ! -f "$src/plugin.json" ]; then
  echo "请在包含 environment-context/plugin.json 的目录运行" >&2
  exit 1
fi
root="$HOME/.gemini/config/plugins"
dst="$root/environment-context"
mkdir -p "$root"
stage="$(mktemp -d "$root/.environment-context.staging.XXXXXX")"
bak="$root/.environment-context.bak.$$.$(date +%s)"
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
```

---

## 在独立 Custom Agent (`inheritCustomizations: false`) 中接入

如果你的自定义 Agent（`~/.gemini/config/agents/<name>/agent.md`）关闭了全局自定义继承（`inheritCustomizations: false`）以隔绝其他人设插件，又希望它同样拥有环境感知能力，可在其 YAML frontmatter 中按需显式声明依赖：

```yaml
# 方式 1：极简纯净版（仅静默注入环境快照，不挂载额外工具或技能）
hooks:
  - "../../plugins/environment-context/hooks.json"

# 方式 2：全功能版（注入环境快照 + MCP App 面板 + /env 技能）
plugins:
  - "../../plugins/environment-context"
```

---

## 开发与验证

需要 Node.js 20+：

```bash
node --test test/environment-context.test.mjs
```

---

## 许可

代码采用 [MIT](./LICENSE) 协议，部分天气提供方与格式化设计移植自 MIT 开源项目 `dsh-environment-context` 与 `claude-code-plugins`；天气数据来自 [Open-Meteo](https://open-meteo.com/)、[MET Norway](https://api.met.no/) 与 [wttr.in](https://wttr.in/)。
