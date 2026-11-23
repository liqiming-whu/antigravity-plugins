---
name: persona-assistant
description: >-
  Manage Google Antigravity persona plugins (*-persona) alongside persona-hub:
  create new personas, import from local directories or GitHub repositories,
  port DSH personas to Antigravity layout, convert bitmap reference images to JPG,
  verify plugin discovery and rules, and safely disable or remove personas.
  Use when the user asks to add, import, create, port, validate, update, or remove a persona plugin.
---

# Persona Assistant — Antigravity 人设管理操作手册

> 本 Skill 由 `persona-hub`（人设控制台）内置，用于**指导并执行** Google Antigravity 人设插件的创建、导入、移植、图片规范化、校验与移除。
> 核心约定：人设目录名必须以 `-persona` 结尾；全局插件安装目录为 `~/.gemini/config/plugins/<name>-persona`（也可按需安装到工作区 `.agents/plugins/<name>-persona`）。

---

## 0. 前置检查（每次操作前先盘点一次）

先通过 Antigravity 本地语言服务盘点当前已安装的插件与人设状态（**务必通过 `jq` 过滤输出**，避免把每个插件的完整 `SKILL.md` 内联进上下文）：

```bash
cat > /tmp/lsrpc.sh <<'EOF'
: "${ANTIGRAVITY_LS_ADDRESS:=localhost:5387}"
lsrpc() {
  curl -sS -X POST \
    "http://${ANTIGRAVITY_LS_ADDRESS}/exa.language_server_pb.LanguageServerService/$1" \
    -H "Content-Type: application/json" \
    -H "x-codeium-csrf-token: ${ANTIGRAVITY_CSRF_TOKEN}" \
    -d "$2"
}
EOF

# 若当前有活跃工作区，可替换为 '{"workspaceUris":["file:///path/to/workspace"]}'；否则传 '{}'
source /tmp/lsrpc.sh && lsrpc GetAllPlugins '{}' | jq '[.plugins[] | {
  name,
  dir: (.path | split("/") | last),
  disabled: (.disabled // false),
  isGlobal,
  skills: [.skills[]?.name],
  rules: [.rules[]?.absolutePath]
}]'
```

- **记住 `dir` 才是链接主键**：所有 `customization://<dir>` 链接必须使用安装目录名 `dir`（路径最后一段），不要用 `plugin.json` 的 `name` 猜测。
- **人设启停与切换**：在 Antigravity 中不要手改 `~/.gemini/config/config.json`，也不要从终端调用受限的写状态 RPC（`JetboxWriteState` / `DeletePlugin` / `InstallCustomization`）。需要启用、关闭或卸载插件时，在回复中给出 `[<显示名>](customization://<dir>)` 链接，由用户在 Customizations 页面一键切换（即时生效，无需重启）。
- **唤出控制台**：若 `persona-hub` 已启用，可通过 `[人设控制台](sidecar://persona-hub/hub/)` 在右侧辅助栏打开面板。

---

## 1. 从 GitHub 或本地导入

### 1.1 拉取仓库（`gh` 优先，自动带凭据）

```bash
gh --version >/dev/null 2>&1 && gh auth status >/dev/null 2>&1 \
  && gh repo clone <owner>/<repo> -- <target-dir> --depth 1 \
  || git clone --depth 1 https://github.com/<owner>/<repo>.git <target-dir>
```

- **私有仓库**：`gh` 已登录时可直接拉取；没有 `gh` 时依赖本机已配置的 Git 凭据（HTTPS credential manager 或 SSH key）。
  遇到 `could not read Username for 'https://github.com'` / `Permission denied (publickey)` 时，提示用户执行 `gh auth login` 或改用已配置的 SSH remote，**绝不**让用户把 token 贴在对话里。
- 私有仓库内容**不得**复制进公开仓库。

### 1.2 结构识别（三种布局）

```bash
find <target-dir> -maxdepth 4 \( -name plugin.json -o -name AGENTS.md \) | sort
```

| 布局 | 特征 | 取哪个目录 |
| :-- | :-- | :-- |
| A 多平台分离 | 顶层同时有 `antigravity/` 与 `dsh/` | 取 `antigravity/*-persona`（**不要**把 `dsh/` 那份未经改造直接装进 Antigravity） |
| B 单平台标准 | `plugin.json` + `rules/AGENTS.md` + `assets/`（或 DSH 扁平布局） | Antigravity 标准布局直接整理安装；DSH 扁平布局先按第 3 节移植 |
| C 聚合仓库 | `person/*-persona` 多个子目录 | 按用户指定的子目录安装 |

判断 Antigravity 可用性的必要条件：**目录名以 `-persona` 结尾 + 根目录有 `plugin.json` + `rules/AGENTS.md` 存在**。

### 1.3 安装到全局插件目录

先按第 3.3 节整理图片格式，再安装到 `~/.gemini/config/plugins/`：

```bash
mkdir -p ~/.gemini/config/plugins
rm -rf ~/.gemini/config/plugins/<name>-persona
cp -r <源目录> ~/.gemini/config/plugins/<name>-persona
```

> 安装前先对照第 0 节盘点结果，避免 `plugin.json` 中的 `name` 与已有插件重名（重名会导致其中一个被静默丢弃）。

---

## 2. 校验清单（装完必须逐条过）

```bash
D=~/.gemini/config/plugins/<name>-persona
ls -la "$D" "$D/rules" "$D/assets"                         # 必须有 plugin.json、rules/AGENTS.md、assets/
node -e "const j=require('$D/plugin.json');console.log('name=',j.name,'logo=',j.logo,'disabled=',!!j.disabled)"
find "$D/assets" -type f \( -iname '*.png' -o -iname '*.webp' -o -iname '*.bmp' \)  # 应无输出
grep -nE "([A-Za-z]:\\\\|/Users/[^/]+/|/home/[^/]+/|\{\{(REALISTIC|SECONDARY)_IMAGE_PATH\}\}|\.dsh/|DSH 人设控制台)" "$D/rules/AGENTS.md"  # 应无输出
```

| 检查项 | 通过标准 | 不通过怎么办 |
| :-- | :-- | :-- |
| 目录与清单 | 目录名为 `<name>-persona`；`plugin.json` 含 `name`（与目录名一致最佳）、`description`、`logo` | 补齐字段；不添加未知顶层字段 |
| 角色规则 | `rules/AGENTS.md` 存在且无 YAML frontmatter，顶部含优先级与多人设冲突提醒 | 移动或补齐 `rules/AGENTS.md` |
| 图标路径 | `plugin.json` 的 `logo` 使用相对路径（如 `assets/logo.jpg` 或 `assets/logo.svg`）且文件存在 | 修正路径或补齐图标文件 |
| 图片实体 | 位图统一使用 `.jpg`（推荐 `logo.jpg`、`realistic.jpg`、`anime.jpg` / `secondary.jpg`），矢量图保留 `.svg` | 将 PNG/WebP 等位图转换为 JPG 并更新引用（见第 3.3 节） |
| 路径与词汇 | 无作者本机硬编码路径（`C:\`、`/Users/xxx/`），无残留 DSH 占位符（`{{...}}`） | 按第 3.2 节替换为 Antigravity 标准写法 |

---

## 3. 从 DSH 移植到 Antigravity

当源人设来自 `~/.dsh/personas/<name>-persona` 或 DSH 扁平包时，按以下三步移植：

### 3.1 目录改造

```bash
SRC=~/.dsh/personas/<name>-persona
DST=~/.gemini/config/plugins/<name>-persona
mkdir -p "$DST/rules" "$DST/assets"
cp "$SRC/plugin.json" "$DST/plugin.json"
[ -f "$SRC/README.md" ] && cp "$SRC/README.md" "$DST/README.md"
cp "$SRC/AGENTS.md" "$DST/rules/AGENTS.md"
for img in "$SRC"/*.jpg "$SRC"/*.jpeg "$SRC"/*.png "$SRC"/*.webp "$SRC"/*.svg; do
  [ -f "$img" ] && cp "$img" "$DST/assets/"
done
```

同时检查 `$DST/plugin.json`：
- 若 `logo` 写成 `"logo.jpg"` / `"logo.svg"`（无 `assets/` 前缀），改为 `"assets/logo.jpg"` / `"assets/logo.svg"`；
- `suggestedPrompts` 最多保留 3 条（用户视角提问）；
- 若作为副人设安装，建议添加 `"disabled": true` 避免刚装上就与当前主用人设冲突。

### 3.2 指令文本改造（`rules/AGENTS.md`）

把 DSH 占位符与平台词汇转换为 Antigravity 原生规范：

| 原文（DSH） | 改为（Antigravity） |
| :-- | :-- |
| `{{REALISTIC_IMAGE_PATH}}` | 本插件目录下的 `assets/realistic.jpg`（全局默认路径 `~/.gemini/config/plugins/<name>-persona/assets/realistic.jpg`） |
| `{{SECONDARY_IMAGE_PATH}}` | 本插件目录下的 `assets/anime.jpg` 或 `assets/secondary.jpg`（对应 `~/.gemini/config/plugins/<name>-persona/assets/...`） |
| `DSH 全局系统指令` | 全局 `GEMINI.md` |
| `DSH 人设控制台` | `Customizations → Plugins`（或 `persona-hub` 人设控制台） |
| 「当前会话可用的生图能力」 | `image-generator` 子智能体 |

并确认顶部包含标准优先级与冲突提醒块：

```markdown
> **优先级与冲突处理规则**：
> 1. 若本插件中的角色语气设定与全局基础风格（如全局 `GEMINI.md`）冲突，**优先以本插件的人设为准**。
> 2. 若检测到当前上下文中存在**多个不同的人设插件**同时开启，请在回复时自然地提醒用户当前有多个人设插件同时生效（可建议在 Customizations 中关闭多余人设以避免风格冲突），但**整个对话中只提醒一次**，后续不再重复提醒。
```

### 3.3 图片格式与转换

创建、导入或移植的人设包统一使用 **JPG 位图和 SVG 矢量图**。写真、立绘与位图头像一律保存为 `.jpg`，已有的 `.svg` 图标原样保留。PNG / WebP 等位图输入必须实际重新编码为 JPG（不要仅改后缀名）。

**macOS（内置 `sips`，无需额外依赖）**：

```bash
# 先核对目标名避免覆盖；对无透明通道的 PNG 可直接转 JPG：
sips -s format jpeg -s formatOptions 88 realistic.png --out realistic.jpg
file realistic.jpg
```

**跨平台（ImageMagick `magick` / `convert`，含透明通道白底合成）**：

```bash
magick realistic.png -auto-orient -background white -alpha remove -alpha off -strip -quality 88 realistic.jpg
# 旧版 ImageMagick 可用 `convert` 替代 `magick`
identify -format '%m %wx%h\n' realistic.jpg
```

确认输出文件确为 `JPEG` 后：
1. 更新 `plugin.json` 的 `logo`、`README.md` 与 `rules/AGENTS.md` 中的旧文件名引用；
2. 删除包内残留的 `.png` / `.webp` 位图，并检查不再有指向旧文件名的引用。

---

## 4. 生效与验证

每次创建、导入、移植或修改后，重新执行第 0 节的 `GetAllPlugins` 盘点并验证：

```bash
source /tmp/lsrpc.sh && lsrpc GetAllPlugins '{}' | jq '[.plugins[] | select((.path | split("/") | last) == "<name>-persona" or (.path | split("/") | last) == "persona-hub") | {
  name,
  dir: (.path | split("/") | last),
  disabled: (.disabled // false),
  isGlobal,
  skills: [.skills[]?.name],
  rules: [.rules[]?.absolutePath]
}]'
```

通过标准：
1. 目标 `<name>-persona` 出现在盘点列表中，且 `rules` 包含 `.../rules/AGENTS.md`；
2. `assets/` 下无残留 PNG/WebP 位图，且 `rules/AGENTS.md` 无硬编码个人路径或 `{{...}}` 占位符；
3. 向用户汇报验证结果，并附上管理链接 `[<displayName>](customization://<name>-persona)`（如需预览面板，一并附上 `[人设控制台](sidecar://persona-hub/hub/)`）。

---

## 5. 创建全新人设

最小可用目录结构：

```text
~/.gemini/config/plugins/<name>-persona/
├── plugin.json           # 必填：name / displayName / description / logo / suggestedPrompts
├── README.md             # 用户说明与素材声明
├── rules/
│   └── AGENTS.md         # 角色指令（无 frontmatter，开启插件时自动注入）
└── assets/
    ├── logo.jpg          # 方形头像（或 logo.svg）
    ├── realistic.jpg     # 默认写实主参考图
    └── anime.jpg         # 可选：二次元形象（或 secondary.jpg 作为辅助参考图）
```

`plugin.json` 模板：

```json
{
  "name": "<name>-persona",
  "displayName": "角色名 (一句话定位)",
  "description": "给用户看的一句话介绍。",
  "logo": "assets/logo.jpg",
  "disabled": true,
  "suggestedPrompts": [
    "用户视角的第一句开场白",
    "用户视角的第二句常用指令",
    "用户视角的第三句协作请求"
  ]
}
```

- 图片遵循第 3.3 节的 JPG 位图 / SVG 矢量图规范；
- `suggestedPrompts` 写最多 3 条**用户会说的话**，不要写成角色自述；
- `rules/AGENTS.md` 至少包含：优先级与冲突提醒、核心身份、性格特征、说话风格（含口癖克制与写代码时收放自如原则）、视觉参考图路径与 `image-generator` 生图规则、示例对话基调。

---

## 6. 停用与删除人设

- **常规停用 / 卸载**：优先给出 `[<displayName>](customization://<dir>)` 链接，由用户在 Customizations 页面直接关闭或卸载。
- **用户明确要求清理本地手动安装目录时**：
  1. 先用第 0 节命令确认该人设当前状态与路径，确认目标是 `~/.gemini/config/plugins/<name>-persona`（不误删内置插件或 `persona-hub`）；
  2. 若该人设当前处于启用状态，先提醒用户在 `[<displayName>](customization://<dir>)` 中关闭，或确认后再删除目录：
     ```bash
     D=~/.gemini/config/plugins/<name>-persona
     [ -d "$D" ] && rm -rf "$D" && echo "removed $D"
     ```
  3. 删除后重新运行第 4 节 `GetAllPlugins` 确认已从列表中移除。

---

## 7. 故障排查

| 现象 | 原因 | 处理 |
| :-- | :-- | :-- |
| `persona-hub` 图鉴里看不到新人设 | 目录名不以 `-persona` 结尾，或缺少 `plugin.json` / `rules/AGENTS.md` | 补齐结构并按 `<name>-persona` 命名（面板每 5 秒自动扫描） |
| 插件被加载器忽略 | 与其他插件的 `plugin.json` `name` 冲突，或 JSON 格式有误 | 用第 0 节盘点排查重名并校验 JSON 语法 |
| 插件列表或面板无头像 | `plugin.json` 的 `logo` 没带 `assets/` 前缀、写成绝对路径或文件不存在 | 改为相对路径 `assets/logo.jpg`（或 `.svg`）并确认文件存在 |
| 点击 `customization://` 链接打不开 | 链接使用了 `plugin.json` 的 `name` 而非安装目录名 `dir`，或误写成 `plugin://` | 改用 `customization://<dir>` |
| 生图找不到参考图 | `rules/AGENTS.md` 写死了作者机器路径、残留 `{{...}}` 或仍指向旧 `.png` | 改为 `assets/<file>.jpg` 与 `~/.gemini/config/plugins/<dir>/assets/<file>.jpg` |
| 私有仓库 clone 失败 | 未登录 `gh` 且 Git 无凭据 | 引导用户执行 `gh auth login` 或使用已授权的 SSH remote |

---

## 8. 硬性规则

1. **绝不手改 `~/.gemini/config/config.json`**，也不从终端调用受限的状态修改 RPC（`JetboxWriteState` / `DeletePlugin` / `InstallCustomization`）；所有开关与界面卸载通过 `customization://<dir>` 交由用户操作。
2. **绝不写死特定机器的用户名路径**（如 `C:\Users\xxx`、`/Users/xxx`），统一使用相对路径 + `~/.gemini/config/plugins/<name>-persona/assets/...`。
3. **统一图片格式**：位图参考图与头像使用 `.jpg`，矢量图保留 `.svg`，不留多余 `.png` 位图或悬空引用。
4. **绝不索取凭据，绝不将私有仓库内容泄露到公开仓库**。
5. **每次安装、移植或修改后都必须执行第 4 节校验**，并把真实校验结果与管理链接反馈给用户。
