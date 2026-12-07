<div align="center">

# ✨ Antigravity Plugins

**个人定制的 Google Antigravity 角色人设与侧边栏中控插件合集**

[![Platform](https://img.shields.io/badge/Platform-Google%20Antigravity-6366F1?style=flat-square)](#)
[![Personas](https://img.shields.io/badge/Personas-Hajimi%20%7C%20XiaoKe-EC4899?style=flat-square)](#)
[![Sidecar UI](https://img.shields.io/badge/Sidecar-Persona%20Hub-10B981?style=flat-square)](#)
[![Skill](https://img.shields.io/badge/Bundled%20Skill-persona--assistant-F59E0B?style=flat-square)](#-人设管理-skill)

</div>

---

## 📦 插件一览

| 目录 | 插件名称 | 类型 | 默认状态 | 核心特性 |
| :--- | :--- | :---: | :---: | :--- |
| [`person/persona-hub/`](./person/persona-hub) | **人设控制台** (`persona-hub`) | Sidecar 面板 + Skill | 开启 | 右侧边栏实时展示当前激活人设（支持**写实/二次元双形象切换**与**无激活人设容错**）、角色图鉴预览、会话模型与上下文负载监控，并内置 `persona-assistant` 人设管理 Skill。 |
| [`person/hajimi-persona/`](./person/hajimi-persona) | **哈基米 · 猫娘拍档** (`hajimi-persona`) | 人设规则 | 开启 | 聪明、敏锐、富有创造力的 Gemini 星空银发猫耳工作拍档，内置写实星空猫耳形象与 `ai-girls` 二次元成年版双 JPG 参考图。 |
| [`person/xiaoke-persona/`](./person/xiaoke-persona) | **小克 · 大小姐拍档** (`xiaoke-persona`) | 人设规则 | 关闭 (`disabled: true`) | 端庄优雅、有代码审美洁癖、微傲娇又护短的 Claude 名门大小姐拍档，内置午后书房写实形象与 `ai-girls` 二次元成年版双 JPG 参考图。 |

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
# macOS / Linux
cp -r person/hajimi-persona ~/.gemini/config/plugins/hajimi-persona
cp -r person/xiaoke-persona ~/.gemini/config/plugins/xiaoke-persona
cp -r person/persona-hub    ~/.gemini/config/plugins/persona-hub
```

```powershell
# Windows (PowerShell)
Copy-Item -Recurse -Force person\hajimi-persona "$env:USERPROFILE\.gemini\config\plugins\hajimi-persona"
Copy-Item -Recurse -Force person\xiaoke-persona "$env:USERPROFILE\.gemini\config\plugins\xiaoke-persona"
Copy-Item -Recurse -Force person\persona-hub    "$env:USERPROFILE\.gemini\config\plugins\persona-hub"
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
