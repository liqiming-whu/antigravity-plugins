# 压缩与 Fork (Compact & Fork)

Google Antigravity Desktop 右侧边栏插件。仅注册 `aux_pane`，使用 Node.js ESM 和单文件面板，无第三方 npm 运行时依赖。公开工具为 `compact_fork_open`，内部 `compact_fork_rpc` 仅对面板可见。非 UI 客户端调用公开工具只会收到使用说明。

## 使用

- **原地压缩**　选择常规或极致压缩，复制带 `[/compact](slashCommand;compact)` 芯片的指令，在聊天输入框粘贴并回车。浏览器复制失败时会尝试系统剪贴板。若仍失败，可从预览框手动复制。
- **会话 Fork**　核对来源会话和客户端，按需填写最多 600 个 UTF-16 单元的备注，选择常规或极致模式。加载、预选未完成或来源缺失时不能 Fork。刷新会保留选中来源，生成期间锁定来源。要先审阅内容，可点「仅预览 / 复制摘要」，面板会显示摘要并尝试复制。
- **自动发送**　仅在确认宿主支持 Antigravity 新会话扩展时使用。面板要求 `serverTools` 和文本消息能力（`message.text` 为对象或 `true`）。若 `extensions["com.google.antigravity/message"]` 明确为 `false`，或缺少文本能力，面板只展开摘要并尝试复制。缺少工具能力时无法生成摘要。

面板向 `ui/message` 传递 `_meta["com.google.antigravity/message"].target = "new"`。标准能力中可能没有自定义扩展键，因此不按宿主名称过滤。**通用宿主可能将消息发到原会话**，不确定时请只用预览。只有无错误且返回的 `_meta["com.google.antigravity/message"].conversationId` 是与来源不同的有效 UUID，面板才报告创建成功并清除旧预览。

发送报错、响应异常或未确认创建时会展开本次摘要供手动复制。请求在 20 秒后超时，创建结果仍未知。请先检查会话列表，避免重复发送。面板不会自动重试。

## 摘要与采样

- 从日志提取有效需求和进展，最新在前。有效检查点之前的需求单列为历史。常规和极致摘要分别以 6,000 和 2,600 个 UTF-16 单元为上限，优先保留最新需求、最新进展、备注和接续指令。文件列表与较早摘要可能省略。仅有空记录时，备注不能单独生成交接正文。
- 列表统计最多读取日志尾部 2 MiB，采样步数用 `~` 标识，另可从头部 256 KiB 提取标题。Fork 正文最多读取尾部 16 MiB，跳过开头残行，发生采样时在正文顶部用当前语言提示可能遗漏早期消息。
- 摘要可能包含用户正文和本地文件路径。敏感系统包装与独立系统记录会被过滤，仍建议发送前检查预览。

## 客户端与本地状态

Hook（`SessionStart`、`PreInvocation`、`Stop`）和 MCP 按同一优先级选择数据目录，依次为 `COMPACT_FORK_DATA_DIR`、`COMPACT_FORK_PLUGIN_DATA`、`PLUGIN_DATA`。MCP 配置将宿主 `${PLUGIN_DATA}` 传入第二项。未配置数据目录时，优先使用显式 `COMPACT_FORK_BRAIN_ROOT` 的同级 `plugin_data/compact-fork`，均未配置时使用桌面端默认目录。Hook 载荷中的路径不会改变写入位置。

默认只读取指定的 `COMPACT_FORK_BRAIN_ROOT` 或从数据目录推导的当前客户端 `brain`。对应目录缺失或无法推导时返回空列表，CLI 不会回退到桌面端。只有显式设置 `COMPACT_FORK_ALL_CLIENTS=1` 时，才会从可识别的客户端目录扩展到同级的 `antigravity`、`antigravity-cli`、`antigravity-ide`。相同 UUID 分客户端列出，选择后绑定客户端标识。未指定客户端时优先采用仍有效的 Hook 来源，否则取匹配的最新日志。

仅接受 `brain/<uuid>/.system_generated/logs/` 内的 `transcript.jsonl` 或 `transcript_full.jsonl`，优先前者。校验目录链并拒绝符号链接和目录联接，打开后比对文件身份，从同一只读描述符读取。Hook 状态更新使用排他锁和原子替换，过期记录不会标为当前。

## 安装与自测

将插件目录复制到 `~/.gemini/config/plugins/compact-fork/`。在插件目录运行以下命令，测试使用临时日志、模拟宿主和剪贴板替身。

```bash
node --test test/compact-fork.test.mjs
```
