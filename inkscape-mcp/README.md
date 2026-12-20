# Inkscape MCP

这个插件只提供 Inkscape 的使用规则与技能说明。MCP server 统一放在用户级 `~/.gemini/config/mcp_config.json`，角色 Custom Agent 通过 `inheritMcp: true` 复用它。

插件不包含自己的 `mcp_config.json`，避免全局 server、插件 server 和角色 server 同时启动同一个 Inkscape-Codex 进程。

## 全局配置

将以下 server 合并到用户级 `mcp_config.json` 的 `mcpServers` 中。不要覆盖文件里已有的其他 server。

```json
{
  "inkscape": {
    "command": "C:\\Users\\19146\\AppData\\Local\\Programs\\Inkscape-Codex\\.venv\\Scripts\\python.exe",
    "args": [
      "-I",
      "-B",
      "-X",
      "utf8",
      "C:\\Users\\19146\\AppData\\Local\\Programs\\Inkscape-Codex\\launch.py",
      "stdio"
    ]
  }
}
```

启用 `inheritMcp: true` 的角色会自动复用这个全局 server。执行 live 编辑前先调用 `inkscape_live` 的 `ping`，确认 Inkscape GUI bridge 已连接。
