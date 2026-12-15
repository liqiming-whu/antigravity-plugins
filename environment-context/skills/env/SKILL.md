---
name: env
description: >-
  Manage and inspect real-world environment context injection (/env): open the
  interactive MCP App settings panel, view current weather/battery/device
  snapshot, switch smart throttling vs every-turn injection mode, change city,
  language, weather provider, or toggle individual fields. Use when the user
  types /env or asks to inspect or configure environment context settings.
---

# Environment Context (`/env`)

This skill manages the `environment-context` plugin for Antigravity, which injects real-world environment context (local time, weekday, weather, battery, and host device summary) into conversation turns via append-only lifecycle hooks (`SessionStart` and `PreInvocation`) while keeping the system prompt prefix unchanged.

## Tool Mapping (MCP server: `environment-context_env`)

- **Open interactive panel / show full status**: Call `env_open_panel` (opens the MCP App UI in the side pane or renders inline summary).
- **Read current environment snapshot only**: Call `env_get_snapshot` (pass `{"refresh": true}` if the user asks to refresh now).
- **Modify settings directly**: Call `env_update_settings` with the requested fields:
  - Enable/disable: `{"enabled": true|false}`
  - Injection strategy: `{"injectionMode": "smart" | "every_turn" | "session_start_only"}`
  - Smart cooldown interval (minutes): `{"minIntervalMinutes": 5..180}`
  - City: `{"city": "上海"}`
  - Language: `{"language": "zh" | "en"}`
  - Weather provider: `{"weatherProvider": "auto" | "open-meteo" | "met-norway" | "wttr.in"}`
  - Weather refresh interval (minutes): `{"weatherRefreshMinutes": 5..180}`
  - Toggle a single item (Chinese or English alias): `{"toggle": {"item": "电量", "value": false}}`
  - Custom device name: `{"customDeviceName": "My Laptop"}` (empty string restores host name)
  - Reset defaults: `{"reset": true}`
  - Force immediate refresh after updating: add `"refresh": true`.

## Workflow

1. Respect the user's privacy toggles at all times: report only enabled fields and model-visible summary/status returned by the tool; never disclose disabled fields (e.g. hidden location/device) or raw local filesystem diagnostics.
2. If the user simply invokes `/env` or asks to open settings / check status, call `env_open_panel` and report the active mode, summary, and enabled preview concisely.
3. If the user asks for a specific change (e.g. `/env city 北京`, `/env mode every_turn`, `/env show 电量 off`), call `env_update_settings` with the matching arguments and confirm the updated state.
4. If the user asks to test or refresh immediately (`/env test`), call `env_get_snapshot` with `{"refresh": true}` and present the refreshed model-visible snapshot and any safe status note honestly (guide the user to open the panel for full local diagnostics if a refresh fails).
