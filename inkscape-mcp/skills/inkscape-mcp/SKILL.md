---
name: inkscape-mcp
description: Use the global Inkscape MCP to inspect and edit the user's open Inkscape document in place.
---

# Inkscape MCP

Use the inherited global `inkscape` MCP server. Do not add another Inkscape server to a Custom Agent or plugin.

- Call `inkscape_live` with `operation: "ping"` before live edits.
- Read the selection or document before changing an ambiguous target.
- Prefer `apply_action`, `insert_svg`, and `edit_xml` over rewriting an entire SVG.
- After visual edits, use `rasterize` or `inspect_element` to verify the result.
- Keep edits undoable and work in the active document. If the bridge is unavailable, report it honestly.
