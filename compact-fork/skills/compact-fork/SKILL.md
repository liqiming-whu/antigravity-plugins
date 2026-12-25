---
name: compact-fork
description: Open the Compact & Fork right-side pane (/compact-fork) to copy normal/extreme /compact commands or fork a local conversation into a fresh session. Use when the user types /compact-fork or asks to open the compact/fork helper panel.
---

# Compact & Fork (`/compact-fork`)

Open the lightweight **压缩与 Fork (Compact & Fork)** right-side pane (`aux_pane` only).

## Steps

1. Call `compact_fork_open`. Pass `conversationId` only for an explicit UUID. In a non-UI client, direct the user to Antigravity Desktop or native `/compact`.
2. Explain that compact copies a command. The user pastes it into chat and presses Enter to run it.
3. For a Fork, ask the user to check the source and client before sending. A missing client log directory yields no sessions by default. Only `COMPACT_FORK_ALL_CLIENTS=1` enables discovery of sibling Desktop, CLI and IDE clients. Matching UUIDs stay distinct by client.
4. Mention that summaries prioritize recent requests and progress. A handoff sampled from the last 16 MiB carries a warning at the top. Preview and copy are available before sending.

## New-session confirmation

Automatic sending needs text messaging and the Antigravity new-session extension. A generic host may deliver to the current chat even when it advertises text support. Recommend preview if unsure. Without text support or when the extension is explicitly disabled, the panel opens the summary and attempts to copy it.

Only report creation after the host returns a valid, distinct conversation UUID in `_meta["com.google.antigravity/message"].conversationId` without an error. On error or missing confirmation, the summary opens for manual copying. A timeout leaves the outcome unknown. Check the conversation list before retrying to prevent duplicate submissions.
