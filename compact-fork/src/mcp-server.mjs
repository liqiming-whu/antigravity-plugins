// Zero-dependency stdio MCP Server + MCP App (SEP-1865 2026-01-26) for compact-fork.
import { lstatSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { copyToSystemClipboard } from './clipboard.mjs';
import { buildCompactCommand, buildForkHandoff } from './handoff.mjs';
import {
  discoverRecentSessions,
  isPlainObject,
  isValidConversationId,
  readPrefs,
  resolveDataDir,
  resolveTargetSession,
  writePrefs,
} from './state.mjs';

const SERVER_NAME = 'compact-fork';
const SERVER_VERSION = '1.0.0';
export const PANEL_APP_URI = 'ui://compact-fork/panel.html';
export const PANEL_APP_MIME_TYPE = 'text/html;profile=mcp-app';
export const MCP_APPS_EXTENSION_ID = 'io.modelcontextprotocol/ui';
// Single-message JSON-RPC protocol versions (omits 2025-03-26 batching version intentionally)
export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([
  '2024-11-05',
  '2025-06-18',
  '2025-11-25',
]);
const LATEST_PROTOCOL_VERSION =
  SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1];
export const MAX_STDIO_LINE_BYTES = 2 * 1024 * 1024;
const MAX_PANEL_HTML_BYTES = 2 * 1024 * 1024;
const MAX_COPY_TEXT_CHARS = 64 * 1024;

const __dirname = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(__dirname, '..');
const DEFAULT_PANEL_HTML_PATH = join(__dirname, 'panel.html');
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

// Strictly aux_pane only — intentionally omits global left-sidebar entrypoint.
const META_PANEL = Object.freeze({
  ui: { resourceUri: PANEL_APP_URI },
  'ui/resourceUri': PANEL_APP_URI,
  'com.google.antigravity/ui': {
    entrypoints: [
      { type: 'aux_pane', title: '压缩与 Fork' },
    ],
  },
});

const META_APP_ONLY = Object.freeze({
  ui: { visibility: ['app'] },
});

const PUBLIC_TOOLS_WITH_UI = Object.freeze([
  {
    name: 'compact_fork_open',
    title: '压缩与 Fork',
    description:
      'Open the lightweight Compact & Fork right-side pane for copying normal/extreme /compact commands and official Fresh Session Fork handoff.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        conversationId: {
          type: 'string',
          description: 'Optional Antigravity conversation UUID to pre-select as the Fork source.',
        },
      },
    },
    _meta: META_PANEL,
  },
]);

const PUBLIC_TOOLS_NO_UI = Object.freeze(
  PUBLIC_TOOLS_WITH_UI.map((tool) => {
    const { _meta, ...rest } = tool;
    return Object.freeze(rest);
  }),
);

const APP_ONLY_TOOLS = Object.freeze([
  {
    name: 'compact_fork_rpc',
    title: 'Compact & Fork Panel RPC (App Only)',
    description: 'Internal RPC endpoint for the Compact & Fork side pane UI.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: {
          type: 'string',
          enum: ['get_state', 'set_lang', 'prepare_compact', 'prepare_fork', 'copy_text'],
        },
        payload: {
          type: 'object',
        },
      },
      required: ['action'],
    },
    _meta: META_APP_ONLY,
  },
]);

export const ALL_TOOLS_WITH_UI = Object.freeze([...PUBLIC_TOOLS_WITH_UI, ...APP_ONLY_TOOLS]);

export function detectClientUiSupport(params) {
  const caps = params?.capabilities;
  if (!isPlainObject(caps)) return false;
  const exts = caps.extensions;
  if (!isPlainObject(exts)) return false;
  const uiExt = exts[MCP_APPS_EXTENSION_ID];
  if (!isPlainObject(uiExt) || !Array.isArray(uiExt.mimeTypes)) return false;
  return uiExt.mimeTypes.includes(PANEL_APP_MIME_TYPE);
}

function isInsideDir(targetReal, rootReal) {
  const a = process.platform === 'win32' ? targetReal.toLowerCase() : targetReal;
  const b = process.platform === 'win32' ? rootReal.toLowerCase() : rootReal;
  const prefix = b.endsWith(sep) ? b : b + sep;
  return a.startsWith(prefix);
}

function readTrustedHtmlFile(filePath, allowedRootDir) {
  const lst = lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error('Panel HTML must be a regular non-symlink file.');
  }
  const resolved = realpathSync(filePath);
  const rootReal = realpathSync(allowedRootDir);
  if (!isInsideDir(resolved, rootReal)) {
    throw new Error('Panel HTML path must stay inside plugin root.');
  }
  if (extname(resolved).toLowerCase() !== '.html') {
    throw new Error('Panel HTML must have an .html extension.');
  }
  const st = statSync(resolved);
  if (!st.isFile() || st.size <= 0 || st.size > MAX_PANEL_HTML_BYTES) {
    throw new Error('Panel HTML exceeds size limit or is empty.');
  }
  return readFileSync(resolved, 'utf8');
}

export function loadPanelHtml(env = process.env) {
  let htmlPath = DEFAULT_PANEL_HTML_PATH;
  const devEnabled = env?.COMPACT_FORK_DEV_PANEL === '1';
  const override = env?.COMPACT_FORK_PANEL_HTML?.trim();
  if (devEnabled && override) {
    htmlPath = resolve(override);
  }
  return readTrustedHtmlFile(htmlPath, PLUGIN_ROOT);
}

function isValidJsonRpcId(id) {
  return typeof id === 'string' || (typeof id === 'number' && Number.isSafeInteger(id));
}

function rejectUnknownKeys(obj, allowedKeys) {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      return `Unexpected parameter: ${key}`;
    }
  }
  return null;
}

function buildStatePayload({ dataDir, env, conversationId = null, clientId = null }) {
  const prefs = readPrefs(dataDir);
  const recentSessions = discoverRecentSessions({ dataDir, env, limit: 12 });
  const resolved = resolveTargetSession({ conversationId, clientId, dataDir, env, recentSessions });
  const same = (a, b) => a.clientId === b?.clientId && a.conversationId === b.conversationId;
  if (resolved.ok && !recentSessions.some((s) => same(s, resolved))) recentSessions.unshift(resolved);
  const sessions = recentSessions.map((s) => ({
    conversationId: s.conversationId,
    clientId: s.clientId,
    clientLabel: s.clientLabel,
    shortId: s.shortId,
    title: s.title,
    userMessages: s.userMessages,
    compactions: s.compactions,
    steps: s.steps,
    sampled: Boolean(s.sampled),
    updatedAtMs: s.updatedAtMs,
    isHookActive: same(s, resolved.hookSource),
  }));

  return {
    ok: true,
    lang: prefs.lang,
    selectedConversationId: resolved.ok ? resolved.conversationId : null,
    selectedClientId: resolved.ok ? resolved.clientId : null,
    selectedSource: resolved.ok ? resolved.source || 'selected' : null,
    hookStale: Boolean(resolved.hookStale),
    explicitError: conversationId && !resolved.ok ? resolved.error : null,
    sessions,
    nowMs: Date.now(),
  };
}

export function createCompactForkServer(options = {}) {
  const env = options.env ?? process.env;
  const dataDir = options.dataDir ?? resolveDataDir(env);
  const clipboardCopy = options.copyToClipboard ?? copyToSystemClipboard;
  let lifecycle = 'uninitialized';
  let clientSupportsUi = false;

  async function handleRpcAction(action, payload) {
    if (payload !== undefined && !isPlainObject(payload)) {
      return { ok: false, error: 'Invalid params: payload must be an object.' };
    }
    const p = payload || {};
    if (p.clientId !== undefined && (typeof p.clientId !== 'string' ||
        !/^[0-9a-f]{24}$/.test(p.clientId) || !isValidConversationId(p.conversationId))) {
      return { ok: false, error: 'Invalid clientId or missing source conversationId.' };
    }
    switch (action) {
      case 'get_state': {
        const badKey = rejectUnknownKeys(p, new Set(['conversationId', 'clientId']));
        if (badKey) return { ok: false, error: badKey };
        if (p.conversationId !== undefined) {
          if (typeof p.conversationId !== 'string' || !isValidConversationId(p.conversationId)) {
            return { ok: false, error: 'Invalid conversationId format (expected UUID).' };
          }
        }
        const cid = p.conversationId ? p.conversationId.trim() : null;
        return buildStatePayload({ dataDir, env, conversationId: cid, clientId: p.clientId });
      }
      case 'set_lang': {
        const badKey = rejectUnknownKeys(p, new Set(['lang']));
        if (badKey) return { ok: false, error: badKey };
        if (p.lang !== 'zh' && p.lang !== 'en') {
          return { ok: false, error: 'Invalid lang: expected "zh" or "en".' };
        }
        const saved = writePrefs(dataDir, { lang: p.lang });
        if (!saved.ok) {
          return { ok: false, lang: saved.lang, error: saved.error || 'Failed to save language preference.' };
        }
        return { ok: true, lang: saved.lang };
      }
      case 'prepare_compact': {
        const badKey = rejectUnknownKeys(p, new Set(['mode', 'lang', 'copyOnServer']));
        if (badKey) return { ok: false, error: badKey };
        if (p.mode !== undefined && p.mode !== 'normal' && p.mode !== 'extreme') {
          return { ok: false, error: 'Invalid mode: expected "normal" or "extreme".' };
        }
        if (p.lang !== undefined && p.lang !== 'zh' && p.lang !== 'en') {
          return { ok: false, error: 'Invalid lang: expected "zh" or "en".' };
        }
        if (p.copyOnServer !== undefined && typeof p.copyOnServer !== 'boolean') {
          return { ok: false, error: 'Invalid copyOnServer: expected boolean.' };
        }
        const mode = p.mode === 'extreme' ? 'extreme' : 'normal';
        const lang = p.lang === 'en' ? 'en' : 'zh';
        const res = buildCompactCommand({ mode, lang });
        let serverCopied = false;
        if (p.copyOnServer === true) {
          serverCopied = Boolean(await clipboardCopy(res.command));
        }
        return { ...res, serverCopied };
      }
      case 'prepare_fork': {
        const badKey = rejectUnknownKeys(p, new Set(['mode', 'lang', 'conversationId', 'clientId', 'customNote']));
        if (badKey) return { ok: false, error: badKey };
        if (p.mode !== undefined && p.mode !== 'normal' && p.mode !== 'extreme') {
          return { ok: false, error: 'Invalid mode: expected "normal" or "extreme".' };
        }
        if (p.lang !== undefined && p.lang !== 'zh' && p.lang !== 'en') {
          return { ok: false, error: 'Invalid lang: expected "zh" or "en".' };
        }
        if (p.conversationId !== undefined) {
          if (typeof p.conversationId !== 'string' || !isValidConversationId(p.conversationId)) {
            return { ok: false, error: 'Invalid conversationId format (expected UUID).' };
          }
        }
        if (p.customNote !== undefined && typeof p.customNote !== 'string') {
          return { ok: false, error: 'Invalid customNote: expected string.' };
        }
        const mode = p.mode === 'extreme' ? 'extreme' : 'normal';
        const lang = p.lang === 'en' ? 'en' : 'zh';
        const cid = p.conversationId ? p.conversationId.trim() : null;
        const customNote = p.customNote || '';
        const target = resolveTargetSession({ conversationId: cid, clientId: p.clientId, dataDir, env });
        if (!target.ok) {
          return { ok: false, error: target.error };
        }
        return buildForkHandoff(target.transcriptPath, {
          mode,
          lang,
          conversationId: target.conversationId,
          root: target.root,
          expected: target.expected,
          clientId: target.clientId,
          customNote,
        });
      }
      case 'copy_text': {
        const badKey = rejectUnknownKeys(p, new Set(['text']));
        if (badKey) return { ok: false, error: badKey };
        if (typeof p.text !== 'string' || !p.text) {
          return { ok: false, error: 'Invalid text: expected non-empty string.' };
        }
        if (p.text.length > MAX_COPY_TEXT_CHARS) {
          return { ok: false, error: 'Text exceeds maximum clipboard size.' };
        }
        const copied = Boolean(await clipboardCopy(p.text));
        return { ok: copied, copied, ...(copied ? {} : { error: 'System clipboard unavailable.' }) };
      }
      default:
        return { ok: false, error: `Unknown RPC action: ${String(action)}` };
    }
  }

  async function handleMessage(msg) {
    if (!isPlainObject(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
    const { method, params = {}, id } = msg;

    if (hasId && !isValidJsonRpcId(id)) {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: id must be string or safe integer' } };
    }

    if (!hasId) {
      if (method === 'notifications/initialized' && lifecycle === 'initializing' && isPlainObject(params)) {
        lifecycle = 'ready';
      }
      return null;
    }

    const ok = (result) => ({ jsonrpc: '2.0', id, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

    if (lifecycle === 'CLOSED') {
      return err(-32000, 'Server is closed');
    }

    if (params !== undefined && !isPlainObject(params)) {
      return err(-32602, 'Invalid params: expected object');
    }

    try {
      if (method === 'initialize') {
        if (lifecycle !== 'uninitialized') {
          return err(-32600, 'Server already initialized');
        }
        const requested = params.protocolVersion;
        if (typeof requested !== 'string' || !requested.trim() || !isPlainObject(params.capabilities) ||
            !isPlainObject(params.clientInfo) || typeof params.clientInfo.name !== 'string' ||
            !params.clientInfo.name.trim()) {
          return err(-32602, 'initialize requires protocolVersion, capabilities and clientInfo.name');
        }
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
          ? requested
          : LATEST_PROTOCOL_VERSION;
        clientSupportsUi = detectClientUiSupport(params);
        lifecycle = 'initializing';
        const capabilities = clientSupportsUi
          ? {
              tools: { listChanged: false },
              resources: { listChanged: false },
              extensions: {
                [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] },
              },
            }
          : { tools: { listChanged: false } };
        return ok({
          protocolVersion,
          capabilities,
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        });
      }

      if (method === 'ping') {
        return ok({});
      }

      if (lifecycle !== 'ready') {
        return err(-32002, 'Server not initialized');
      }

      switch (method) {
        case 'tools/list':
          return ok({
            tools: clientSupportsUi ? ALL_TOOLS_WITH_UI : PUBLIC_TOOLS_NO_UI,
          });

        case 'resources/list':
          return ok({
            resources: clientSupportsUi
              ? [
                  {
                    uri: PANEL_APP_URI,
                    name: 'Compact & Fork Side Pane',
                    description: 'Right-side pane for copying /compact instructions and forking conversations.',
                    mimeType: PANEL_APP_MIME_TYPE,
                  },
                ]
              : [],
          });

        case 'resources/read': {
          const uri = params?.uri;
          if (!clientSupportsUi || typeof uri !== 'string' || uri !== PANEL_APP_URI) {
            return err(-32602, 'Unknown resource URI');
          }
          const html = loadPanelHtml(env);
          return ok({
            contents: [
              {
                uri: PANEL_APP_URI,
                mimeType: PANEL_APP_MIME_TYPE,
                text: html,
                _meta: { ui: { prefersBorder: false } },
              },
            ],
          });
        }

        case 'tools/call': {
          const toolName = params?.name;
          const toolArgs = Object.hasOwn(params, 'arguments') && params.arguments !== undefined
            ? params.arguments : {};
          if (typeof toolName !== 'string' || !toolName) {
            return err(-32602, 'Invalid params: tool name required');
          }
          if (!isPlainObject(toolArgs)) {
            return err(-32602, 'Invalid params: tool arguments must be an object');
          }

          if (toolName === 'compact_fork_open') {
            const badKey = rejectUnknownKeys(toolArgs, new Set(['conversationId']));
            if (badKey) {
              return err(-32602, badKey);
            }
            if (toolArgs.conversationId !== undefined) {
              if (typeof toolArgs.conversationId !== 'string' || !isValidConversationId(toolArgs.conversationId)) {
                return err(-32602, 'Invalid conversationId format (expected UUID).');
              }
            }
            const explicitCid = toolArgs.conversationId ? toolArgs.conversationId.trim() : null;

            // Strict non-UI isolation: never enumerate or return local session metadata to non-UI clients.
            if (!clientSupportsUi) {
              return ok({
                content: [
                  {
                    type: 'text',
                    text: 'Compact & Fork side pane requires an Antigravity UI client with MCP Apps support. Open it from the conversation right-side pane "+" menu in Antigravity Desktop, or run native /compact directly in chat.',
                  },
                ],
              });
            }

            // On UI clients, return minimal preselection metadata only; full session list is loaded via app-only RPC.
            let explicitError = null;
            if (explicitCid) {
              const check = resolveTargetSession({ conversationId: explicitCid, dataDir, env });
              if (!check.ok) explicitError = check.error;
            }
            return ok({
              content: [
                {
                  type: 'text',
                  text: explicitCid
                    ? `Opened Compact & Fork right-side pane (requested source: ${explicitCid.slice(0, 8)}).`
                    : 'Opened Compact & Fork right-side pane.',
                },
              ],
              structuredContent: {
                ok: true,
                preselectedConversationId: explicitCid,
                explicitError,
              },
            });
          }

          if (toolName === 'compact_fork_rpc') {
            if (!clientSupportsUi) {
              return ok({
                isError: true,
                content: [{ type: 'text', text: 'compact_fork_rpc is only available to the panel UI.' }],
              });
            }
            const badKey = rejectUnknownKeys(toolArgs, new Set(['action', 'payload']));
            if (badKey) {
              return err(-32602, badKey);
            }
            const action = typeof toolArgs.action === 'string' ? toolArgs.action : '';
            if (!action) {
              return err(-32602, 'Invalid params: action is required.');
            }
            const res = await handleRpcAction(action, toolArgs.payload);
            const textPayload =
              res.ok === false && typeof res.error === 'string' && res.error
                ? res.error
                : JSON.stringify({ ok: res.ok !== false, action });
            return ok({
              isError: res.ok === false,
              content: [{ type: 'text', text: textPayload }],
              structuredContent: res,
            });
          }

          return err(-32602, `Unknown tool: ${toolName}`);
        }

        default:
          return err(-32601, `Method not found: ${method}`);
      }
    } catch (error) {
      const msgText = error instanceof Error ? error.message : 'Internal server error';
      return err(-32603, msgText);
    }
  }

  return {
    handleMessage,
    isUiClient: () => clientSupportsUi,
    close: () => {
      lifecycle = 'CLOSED';
    },
  };
}

// Keep one incomplete frame and one possible CR. Read through LF even when
// the body is exactly at the limit or has already overflowed.
async function* readFrames(input) {
  const buffer = Buffer.allocUnsafe(MAX_STDIO_LINE_BYTES + 1);
  let used = 0;
  let overflow = false;
  function finish(terminated) {
    if (terminated && used && buffer[used - 1] === 13) used--;
    const frame = overflow || used > MAX_STDIO_LINE_BYTES ? null : buffer.subarray(0, used);
    used = 0;
    overflow = false;
    return frame;
  }
  for await (const chunk of input) {
    let start = 0;
    while (start < chunk.length) {
      const nl = chunk.indexOf(10, start);
      const end = nl < 0 ? chunk.length : nl;
      if (used + end - start > buffer.length) overflow = true;
      if (!overflow) used += chunk.copy(buffer, used, start, end);
      if (nl < 0) break;
      yield finish(true);
      start = nl + 1;
    }
  }
  if (used || overflow) yield finish(false);
}

function parseFrame(frame) {
  const error = (code, message) => ({ response: { jsonrpc: '2.0', id: null, error: { code, message } } });
  if (frame === null) return error(-32600, 'Request too large');
  let text;
  try {
    text = STRICT_UTF8_DECODER.decode(frame).trim();
  } catch {
    return error(-32700, 'Parse error: invalid UTF-8');
  }
  if (!text) return null;
  try {
    return { message: JSON.parse(text) };
  } catch {
    return error(-32700, 'Parse error');
  }
}

async function runStdio() {
  const server = createCompactForkServer();
  const { stdin, stdout } = process;
  let broken = false;
  let releaseDrain;
  function disconnect() {
    if (broken) return;
    broken = true;
    server.close();
    stdin.destroy();
    releaseDrain?.();
  }
  stdout.on('error', disconnect);
  stdout.on('close', disconnect);
  stdout.on('finish', disconnect);
  stdin.on('error', disconnect);
  stdin.on('close', () => {
    if (!stdin.readableEnded) disconnect();
  });
  // On Windows a disconnected idle pipe can stay writable until the next
  // write. An empty write detects EPIPE without putting bytes on the wire.
  let checking = false;
  const watchdog = setInterval(() => {
    if (stdout.destroyed || stdout.writableEnded || !stdout.writable) return disconnect();
    if (process.platform !== 'win32' || stdout.isTTY || stdout.writableLength || checking || broken) return;
    checking = true;
    try {
      stdout.write('', (error) => {
        checking = false;
        if (error) disconnect();
      });
    } catch {
      disconnect();
    }
  }, 1000);
  watchdog.unref();
  try {
    // Async iteration stops pulling chunks during backpressure. Bound concurrent
    // calls separately so a slow clipboard helper does not block every ping.
    const pending = new Set();
    async function dispatch(frame) {
      const parsed = parseFrame(frame);
      if (!parsed) return;
      const response = parsed.response ?? await server.handleMessage(parsed.message);
      if (!response || broken) return;
      if (!stdout.write(JSON.stringify(response) + '\n') && !draining) {
        draining = new Promise((resolveDrain) => {
          releaseDrain = () => {
            stdout.off('drain', releaseDrain);
            draining = releaseDrain = null;
            resolveDrain();
          };
          stdout.once('drain', releaseDrain);
        });
      }
    }
    let draining = null;
    for await (const frame of readFrames(stdin)) {
      if (pending.size >= 12) await Promise.race(pending);
      if (draining) await draining;
      if (broken) break;
      const task = dispatch(frame).catch(disconnect).finally(() => pending.delete(task));
      pending.add(task);
    }
    await Promise.all(pending);
    if (draining) await draining;
  } catch (error) {
    if (!broken && error.code !== 'ERR_STREAM_PREMATURE_CLOSE') throw error;
  } finally {
    clearInterval(watchdog);
    server.close();
  }
}

const isMain =
  process.argv[1] &&
  resolve(fileURLToPath(import.meta.url)).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isMain) {
  runStdio().catch(() => {
    process.exitCode = 1;
  });
}
