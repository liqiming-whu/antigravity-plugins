import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { baseDir, isObject, safeMessage } from './common.mjs';
import { openMailbox } from './library.mjs';
import { openInBrowser } from './server.mjs';
import {
  APP_MIME_TYPE,
  callTool,
  createUploadManager,
  getLockedCharacter,
  mailboxToolSpecs,
  PANEL_APP_URI,
  PLAYER_APP_URI,
} from './tools.mjs';

const SERVER_NAME = 'voice-mailbox';
const SERVER_VERSION = '1.0.0';
export const MCP_APPS_EXTENSION_ID = 'io.modelcontextprotocol/ui';
export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
  '2025-11-25',
]);
const LATEST_PROTOCOL_VERSION =
  SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1];
export const MAX_STDIO_LINE_BYTES = 8 * 1024 * 1024;
const MAX_INFLIGHT = 16;
const MAX_QUEUED_LINES = 64;
const MAX_QUEUED_BYTES = 16 * 1024 * 1024;
const MAX_PENDING_WRITES = 32;
const MAX_PENDING_WRITE_BYTES = 16 * 1024 * 1024;

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_PANEL_HTML = join(__dirname, 'panel.html');
const DEFAULT_PLAYER_HTML = join(__dirname, 'player.html');

export function detectClientUiSupport(params) {
  const caps = params?.capabilities;
  if (!isObject(caps)) return false;
  const exts = caps.extensions;
  if (!isObject(exts)) return false;
  const uiExt = exts[MCP_APPS_EXTENSION_ID];
  if (!isObject(uiExt) || !Array.isArray(uiExt.mimeTypes)) return false;
  return uiExt.mimeTypes.includes(APP_MIME_TYPE);
}

function loadHtml(envKey, fallbackPath, env = process.env) {
  const override = (env?.[envKey] || '').trim();
  const target = override || fallbackPath;
  return readFileSync(target, 'utf8');
}

function formatToolSummary(name, args, result, isUiClient) {
  // Never duplicate multi-megabyte base64 audio / full lists in content[0].text for app-only RPC
  if (name === 'voice_app_rpc') {
    return JSON.stringify({ ok: true, action: args?.action || '' });
  }
  if (name === 'voice_speak') {
    const dur = result.seconds != null ? ` (${result.seconds}s)` : '';
    const tag = result.reused ? '复用已有录音' : '已合成并存入留声匣';
    const tail = !isUiClient && result.fileUrl ? ` · 文件 ${result.fileUrl}` : ` · 编号 ${result.id}`;
    return `${tag}：「${result.title}」· 角色 ${result.characterName}${dur}${tail}`;
  }
  return JSON.stringify(result);
}

export function createVoiceMailboxServer(options = {}) {
  const env = options.env ?? options.deps?.env ?? process.env;
  const lockedCharacter = getLockedCharacter(env);
  const uploader = createUploadManager();
  const activeControllers = new Map();
  const deps = {
    uploader,
    openBrowser: options.openBrowser ?? openInBrowser,
    ...(options.deps || {}),
    // Bind discovery and dispatch to the same lock for this server's lifetime.
    env: { VOICE_MAILBOX_ALLOWED_CHARACTER: lockedCharacter },
  };

  let box = options.box ?? null;
  let ownsBox = !options.box;
  let clientSupportsUi = Boolean(options.assumeUiClient);

  function ensureBox() {
    if (!box) {
      box = openMailbox(options.dataDir ?? baseDir(env));
      ownsBox = true;
    }
    return box;
  }

  async function handleMessage(msg) {
    if (!isObject(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } };
    }
    const { method, params = {}, id } = msg;

    if (id === undefined) {
      if (method === 'notifications/cancelled' && params && params.requestId !== undefined) {
        const ctrl = activeControllers.get(params.requestId);
        if (ctrl) ctrl.abort();
      }
      return null;
    }

    const ok = (result) => ({ jsonrpc: '2.0', id, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

    try {
      switch (method) {
        case 'initialize': {
          const requested = typeof params?.protocolVersion === 'string' ? params.protocolVersion : '';
          const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
            ? requested
            : LATEST_PROTOCOL_VERSION;
          if (options.assumeUiClient === undefined) {
            clientSupportsUi = detectClientUiSupport(params);
          }
          const capabilities = clientSupportsUi
            ? {
                tools: { listChanged: false },
                resources: { listChanged: false },
                extensions: {
                  [MCP_APPS_EXTENSION_ID]: { mimeTypes: [APP_MIME_TYPE] },
                },
              }
            : { tools: { listChanged: false } };
          return ok({
            protocolVersion,
            capabilities,
            serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          });
        }

        case 'ping':
          return ok({});

        case 'tools/list':
          return ok({
            tools: mailboxToolSpecs(clientSupportsUi, lockedCharacter),
          });

        case 'resources/list':
          return ok({
            resources: clientSupportsUi
              ? [
                  {
                    uri: PANEL_APP_URI,
                    name: 'Voice Mailbox Panel',
                    description:
                      'Full Voice Mailbox UI for playback, favorites, folders, multi-character voice assignments, and provider settings.',
                    mimeType: APP_MIME_TYPE,
                  },
                  {
                    uri: PLAYER_APP_URI,
                    name: 'Voice Message Player Card',
                    description:
                      'Compact inline audio player card rendered inside conversations when a character sends a voice note.',
                    mimeType: APP_MIME_TYPE,
                  },
                ]
              : [],
          });

        case 'resources/read': {
          const uri = params?.uri;
          if (!clientSupportsUi) {
            return err(-32602, `Unknown resource URI: ${String(uri ?? '')}`);
          }
          if (uri === PANEL_APP_URI) {
            const text = loadHtml('VOICE_MAILBOX_PANEL_HTML', DEFAULT_PANEL_HTML, env);
            return ok({
              contents: [
                {
                  uri: PANEL_APP_URI,
                  mimeType: APP_MIME_TYPE,
                  text,
                  _meta: { ui: { prefersBorder: false } },
                },
              ],
            });
          }
          if (uri === PLAYER_APP_URI) {
            const text = loadHtml('VOICE_MAILBOX_PLAYER_HTML', DEFAULT_PLAYER_HTML, env);
            return ok({
              contents: [
                {
                  uri: PLAYER_APP_URI,
                  mimeType: APP_MIME_TYPE,
                  text,
                  _meta: {
                    ui: { prefersBorder: false },
                    'com.google.antigravity/ui': { scrollable: false },
                  },
                },
              ],
            });
          }
          return err(-32602, `Unknown resource URI: ${String(uri ?? '')}`);
        }

        case 'tools/call': {
          const toolName = params?.name;
          const toolArgs = params?.arguments ?? {};
          if (typeof toolName !== 'string' || !toolName) {
            return err(-32602, 'Invalid params: tool name required');
          }
          if (!isObject(toolArgs)) {
            return err(-32602, 'Invalid params: tool arguments must be an object');
          }
          if (toolName === 'voice_app_rpc' && !clientSupportsUi) {
            return ok({
              isError: true,
              content: [{ type: 'text', text: '此内部工具仅限留声匣界面调用' }],
            });
          }
          const controller = new AbortController();
          activeControllers.set(id, controller);
          try {
            const result = await callTool(ensureBox(), toolName, toolArgs, {
              ...deps,
              signal: controller.signal,
              isUiClient: clientSupportsUi,
              allowAppRpc: clientSupportsUi,
            });
            return ok({
              content: [
                { type: 'text', text: formatToolSummary(toolName, toolArgs, result, clientSupportsUi) },
              ],
              structuredContent: result,
            });
          } catch (error) {
            return ok({
              isError: true,
              content: [{ type: 'text', text: safeMessage(error) }],
            });
          } finally {
            activeControllers.delete(id);
          }
        }

        default:
          return err(-32601, `Method not found: ${method}`);
      }
    } catch (error) {
      return err(-32603, safeMessage(error));
    }
  }

  return {
    handleMessage,
    isUiClient: () => clientSupportsUi,
    close: () => {
      uploader.dispose();
      for (const ctrl of activeControllers.values()) ctrl.abort();
      activeControllers.clear();
      if (ownsBox && box) {
        box.close();
        box = null;
      }
    },
  };
}

/**
 * Byte-bounded streaming JSON-RPC newline framer over stdin with strict concurrency & backpressure.
 */
async function runStdio() {
  const server = createVoiceMailboxServer();
  let writeChain = Promise.resolve();
  let broken = false;
  let pendingWrites = 0;
  let pendingWriteBytes = 0;
  let busyNotified = false;
  process.stdout.on('error', () => {
    broken = true;
  });

  const inflight = new Set();
  const lineQueue = [];
  let queuedBytes = 0;
  let drainDoneResolve = null;

  function isOverloaded() {
    return (
      inflight.size >= MAX_INFLIGHT ||
      pendingWrites >= MAX_PENDING_WRITES ||
      pendingWriteBytes >= MAX_PENDING_WRITE_BYTES ||
      lineQueue.length >= MAX_QUEUED_LINES ||
      queuedBytes >= MAX_QUEUED_BYTES
    );
  }

  function updateFlowControl() {
    if (isOverloaded()) {
      process.stdin.pause();
    } else if (!process.stdin.readableEnded) {
      if (
        lineQueue.length < Math.floor(MAX_QUEUED_LINES / 2) &&
        pendingWrites < MAX_INFLIGHT &&
        pendingWriteBytes < Math.floor(MAX_PENDING_WRITE_BYTES / 2)
      ) {
        busyNotified = false;
      }
      process.stdin.resume();
    }
  }

  function writeLine(payload) {
    if (!payload || broken || process.stdout.destroyed || !process.stdout.writable) return;
    const text = JSON.stringify(payload) + '\n';
    const textBytes = Buffer.byteLength(text, 'utf8');
    if (pendingWrites >= MAX_PENDING_WRITES || pendingWriteBytes + textBytes > MAX_PENDING_WRITE_BYTES) {
      process.stdin.pause();
      return;
    }
    pendingWrites++;
    pendingWriteBytes += textBytes;
    updateFlowControl();
    writeChain = writeChain.then(
      () =>
        new Promise((resolve) => {
          const finish = () => {
            pendingWrites = Math.max(0, pendingWrites - 1);
            pendingWriteBytes = Math.max(0, pendingWriteBytes - textBytes);
            drainQueue();
            updateFlowControl();
            resolve();
          };
          if (broken || process.stdout.destroyed || !process.stdout.writable) return finish();
          if (process.stdout.write(text)) return finish();
          const onDrain = () => {
            process.stdout.off('close', onClose);
            finish();
          };
          const onClose = () => {
            process.stdout.off('drain', onDrain);
            finish();
          };
          process.stdout.once('drain', onDrain);
          process.stdout.once('close', onClose);
        }),
    );
  }

  function runSingleLine(lineText) {
    if (!lineText.trim()) return;
    let msg;
    try {
      msg = JSON.parse(lineText);
    } catch {
      writeLine({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    const work = server
      .handleMessage(msg)
      .then((res) => {
        if (res) writeLine(res);
      })
      .catch(() => {
        if (msg?.id !== undefined) {
          writeLine({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: 'Internal error' } });
        }
      })
      .finally(() => {
        inflight.delete(work);
        drainQueue();
        updateFlowControl();
        if (drainDoneResolve && lineQueue.length === 0 && inflight.size === 0) {
          const done = drainDoneResolve;
          drainDoneResolve = null;
          done();
        }
      });
    inflight.add(work);
  }

  function drainQueue() {
    while (
      lineQueue.length > 0 &&
      inflight.size < MAX_INFLIGHT &&
      pendingWrites < MAX_PENDING_WRITES &&
      pendingWriteBytes < MAX_PENDING_WRITE_BYTES
    ) {
      const next = lineQueue.shift();
      queuedBytes = Math.max(0, queuedBytes - next.bytes);
      runSingleLine(next.text);
    }
  }

  function dispatchLine(lineText) {
    if (!lineText.trim()) return;
    const bytes = Buffer.byteLength(lineText, 'utf8');
    if (
      lineQueue.length >= MAX_QUEUED_LINES ||
      queuedBytes + bytes > MAX_QUEUED_BYTES ||
      pendingWrites >= MAX_PENDING_WRITES ||
      pendingWriteBytes >= MAX_PENDING_WRITE_BYTES
    ) {
      // Coalesce busy notification to at most one error per overload burst to keep memory strictly bounded
      if (!busyNotified) {
        busyNotified = true;
        writeLine({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32000, message: 'Server busy: too many queued requests' },
        });
      }
      process.stdin.pause();
      return;
    }
    lineQueue.push({ text: lineText, bytes });
    queuedBytes += bytes;
    drainQueue();
    updateFlowControl();
  }

  let chunks = [];
  let lineBytes = 0;
  let droppingOversize = false;

  await new Promise((resolveEnd) => {
    process.stdin.on('data', (buf) => {
      let start = 0;
      while (start < buf.length) {
        const nl = buf.indexOf(0x0a, start);
        if (nl === -1) {
          const partLen = buf.length - start;
          if (!droppingOversize) {
            if (lineBytes + partLen > MAX_STDIO_LINE_BYTES) {
              chunks = [];
              lineBytes = 0;
              droppingOversize = true;
            } else {
              chunks.push(buf.subarray(start));
              lineBytes += partLen;
            }
          }
          break;
        }
        const slice = buf.subarray(start, nl);
        start = nl + 1;
        if (droppingOversize) {
          droppingOversize = false;
          writeLine({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Request too large' },
          });
          continue;
        }
        if (lineBytes + slice.length > MAX_STDIO_LINE_BYTES) {
          chunks = [];
          lineBytes = 0;
          writeLine({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Request too large' },
          });
          continue;
        }
        if (slice.length) chunks.push(slice);
        const full = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
        chunks = [];
        lineBytes = 0;
        const text = full.toString('utf8').replace(/\r$/, '');
        dispatchLine(text);
      }
    });
    process.stdin.on('end', () => {
      if (droppingOversize) {
        writeLine({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Request too large' },
        });
      } else if (chunks.length) {
        const full = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
        dispatchLine(full.toString('utf8').replace(/\r$/, ''));
      }
      chunks = [];
      lineBytes = 0;
      resolveEnd();
    });
    process.stdin.on('error', () => resolveEnd());
  });

  if (lineQueue.length > 0 || inflight.size > 0) {
    await new Promise((resolveDrain) => {
      drainDoneResolve = resolveDrain;
      drainQueue();
      if (lineQueue.length === 0 && inflight.size === 0) {
        drainDoneResolve = null;
        resolveDrain();
      }
    });
  }
  await Promise.allSettled(inflight);
  await writeChain;
  server.close();
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  runStdio().catch(() => {
    process.exitCode = 1;
  });
}
