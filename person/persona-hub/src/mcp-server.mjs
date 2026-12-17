// Zero-dependency stdio MCP Server + MCP App (SEP-1865) for persona-hub (人设控制台).
// Registers a full-page left-sidebar (`global`) entrypoint while keeping sidecars/hub/ intact
// for the right auxiliary pane (zero duplicate `+` menu entries, strictly 2 MCP tools total).

import { readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHubService } from '../sidecars/hub/hub-service.mjs';

export const SERVER_NAME = 'persona-hub';
export const SERVER_VERSION = '1.2.0';
export const PANEL_APP_URI = 'ui://persona-hub/panel.html';
export const PANEL_APP_MIME_TYPE = 'text/html;profile=mcp-app';
export const MCP_APPS_EXTENSION_ID = 'io.modelcontextprotocol/ui';

export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([
  '2024-11-05',
  '2025-06-18',
  '2025-11-25',
]);
const LATEST_PROTOCOL_VERSION =
  SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1];

const MAX_STDIO_LINE_BYTES = 2 * 1024 * 1024;
const MAX_INLINE_IMAGE_BYTES = 4 * 1024 * 1024; // 4 MiB safety cap for base64 data URLs

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_PANEL_HTML_PATH = join(__dirname, 'panel.html');

const META_PANEL = Object.freeze({
  ui: { resourceUri: PANEL_APP_URI },
  'ui/resourceUri': PANEL_APP_URI,
  'com.google.antigravity/ui': {
    entrypoints: [
      { type: 'global', title: '人设控制台' },
    ],
  },
});

const META_APP_ONLY = Object.freeze({
  ui: { visibility: ['app'] },
});

export const APP_RPC_ACTIONS = Object.freeze(['get_status', 'get_image']);
const APP_RPC_ACTION_SET = new Set(APP_RPC_ACTIONS);

const PUBLIC_TOOLS_WITH_UI = Object.freeze([
  {
    name: 'persona_hub_open_panel',
    title: '人设控制台',
    description:
      '打开人设控制台（左侧全局导航栏全页或对话内卡片），查看当前激活与已安装人设图鉴、切换写实/二次元参考图并查看会话模型与上下文负载统计。',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        conversationId: {
          type: 'string',
          description: '可选：指定查看某个对话 ID 的上下文统计；留空则自动显示最近活跃会话。',
        },
      },
    },
    _meta: META_PANEL,
  },
]);

const PUBLIC_TOOLS_NO_UI = Object.freeze(
  PUBLIC_TOOLS_WITH_UI.map(({ _meta, ...rest }) => Object.freeze(rest)),
);

const APP_ONLY_TOOLS = Object.freeze([
  {
    name: 'persona_hub_app_rpc',
    title: 'Persona Hub RPC Dispatch (App Only)',
    description: 'App-only dispatcher for ui://persona-hub/panel.html to fetch live persona status and safe image data URLs.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: {
          type: 'string',
          enum: [...APP_RPC_ACTIONS],
          description: 'Allowlisted UI action name.',
        },
        payload: {
          type: 'object',
          additionalProperties: true,
          description: 'Action-specific arguments.',
        },
      },
      required: ['action'],
    },
    _meta: META_APP_ONLY,
  },
]);

const ALL_TOOLS_WITH_UI = Object.freeze([...PUBLIC_TOOLS_WITH_UI, ...APP_ONLY_TOOLS]);

export function detectClientUiSupport(params) {
  const mimeTypes = params?.capabilities?.extensions?.[MCP_APPS_EXTENSION_ID]?.mimeTypes;
  return Array.isArray(mimeTypes) && mimeTypes.includes(PANEL_APP_MIME_TYPE);
}

export function extractAssetRef(apiUrl) {
  if (typeof apiUrl !== 'string' || !apiUrl) return null;
  try {
    const parsed = new URL(apiUrl, 'http://localhost');
    const plugin = parsed.searchParams.get('plugin');
    const file = parsed.searchParams.get('file');
    if (plugin && file) {
      return { plugin, file };
    }
  } catch {
    // ignore invalid URL
  }
  return null;
}

export function enrichStatusForMcpApp(statusPayload) {
  const personas = statusPayload?.personas || {
    mode: 'none',
    activeCount: 0,
    activePersonas: [],
    allPersonas: [],
  };
  const enrichOne = (p) => ({
    ...p,
    logoAsset: extractAssetRef(p?.logoUrl),
    realisticAsset: extractAssetRef(p?.realisticUrl),
    secondaryAsset: extractAssetRef(p?.secondaryUrl),
  });
  const allPersonas = (Array.isArray(personas.allPersonas) ? personas.allPersonas : [])
    .filter((p) => p && p.id !== 'persona-hub' && String(p.id || '').endsWith('-persona'))
    .map(enrichOne);
  const activePersonas = allPersonas.filter((p) => p.enabled);
  const mode =
    activePersonas.length === 0 ? 'none' : activePersonas.length === 1 ? 'single' : 'conflict';

  return {
    ok: true,
    timestamp: statusPayload?.timestamp || new Date().toISOString(),
    personas: {
      mode,
      activeCount: activePersonas.length,
      activePersonas,
      allPersonas,
    },
    usage: statusPayload?.usage || {},
  };
}

function summarizeStatusText(enriched) {
  const { mode, activePersonas, allPersonas } = enriched.personas;
  if (mode === 'none') {
    return `人设控制台已就绪：当前未激活专属人设（已安装 ${allPersonas.length} 个人设插件）。`;
  }
  const names = activePersonas.map((p) => p.displayName || p.name || p.id).join('、');
  if (mode === 'single') {
    return `人设控制台已就绪：当前激活人设「${names}」（共已安装 ${allPersonas.length} 个人设插件）。`;
  }
  return `人设控制台已就绪：当前同时激活 ${activePersonas.length} 个人设（${names}），建议仅保留一个避免风格冲突。`;
}

export function createPersonaHubMcpServer({
  service = createHubService(),
  panelHtmlPath = DEFAULT_PANEL_HTML_PATH,
} = {}) {
  let clientSupportsUi = false;
  let cachedHtml = null;
  let cachedHtmlMtimeMs = -1;

  function loadPanelHtml() {
    const target = resolve(panelHtmlPath);
    const st = statSync(target);
    if (cachedHtml !== null && st.mtimeMs === cachedHtmlMtimeMs) {
      return cachedHtml;
    }
    cachedHtml = readFileSync(target, 'utf-8');
    cachedHtmlMtimeMs = st.mtimeMs;
    return cachedHtml;
  }

  async function runAppAction(action, payload) {
    if (action === 'get_status') {
      const convId = typeof payload?.conversationId === 'string' ? payload.conversationId.trim() : '';
      const raw = await service.getStatusPayload(convId);
      return enrichStatusForMcpApp(raw);
    }

    if (action === 'get_image') {
      const plugin = typeof payload?.plugin === 'string' ? payload.plugin.trim() : '';
      const file = typeof payload?.file === 'string' ? payload.file.trim() : '';
      const res = await service.resolveImageAsset(plugin, file);
      if (!res.ok) {
        return {
          ok: false,
          status: res.status || 404,
          error: res.message || 'Image unavailable',
        };
      }
      if (!Buffer.isBuffer(res.body) || res.body.length > MAX_INLINE_IMAGE_BYTES) {
        return {
          ok: false,
          status: 413,
          error: 'Image exceeds inline size cap (4 MiB)',
        };
      }
      const dataUrl = `data:${res.contentType};base64,${res.body.toString('base64')}`;
      return {
        ok: true,
        plugin,
        file,
        contentType: res.contentType,
        bytes: res.body.length,
        dataUrl,
      };
    }

    throw new Error(`Unknown persona-hub app action: ${action}`);
  }

  async function handleJsonRpcMessage(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid JSON-RPC request' },
      };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== null;
    const reqId = msg.id;
    const method = msg.method;
    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

    if (typeof method !== 'string') {
      return hasId
        ? { jsonrpc: '2.0', id: reqId, error: { code: -32600, message: 'Missing method' } }
        : null;
    }

    if (!hasId) {
      return null;
    }

    const ok = (result) => ({ jsonrpc: '2.0', id: reqId, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id: reqId, error: { code, message } });

    if (method === 'initialize') {
      const reqVer = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
      const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(reqVer)
        ? reqVer
        : LATEST_PROTOCOL_VERSION;
      clientSupportsUi = detectClientUiSupport(params);
      const capabilities = { tools: {} };
      if (clientSupportsUi) {
        capabilities.resources = {};
        capabilities.extensions = {
          [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] },
        };
      }
      return ok({
        protocolVersion: negotiated,
        capabilities,
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      });
    }

    if (method === 'ping') {
      return ok({});
    }

    if (method === 'tools/list') {
      return ok({ tools: clientSupportsUi ? ALL_TOOLS_WITH_UI : PUBLIC_TOOLS_NO_UI });
    }

    if (method === 'tools/call') {
      const toolName = params.name;
      const toolArgs = params.arguments ?? {};
      if (typeof toolName !== 'string' || !toolName) {
        return err(-32602, 'Invalid params: tool name required');
      }
      if (!toolArgs || typeof toolArgs !== 'object' || Array.isArray(toolArgs)) {
        return err(-32602, 'Invalid params: arguments must be an object');
      }

      if (toolName === 'persona_hub_open_panel') {
        try {
          const convId =
            typeof toolArgs.conversationId === 'string' ? toolArgs.conversationId.trim() : '';
          const raw = await service.getStatusPayload(convId);
          const enriched = enrichStatusForMcpApp(raw);
          return ok({
            content: [{ type: 'text', text: summarizeStatusText(enriched) }],
            structuredContent: enriched,
          });
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          return ok({
            isError: true,
            content: [{ type: 'text', text: message }],
            structuredContent: { ok: false, error: message },
          });
        }
      }

      if (toolName === 'persona_hub_app_rpc') {
        if (!clientSupportsUi) {
          return ok({
            isError: true,
            content: [{ type: 'text', text: 'App-only tool requires MCP App UI capability.' }],
          });
        }
        try {
          const action = String(toolArgs.action || '').trim();
          if (!APP_RPC_ACTION_SET.has(action)) {
            throw new Error(`Unknown app action: ${action}`);
          }
          const payload =
            toolArgs.payload && typeof toolArgs.payload === 'object' && !Array.isArray(toolArgs.payload)
              ? toolArgs.payload
              : {};
          const data = await runAppAction(action, payload);
          return ok({
            content: [{ type: 'text', text: JSON.stringify(data) }],
            structuredContent: data,
          });
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          return ok({
            isError: true,
            content: [{ type: 'text', text: message }],
            structuredContent: { ok: false, error: message },
          });
        }
      }

      return err(-32602, `Unknown tool: ${toolName}`);
    }

    if (method === 'resources/list') {
      const resources = clientSupportsUi
        ? [
            {
              uri: PANEL_APP_URI,
              name: '人设控制台 (Persona Hub)',
              description: 'Antigravity 左侧导航栏全页人设图鉴、写实/二次元形象切换与本地会话负载统计面板。',
              mimeType: PANEL_APP_MIME_TYPE,
            },
          ]
        : [];
      return ok({ resources });
    }

    if (method === 'resources/read') {
      if (!clientSupportsUi || params.uri !== PANEL_APP_URI) {
        return err(-32602, `Unknown resource URI: ${String(params.uri || '')}`);
      }
      try {
        const html = loadPanelHtml();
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
      } catch {
        return err(-32603, 'Panel HTML asset is missing or unreadable.');
      }
    }

    return err(-32601, `Method not found: ${method}`);
  }

  return { handleJsonRpcMessage };
}

export function startStdioServer(options = {}) {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const server = createPersonaHubMcpServer(options);

  let rawBuffer = Buffer.alloc(0);
  let stdoutBroken = false;
  let pumping = false;
  const queue = [];

  stdout.on?.('error', () => {
    stdoutBroken = true;
  });

  async function pump() {
    if (pumping || stdoutBroken) return;
    pumping = true;
    try {
      while (queue.length > 0 && !stdoutBroken) {
        const line = queue.shift();
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          stdout.write(
            `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`,
            'utf8',
          );
          continue;
        }
        const reply = await server.handleJsonRpcMessage(parsed);
        if (reply !== null && !stdoutBroken) {
          stdout.write(`${JSON.stringify(reply)}\n`, 'utf8');
        }
      }
    } finally {
      pumping = false;
      if (queue.length > 0 && !stdoutBroken) {
        void pump();
      }
    }
  }

  stdin.on('data', (chunk) => {
    if (stdoutBroken) return;
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
    rawBuffer = rawBuffer.length > 0 ? Buffer.concat([rawBuffer, buf]) : buf;
    if (rawBuffer.length > MAX_STDIO_LINE_BYTES) {
      const nl = rawBuffer.indexOf(0x0a);
      rawBuffer = nl >= 0 ? rawBuffer.subarray(nl + 1) : Buffer.alloc(0);
      return;
    }
    while (true) {
      const nl = rawBuffer.indexOf(0x0a);
      if (nl === -1) break;
      const line = rawBuffer.subarray(0, nl).toString('utf8').trim();
      rawBuffer = rawBuffer.subarray(nl + 1);
      if (line) queue.push(line);
    }
    if (queue.length > 0) void pump();
  });

  stdin.on('end', () => {
    const tail = rawBuffer.toString('utf8').trim();
    rawBuffer = Buffer.alloc(0);
    if (tail) {
      queue.push(tail);
      void pump();
    }
  });

  return { server };
}

const isMain =
  process.argv[1] &&
  resolve(fileURLToPath(import.meta.url)).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isMain) {
  startStdioServer();
}
