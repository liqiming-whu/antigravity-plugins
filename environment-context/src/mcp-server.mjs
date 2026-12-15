// Zero-dependency stdio MCP Server + MCP App (SEP-1865 2026-01-26) for environment-context.
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createCollector, SYSTEM_REFRESH_MS } from './collector.mjs';
import {
  DEFAULT_SETTINGS,
  INJECTION_MODES,
  isPlainObject,
  LANGUAGES,
  MAX_INTERVAL_MINUTES,
  MAX_REFRESH_MINUTES,
  MIN_INTERVAL_MINUTES,
  MIN_REFRESH_MINUTES,
  resolveToggleAlias,
  validateSettingsPatch,
  WEATHER_PROVIDERS,
} from './settings.mjs';
import { updateSettingsTransaction } from './storage.mjs';

const SERVER_NAME = 'environment-context';
const SERVER_VERSION = '1.0.0';
export const PANEL_APP_URI = 'ui://environment-context/panel.html';
export const PANEL_APP_MIME_TYPE = 'text/html;profile=mcp-app';
export const MCP_APPS_EXTENSION_ID = 'io.modelcontextprotocol/ui';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_PANEL_HTML_PATH = join(__dirname, 'panel.html');

export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([
  '2024-11-05',
  '2025-06-18',
  '2025-11-25',
]);
const LATEST_PROTOCOL_VERSION =
  SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1];
export const MAX_STDIO_LINE_BYTES = 2 * 1024 * 1024;
const MAX_PANEL_HTML_BYTES = 2 * 1024 * 1024;
// Keep all server refresh timeouts and total queued RPC budget strictly below panel RPC timeout (20s) (R-W08)
const COLD_FETCH_WAIT_MS = 5_000;
const SAVE_REFRESH_WAIT_MS = 7_000;
const FORCE_REFRESH_WAIT_MS = 9_000;
const RPC_TOTAL_BUDGET_MS = 16_000;

const META_PANEL = Object.freeze({
  ui: { resourceUri: PANEL_APP_URI },
  'ui/resourceUri': PANEL_APP_URI,
  'com.google.antigravity/ui': {
    entrypoints: [
      { type: 'aux_pane', title: '环境上下文' },
      { type: 'global', title: '环境上下文' },
    ],
  },
});

const META_APP_ONLY = Object.freeze({
  ui: { visibility: ['app'] },
});

const PUBLIC_TOOLS_WITH_UI = Object.freeze([
  {
    name: 'env_open_panel',
    title: '环境上下文',
    description:
      'Open the interactive Environment Context settings and diagnostics panel (Side Pane or Global View) ' +
      'for configuring city, weather provider, injection mode (smart throttling / every turn / session start only), ' +
      'and field toggles.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        refresh: {
          type: 'boolean',
          description: 'Optional. When true, refresh enabled weather and host sensors before displaying.',
        },
      },
    },
    _meta: META_PANEL,
  },
  {
    name: 'env_get_snapshot',
    title: 'Get Environment Context',
    description:
      'Read the current real-world environment snapshot (local time, weekday, weather, battery, and device summary) ' +
      'strictly filtered by user settings. Useful on demand or in isolated Custom Agents.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        refresh: {
          type: 'boolean',
          description: 'Optional. When true, refresh enabled weather and host sensors before returning.',
        },
      },
    },
  },
  {
    name: 'env_update_settings',
    title: 'Update Environment Context Settings',
    description:
      'Validate and atomically update Environment Context plugin settings (enabled, injectionMode, ' +
      'minIntervalMinutes, city, language, weatherProvider, weatherRefreshMinutes, field toggles, or customDeviceName).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        reset: { type: 'boolean', description: 'When true, reset all settings to defaults before applying other fields.' },
        refresh: { type: 'boolean', description: 'When true, refresh enabled weather/system immediately after saving.' },
        enabled: { type: 'boolean' },
        injectionMode: { type: 'string', enum: [...INJECTION_MODES] },
        minIntervalMinutes: { type: 'integer', minimum: MIN_INTERVAL_MINUTES, maximum: MAX_INTERVAL_MINUTES },
        language: { type: 'string', enum: [...LANGUAGES] },
        city: { type: 'string' },
        weatherProvider: { type: 'string', enum: [...WEATHER_PROVIDERS] },
        weatherRefreshMinutes: { type: 'integer', minimum: MIN_REFRESH_MINUTES, maximum: MAX_REFRESH_MINUTES },
        injectTime: { type: 'boolean' },
        injectTimezone: { type: 'boolean' },
        injectWeekday: { type: 'boolean' },
        injectWeather: { type: 'boolean' },
        showLocation: { type: 'boolean' },
        showCondition: { type: 'boolean' },
        showTemperature: { type: 'boolean' },
        showFeelsLike: { type: 'boolean' },
        showHumidity: { type: 'boolean' },
        showWind: { type: 'boolean' },
        injectBattery: { type: 'boolean' },
        showCharging: { type: 'boolean' },
        injectDevice: { type: 'boolean' },
        showDeviceName: { type: 'boolean' },
        showDeviceModel: { type: 'boolean' },
        showDevicePlatform: { type: 'boolean' },
        customDeviceName: { type: 'string' },
        toggle: {
          type: 'object',
          additionalProperties: false,
          description: 'Optional shorthand to toggle a single item by English or Chinese alias (e.g. {"item":"电量","value":false}).',
          properties: {
            item: { type: 'string' },
            value: { type: 'boolean' },
          },
          required: ['item', 'value'],
        },
      },
    },
  },
]);

const PUBLIC_TOOLS_NO_UI = Object.freeze(
  PUBLIC_TOOLS_WITH_UI.map((tool) => {
    if (!tool._meta) return tool;
    const { _meta, ...rest } = tool;
    return Object.freeze(rest);
  }),
);

const APP_ONLY_TOOLS = Object.freeze([
  {
    name: 'env_app_get_state',
    title: 'Get Panel State (App Only)',
    description: 'App-only tool for ui:// panel to retrieve live settings, weather, battery, preview, and diagnostics.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        ensureFresh: { type: 'boolean' },
      },
    },
    _meta: META_APP_ONLY,
  },
  {
    name: 'env_app_save_settings',
    title: 'Save Panel Settings (App Only)',
    description: 'App-only tool for ui:// panel to validate and persist settings changes and optionally refresh affected data.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        patch: { type: 'object' },
        refetch: { type: 'string', enum: ['none', 'weather', 'all'] },
      },
      required: ['patch'],
    },
    _meta: META_APP_ONLY,
  },
  {
    name: 'env_app_refresh',
    title: 'Refresh Environment Now (App Only)',
    description: 'App-only tool for ui:// panel to force-refresh enabled weather and host sensors immediately.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
    _meta: META_APP_ONLY,
  },
  {
    name: 'env_app_reset_settings',
    title: 'Reset Settings (App Only)',
    description: 'App-only tool for ui:// panel to restore default settings.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
    _meta: META_APP_ONLY,
  },
]);

export const TOOL_DEFINITIONS = Object.freeze([...PUBLIC_TOOLS_WITH_UI, ...APP_ONLY_TOOLS]);
const APP_ONLY_TOOL_NAMES = new Set(APP_ONLY_TOOLS.map((t) => t.name));

/**
 * Loads built-in panel.html by default. Only allows an external override when
 * explicit dev mode (ENV_CONTEXT_DEV_PANEL=1) is enabled and the target is a real .html file <= 2 MiB.
 */
export function loadPanelHtml(env = process.env) {
  let htmlPath = DEFAULT_PANEL_HTML_PATH;
  const devEnabled = env.ENV_CONTEXT_DEV_PANEL === '1';
  const override = env.ENV_CONTEXT_PANEL_HTML?.trim();
  if (devEnabled && override) {
    const resolved = realpathSync(resolve(override));
    if (extname(resolved).toLowerCase() !== '.html') {
      const err = new Error('Panel override must be an .html file');
      err.code = 'PANEL_OVERRIDE_INVALID';
      throw err;
    }
    const st = statSync(resolved);
    if (!st.isFile() || st.size > MAX_PANEL_HTML_BYTES) {
      const err = new Error('Panel override must be a regular file within size limit');
      err.code = 'PANEL_OVERRIDE_INVALID';
      throw err;
    }
    htmlPath = resolved;
  }
  return readFileSync(htmlPath, 'utf8');
}

const FS_ERROR_CODES = new Set([
  'EACCES', 'EPERM', 'EBUSY', 'ENOENT', 'EISDIR', 'ENOTDIR', 'ENOSPC', 'EROFS', 'EMFILE', 'EIO',
]);

const SAFE_PUBLIC_ERRORS = Object.freeze({
  SETTINGS_CORRUPT: 'Settings file is corrupt; reset defaults explicitly to recover.',
  SETTINGS_UNREADABLE: 'Settings file is temporarily unreadable; refusing to overwrite.',
  STORAGE_FAILED: 'Storage operation failed.',
  PANEL_OVERRIDE_INVALID: 'Panel override path is invalid.',
  REQUEST_TIMEOUT: 'Request timed out while queued.',
  LOCK_TIMEOUT: 'Storage lock wait timed out.',
  LOCK_LOST: 'Storage lock lost before commit.',
});

/**
 * Strictly maps internal exceptions to fixed public messages only (R-B01).
 * Never echoes raw exception strings, arbitrary Unix/Windows paths, or hidden values.
 */
export function sanitizeInternalError(error) {
  if (error && typeof error === 'object') {
    if (typeof error.code === 'string' && Object.hasOwn(SAFE_PUBLIC_ERRORS, error.code)) {
      return SAFE_PUBLIC_ERRORS[error.code];
    }
    if (FS_ERROR_CODES.has(error.code) || typeof error.path === 'string') {
      return SAFE_PUBLIC_ERRORS.STORAGE_FAILED;
    }
  }
  return 'Internal server error.';
}

function isValidJsonRpcId(id) {
  if (typeof id === 'string') return id.length > 0;
  if (typeof id === 'number') return Number.isSafeInteger(id);
  return false;
}

/**
 * Strict SEP-1865 UI capability negotiation (R-W06):
 * requires capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes to be
 * an array explicitly containing "text/html;profile=mcp-app".
 */
export function detectClientUiSupport(params) {
  const caps = params?.capabilities;
  if (!isPlainObject(caps)) return false;
  const exts = caps.extensions;
  if (!isPlainObject(exts)) return false;
  const uiExt = exts[MCP_APPS_EXTENSION_ID];
  if (!isPlainObject(uiExt)) return false;
  if (!Array.isArray(uiExt.mimeTypes)) return false;
  return uiExt.mimeTypes.includes(PANEL_APP_MIME_TYPE);
}

function formatModeLabel(mode, zh) {
  if (mode === 'every_turn') return zh ? '每轮必注' : 'Every turn';
  if (mode === 'session_start_only') return zh ? '仅会话首轮' : 'Session start only';
  return zh ? '智能节流（推荐）' : 'Smart throttle (recommended)';
}

/**
 * Formats model-visible tool text strictly from filtered ModelPayload
 * (never leaks disabled fields, hidden city, coordinates, raw error strings, or dataDir).
 */
function formatModelTextSummary(payload) {
  const zh = payload.language !== 'en';
  if (!payload.ok) {
    return payload.summaryLine;
  }
  if (!payload.enabled) {
    return zh
      ? `状态：已关闭 · 模式：${formatModeLabel(payload.injectionMode, true)}`
      : `Status: disabled · Mode: ${formatModeLabel(payload.injectionMode, false)}`;
  }

  const lines = [
    zh
      ? `状态：已开启 · 模式：${formatModeLabel(payload.injectionMode, true)}${payload.injectionMode === 'smart' ? `（${payload.minIntervalMinutes} 分钟间隔）` : ''}`
      : `Status: enabled · Mode: ${formatModeLabel(payload.injectionMode, false)}${payload.injectionMode === 'smart' ? ` (${payload.minIntervalMinutes}m interval)` : ''}`,
    zh
      ? `天气源：${payload.weatherProvider} · 刷新间隔：${payload.weatherRefreshMinutes} 分钟 · 摘要：${payload.summaryLine}`
      : `Provider: ${payload.weatherProvider} · Refresh: ${payload.weatherRefreshMinutes}m · Summary: ${payload.summaryLine}`,
  ];
  if (payload.refreshOutcome?.timedOut) {
    lines.push(zh ? '提示：刷新已超时，仍在后台继续。' : 'Note: refresh timed out and continues in background.');
  }
  if (payload.preview) {
    lines.push('', payload.preview);
  }
  return lines.join('\n');
}

function assertOnlyKeys(obj, allowedKeys) {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      return `Unknown argument: ${key}`;
    }
  }
  return null;
}

function validateUpdateSettingsArgs(args) {
  if (args.reset !== undefined && typeof args.reset !== 'boolean') {
    return { ok: false, error: 'Argument "reset" must be a boolean.' };
  }
  if (args.refresh !== undefined && typeof args.refresh !== 'boolean') {
    return { ok: false, error: 'Argument "refresh" must be a boolean.' };
  }

  let togglePatch = null;
  if (args.toggle !== undefined) {
    if (!isPlainObject(args.toggle)) {
      return { ok: false, error: 'Argument "toggle" must be an object with "item" and "value".' };
    }
    const extraErr = assertOnlyKeys(args.toggle, new Set(['item', 'value']));
    if (extraErr) return { ok: false, error: `Invalid toggle: ${extraErr}` };
    if (typeof args.toggle.item !== 'string' || !args.toggle.item.trim()) {
      return { ok: false, error: 'Argument "toggle.item" must be a non-empty string.' };
    }
    if (typeof args.toggle.value !== 'boolean') {
      return { ok: false, error: 'Argument "toggle.value" must be a boolean.' };
    }
    const mapped = resolveToggleAlias(args.toggle.item);
    if (!mapped) {
      return { ok: false, error: `Unknown toggle item: ${args.toggle.item}` };
    }
    togglePatch = { [mapped]: args.toggle.value };
  }

  const patchRes = validateSettingsPatch(args, { allowExtraKeys: ['reset', 'refresh', 'toggle'] });
  if (!patchRes.ok) return patchRes;

  return {
    ok: true,
    reset: Boolean(args.reset),
    refresh: Boolean(args.refresh),
    patch: { ...patchRes.patch, ...(togglePatch || {}) },
  };
}

export function createMcpServer(options = {}) {
  const collector = options.collector ?? createCollector(options);
  const env = options.env ?? process.env;
  const coldFetchWaitMs = options.coldFetchWaitMs ?? COLD_FETCH_WAIT_MS;
  const saveRefreshWaitMs = options.saveRefreshWaitMs ?? SAVE_REFRESH_WAIT_MS;
  const forceRefreshWaitMs = options.forceRefreshWaitMs ?? FORCE_REFRESH_WAIT_MS;
  const rpcTotalBudgetMs = options.rpcTotalBudgetMs ?? RPC_TOTAL_BUDGET_MS;
  let initialized = false;
  let clientSupportsUi = Boolean(options.assumeUiClient);

  function getRemainingRpcMs(rpcContext) {
    const receivedAt = rpcContext?.receivedAt;
    if (typeof receivedAt !== 'number' || !Number.isFinite(receivedAt)) {
      return null;
    }
    const elapsedMs = Math.max(0, Date.now() - receivedAt);
    return rpcTotalBudgetMs - elapsedMs;
  }

  function computeRefreshBudget(baseCapMs, rpcContext) {
    const remaining = getRemainingRpcMs(rpcContext);
    if (remaining === null) return baseCapMs;
    return Math.max(0, Math.min(baseCapMs, remaining));
  }

  // Enforce absolute RPC deadline across lock retries, post-lock acquisition, and pre-rename commit (R4-W02).
  function getTxLockOptions(rpcContext) {
    const receivedAt = rpcContext?.receivedAt;
    if (typeof receivedAt !== 'number' || !Number.isFinite(receivedAt)) return {};
    const deadlineMs = receivedAt + rpcTotalBudgetMs;
    const remaining = deadlineMs - Date.now();
    if (remaining <= 0) {
      const err = new Error('Request timed out while queued.');
      err.code = 'REQUEST_TIMEOUT';
      throw err;
    }
    return { waitMs: Math.min(3_000, remaining), deadlineMs };
  }

  async function handleToolCall(name, args, rpcContext = {}) {
    if (APP_ONLY_TOOL_NAMES.has(name) && !clientSupportsUi) {
      return {
        protocolError: { code: -32602, message: `Tool "${name}" requires MCP Apps UI capability.` },
      };
    }

    switch (name) {
      case 'env_open_panel': {
        const extraErr = assertOnlyKeys(args, new Set(['refresh']));
        if (extraErr) return { isError: true, content: [{ type: 'text', text: extraErr }] };
        if (args.refresh !== undefined && typeof args.refresh !== 'boolean') {
          return { isError: true, content: [{ type: 'text', text: 'Argument "refresh" must be a boolean.' }] };
        }
        const force = Boolean(args.refresh);
        const { refreshOutcome } = await collector.refreshDue({
          force,
          weather: true,
          system: true,
          timeoutMs: computeRefreshBudget(force ? forceRefreshWaitMs : coldFetchWaitMs, rpcContext),
        });
        const modelPayload = collector.buildModelPayload(refreshOutcome);
        return {
          content: [{ type: 'text', text: formatModelTextSummary(modelPayload) }],
          structuredContent: modelPayload,
        };
      }

      case 'env_get_snapshot': {
        const extraErr = assertOnlyKeys(args, new Set(['refresh']));
        if (extraErr) return { isError: true, content: [{ type: 'text', text: extraErr }] };
        if (args.refresh !== undefined && typeof args.refresh !== 'boolean') {
          return { isError: true, content: [{ type: 'text', text: 'Argument "refresh" must be a boolean.' }] };
        }
        const force = Boolean(args.refresh);
        const { refreshOutcome } = await collector.refreshDue({
          force,
          weather: true,
          system: true,
          timeoutMs: computeRefreshBudget(force ? forceRefreshWaitMs : coldFetchWaitMs, rpcContext),
        });
        const modelPayload = collector.buildModelPayload(refreshOutcome);
        const text =
          modelPayload.preview ||
          (modelPayload.language === 'en'
            ? 'Environment context is disabled or no fields are enabled.'
            : '环境上下文当前已关闭或未勾选任何输出项。');
        return {
          content: [{ type: 'text', text }],
          structuredContent: modelPayload,
        };
      }

      case 'env_update_settings': {
        const validated = validateUpdateSettingsArgs(args);
        if (!validated.ok) {
          return { isError: true, content: [{ type: 'text', text: validated.error }] };
        }

        const hasFieldChanges = Object.keys(validated.patch).length > 0;
        let tx = null;
        if (validated.reset || hasFieldChanges) {
          try {
            const txLockOpts = getTxLockOptions(rpcContext);
            tx = await updateSettingsTransaction(
              collector.dataDir,
              (current) => {
                const base = validated.reset ? { ...DEFAULT_SETTINGS } : { ...current.settings };
                return { ...base, ...validated.patch };
              },
              {
                ...txLockOpts,
                allowCorruptOverwrite: validated.reset === true,
                forceWrite: validated.reset === true,
              },
            );
          } catch (error) {
            return { isError: true, content: [{ type: 'text', text: sanitizeInternalError(error) }] };
          }
        }

        const currentSnap = collector.readSnapshot();
        const before = tx ? tx.before : currentSnap.settings;
        const after = tx ? tx.settings : currentSnap.settings;
        const weatherTouched =
          validated.refresh ||
          validated.reset ||
          before.city !== after.city ||
          before.language !== after.language ||
          before.weatherProvider !== after.weatherProvider ||
          (!before.injectWeather && after.injectWeather);

        let refreshOutcome = null;
        if (currentSnap.settingsOk && after.enabled && (weatherTouched || validated.refresh)) {
          const refreshed = await collector.refreshDue({
            force: validated.refresh || before.city !== after.city || before.weatherProvider !== after.weatherProvider,
            regeocode: before.city !== after.city || before.language !== after.language,
            weather: true,
            system: validated.refresh,
            timeoutMs: computeRefreshBudget(saveRefreshWaitMs, rpcContext),
          });
          refreshOutcome = refreshed.refreshOutcome;
        }

        const modelPayload = collector.buildModelPayload(refreshOutcome);
        return {
          content: [{ type: 'text', text: formatModelTextSummary(modelPayload) }],
          structuredContent: modelPayload,
        };
      }

      case 'env_app_get_state': {
        const extraErr = assertOnlyKeys(args, new Set(['ensureFresh']));
        if (extraErr) return { isError: true, content: [{ type: 'text', text: extraErr }] };
        if (args.ensureFresh !== undefined && typeof args.ensureFresh !== 'boolean') {
          return { isError: true, content: [{ type: 'text', text: 'Argument "ensureFresh" must be a boolean.' }] };
        }
        let refreshOutcome = null;
        if (args.ensureFresh) {
          const refreshed = await collector.refreshDue({
            force: false,
            weather: true,
            system: true,
            timeoutMs: computeRefreshBudget(coldFetchWaitMs, rpcContext),
          });
          refreshOutcome = refreshed.refreshOutcome;
        }
        const payload = collector.buildAppPayload(refreshOutcome);
        return {
          content: [{ type: 'text', text: payload.summaryLine }],
          structuredContent: payload,
        };
      }

      case 'env_app_save_settings': {
        const extraErr = assertOnlyKeys(args, new Set(['patch', 'refetch']));
        if (extraErr) return { isError: true, content: [{ type: 'text', text: extraErr }] };
        const patchRes = validateSettingsPatch(args.patch);
        if (!patchRes.ok) {
          return { isError: true, content: [{ type: 'text', text: patchRes.error }] };
        }
        if (args.refetch !== undefined && !['none', 'weather', 'all'].includes(args.refetch)) {
          return { isError: true, content: [{ type: 'text', text: 'Argument "refetch" must be "none", "weather", or "all".' }] };
        }
        let tx;
        try {
          const txLockOpts = getTxLockOptions(rpcContext);
          tx = await collector.saveSettings(patchRes.patch, txLockOpts);
        } catch (error) {
          return { isError: true, content: [{ type: 'text', text: sanitizeInternalError(error) }] };
        }
        const refetch = args.refetch ?? 'none';
        let refreshOutcome = null;
        if (tx.settings.enabled && refetch !== 'none') {
          const cityOrLangChanged =
            tx.before.city !== tx.settings.city || tx.before.language !== tx.settings.language;
          const refreshed = await collector.refreshDue({
            force: refetch === 'all' || cityOrLangChanged || tx.before.weatherProvider !== tx.settings.weatherProvider,
            regeocode: cityOrLangChanged,
            weather: true,
            system: refetch === 'all',
            timeoutMs: computeRefreshBudget(saveRefreshWaitMs, rpcContext),
          });
          refreshOutcome = refreshed.refreshOutcome;
        }
        const payload = collector.buildAppPayload(refreshOutcome);
        return {
          content: [{ type: 'text', text: payload.summaryLine }],
          structuredContent: payload,
        };
      }

      case 'env_app_refresh': {
        const extraErr = assertOnlyKeys(args, new Set());
        if (extraErr) return { isError: true, content: [{ type: 'text', text: extraErr }] };
        const refreshed = await collector.refreshDue({
          force: true,
          weather: true,
          system: true,
          timeoutMs: computeRefreshBudget(forceRefreshWaitMs, rpcContext),
        });
        const payload = collector.buildAppPayload(refreshed.refreshOutcome);
        return {
          content: [{ type: 'text', text: payload.summaryLine }],
          structuredContent: payload,
        };
      }

      case 'env_app_reset_settings': {
        const extraErr = assertOnlyKeys(args, new Set());
        if (extraErr) return { isError: true, content: [{ type: 'text', text: extraErr }] };
        try {
          const txLockOpts = getTxLockOptions(rpcContext);
          await collector.resetSettings(txLockOpts);
        } catch (error) {
          return { isError: true, content: [{ type: 'text', text: sanitizeInternalError(error) }] };
        }
        const refreshed = await collector.refreshDue({
          force: true,
          regeocode: true,
          weather: true,
          system: true,
          timeoutMs: computeRefreshBudget(saveRefreshWaitMs, rpcContext),
        });
        const payload = collector.buildAppPayload(refreshed.refreshOutcome);
        return {
          content: [{ type: 'text', text: payload.summaryLine }],
          structuredContent: payload,
        };
      }

      default:
        return null;
    }
  }

  async function handleJsonRpcMessage(msg, rpcContext = {}) {
    if (!isPlainObject(msg) || msg.jsonrpc !== '2.0') {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' },
      };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
    const id = hasId ? msg.id : undefined;

    if (typeof msg.method !== 'string' || !msg.method.trim()) {
      return {
        jsonrpc: '2.0',
        id: hasId && isValidJsonRpcId(id) ? id : null,
        error: { code: -32600, message: 'Invalid Request: method must be a non-empty string' },
      };
    }

    if (hasId && !isValidJsonRpcId(id)) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request: id must be a non-empty string or safe integer' },
      };
    }

    if (msg.params !== undefined && !isPlainObject(msg.params)) {
      if (!hasId) return null;
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: params must be an object' },
      };
    }

    const method = msg.method;
    const params = msg.params ?? {};

    if (!hasId) {
      if (method === 'notifications/initialized') {
        initialized = true;
      }
      return null;
    }

    const ok = (result) => ({ jsonrpc: '2.0', id, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

    try {
      switch (method) {
        case 'initialize': {
          const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
          const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
            ? requested
            : LATEST_PROTOCOL_VERSION;
          initialized = true;
          if (options.assumeUiClient === undefined) {
            clientSupportsUi = detectClientUiSupport(params);
          }
          const serverCapabilities = clientSupportsUi
            ? {
                tools: {},
                resources: {},
                extensions: {
                  [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] },
                },
              }
            : { tools: {} };
          return ok({
            protocolVersion: negotiated,
            capabilities: serverCapabilities,
            serverInfo: {
              name: SERVER_NAME,
              version: SERVER_VERSION,
            },
          });
        }

        case 'ping':
          return ok({});

        case 'tools/list':
          return ok({
            tools: clientSupportsUi ? TOOL_DEFINITIONS : PUBLIC_TOOLS_NO_UI,
          });

        case 'tools/call': {
          const toolName = params.name;
          if (typeof toolName !== 'string' || !toolName) {
            return err(-32602, 'Invalid params: tool name required');
          }
          if (params.arguments !== undefined && !isPlainObject(params.arguments)) {
            return err(-32602, 'Invalid params: tool arguments must be an object');
          }
          const result = await handleToolCall(toolName, params.arguments ?? {}, rpcContext);
          if (result === null) {
            return err(-32602, `Unknown tool: ${toolName}`);
          }
          if (result.protocolError) {
            return err(result.protocolError.code, result.protocolError.message);
          }
          return ok(result);
        }

        case 'resources/list':
          return ok({
            resources: clientSupportsUi
              ? [
                  {
                    uri: PANEL_APP_URI,
                    name: 'Environment Context Panel',
                    description:
                      'Interactive Environment Context settings, live weather/battery card, and injection preview.',
                    mimeType: PANEL_APP_MIME_TYPE,
                  },
                ]
              : [],
          });

        case 'resources/read': {
          const uri = params.uri;
          if (!clientSupportsUi || uri !== PANEL_APP_URI) {
            return err(-32602, `Unknown resource URI: ${String(uri ?? '')}`);
          }
          const html = loadPanelHtml(env);
          return ok({
            contents: [
              {
                uri: PANEL_APP_URI,
                mimeType: PANEL_APP_MIME_TYPE,
                text: html,
                _meta: {
                  ui: {
                    prefersBorder: false,
                  },
                },
              },
            ],
          });
        }

        default:
          return err(-32601, `Method not found: ${method}`);
      }
    } catch (error) {
      return err(-32603, sanitizeInternalError(error));
    }
  }

  return {
    collector,
    isInitialized: () => initialized,
    isUiClient: () => clientSupportsUi,
    handleJsonRpcMessage,
  };
}

function writeResponse(stdout, payload, isBroken) {
  return new Promise((resolveWrite) => {
    if (isBroken() || stdout.destroyed || !stdout.writable) {
      resolveWrite(false);
      return;
    }

    const line = `${JSON.stringify(payload)}\n`;
    let settled = false;
    let writeDone = false;
    let drainNeeded = false;
    let drained = false;

    const cleanup = () => {
      stdout.off('drain', onDrain);
      stdout.off('close', onAbort);
    };

    const finish = (okVal) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolveWrite(okVal);
    };

    const maybeResolve = () => {
      if (writeDone && (!drainNeeded || drained)) {
        finish(true);
      }
    };

    const onDrain = () => {
      drained = true;
      maybeResolve();
    };

    const onAbort = () => {
      finish(false);
    };

    stdout.once('close', onAbort);

    let ok;
    try {
      ok = stdout.write(line, 'utf8', (writeErr) => {
        if (writeErr) {
          finish(false);
          return;
        }
        writeDone = true;
        maybeResolve();
      });
    } catch {
      finish(false);
      return;
    }
    if (!ok) {
      drainNeeded = true;
      stdout.once('drain', onDrain);
    }
  });
}

/**
 * Pull-based single-message stdio pump (R-W03 & R-W04):
 * - Registers server-level stdout error handler so EPIPE never throws uncaught exceptions.
 * - Parses at most ONE line per cycle from raw incoming buffer and pauses stdin under backpressure,
 *   preventing single large chunks from bypassing queue bounds.
 * - flush() resolves only after all buffered data (and EOF trailing bytes when stdin ended) has completed.
 */
export function startStdioServer(options = {}) {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const stderr = options.stderr ?? process.stderr;
  const maxLineBytes = options.maxLineBytes ?? MAX_STDIO_LINE_BYTES;
  const server = createMcpServer(options);

  let rawBuffer = Buffer.alloc(0);
  const chunkMarks = [];
  let discardingOversize = false;
  let stdinEnded = false;
  let stdinErrored = false;
  let stdoutBroken = false;
  let paused = false;
  let pumping = false;
  let resumePending = false;
  let resumeImmediate = null;
  const idleWaiters = [];

  let warmupTimer = null;
  let periodicTimer = null;

  const safeStderrWrite = (message) => {
    try {
      if (stderr && !stderr.destroyed && stderr.writable) {
        // Attach write callback so delayed EPIPE on stderr is always caught cleanly (R4-W04)
        stderr.write(message, 'utf8', () => {});
      }
    } catch {
      // ignore broken diagnostic stream (R4-W04)
    }
  };

  const onStderrError = () => {
    // Keep error listener attached for stream lifetime so delayed post-stop EPIPE never throws (R4-W04)
  };
  stderr?.on?.('error', onStderrError);

  const stop = () => {
    if (warmupTimer) clearTimeout(warmupTimer);
    if (periodicTimer) clearInterval(periodicTimer);
    if (resumeImmediate) clearImmediate(resumeImmediate);
    warmupTimer = null;
    periodicTimer = null;
    resumeImmediate = null;
    resumePending = false;
  };

  function appendRawBytes(piece, receivedAt) {
    if (!piece || piece.length === 0) return;
    rawBuffer = rawBuffer.length === 0 ? piece : Buffer.concat([rawBuffer, piece]);
    chunkMarks.push({ bytes: piece.length, receivedAt });
  }

  function clearRawBytes() {
    rawBuffer = Buffer.alloc(0);
    chunkMarks.length = 0;
  }

  function truncateRawBytesTo(keepLen) {
    if (keepLen <= 0) {
      clearRawBytes();
      return;
    }
    rawBuffer = rawBuffer.subarray(0, keepLen);
    let remaining = keepLen;
    const nextMarks = [];
    for (const mark of chunkMarks) {
      if (remaining <= 0) break;
      if (mark.bytes <= remaining) {
        nextMarks.push(mark);
        remaining -= mark.bytes;
      } else {
        nextMarks.push({ bytes: remaining, receivedAt: mark.receivedAt });
        remaining = 0;
      }
    }
    chunkMarks.length = 0;
    chunkMarks.push(...nextMarks);
  }

  function consumeChunkMarks(count) {
    const startedAt = chunkMarks.length > 0 ? chunkMarks[0].receivedAt : Date.now();
    let remaining = count;
    while (remaining > 0 && chunkMarks.length > 0) {
      if (chunkMarks[0].bytes <= remaining) {
        remaining -= chunkMarks[0].bytes;
        chunkMarks.shift();
      } else {
        chunkMarks[0].bytes -= remaining;
        remaining = 0;
      }
    }
    return startedAt;
  }

  function hasPendingWork() {
    if (stdoutBroken) return false;
    if (rawBuffer.indexOf(0x0a) !== -1) return true;
    if (stdinErrored) return false;
    if (stdinEnded && !discardingOversize && rawBuffer.length > 0) return true;
    if (!discardingOversize && rawBuffer.length > maxLineBytes) return true;
    return false;
  }

  // Ensures flush() waits when stdin already received .end() (even with trailing non-newline JSON)
  // or still holds unread buffered bytes before the async 'end'/'data' event fires (R-W04).
  function isStillDrainingInput() {
    if (stdoutBroken || stdinEnded || stdinErrored) return false;
    return (
      Number(stdin.readableLength) > 0 ||
      Boolean(stdin.writableEnded) ||
      Boolean(stdin.readableEnded)
    );
  }

  const notifyIdle = () => {
    if (pumping || resumePending || hasPendingWork() || isStillDrainingInput()) return;
    if (stdinEnded || stdinErrored || stdoutBroken) {
      stop();
    }
    while (idleWaiters.length > 0) {
      idleWaiters.shift()();
    }
  };

  const onStdoutError = (err) => {
    stdoutBroken = true;
    stop();
    safeStderrWrite(`[environment-context-mcp] stdout error: ${sanitizeInternalError(err)}\n`);
    notifyIdle();
  };
  stdout.on('error', onStdoutError);

  if (options.startBackgroundTimer !== false) {
    warmupTimer = setTimeout(() => {
      server.collector.refreshDue({ force: false, weather: true, system: true, timeoutMs: 9_000 }).catch(() => {});
    }, 1500);
    warmupTimer.unref?.();

    periodicTimer = setInterval(() => {
      server.collector.refreshDue({ force: false, weather: true, system: true, timeoutMs: 9_000 }).catch(() => {});
    }, SYSTEM_REFRESH_MS);
    periodicTimer.unref?.();
  }

  const resumeStdinIfNeeded = () => {
    if (!paused || stdinEnded || stdoutBroken) {
      return false;
    }
    paused = false;
    resumePending = true;
    stdin.resume?.();
    if (resumeImmediate) clearImmediate(resumeImmediate);
    resumeImmediate = setImmediate(() => {
      resumeImmediate = null;
      resumePending = false;
      if (!stdoutBroken && !pumping && hasPendingWork()) {
        void pump();
        return;
      }
      notifyIdle();
    });
    return true;
  };

  function extractNextItem() {
    while (rawBuffer.length > 0) {
      if (discardingOversize) {
        const nl = rawBuffer.indexOf(0x0a);
        if (nl === -1) {
          clearRawBytes();
          return null;
        }
        discardingOversize = false;
        rawBuffer = rawBuffer.subarray(nl + 1);
        consumeChunkMarks(nl + 1);
        continue;
      }

      const nl = rawBuffer.indexOf(0x0a);
      if (nl === -1) {
        if (rawBuffer.length > maxLineBytes) {
          const receivedAt = chunkMarks[0]?.receivedAt ?? Date.now();
          clearRawBytes();
          discardingOversize = true;
          return { kind: 'oversize', receivedAt };
        }
        if (stdinEnded) {
          let lineBuf = rawBuffer;
          const receivedAt = consumeChunkMarks(lineBuf.length);
          clearRawBytes();
          if (lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d) {
            lineBuf = lineBuf.subarray(0, lineBuf.length - 1);
          }
          return lineBuf.length > 0 ? { kind: 'line', buf: lineBuf, receivedAt } : null;
        }
        return null;
      }

      let lineBuf = rawBuffer.subarray(0, nl);
      rawBuffer = rawBuffer.subarray(nl + 1);
      const receivedAt = consumeChunkMarks(nl + 1);
      if (lineBuf.length > maxLineBytes) {
        return { kind: 'oversize', receivedAt };
      }
      if (lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d) {
        lineBuf = lineBuf.subarray(0, lineBuf.length - 1);
      }
      if (lineBuf.length > 0) {
        return { kind: 'line', buf: lineBuf, receivedAt };
      }
    }
    return null;
  }

  async function pump() {
    if (pumping) return;
    pumping = true;
    try {
      while (!stdoutBroken) {
        const item = extractNextItem();
        if (!item) break;

        if (item.kind === 'oversize') {
          const wrote = await writeResponse(
            stdout,
            {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32600, message: 'Message exceeds maximum line length' },
            },
            () => stdoutBroken,
          );
          if (!wrote) {
            stdoutBroken = true;
            stop();
            break;
          }
          continue;
        }

        const text = item.buf.toString('utf8').trim();
        if (!text) continue;
        let parsed;
        try {
          parsed = JSON.parse(text);
        } catch {
          const wrote = await writeResponse(
            stdout,
            {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: 'Parse error' },
            },
            () => stdoutBroken,
          );
          if (!wrote) {
            stdoutBroken = true;
            stop();
            break;
          }
          continue;
        }

        const reply = await server.handleJsonRpcMessage(parsed, { receivedAt: item.receivedAt });
        if (reply !== null) {
          // Immediately abort remaining requests if write callback failed (e.g. EPIPE) (R-W03)
          const wrote = await writeResponse(stdout, reply, () => stdoutBroken);
          if (!wrote) {
            stdoutBroken = true;
            stop();
            break;
          }
        }
      }
    } catch (err) {
      safeStderrWrite(`[environment-context-mcp] internal error: ${sanitizeInternalError(err)}\n`);
    } finally {
      pumping = false;
      if (!stdoutBroken && hasPendingWork()) {
        void pump();
      } else if (!resumeStdinIfNeeded()) {
        notifyIdle();
      }
    }
  }

  function ingestChunk(chunk, receivedAt) {
    const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    if (piece.length === 0) return;
    if (discardingOversize) {
      const nl = piece.indexOf(0x0a);
      if (nl === -1) return;
      discardingOversize = false;
      const tail = piece.subarray(nl + 1);
      if (tail.length === 0) return;
      appendRawBytes(tail, receivedAt);
    } else {
      appendRawBytes(piece, receivedAt);
    }
  }

  const onStdinData = (chunk) => {
    if (stdoutBroken || stdinErrored) return;
    // Stamp each chunk with its own actual arrival time; never inherit an earlier batch's pause timestamp (R4-W02).
    ingestChunk(chunk, Date.now());

    if (!paused && (pumping || hasPendingWork())) {
      paused = true;
      stdin.pause?.();
    }
    if (hasPendingWork()) {
      void pump();
    }
  };
  stdin.on('data', onStdinData);

  stdin.on('end', () => {
    stdinEnded = true;
    paused = false;
    if (resumeImmediate) {
      clearImmediate(resumeImmediate);
      resumeImmediate = null;
    }
    resumePending = false;
    if (!stdoutBroken && hasPendingWork()) {
      void pump();
    } else {
      notifyIdle();
    }
  });

  stdin.on('error', () => {
    // Drain any complete frames still sitting in stdin's internal readable buffer from paused backpressure,
    // then discard ONLY an incomplete tail after the last LF (R5-W01).
    stdinEnded = true;
    stdinErrored = true;
    paused = false;
    if (resumeImmediate) {
      clearImmediate(resumeImmediate);
      resumeImmediate = null;
    }
    resumePending = false;
    stdin.off?.('data', onStdinData);
    if (typeof stdin.read === 'function') {
      try {
        while (true) {
          const extra = stdin.read();
          if (extra === null) break;
          ingestChunk(extra, Date.now());
        }
      } catch {
        // ignore read error while draining remaining buffer
      }
    }
    if (discardingOversize) {
      clearRawBytes();
    } else {
      const lastNl = rawBuffer.lastIndexOf(0x0a);
      if (lastNl === -1) {
        clearRawBytes();
      } else {
        truncateRawBytesTo(lastNl + 1);
      }
    }
    if (!stdoutBroken && hasPendingWork()) {
      void pump();
    } else {
      stop();
      notifyIdle();
    }
  });

  const flush = () => {
    if (!pumping && !resumePending && !hasPendingWork() && !isStillDrainingInput()) {
      if (resumeStdinIfNeeded()) {
        return new Promise((resolveIdle) => idleWaiters.push(resolveIdle));
      }
      return Promise.resolve();
    }
    return new Promise((resolveIdle) => idleWaiters.push(resolveIdle));
  };

  return {
    server,
    stop: () => {
      stop();
      // Intentionally keep onStdoutError & onStderrError attached until their streams close
      // so delayed post-stop EPIPE events never crash the process (R4-W04, R6-W01).
    },
    flush,
  };
}

const isMain =
  process.argv[1] &&
  resolve(fileURLToPath(import.meta.url)).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isMain) {
  startStdioServer();
}
