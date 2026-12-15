import { createHash } from 'node:crypto';

export const LANGUAGES = Object.freeze(['zh', 'en']);
export const WEATHER_PROVIDERS = Object.freeze(['auto', 'open-meteo', 'met-norway', 'wttr.in']);
export const INJECTION_MODES = Object.freeze(['smart', 'every_turn', 'session_start_only']);
export const REFRESH_STEPS = Object.freeze([15, 30, 60, 120]);
export const INTERVAL_STEPS = Object.freeze([5, 15, 30, 60]);
export const MIN_INTERVAL_MINUTES = 5;
export const MAX_INTERVAL_MINUTES = 180;
export const MIN_REFRESH_MINUTES = 5;
export const MAX_REFRESH_MINUTES = 180;

export const SUPPORTED_OPTIONS = Object.freeze({
  languages: LANGUAGES,
  weatherProviders: WEATHER_PROVIDERS,
  injectionModes: INJECTION_MODES,
  refreshSteps: REFRESH_STEPS,
  intervalSteps: INTERVAL_STEPS,
  minIntervalRange: Object.freeze([MIN_INTERVAL_MINUTES, MAX_INTERVAL_MINUTES]),
  weatherRefreshRange: Object.freeze([MIN_REFRESH_MINUTES, MAX_REFRESH_MINUTES]),
});

export const DEFAULT_SETTINGS = Object.freeze({
  enabled: true,
  injectionMode: 'smart',
  minIntervalMinutes: 15,
  language: 'zh',
  city: '武汉',
  weatherProvider: 'auto',
  weatherRefreshMinutes: 30,
  injectTime: true,
  injectTimezone: false,
  injectWeekday: true,
  injectWeather: true,
  showLocation: false,
  showCondition: true,
  showTemperature: true,
  showFeelsLike: true,
  showHumidity: true,
  showWind: true,
  injectBattery: true,
  showCharging: true,
  injectDevice: false,
  showDeviceName: true,
  showDeviceModel: true,
  showDevicePlatform: true,
  customDeviceName: '',
});

const SETTINGS_KEYS = Object.freeze(Object.keys(DEFAULT_SETTINGS));
const BOOLEAN_KEYS = new Set(SETTINGS_KEYS.filter((k) => typeof DEFAULT_SETTINGS[k] === 'boolean'));

export const TOGGLE_ALIASES = Object.freeze({
  time: 'injectTime',
  时间: 'injectTime',
  timezone: 'injectTimezone',
  时区: 'injectTimezone',
  weekday: 'injectWeekday',
  星期: 'injectWeekday',
  weather: 'injectWeather',
  天气: 'injectWeather',
  location: 'showLocation',
  地点: 'showLocation',
  condition: 'showCondition',
  天气状况: 'showCondition',
  temperature: 'showTemperature',
  温度: 'showTemperature',
  feelslike: 'showFeelsLike',
  体感: 'showFeelsLike',
  humidity: 'showHumidity',
  湿度: 'showHumidity',
  wind: 'showWind',
  风速: 'showWind',
  battery: 'injectBattery',
  电量: 'injectBattery',
  charging: 'showCharging',
  充电状态: 'showCharging',
  device: 'injectDevice',
  设备: 'injectDevice',
  devicename: 'showDeviceName',
  设备名称: 'showDeviceName',
  devicemodel: 'showDeviceModel',
  设备型号: 'showDeviceModel',
  platform: 'showDevicePlatform',
  平台: 'showDevicePlatform',
});

export function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function sanitizeInline(value, max = 160) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f<>]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

export function resolveToggleAlias(item) {
  if (typeof item !== 'string') return null;
  const trimmed = item.trim();
  if (!trimmed) return null;
  if (Object.hasOwn(TOGGLE_ALIASES, trimmed)) return TOGGLE_ALIASES[trimmed];
  const lower = trimmed.toLowerCase();
  if (Object.hasOwn(TOGGLE_ALIASES, lower)) return TOGGLE_ALIASES[lower];
  return null;
}

export function normalizeSettings(raw) {
  const out = { ...DEFAULT_SETTINGS };
  if (!isPlainObject(raw)) return out;

  for (const key of BOOLEAN_KEYS) {
    if (typeof raw[key] === 'boolean') {
      out[key] = raw[key];
    }
  }

  if (LANGUAGES.includes(raw.language)) {
    out.language = raw.language;
  }
  if (INJECTION_MODES.includes(raw.injectionMode)) {
    out.injectionMode = raw.injectionMode;
  }
  if (typeof raw.minIntervalMinutes === 'number' && Number.isFinite(raw.minIntervalMinutes)) {
    out.minIntervalMinutes = Math.min(
      MAX_INTERVAL_MINUTES,
      Math.max(MIN_INTERVAL_MINUTES, Math.round(raw.minIntervalMinutes)),
    );
  }
  if (typeof raw.city === 'string') {
    const cleaned = sanitizeInline(raw.city, 80);
    if (cleaned) out.city = cleaned;
  }
  if (WEATHER_PROVIDERS.includes(raw.weatherProvider)) {
    out.weatherProvider = raw.weatherProvider;
  }
  if (typeof raw.weatherRefreshMinutes === 'number' && Number.isFinite(raw.weatherRefreshMinutes)) {
    out.weatherRefreshMinutes = Math.min(
      MAX_REFRESH_MINUTES,
      Math.max(MIN_REFRESH_MINUTES, Math.round(raw.weatherRefreshMinutes)),
    );
  }
  if (typeof raw.customDeviceName === 'string') {
    out.customDeviceName = sanitizeInline(raw.customDeviceName, 80);
  }

  return out;
}

/**
 * Validates a persisted settings.json object strictly on every known field so
 * malformed privacy switches (e.g. "enabled": "false" or "injectBattery": 0)
 * fail closed instead of silently resetting to enabled defaults.
 */
export function isValidConfigEpoch(value) {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value >= 1;
  if (typeof value === 'string') return /^[1-9]\d*$/.test(value);
  return false;
}

export function compareConfigEpoch(a, b) {
  const ba = isValidConfigEpoch(a) ? BigInt(a) : 1n;
  const bb = isValidConfigEpoch(b) ? BigInt(b) : 1n;
  return ba < bb ? -1 : ba > bb ? 1 : 0;
}

export function incrementConfigEpoch(epoch) {
  const next = (isValidConfigEpoch(epoch) ? BigInt(epoch) : 1n) + 1n;
  return next <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(next) : next.toString();
}

export function validateStoredSettingsObject(raw) {
  if (!isPlainObject(raw)) {
    return { ok: false, error: 'Settings root must be a JSON object.' };
  }
  if (
    Object.hasOwn(raw, '_epoch') &&
    !isValidConfigEpoch(raw._epoch)
  ) {
    return { ok: false, error: 'Invalid settings _epoch field.' };
  }
  if (
    Object.hasOwn(raw, '_version') &&
    (typeof raw._version !== 'number' || !Number.isSafeInteger(raw._version) || raw._version < 0)
  ) {
    return { ok: false, error: 'Invalid settings _version field.' };
  }

  for (const key of SETTINGS_KEYS) {
    if (!Object.hasOwn(raw, key)) continue;
    const value = raw[key];
    if (BOOLEAN_KEYS.has(key)) {
      if (typeof value !== 'boolean') {
        return { ok: false, error: `Corrupt boolean setting "${key}".` };
      }
      continue;
    }
    switch (key) {
      case 'language':
        if (typeof value !== 'string' || !LANGUAGES.includes(value)) {
          return { ok: false, error: 'Corrupt "language" setting.' };
        }
        break;
      case 'injectionMode':
        if (typeof value !== 'string' || !INJECTION_MODES.includes(value)) {
          return { ok: false, error: 'Corrupt "injectionMode" setting.' };
        }
        break;
      case 'weatherProvider':
        if (typeof value !== 'string' || !WEATHER_PROVIDERS.includes(value)) {
          return { ok: false, error: 'Corrupt "weatherProvider" setting.' };
        }
        break;
      case 'minIntervalMinutes':
        if (
          typeof value !== 'number' ||
          !Number.isSafeInteger(value) ||
          value < MIN_INTERVAL_MINUTES ||
          value > MAX_INTERVAL_MINUTES
        ) {
          return { ok: false, error: 'Corrupt "minIntervalMinutes" setting.' };
        }
        break;
      case 'weatherRefreshMinutes':
        if (
          typeof value !== 'number' ||
          !Number.isSafeInteger(value) ||
          value < MIN_REFRESH_MINUTES ||
          value > MAX_REFRESH_MINUTES
        ) {
          return { ok: false, error: 'Corrupt "weatherRefreshMinutes" setting.' };
        }
        break;
      case 'city':
        if (typeof value !== 'string' || !sanitizeInline(value, 80)) {
          return { ok: false, error: 'Corrupt "city" setting.' };
        }
        break;
      case 'customDeviceName':
        if (typeof value !== 'string') {
          return { ok: false, error: 'Corrupt "customDeviceName" setting.' };
        }
        break;
      default:
        break;
    }
  }

  return { ok: true, settings: normalizeSettings(raw) };
}

export function areSettingsEqual(a, b) {
  if (!isPlainObject(a) || !isPlainObject(b)) return false;
  for (const key of SETTINGS_KEYS) {
    if (a[key] !== b[key]) return false;
  }
  return true;
}

/**
 * Strict validation for settings mutations (MCP tools & panel save).
 * Never mutates persistent state; rejects unknown keys, wrong types, invalid enums, and empty city.
 */
export function validateSettingsPatch(raw, options = {}) {
  const allowExtraKeys = new Set(options.allowExtraKeys ?? []);
  if (!isPlainObject(raw)) {
    return { ok: false, error: 'Settings patch must be a plain JSON object.' };
  }

  const patch = {};
  for (const [key, value] of Object.entries(raw)) {
    if (allowExtraKeys.has(key)) continue;
    if (!Object.hasOwn(DEFAULT_SETTINGS, key)) {
      return { ok: false, error: `Unknown setting key: ${key}` };
    }
    if (BOOLEAN_KEYS.has(key)) {
      if (typeof value !== 'boolean') {
        return { ok: false, error: `Setting "${key}" must be a boolean.` };
      }
      patch[key] = value;
      continue;
    }
    switch (key) {
      case 'language':
        if (typeof value !== 'string' || !LANGUAGES.includes(value)) {
          return { ok: false, error: `Setting "language" must be one of: ${LANGUAGES.join(', ')}.` };
        }
        patch.language = value;
        break;
      case 'injectionMode':
        if (typeof value !== 'string' || !INJECTION_MODES.includes(value)) {
          return { ok: false, error: `Setting "injectionMode" must be one of: ${INJECTION_MODES.join(', ')}.` };
        }
        patch.injectionMode = value;
        break;
      case 'weatherProvider':
        if (typeof value !== 'string' || !WEATHER_PROVIDERS.includes(value)) {
          return { ok: false, error: `Setting "weatherProvider" must be one of: ${WEATHER_PROVIDERS.join(', ')}.` };
        }
        patch.weatherProvider = value;
        break;
      case 'minIntervalMinutes':
        if (
          typeof value !== 'number' ||
          !Number.isSafeInteger(value) ||
          value < MIN_INTERVAL_MINUTES ||
          value > MAX_INTERVAL_MINUTES
        ) {
          return {
            ok: false,
            error: `Setting "minIntervalMinutes" must be an integer between ${MIN_INTERVAL_MINUTES} and ${MAX_INTERVAL_MINUTES}.`,
          };
        }
        patch.minIntervalMinutes = value;
        break;
      case 'weatherRefreshMinutes':
        if (
          typeof value !== 'number' ||
          !Number.isSafeInteger(value) ||
          value < MIN_REFRESH_MINUTES ||
          value > MAX_REFRESH_MINUTES
        ) {
          return {
            ok: false,
            error: `Setting "weatherRefreshMinutes" must be an integer between ${MIN_REFRESH_MINUTES} and ${MAX_REFRESH_MINUTES}.`,
          };
        }
        patch.weatherRefreshMinutes = value;
        break;
      case 'city': {
        if (typeof value !== 'string') {
          return { ok: false, error: 'Setting "city" must be a non-empty string.' };
        }
        const cleaned = sanitizeInline(value, 80);
        if (!cleaned) {
          return { ok: false, error: 'Setting "city" cannot be empty.' };
        }
        patch.city = cleaned;
        break;
      }
      case 'customDeviceName':
        if (typeof value !== 'string') {
          return { ok: false, error: 'Setting "customDeviceName" must be a string.' };
        }
        patch.customDeviceName = sanitizeInline(value, 80);
        break;
      default:
        return { ok: false, error: `Unsupported setting key: ${key}` };
    }
  }

  return { ok: true, patch };
}

export function weatherCacheKey(settings) {
  return `${settings.language}|${settings.weatherProvider}|${settings.city.toLocaleLowerCase()}`;
}

export function locationCacheKey(settings) {
  return `${settings.language}|${settings.city.toLocaleLowerCase()}`;
}

export function hashText(value) {
  const s = String(value ?? '');
  if (!s) return '';
  return createHash('sha256').update(s).digest('hex');
}

/**
 * Cryptographic digest covering every setting that affects output, freshness,
 * availability, or sync rules. Never persists plaintext city or customDeviceName.
 */
export function configFingerprint(settings, configVersion = 0) {
  const canonical = {
    version: Number.isSafeInteger(configVersion) ? configVersion : 0,
    enabled: settings.enabled,
    injectionMode: settings.injectionMode,
    minIntervalMinutes: settings.minIntervalMinutes,
    weatherRefreshMinutes: settings.weatherRefreshMinutes,
    language: settings.language,
    city: settings.city,
    weatherProvider: settings.weatherProvider,
    injectTime: settings.injectTime,
    injectTimezone: settings.injectTimezone,
    injectWeekday: settings.injectWeekday,
    injectWeather: settings.injectWeather,
    showLocation: settings.showLocation,
    showCondition: settings.showCondition,
    showTemperature: settings.showTemperature,
    showFeelsLike: settings.showFeelsLike,
    showHumidity: settings.showHumidity,
    showWind: settings.showWind,
    injectBattery: settings.injectBattery,
    showCharging: settings.showCharging,
    injectDevice: settings.injectDevice,
    showDeviceName: settings.showDeviceName,
    showDeviceModel: settings.showDeviceModel,
    showDevicePlatform: settings.showDevicePlatform,
    customDeviceName: settings.customDeviceName,
  };
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}
