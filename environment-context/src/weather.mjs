// Weather and geocoding providers, ported from dsh-environment-context & claude-code-plugins (MIT).
import { isPlainObject, sanitizeInline } from './settings.mjs';

const WEATHER_PROVIDER_ORDER = Object.freeze(['open-meteo', 'met-norway', 'wttr.in']);
export const DEFAULT_USER_AGENT =
  'antigravity-environment-context/1.0.0 (+https://github.com/liqiming-whu/antigravity-plugins)';
export const MAX_RESPONSE_BYTES = 1024 * 1024; // exact 1 MiB
const AUTO_FALLBACK_BUDGET_MS = 18_000;

const WMO_CONDITIONS_ZH = Object.freeze({
  0: '晴', 1: '大部晴朗', 2: '局部多云', 3: '阴', 45: '雾', 48: '雾凇',
  51: '小毛毛雨', 53: '中等毛毛雨', 55: '浓毛毛雨', 56: '轻微冻毛毛雨', 57: '强冻毛毛雨',
  61: '小雨', 63: '中雨', 65: '大雨', 66: '轻微冻雨', 67: '强冻雨',
  71: '小雪', 73: '中雪', 75: '大雪', 77: '米雪', 80: '小阵雨', 81: '中阵雨',
  82: '强阵雨', 85: '小阵雪', 86: '强阵雪', 95: '雷暴', 96: '雷暴伴小冰雹', 99: '雷暴伴强冰雹',
});

const WMO_CONDITIONS_EN = Object.freeze({
  0: 'Clear sky', 1: 'Mainly clear', 2: 'Partly cloudy', 3: 'Overcast', 45: 'Fog', 48: 'Rime fog',
  51: 'Light drizzle', 53: 'Moderate drizzle', 55: 'Dense drizzle', 56: 'Light freezing drizzle', 57: 'Heavy freezing drizzle',
  61: 'Light rain', 63: 'Moderate rain', 65: 'Heavy rain', 66: 'Light freezing rain', 67: 'Heavy freezing rain',
  71: 'Light snow', 73: 'Moderate snow', 75: 'Heavy snow', 77: 'Snow grains', 80: 'Light rain showers', 81: 'Moderate rain showers',
  82: 'Heavy rain showers', 85: 'Light snow showers', 86: 'Heavy snow showers', 95: 'Thunderstorm', 96: 'Thunderstorm with light hail', 99: 'Thunderstorm with heavy hail',
});

const WTTR_WEATHER_CODES_ZH = Object.freeze({
  113: '晴', 116: '局部多云', 119: '多云', 122: '阴', 143: '薄雾', 149: '烟霾',
  176: '局部可能有雨', 179: '局部可能有雪', 182: '局部可能有雨夹雪', 185: '局部可能有冻毛毛雨',
  200: '局部可能有雷暴', 227: '风吹雪', 230: '暴雪', 248: '有雾', 260: '冻雾',
  263: '局部毛毛雨', 266: '小毛毛雨', 281: '冻毛毛雨', 284: '强冻毛毛雨',
  293: '局部小雨', 296: '小雨', 299: '间歇性中雨', 302: '中雨', 305: '间歇性大雨', 308: '大雨',
  311: '小冻雨', 314: '中到大冻雨', 317: '小雨夹雪', 320: '中到大雨夹雪',
  323: '局部小雪', 326: '小雪', 329: '局部中雪', 332: '中雪', 335: '局部大雪', 338: '大雪',
  350: '冰粒', 353: '小阵雨', 356: '中到大阵雨', 359: '暴雨',
  362: '小雨夹雪阵雨', 365: '中到大雨夹雪阵雨', 368: '小阵雪', 371: '中到大阵雪',
  374: '小冰粒阵雨', 377: '中到大冰粒阵雨', 386: '局部小雨伴雷电',
  389: '中到大雨伴雷电', 392: '局部小雪伴雷电', 395: '中到大雪伴雷电',
});

const WTTR_WEATHER_CODES_EN = Object.freeze({
  113: 'Clear', 116: 'Partly cloudy', 119: 'Cloudy', 122: 'Overcast', 143: 'Mist', 149: 'Smoke',
  176: 'Patchy rain possible', 179: 'Patchy snow possible', 182: 'Patchy sleet possible', 185: 'Patchy freezing drizzle',
  200: 'Thundery outbreaks', 227: 'Blowing snow', 230: 'Blizzard', 248: 'Fog', 260: 'Freezing fog',
  263: 'Patchy light drizzle', 266: 'Light drizzle', 281: 'Freezing drizzle', 284: 'Heavy freezing drizzle',
  293: 'Patchy light rain', 296: 'Light rain', 299: 'Moderate rain at times', 302: 'Moderate rain',
  305: 'Heavy rain at times', 308: 'Heavy rain', 311: 'Light freezing rain', 314: 'Moderate or heavy freezing rain',
  317: 'Light sleet', 320: 'Moderate or heavy sleet', 323: 'Patchy light snow', 326: 'Light snow',
  329: 'Patchy moderate snow', 332: 'Moderate snow', 335: 'Patchy heavy snow', 338: 'Heavy snow',
  350: 'Ice pellets', 353: 'Light rain shower', 356: 'Moderate or heavy rain shower', 359: 'Torrential rain shower',
  362: 'Light sleet showers', 365: 'Moderate or heavy sleet showers', 368: 'Light snow showers', 371: 'Moderate or heavy snow showers',
  374: 'Light showers of ice pellets', 377: 'Moderate or heavy showers of ice pellets', 386: 'Patchy light rain with thunder',
  389: 'Moderate or heavy rain with thunder', 392: 'Patchy light snow with thunder', 395: 'Moderate or heavy snow with thunder',
});

const MET_CONDITIONS_ZH = Object.freeze({
  clearsky: '晴', cloudy: '多云', fair: '晴间多云', fog: '雾',
  heavyrain: '大雨', heavyrainandthunder: '大雨伴雷暴', heavyrainshowers: '强阵雨',
  heavyrainshowersandthunder: '强阵雨伴雷暴', heavysleet: '大雨夹雪', heavysleetandthunder: '大雨夹雪伴雷暴',
  heavysleetshowers: '强雨夹雪阵雨', heavysleetshowersandthunder: '强雨夹雪阵雨伴雷暴',
  heavysnow: '大雪', heavysnowandthunder: '大雪伴雷暴', heavysnowshowers: '强阵雪',
  heavysnowshowersandthunder: '强阵雪伴雷暴', lightrain: '小雨', lightrainandthunder: '小雨伴雷暴',
  lightrainshowers: '小阵雨', lightrainshowersandthunder: '小阵雨伴雷暴', lightsleet: '小雨夹雪',
  lightsleetandthunder: '小雨夹雪伴雷暴', lightsleetshowers: '小雨夹雪阵雨', lightsnow: '小雪',
  lightsnowandthunder: '小雪伴雷暴', lightsnowshowers: '小阵雪', partlycloudy: '局部多云',
  rain: '雨', rainandthunder: '雨伴雷暴', rainshowers: '阵雨', rainshowersandthunder: '阵雨伴雷暴',
  sleet: '雨夹雪', sleetandthunder: '雨夹雪伴雷暴', sleetshowers: '雨夹雪阵雨',
  sleetshowersandthunder: '雨夹雪阵雨伴雷暴', snow: '雪', snowandthunder: '雪伴雷暴',
  snowshowers: '阵雪', snowshowersandthunder: '阵雪伴雷暴',
});

const MET_CONDITIONS_EN = Object.freeze({
  clearsky: 'Clear sky', cloudy: 'Cloudy', fair: 'Fair', fog: 'Fog', heavyrain: 'Heavy rain',
  heavyrainandthunder: 'Heavy rain and thunder', heavyrainshowers: 'Heavy rain showers', heavyrainshowersandthunder: 'Heavy rain showers and thunder',
  heavysleet: 'Heavy sleet', heavysleetandthunder: 'Heavy sleet and thunder', heavysleetshowers: 'Heavy sleet showers', heavysleetshowersandthunder: 'Heavy sleet showers and thunder',
  heavysnow: 'Heavy snow', heavysnowandthunder: 'Heavy snow and thunder', heavysnowshowers: 'Heavy snow showers', heavysnowshowersandthunder: 'Heavy snow showers and thunder',
  lightrain: 'Light rain', lightrainandthunder: 'Light rain and thunder', lightrainshowers: 'Light rain showers', lightrainshowersandthunder: 'Light rain showers and thunder',
  lightsleet: 'Light sleet', lightsleetandthunder: 'Light sleet and thunder', lightsleetshowers: 'Light sleet showers', lightsnow: 'Light snow',
  lightsnowandthunder: 'Light snow and thunder', lightsnowshowers: 'Light snow showers', partlycloudy: 'Partly cloudy', rain: 'Rain', rainandthunder: 'Rain and thunder',
  rainshowers: 'Rain showers', rainshowersandthunder: 'Rain showers and thunder', sleet: 'Sleet', sleetandthunder: 'Sleet and thunder',
  sleetshowers: 'Sleet showers', sleetshowersandthunder: 'Sleet showers and thunder', snow: 'Snow', snowandthunder: 'Snow and thunder',
  snowshowers: 'Snow showers', snowshowersandthunder: 'Snow showers and thunder',
});

const COMPASS_16_ZH = Object.freeze({
  N: '北', NNE: '北东北', NE: '东北', ENE: '东东北',
  E: '东', ESE: '东东南', SE: '东南', SSE: '南东南',
  S: '南', SSW: '南西南', SW: '西南', WSW: '西西南',
  W: '西', WNW: '西西北', NW: '西北', NNW: '北西北',
});

const COMPASS_16_SET = new Set(Object.keys(COMPASS_16_ZH));

export function safeError(error) {
  const text = error instanceof Error ? error.message : String(error || 'unknown error');
  return text.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 240);
}

/**
 * Strict finite number parser: rejects booleans, null, empty/whitespace strings, arrays, and objects.
 */
export function finiteNumber(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed || !/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(trimmed)) return null;
    const num = Number(trimmed);
    return Number.isFinite(num) ? num : null;
  }
  return null;
}

function boundedNumber(value, min, max) {
  const num = finiteNumber(value);
  if (num === null || num < min || num > max) return null;
  return num;
}

export function isValidLocation(loc) {
  if (!isPlainObject(loc)) return false;
  return (
    typeof loc.latitude === 'number' &&
    Number.isFinite(loc.latitude) &&
    loc.latitude >= -90 &&
    loc.latitude <= 90 &&
    typeof loc.longitude === 'number' &&
    Number.isFinite(loc.longitude) &&
    loc.longitude >= -180 &&
    loc.longitude <= 180
  );
}

function requireCoordinate(value, minimum, maximum, name) {
  const num = boundedNumber(value, minimum, maximum);
  if (num === null) {
    throw new Error(`${name} out of range`);
  }
  return num;
}

const record = (value) => (isPlainObject(value) ? value : {});

export function degreesToDirection(degrees, language) {
  const value = finiteNumber(degrees);
  if (value === null) return '';
  const directions =
    language === 'zh'
      ? ['北', '东北', '东', '东南', '南', '西南', '西', '西北']
      : ['N', 'NE', 'E', 'SE', 'S', 'SW', 'W', 'NW'];
  return directions[Math.round((((value % 360) + 360) % 360) / 45) % 8] ?? '';
}

function normalizeCompassPoint(raw, language) {
  const code = String(raw ?? '').trim().toUpperCase();
  if (!COMPASS_16_SET.has(code)) return '';
  return language === 'zh' ? COMPASS_16_ZH[code] : code;
}

/**
 * Fire-and-forget cancellation helper: never awaits a potentially hanging stream cancel()
 * so overall request timeout guarantees remain strictly bounded (R-W05).
 */
function cancelBestEffort(target, reason) {
  try {
    const p = target?.cancel?.(reason);
    if (p && typeof p.catch === 'function') p.catch(() => {});
  } catch {
    // ignore sync cancel errors
  }
}

async function readResponseTextBounded(response, maxBytes, signal) {
  const contentLength = finiteNumber(response.headers?.get?.('content-length'));
  if (contentLength !== null && contentLength > maxBytes) {
    cancelBestEffort(response.body, 'response too large');
    throw new Error('response too large');
  }

  let activeReader = null;
  let abortHandler;
  const abortPromise = new Promise((_, reject) => {
    const onAbort = () => {
      const reason = signal.reason instanceof Error ? signal.reason : new Error('request aborted');
      if (activeReader) {
        cancelBestEffort(activeReader, reason);
      } else {
        cancelBestEffort(response.body, reason);
      }
      reject(reason);
    };
    if (signal.aborted) {
      onAbort();
      return;
    }
    abortHandler = onAbort;
    signal.addEventListener('abort', abortHandler, { once: true });
  });

  const readWork = (async () => {
    if (response.body && typeof response.body.getReader === 'function') {
      const reader = response.body.getReader();
      activeReader = reader;
      const chunks = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          const piece = value instanceof Uint8Array ? value : Buffer.from(value);
          totalBytes += piece.byteLength;
          if (totalBytes > maxBytes) {
            cancelBestEffort(reader, 'response too large');
            throw new Error('response too large');
          }
          chunks.push(piece);
        }
      } finally {
        activeReader = null;
        try {
          reader.releaseLock?.();
        } catch {
          // ignore if stream already errored/cancelled
        }
      }
      return Buffer.concat(chunks, totalBytes).toString('utf8');
    }

    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error('response too large');
    }
    return text;
  })();

  // Prevent unhandled rejection if abortPromise wins first.
  readWork.catch(() => {});

  try {
    return await Promise.race([readWork, abortPromise]);
  } finally {
    if (abortHandler) signal.removeEventListener('abort', abortHandler);
  }
}

export function createFetchRequestJson(fetchImpl = globalThis.fetch, maxBytes = MAX_RESPONSE_BYTES) {
  return async function requestJson(url, options = {}) {
    const timeoutMs = Math.max(1, options.timeoutMs ?? 10_000);
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error(`timeout after ${timeoutMs}ms`)),
      timeoutMs,
    );
    timer.unref?.();

    let response;
    try {
      const fetchPromise = fetchImpl(url.toString(), {
        method: 'GET',
        // Disallow automatic HTTP redirects so disabled/updated settings cannot be bypassed by 302 hops (R4-B06)
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'User-Agent': DEFAULT_USER_AGENT,
        },
        signal: controller.signal,
      });
      fetchPromise.catch(() => {});

      const abortFetch = new Promise((_, reject) => {
        if (controller.signal.aborted) {
          reject(controller.signal.reason);
          return;
        }
        controller.signal.addEventListener('abort', () => reject(controller.signal.reason), { once: true });
      });

      response = await Promise.race([fetchPromise, abortFetch]);

      if (!response.ok) {
        cancelBestEffort(response.body, `HTTP ${response.status}`);
        throw new Error(`HTTP ${response.status}`);
      }

      const text = await readResponseTextBounded(response, maxBytes, controller.signal);
      try {
        return JSON.parse(text);
      } catch {
        throw new Error('invalid JSON');
      }
    } catch (error) {
      throw new Error(`${url.hostname}: ${safeError(error)}`);
    } finally {
      clearTimeout(timer);
    }
  };
}

export async function geocodeCity(name, language, requestJson) {
  const city = sanitizeInline(name, 80);
  if (!city) {
    throw new Error(language === 'zh' ? '手动地点不能为空' : 'The city is empty');
  }
  const url = new URL('https://geocoding-api.open-meteo.com/v1/search');
  url.searchParams.set('name', city);
  url.searchParams.set('count', '1');
  url.searchParams.set('language', language);
  url.searchParams.set('format', 'json');

  const data = record(await requestJson(url, { timeoutMs: 8_000 }));
  const result = record(Array.isArray(data.results) ? data.results[0] : undefined);
  if (!Object.keys(result).length) {
    throw new Error(language === 'zh' ? `找不到地点“${city}”` : `No place called "${city}"`);
  }
  const latitude = requireCoordinate(result.latitude, -90, 90, 'latitude');
  const longitude = requireCoordinate(result.longitude, -180, 180, 'longitude');
  const parts = [
    ...new Set([result.name, result.admin1, result.country].map((part) => sanitizeInline(part, 60)).filter(Boolean)),
  ];
  return {
    latitude,
    longitude,
    label: parts.join(' / ') || city,
    city: sanitizeInline(result.name, 60) || city,
    timeZone: sanitizeInline(result.timezone, 64),
  };
}

function assertUsableWeather(weather, providerLabel) {
  if (!weather.condition && weather.temperature === null) {
    throw new Error(`${providerLabel} returned no usable weather metrics`);
  }
  return weather;
}

async function fetchOpenMeteo(location, language, requestJson, timeoutMs) {
  const url = new URL('https://api.open-meteo.com/v1/forecast');
  url.searchParams.set('latitude', location.latitude.toFixed(6));
  url.searchParams.set('longitude', location.longitude.toFixed(6));
  url.searchParams.set(
    'current',
    'temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,wind_speed_10m,wind_direction_10m',
  );
  url.searchParams.set('temperature_unit', 'celsius');
  url.searchParams.set('wind_speed_unit', 'kmh');
  url.searchParams.set('timezone', 'auto');

  const current = record(record(await requestJson(url, { timeoutMs })).current);
  if (!Object.keys(current).length) {
    throw new Error('Open-Meteo returned no current weather');
  }

  const code = finiteNumber(current.weather_code);
  const wmoTable = language === 'zh' ? WMO_CONDITIONS_ZH : WMO_CONDITIONS_EN;
  const condition =
    code !== null && Number.isInteger(code) && Object.hasOwn(wmoTable, code)
      ? wmoTable[code]
      : '';

  return assertUsableWeather(
    {
      condition,
      temperature: boundedNumber(current.temperature_2m, -100, 80),
      feelsLike: boundedNumber(current.apparent_temperature, -120, 90),
      humidity: boundedNumber(current.relative_humidity_2m, 0, 100),
      windSpeed: boundedNumber(current.wind_speed_10m, 0, 500),
      windDirection: degreesToDirection(current.wind_direction_10m, language),
      source: 'Open-Meteo',
      fallbackErrors: [],
    },
    'Open-Meteo',
  );
}

function metCondition(symbolCode, language) {
  if (typeof symbolCode !== 'string') return '';
  const base = sanitizeInline(symbolCode, 80).replace(/_(day|night|polartwilight)$/, '');
  const table = language === 'zh' ? MET_CONDITIONS_ZH : MET_CONDITIONS_EN;
  return Object.hasOwn(table, base) ? table[base] : '';
}

async function fetchMetNorway(location, language, requestJson, timeoutMs) {
  const url = new URL('https://api.met.no/weatherapi/locationforecast/2.0/complete');
  url.searchParams.set('lat', location.latitude.toFixed(4));
  url.searchParams.set('lon', location.longitude.toFixed(4));

  const series = record(record(record(await requestJson(url, { timeoutMs })).properties).timeseries?.[0]);
  if (!Object.keys(series).length) {
    throw new Error('MET Norway returned no current weather');
  }
  const details = record(record(record(series.data).instant).details);
  const summary = record(
    record(record(series.data).next_1_hours).summary ?? record(record(series.data).next_6_hours).summary,
  );
  const wind = boundedNumber(details.wind_speed, 0, 150);
  return assertUsableWeather(
    {
      condition: metCondition(summary.symbol_code, language),
      temperature: boundedNumber(details.air_temperature, -100, 80),
      feelsLike: null,
      humidity: boundedNumber(details.relative_humidity, 0, 100),
      windSpeed: wind === null ? null : Math.round(wind * 3.6 * 10) / 10,
      windDirection: degreesToDirection(details.wind_from_direction, language),
      source: 'MET Norway',
      fallbackErrors: [],
    },
    'MET Norway',
  );
}

/**
 * Strictly maps numeric weather codes via local fixed tables only (R-W12).
 * Never passes untrusted remote natural-language descriptions into systemMessage.
 */
export function wttrCondition(_localized, weatherCode, _english, language) {
  const code = finiteNumber(weatherCode);
  if (code !== null && Number.isInteger(code)) {
    const table = language === 'zh' ? WTTR_WEATHER_CODES_ZH : WTTR_WEATHER_CODES_EN;
    if (Object.hasOwn(table, code)) return table[code];
  }
  return '';
}

async function fetchWttr(location, language, requestJson, timeoutMs) {
  const url = new URL(`https://wttr.in/${location.latitude.toFixed(4)},${location.longitude.toFixed(4)}`);
  url.searchParams.set('format', 'j1');
  if (language === 'zh') url.searchParams.set('lang', 'zh-cn');

  const current = record(record(await requestJson(url, { timeoutMs: Math.min(6_000, timeoutMs) })).current_condition?.[0]);
  if (!Object.keys(current).length) {
    throw new Error('wttr.in returned no current weather');
  }
  return assertUsableWeather(
    {
      condition: wttrCondition('', current.weatherCode, '', language),
      temperature: boundedNumber(current.temp_C, -100, 80),
      feelsLike: boundedNumber(current.FeelsLikeC, -120, 90),
      humidity: boundedNumber(current.humidity, 0, 100),
      windSpeed: boundedNumber(current.windspeedKmph, 0, 500),
      windDirection: normalizeCompassPoint(current.winddir16Point, language),
      source: 'wttr.in',
      fallbackErrors: [],
    },
    'wttr.in',
  );
}

const LOADERS = Object.freeze({
  'open-meteo': fetchOpenMeteo,
  'met-norway': fetchMetNorway,
  'wttr.in': fetchWttr,
});

export async function fetchWeather(provider, location, language, requestJson, options = {}) {
  if (!isValidLocation(location)) {
    throw new Error('Invalid location coordinates');
  }
  const totalBudgetMs = Math.max(100, options.budgetMs ?? AUTO_FALLBACK_BUDGET_MS);
  if (provider !== 'auto') {
    const loader = LOADERS[provider];
    if (!loader) throw new Error(`Unsupported weather provider: ${provider}`);
    return loader(location, language, requestJson, Math.min(10_000, totalBudgetMs));
  }

  const deadline = Date.now() + totalBudgetMs;
  const failures = [];
  for (const candidate of WEATHER_PROVIDER_ORDER) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      failures.push(`${candidate}: budget exhausted`);
      break;
    }
    try {
      const weather = await LOADERS[candidate](location, language, requestJson, Math.min(8_000, remaining));
      return { ...weather, fallbackErrors: failures };
    } catch (error) {
      // Immediately abort remaining provider fallbacks when caller cancelled due to settings change/disable (R4-B06)
      if (error?.code === 'REFRESH_CANCELLED') throw error;
      failures.push(`${candidate}: ${safeError(error)}`);
    }
  }
  throw new Error(
    language === 'zh'
      ? `所有天气提供方均失败：${failures.join('；')}`
      : `All weather providers failed: ${failures.join('; ')}`,
  );
}
