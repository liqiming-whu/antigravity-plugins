// Environment block formatter & freshness rules (aligned with dsh-environment-context & Operit snapshot semantics).
import { sanitizeInline } from './settings.mjs';

const MONTHS_EN = Object.freeze(['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']);
const WEEKDAYS_ZH = Object.freeze(['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六']);
const WEEKDAYS_EN = Object.freeze(['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']);

const MINUTE = 60_000;
export const CLOCK_SKEW_TOLERANCE_MS = MINUTE;
export const WEATHER_GRACE_MS = 10 * MINUTE;
export const BATTERY_MAX_AGE_MS = 15 * MINUTE;

const pad = (n) => String(n).padStart(2, '0');
const finite = (v) => typeof v === 'number' && Number.isFinite(v);
const num = (v) => (Number.isInteger(v) ? String(v) : v.toFixed(1).replace(/\.0$/, ''));
const field = (zh, cn, en, value) => `${zh ? cn : en}${zh ? '：' : ': '}${value}`;

export function isFutureTimestamp(readAt, nowMs) {
  return finite(readAt) && readAt > 0 && readAt - nowMs > CLOCK_SKEW_TOLERANCE_MS;
}

export function utcOffsetOf(state, nowMs) {
  return finite(state?.system?.utcOffsetMinutes)
    ? state.system.utcOffsetMinutes
    : -new Date(nowMs).getTimezoneOffset();
}

export function wallClock(nowMs, offsetMinutes) {
  const d = new Date(nowMs + offsetMinutes * 60_000);
  return {
    year: d.getUTCFullYear(),
    month: d.getUTCMonth() + 1,
    day: d.getUTCDate(),
    hour: d.getUTCHours(),
    minute: d.getUTCMinutes(),
    second: d.getUTCSeconds(),
    weekday: d.getUTCDay(),
  };
}

export function localDayKey(nowMs, offsetMinutes) {
  const t = wallClock(nowMs, offsetMinutes);
  return `${t.year}-${pad(t.month)}-${pad(t.day)}`;
}

export function formatLocalTime(nowMs, offsetMinutes, language) {
  const t = wallClock(nowMs, offsetMinutes);
  if (language === 'zh') {
    return `${t.year}年${t.month}月${t.day}日 ${pad(t.hour)}:${pad(t.minute)}:${pad(t.second)}`;
  }
  const h12 = t.hour % 12 === 0 ? 12 : t.hour % 12;
  return `${MONTHS_EN[t.month - 1]} ${t.day}, ${t.year}, ${h12}:${pad(t.minute)}:${pad(t.second)} ${t.hour < 12 ? 'AM' : 'PM'}`;
}

export function formatWeekday(nowMs, offsetMinutes, language) {
  const { weekday } = wallClock(nowMs, offsetMinutes);
  return (language === 'zh' ? WEEKDAYS_ZH : WEEKDAYS_EN)[weekday] ?? '';
}

export function formatUtcOffset(offsetMinutes) {
  const sign = offsetMinutes < 0 ? '-' : '+';
  const abs = Math.abs(offsetMinutes);
  return `UTC${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

export function formatStamp(ms, offsetMinutes) {
  if (!finite(ms) || ms <= 0) return '';
  const t = wallClock(ms, offsetMinutes);
  return `${t.year}-${pad(t.month)}-${pad(t.day)} ${pad(t.hour)}:${pad(t.minute)}`;
}

const isExpired = (readAt, maxAgeMs, nowMs) => {
  if (!finite(readAt) || readAt <= 0) return true;
  if (isFutureTimestamp(readAt, nowMs)) return true;
  const age = nowMs - readAt;
  return age >= maxAgeMs;
};

export function weatherFreshness(state, settings, nowMs) {
  if (!state?.weather) return null;
  if (isExpired(state.weatherFetchedAt, settings.weatherRefreshMinutes * MINUTE + WEATHER_GRACE_MS, nowMs)) {
    return 'expired';
  }
  return state.weatherError ? 'stale' : 'fresh';
}

export function isBatteryExpired(state, nowMs) {
  return Boolean(state?.system?.battery) && isExpired(state.systemFetchedAt, BATTERY_MAX_AGE_MS, nowMs);
}

export function resolveBatteryState(battery) {
  if (!battery || typeof battery !== 'object') return 'unknown';
  if (typeof battery.state === 'string' && battery.state) return battery.state;
  if (typeof battery.charging === 'boolean') return battery.charging ? 'charging' : 'discharging';
  return 'unknown';
}

export function formatBatteryStateLabel(battery, language) {
  const zh = language === 'zh';
  const state = resolveBatteryState(battery);
  switch (state) {
    case 'charging':
      return zh ? '充电中' : 'charging';
    case 'full':
      return zh ? '已充满（接通电源）' : 'full (plugged in)';
    case 'ac_power':
      return zh ? '已接通交流电源' : 'on AC power';
    case 'plugged_not_charging':
      return zh ? '已接通电源（未充电）' : 'plugged in (not charging)';
    case 'partially_charged':
      return zh ? '部分充电' : 'partially charged';
    case 'discharging':
      return zh ? '未充电' : 'discharging';
    default:
      return zh ? '状态未知' : 'unknown';
  }
}

export function formatWeatherCondition(weather, language) {
  const zh = language === 'zh';
  if (!weather) return zh ? '暂不可用' : 'unavailable';
  return sanitizeInline(weather.condition, 80) || (zh ? '未知' : 'Unknown');
}

export function formatSnapshotHeader(settings, options = {}) {
  const zh = settings.language === 'zh';
  const reasonLabel = sanitizeInline(options.reasonLabel, 80);
  const base = zh
    ? `【现实环境快照${reasonLabel ? ` · ${reasonLabel}` : ''}】以下为当前完整状态，取代此前的环境快照。`
    : `[Environment snapshot${reasonLabel ? ` · ${reasonLabel}` : ''}] Current complete state below; supersedes earlier environment snapshots.`;

  if (settings.injectionMode === 'smart') {
    const mins = settings.minIntervalMinutes;
    const rule = zh
      ? `默认每 ${mins} 分钟在有消息时同步一次，天气、电量、跨日或配置变化时会提前更新。`
      : `Syncs every ${mins} min on active turns, or earlier when weather, battery, date, or settings change.`;
    return `${base}${zh ? '' : ' '}${rule}`;
  }
  return base;
}

export function formatEnvironment(state, settings, nowMs, options = {}) {
  if (!settings.enabled) return '';
  const zh = settings.language === 'zh';
  const unavailable = zh ? '暂不可用' : 'unavailable';
  const offset = utcOffsetOf(state, nowMs);

  const lines = [formatSnapshotHeader(settings, options)];

  if (settings.injectTime) {
    lines.push(field(zh, '当前时间', 'Local time', formatLocalTime(nowMs, offset, settings.language)));
  }
  if (settings.injectTimezone) {
    const name = sanitizeInline(state?.system?.timeZoneName, 80);
    const utc = formatUtcOffset(offset);
    lines.push(field(zh, '时区', 'Time zone', name ? (zh ? `${utc}（${name}）` : `${utc} (${name})`) : utc));
  }
  if (settings.injectWeekday) {
    lines.push(field(zh, '星期', 'Weekday', formatWeekday(nowMs, offset, settings.language)));
  }

  const notes = [];
  const stamp = (ms) => formatStamp(ms, offset);

  if (settings.injectWeather) {
    const freshness = weatherFreshness(state, settings, nowMs);
    const w = freshness === 'expired' ? null : state?.weather ?? null;
    if (settings.showCondition || settings.showTemperature || settings.showHumidity || settings.showWind) {
      const at = stamp(state?.weatherFetchedAt);
      if (freshness === 'stale') {
        notes.push(zh ? `天气使用旧缓存（采集于 ${at}）` : `Weather is using stale cache (captured at ${at})`);
      }
      if (freshness === 'expired') {
        notes.push(
          zh
            ? `天气数据已过期，未注入（采集于 ${at || '未知'}）`
            : `Weather reading expired and was left out (captured at ${at || 'unknown'})`,
        );
      }
    }
    if (settings.showLocation) {
      lines.push(field(zh, '地点', 'Location', sanitizeInline(state?.location?.label || unavailable)));
    }
    if (settings.showCondition) {
      lines.push(field(zh, '天气', 'Weather', formatWeatherCondition(w, settings.language)));
    }
    if (settings.showTemperature) {
      if (finite(w?.temperature)) {
        let t = field(zh, '温度', 'Temperature', `${num(w.temperature)}°C`);
        if (settings.showFeelsLike && finite(w?.feelsLike)) {
          t += zh ? `（体感：${num(w.feelsLike)}°C）` : ` (feels like ${num(w.feelsLike)}°C)`;
        }
        lines.push(t);
      } else {
        lines.push(field(zh, '温度', 'Temperature', unavailable));
      }
    }
    if (settings.showHumidity) {
      lines.push(field(zh, '湿度', 'Humidity', finite(w?.humidity) ? `${num(w.humidity)}%` : unavailable));
    }
    if (settings.showWind) {
      if (finite(w?.windSpeed)) {
        const dir = w.windDirection ? ` ${sanitizeInline(w.windDirection, 24)}` : '';
        lines.push(field(zh, '风速', 'Wind', `${num(w.windSpeed)} km/h${dir}`));
      } else {
        lines.push(field(zh, '风速', 'Wind', unavailable));
      }
    }
  }

  if (settings.injectBattery) {
    const expired = isBatteryExpired(state, nowMs);
    const b = expired ? null : state?.system?.battery ?? null;
    if (expired) {
      const at = stamp(state?.systemFetchedAt);
      notes.push(
        zh
          ? `电量数据已过期，未注入（采集于 ${at || '未知'}）`
          : `Battery reading expired and was left out (captured at ${at || 'unknown'})`,
      );
    }
    if (b && finite(b.percentage)) {
      lines.push(field(zh, '电量', 'Battery', `${Math.round(b.percentage)}%`));
      if (settings.showCharging) {
        lines.push(field(zh, '电源状态', 'Power', formatBatteryStateLabel(b, settings.language)));
      }
    } else {
      lines.push(field(zh, '电量', 'Battery', unavailable));
    }
  }

  const hasDeviceChild = settings.showDeviceName || settings.showDeviceModel || settings.showDevicePlatform;
  if (settings.injectDevice && hasDeviceChild) {
    const d = state?.system?.device;
    const platform = sanitizeInline(d?.platform, 80) || (zh ? '未知平台' : 'unknown platform');
    const name = sanitizeInline(settings.customDeviceName || d?.name, 80) || unavailable;
    lines.push(zh ? '设备信息：' : 'Device:');
    if (settings.showDeviceName) lines.push(field(zh, '设备名称', 'Name', name));
    if (settings.showDeviceModel) lines.push(field(zh, '设备型号', 'Model', sanitizeInline(d?.model, 80) || unavailable));
    if (settings.showDevicePlatform) lines.push(field(zh, '平台', 'Platform', platform));
  }

  if (notes.length) {
    lines.push(field(zh, '数据状态', 'Data status', notes.join(zh ? '；' : '; ')));
  }

  if (lines.length <= 1) return '';
  return lines.join('\n');
}

const WEATHER_ICONS = Object.freeze([
  [/雷|thunder/i, '⛈️'],
  [/雪|snow|sleet|冰/i, '❄️'],
  [/雨|rain|drizzle|shower/i, '🌧️'],
  [/雾|霾|fog|mist|haze|smoke/i, '🌫️'],
  [/阴|overcast/i, '☁️'],
  [/云|cloud|fair/i, '⛅'],
  [/晴|clear|sunny/i, '☀️'],
]);

export function pickWeatherIcon(condition) {
  const text = String(condition || '');
  return WEATHER_ICONS.find(([re]) => re.test(text))?.[1] ?? '🌡️';
}

export function formatSummaryLine(state, settings, nowMs, options = {}) {
  const respectFieldToggles = Boolean(options.respectFieldToggles);
  const includeCity = options.includeCity !== false;
  const zh = settings.language === 'zh';
  const freshness = weatherFreshness(state, settings, nowMs);
  const w = freshness === 'expired' ? null : state?.weather ?? null;
  const place = includeCity ? (state?.location?.city || settings.city) : '';
  const prefix = place ? `${place} · ` : '';

  if (!settings.injectWeather) {
    return zh ? `${place ? `🌐 ${place} · ` : '🌐 '}天气已关闭` : `${place ? `🌐 ${place} · ` : '🌐 '}weather off`;
  }
  if (!w) {
    return `🌐 ${prefix}${zh ? '天气暂不可用' : 'weather unavailable'}`;
  }

  const allowCondition = !respectFieldToggles || settings.showCondition;
  const allowTemp = !respectFieldToggles || settings.showTemperature;

  const icon = allowCondition ? pickWeatherIcon(w.condition) : '🌡️';
  const parts = [];
  if (allowCondition) {
    parts.push(formatWeatherCondition(w, settings.language));
  }
  if (allowTemp && finite(w.temperature)) {
    parts.push(`${num(Math.round(w.temperature * 10) / 10)}°C`);
  }
  if (parts.length === 0) {
    parts.push(zh ? '天气已启用' : 'weather active');
  }
  const stale = freshness === 'stale' ? (zh ? '（旧缓存）' : ' (stale)') : '';
  return `${icon} ${prefix}${parts.join(' ')}${stale}`;
}
