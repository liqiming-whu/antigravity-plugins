const VALID_BADGE_TONES = new Set(['indigo', 'amber', 'rose', 'sky', 'emerald']);

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function normalizeBadgeTone(value, fallback) {
  return typeof value === 'string' && VALID_BADGE_TONES.has(value) ? value : fallback;
}

function readBadgeText(entry, preferredImageMode = 'realistic') {
  const secondary = typeof entry.secondaryText === 'string' ? entry.secondaryText.trim() : '';
  if (preferredImageMode === 'secondary' && secondary) return secondary;
  return typeof entry.text === 'string' ? entry.text.trim() : '';
}

function extractCalendarDate(now, timeZone) {
  const trimmedZone = String(timeZone ?? '').trim();
  if (trimmedZone) {
    try {
      const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: trimmedZone,
        year: 'numeric',
        month: 'numeric',
        day: 'numeric',
      }).formatToParts(now);
      const year = Number(parts.find((part) => part.type === 'year')?.value);
      const month = Number(parts.find((part) => part.type === 'month')?.value);
      const day = Number(parts.find((part) => part.type === 'day')?.value);
      if (Number.isInteger(year) && Number.isInteger(month) && Number.isInteger(day)) {
        return { year, month, day };
      }
    } catch {
      // Fall back to local calendar date when configured timeZone is invalid.
    }
  }
  return {
    year: now.getFullYear(),
    month: now.getMonth() + 1,
    day: now.getDate(),
  };
}

function daysInMonth(year, month) {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

function matchScheduleRule(rule, date) {
  const startDay = typeof rule.startDay === 'number' ? rule.startDay : NaN;
  const endDay = typeof rule.endDay === 'number' ? rule.endDay : NaN;
  if (
    !Number.isInteger(startDay) ||
    !Number.isInteger(endDay) ||
    startDay < 1 ||
    startDay > 31 ||
    endDay < 1 ||
    endDay > 31
  ) {
    return null;
  }

  const hasMonth = rule.month !== undefined && rule.month !== null;
  const ruleMonth = hasMonth ? (typeof rule.month === 'number' ? rule.month : NaN) : null;
  if (ruleMonth !== null && (!Number.isInteger(ruleMonth) || ruleMonth < 1 || ruleMonth > 12)) {
    return null;
  }

  const { year, month, day } = date;
  const wraps = startDay > endDay;
  const inFollowingMonth = wraps && day <= endDay;
  // Month 0 means the previous December; daysInMonth normalizes the year boundary.
  const startMonth = inFollowingMonth ? month - 1 : month;
  if (ruleMonth !== null && ruleMonth !== (startMonth || 12)) return null;
  const startMonthLength = daysInMonth(year, startMonth);
  if (startDay > startMonthLength) return null;

  const lastDay = Math.min(endDay, wraps ? daysInMonth(year, startMonth + 1) : startMonthLength);
  // Count both halves from the first of the starting month, regardless of today's month.
  const position = inFollowingMonth ? startMonthLength + day : day;
  const lastPosition = wraps ? startMonthLength + lastDay : lastDay;
  if (position < startDay || position > lastPosition) return null;
  return {
    dayIndex: position - startDay + 1,
    totalDays: lastPosition - startDay + 1,
    startDay,
    endDay: lastDay,
  };
}

function formatBadgeTemplate(template, values) {
  return template.replace(/\{(day|totalDays|startDay|endDay|dayOfMonth|month)\}/g, (whole, key) => {
    const value = values[key];
    return value === undefined ? whole : String(value);
  });
}

function resolveManifestStatusBadge(manifest, preferredImageMode = 'realistic', now = new Date(), timeZone) {
  const config = manifest?.statusBadge;
  if (!isPlainObject(config)) return null;

  const defaultEntry = isPlainObject(config.default) ? config.default : null;
  const defaultTone = normalizeBadgeTone(defaultEntry?.tone, 'emerald');
  const calDate = extractCalendarDate(now, timeZone);

  if (Array.isArray(config.schedules)) {
    for (const candidate of config.schedules) {
      if (!isPlainObject(candidate)) continue;
      const matched = matchScheduleRule(candidate, calDate);
      if (!matched) continue;
      const rawText = readBadgeText(candidate, preferredImageMode);
      if (!rawText) continue;
      return {
        tone: normalizeBadgeTone(candidate.tone, defaultTone),
        text: formatBadgeTemplate(rawText, {
          day: matched.dayIndex,
          totalDays: matched.totalDays,
          startDay: matched.startDay,
          endDay: matched.endDay,
          dayOfMonth: calDate.day,
          month: calDate.month,
        }),
      };
    }
  }

  if (defaultEntry) {
    const defaultText = readBadgeText(defaultEntry, preferredImageMode);
    if (defaultText) {
      return {
        tone: defaultTone,
        text: formatBadgeTemplate(defaultText, {
          dayOfMonth: calDate.day,
          month: calDate.month,
        }),
      };
    }
  }

  return null;
}

export function computePersonaStatusBadge(
  dirName,
  preferredImageMode = 'realistic',
  manifest = null,
  now = new Date(),
  timeZone,
) {
  const manifestBadge = resolveManifestStatusBadge(manifest, preferredImageMode, now, timeZone);
  if (manifestBadge) return manifestBadge;

  if (dirName === 'hajimi-persona') {
    return {
      tone: 'indigo',
      text: preferredImageMode === 'secondary'
        ? '猫耳雷达全开喵~ · 当前预览二次元猫娘形象 (ai-girls)'
        : '猫耳雷达全开喵~ · 默认写实观星台猫娘形象',
    };
  }
  if (dirName === 'xiaoke-persona') {
    return {
      tone: 'amber',
      text: preferredImageMode === 'secondary'
        ? '红茶已备好 · 当前预览二次元大小姐立绘 (ai-girls)'
        : '红茶已备好 · 代码审美与架构洁癖在线',
    };
  }
  return {
    tone: 'emerald',
    text: '专属人设状态在线',
  };
}

export function resolvePersonaBadges(
  dirName,
  manifest = null,
  hasSecondary = false,
  now = new Date(),
  timeZone,
) {
  return {
    badge: computePersonaStatusBadge(dirName, 'realistic', manifest, now, timeZone),
    secondaryBadge: hasSecondary
      ? computePersonaStatusBadge(dirName, 'secondary', manifest, now, timeZone)
      : null,
  };
}
