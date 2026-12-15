// Smart throttling, event idempotency, per-field availability tracking, and first-turn dedup (Plan A).
import {
  formatEnvironment,
  isBatteryExpired,
  localDayKey,
  resolveBatteryState,
  utcOffsetOf,
  weatherFreshness,
} from './format.mjs';
import { configFingerprint, hashText } from './settings.mjs';

const MINUTE = 60_000;
const TEMP_DELTA_TENTHS = 10; // 1.0°C measured in integer tenths to avoid IEEE-754 drift
const BATTERY_DELTA_THRESHOLD = 5;
const LOW_BATTERY_DELTA_THRESHOLD = 3;
const LOW_BATTERY_LEVEL = 20;
const FIRST_TURN_MAX_STEPS = 4;
const MAX_SEEN_STEP_RANGES = 512;

const finite = (v) => typeof v === 'number' && Number.isFinite(v);

/**
 * Strict parser for hook invocationNum:
 * - undefined (ProtoJSON omitted default 0) -> 0
 * - non-negative safe integer -> value
 * - anything else (negative, float, unsafe int >= 2^53, string, NaN, null, object) -> null
 */
export function parseInvocationNum(raw) {
  if (raw === undefined) return 0;
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0) return raw;
  return null;
}

export function parseInitialNumSteps(raw) {
  if (raw === undefined) return null;
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0) return raw;
  return null;
}

function normalizeSeenStepRanges(rawRanges, legacySteps) {
  const pairs = [];
  if (Array.isArray(rawRanges)) {
    for (const item of rawRanges) {
      if (
        Array.isArray(item) &&
        item.length === 2 &&
        Number.isSafeInteger(item[0]) &&
        Number.isSafeInteger(item[1]) &&
        item[0] >= 0 &&
        item[1] >= item[0]
      ) {
        pairs.push([item[0], item[1]]);
      }
    }
  }
  if (Array.isArray(legacySteps)) {
    for (const n of legacySteps) {
      if (Number.isSafeInteger(n) && n >= 0) {
        pairs.push([n, n]);
      }
    }
  }
  if (pairs.length === 0) return [];
  pairs.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [pairs[0]];
  for (let i = 1; i < pairs.length; i++) {
    const last = merged[merged.length - 1];
    const cur = pairs[i];
    if (cur[0] <= last[1] + 1) {
      if (cur[1] > last[1]) last[1] = cur[1];
    } else {
      merged.push([cur[0], cur[1]]);
    }
  }
  return merged.slice(-MAX_SEEN_STEP_RANGES);
}

function hasSeenStep(ranges, step) {
  if (step === null) return false;
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [start, end] = ranges[mid];
    if (step < start) hi = mid - 1;
    else if (step > end) lo = mid + 1;
    else return true;
  }
  return false;
}

function recordSeenStepRanges(prevRanges, step) {
  if (step === null) return prevRanges;
  if (hasSeenStep(prevRanges, step)) return prevRanges;
  return normalizeSeenStepRanges([...prevRanges, [step, step]], null);
}

export function buildComparableDigest(state, settings, nowMs, configVersion = 0) {
  const offset = utcOffsetOf(state, nowMs);
  const dayKey = localDayKey(nowMs, offset);
  const wFresh = settings.injectWeather ? weatherFreshness(state, settings, nowMs) : null;
  const w = wFresh && wFresh !== 'expired' ? state?.weather ?? null : null;
  const bExpired = settings.injectBattery ? isBatteryExpired(state, nowMs) : false;
  const b = settings.injectBattery && !bExpired ? state?.system?.battery ?? null : null;
  const hasBattery = Boolean(b && finite(b.percentage));

  // Track independent availability of each enabled weather metric (R-W09)
  const weatherFieldMask = settings.injectWeather
    ? [
        settings.showCondition ? (w?.condition ? '1' : '0') : '-',
        settings.showTemperature ? (finite(w?.temperature) ? '1' : '0') : '-',
        settings.showTemperature && settings.showFeelsLike ? (finite(w?.feelsLike) ? '1' : '0') : '-',
        settings.showHumidity ? (finite(w?.humidity) ? '1' : '0') : '-',
        settings.showWind ? (finite(w?.windSpeed) ? '1' : '0') : '-',
      ].join('')
    : '';

  return {
    configHash: configFingerprint(settings, configVersion),
    dayKey,
    // Store SHA-256 hash only — never persist plaintext location label into session files (R-N03)
    locationHash:
      settings.injectWeather && settings.showLocation && state?.location?.label
        ? hashText(state.location.label)
        : '',
    weatherAvailable: Boolean(w),
    weatherFreshness: wFresh,
    weatherFieldMask,
    weatherCondition: w?.condition || '',
    temperatureTenths: finite(w?.temperature) ? Math.round(w.temperature * 10) : null,
    batteryAvailable: hasBattery,
    batteryPercentage: hasBattery ? Math.round(b.percentage) : null,
    batteryState: hasBattery ? resolveBatteryState(b) : null,
  };
}

function detectMaterialChange(prev, next, settings) {
  const zh = settings.language === 'zh';
  if (!prev) return { changed: true, reason: zh ? '首次采样' : 'initial' };
  if (prev.configHash !== next.configHash) {
    return { changed: true, reason: zh ? '配置变更' : 'settings updated' };
  }
  if (prev.dayKey !== next.dayKey) {
    return { changed: true, reason: zh ? '跨日' : 'new day' };
  }

  const reasons = [];

  if (settings.injectWeather) {
    if (settings.showLocation && prev.locationHash !== next.locationHash) {
      reasons.push(zh ? '地点变更' : 'location changed');
    }
    if (!prev.weatherAvailable && next.weatherAvailable) {
      reasons.push(zh ? '天气已就绪' : 'weather ready');
    } else if (prev.weatherAvailable && !next.weatherAvailable) {
      reasons.push(zh ? '天气失效' : 'weather unavailable');
    } else if (prev.weatherAvailable && next.weatherAvailable) {
      if (prev.weatherFreshness !== next.weatherFreshness) {
        reasons.push(
          next.weatherFreshness === 'stale'
            ? zh
              ? '天气转为旧缓存'
              : 'weather stale'
            : zh
              ? '天气已更新'
              : 'weather refreshed',
        );
      } else if (prev.weatherFieldMask !== next.weatherFieldMask) {
        reasons.push(zh ? '天气字段状态变化' : 'weather metrics changed');
      } else if (settings.showCondition && prev.weatherCondition !== next.weatherCondition) {
        reasons.push(zh ? '天气变化' : 'weather changed');
      } else if (
        settings.showTemperature &&
        finite(prev.temperatureTenths) &&
        finite(next.temperatureTenths) &&
        Math.abs(next.temperatureTenths - prev.temperatureTenths) >= TEMP_DELTA_TENTHS
      ) {
        reasons.push(zh ? '气温变化' : 'temp changed');
      }
    }
  }

  if (settings.injectBattery) {
    if (!prev.batteryAvailable && next.batteryAvailable) {
      reasons.push(zh ? '电量已就绪' : 'battery ready');
    } else if (prev.batteryAvailable && !next.batteryAvailable) {
      reasons.push(zh ? '电量失效' : 'battery unavailable');
    } else if (prev.batteryAvailable && next.batteryAvailable) {
      if (settings.showCharging && prev.batteryState !== next.batteryState) {
        reasons.push(zh ? '电源状态切换' : 'power state changed');
      } else if (finite(prev.batteryPercentage) && finite(next.batteryPercentage)) {
        const diff = Math.abs(next.batteryPercentage - prev.batteryPercentage);
        const threshold =
          next.batteryPercentage <= LOW_BATTERY_LEVEL ? LOW_BATTERY_DELTA_THRESHOLD : BATTERY_DELTA_THRESHOLD;
        if (diff >= threshold) {
          reasons.push(zh ? '电量变化' : 'battery changed');
        }
      }
    }
  }

  if (reasons.length > 0) {
    return { changed: true, reason: reasons.join(' / ') };
  }
  return { changed: false, reason: '' };
}

/**
 * Decide whether a hook event should inject a complete superseding snapshot and
 * whether session state must be persisted.
 */
export function decideInjection({
  hookEventName,
  invocationNum,
  initialNumSteps,
  settings,
  configVersion = 0,
  state,
  sessionState,
  nowMs,
}) {
  const prev = sessionState && typeof sessionState === 'object' ? sessionState : null;

  if (!settings.enabled) {
    return { shouldInject: false, persistState: false, reason: 'disabled', text: '', nextSessionState: prev };
  }

  const isSessionStart = hookEventName === 'SessionStart';
  const isPreInvocation = hookEventName === 'PreInvocation';
  if (!isSessionStart && !isPreInvocation) {
    return { shouldInject: false, persistState: false, reason: 'unsupported_event', text: '', nextSessionState: prev };
  }

  const parsedInvocation = isPreInvocation ? parseInvocationNum(invocationNum) : 0;
  if (parsedInvocation === null) {
    return { shouldInject: false, persistState: false, reason: 'invalid_invocation_num', text: '', nextSessionState: prev };
  }
  if (isPreInvocation && parsedInvocation > 0) {
    return { shouldInject: false, persistState: false, reason: 'mid_turn_invocation', text: '', nextSessionState: prev };
  }

  const parsedSteps = parseInitialNumSteps(initialNumSteps);
  const digest = buildComparableDigest(state, settings, nowMs, configVersion);
  const lastInjectedAt = finite(prev?.lastInjectedAt) ? prev.lastInjectedAt : 0;

  if (isSessionStart) {
    if (
      prev?.sessionStartDone === true &&
      prev.lastDigest?.configHash === digest.configHash &&
      prev.lastDigest?.dayKey === digest.dayKey
    ) {
      return {
        shouldInject: false,
        persistState: false,
        reason: 'duplicate_session_start',
        text: '',
        nextSessionState: prev,
      };
    }

    const text = formatEnvironment(state, settings, nowMs);
    if (!text) {
      return { shouldInject: false, persistState: false, reason: 'empty_output', text: '', nextSessionState: prev };
    }
    return {
      shouldInject: true,
      persistState: true,
      reason: 'session_start',
      text,
      nextSessionState: {
        lastInjectedAt: nowMs,
        lastEvent: 'SessionStart',
        sessionStartDone: true,
        pendingFirstPreInvocation: true,
        seenPreInvocationStepRanges: [],
        seenStepsConfigHash: digest.configHash,
        seenStepsDayKey: digest.dayKey,
        lastDigest: digest,
      },
    };
  }

  // --- PreInvocation (invocationNum === 0) ---

  // 1. Strict session_start_only mode: never inject on PreInvocation.
  if (settings.injectionMode === 'session_start_only') {
    if (prev?.pendingFirstPreInvocation) {
      return {
        shouldInject: false,
        persistState: true,
        reason: 'session_start_only',
        text: '',
        nextSessionState: { ...prev, pendingFirstPreInvocation: false },
      };
    }
    return { shouldInject: false, persistState: false, reason: 'session_start_only', text: '', nextSessionState: prev };
  }

  // Decouple step-idempotency scope from lastDigest so empty_output after config change
  // or on the very first turn still deduplicates reliably (R4-W01).
  const sameConfigAndDay = Boolean(
    prev && prev.lastDigest?.configHash === digest.configHash && prev.lastDigest?.dayKey === digest.dayKey,
  );
  const prevStepsConfigHash = prev?.seenStepsConfigHash ?? prev?.lastDigest?.configHash ?? '';
  const prevStepsDayKey = prev?.seenStepsDayKey ?? prev?.lastDigest?.dayKey ?? '';
  const sameStepsScope = Boolean(
    prev && prevStepsConfigHash === digest.configHash && prevStepsDayKey === digest.dayKey,
  );
  const baseSeenRanges = sameStepsScope
    ? normalizeSeenStepRanges(prev?.seenPreInvocationStepRanges, prev?.seenPreInvocationSteps)
    : [];

  // 2. Consume first PreInvocation right after SessionStart exactly once.
  let workingPrev = prev;
  let consumedPendingFlag = false;
  if (prev?.pendingFirstPreInvocation === true) {
    consumedPendingFlag = true;
    const isInitialTurnStep = parsedSteps === null || parsedSteps <= FIRST_TURN_MAX_STEPS;
    const deltaSinceStart = detectMaterialChange(prev.lastDigest, digest, settings);
    const elapsedSinceStart = nowMs - lastInjectedAt;
    const intervalElapsedSinceStart =
      elapsedSinceStart < 0 || elapsedSinceStart >= settings.minIntervalMinutes * MINUTE;

    workingPrev = {
      ...prev,
      pendingFirstPreInvocation: false,
      lastEvent: 'PreInvocation',
      seenPreInvocationStepRanges: recordSeenStepRanges(baseSeenRanges, parsedSteps),
      seenStepsConfigHash: digest.configHash,
      seenStepsDayKey: digest.dayKey,
    };

    if (isInitialTurnStep && sameConfigAndDay && !deltaSinceStart.changed && !intervalElapsedSinceStart) {
      return {
        shouldInject: false,
        persistState: true,
        reason: 'consumed_first_pre_invocation',
        text: '',
        nextSessionState: workingPrev,
      };
    }
  }

  // 3. Idempotency for duplicate or out-of-order PreInvocation replay (including initialNumSteps === 0 and empty outputs).
  if (
    !consumedPendingFlag &&
    parsedSteps !== null &&
    sameStepsScope &&
    hasSeenStep(baseSeenRanges, parsedSteps)
  ) {
    return {
      shouldInject: false,
      persistState: false,
      reason: 'duplicate_pre_invocation',
      text: '',
      nextSessionState: workingPrev,
    };
  }

  const nextSeenRanges = recordSeenStepRanges(
    consumedPendingFlag ? workingPrev.seenPreInvocationStepRanges : baseSeenRanges,
    parsedSteps,
  );
  const stepNewlyRecorded = parsedSteps !== null && (!sameStepsScope || !hasSeenStep(baseSeenRanges, parsedSteps));
  const withUpdatedSteps = (baseState) => ({
    ...(baseState || {}),
    lastInjectedAt: baseState?.lastInjectedAt ?? 0,
    lastEvent: 'PreInvocation',
    sessionStartDone: Boolean(baseState?.sessionStartDone),
    pendingFirstPreInvocation: false,
    seenPreInvocationStepRanges: nextSeenRanges,
    seenStepsConfigHash: digest.configHash,
    seenStepsDayKey: digest.dayKey,
  });

  // 4. First-turn backfill when plugin is enabled mid-session (smart / every_turn only).
  if (!workingPrev || lastInjectedAt <= 0) {
    const text = formatEnvironment(state, settings, nowMs);
    if (!text) {
      return {
        shouldInject: false,
        persistState: consumedPendingFlag || stepNewlyRecorded,
        reason: 'empty_output',
        text: '',
        nextSessionState: withUpdatedSteps(workingPrev),
      };
    }
    return {
      shouldInject: true,
      persistState: true,
      reason: 'first_turn_backfill',
      text,
      nextSessionState: {
        ...withUpdatedSteps(workingPrev),
        lastInjectedAt: nowMs,
        lastDigest: digest,
      },
    };
  }

  // 5. every_turn mode: inject full superseding snapshot on every new user turn.
  if (settings.injectionMode === 'every_turn') {
    const text = formatEnvironment(state, settings, nowMs);
    if (!text) {
      return {
        shouldInject: false,
        persistState: consumedPendingFlag || stepNewlyRecorded,
        reason: 'empty_output',
        text: '',
        nextSessionState: withUpdatedSteps(workingPrev),
      };
    }
    return {
      shouldInject: true,
      persistState: true,
      reason: 'every_turn',
      text,
      nextSessionState: {
        ...withUpdatedSteps(workingPrev),
        lastInjectedAt: nowMs,
        lastDigest: digest,
      },
    };
  }

  // 6. Smart mode (Plan A): inject full superseding snapshot on material change or interval due.
  const delta = detectMaterialChange(workingPrev.lastDigest, digest, settings);
  const elapsedMs = nowMs - lastInjectedAt;
  const intervalDue = elapsedMs < 0 || elapsedMs >= settings.minIntervalMinutes * MINUTE;

  if (!delta.changed && !intervalDue) {
    return {
      shouldInject: false,
      persistState: consumedPendingFlag || stepNewlyRecorded,
      reason: 'throttled_unchanged',
      text: '',
      nextSessionState: withUpdatedSteps(workingPrev),
    };
  }

  const zh = settings.language === 'zh';
  const reasonLabel = delta.changed
    ? delta.reason
    : elapsedMs < 0
      ? zh
        ? '时钟校准'
        : 'clock adjusted'
      : zh
        ? '定时同步'
        : 'periodic sync';

  const text = formatEnvironment(state, settings, nowMs, { reasonLabel });
  if (!text) {
    return {
      shouldInject: false,
      persistState: consumedPendingFlag || stepNewlyRecorded,
      reason: 'empty_output',
      text: '',
      nextSessionState: withUpdatedSteps(workingPrev),
    };
  }

  return {
    shouldInject: true,
    persistState: true,
    reason: delta.changed ? `delta:${delta.reason}` : 'interval_due',
    text,
    nextSessionState: {
      ...withUpdatedSteps(workingPrev),
      lastInjectedAt: nowMs,
      lastDigest: digest,
    },
  };
}
