// Shared environment collector with persistent cross-process generations,
// lock-protected config verification, and strict Model vs App payload projection.
import {
  CLOCK_SKEW_TOLERANCE_MS,
  formatEnvironment,
  formatStamp,
  formatSummaryLine,
  formatWeatherCondition,
  isBatteryExpired,
  isFutureTimestamp,
  utcOffsetOf,
  WEATHER_GRACE_MS,
  weatherFreshness,
} from './format.mjs';
import {
  DEFAULT_SETTINGS,
  locationCacheKey,
  normalizeSettings,
  SUPPORTED_OPTIONS,
  weatherCacheKey,
} from './settings.mjs';
import {
  allocateRefreshGeneration,
  cacheToEnvironmentState,
  commitSystemCache,
  commitWeatherCache,
  loadRawCache,
  loadSettingsDetailed,
  resolveDataDir,
  updateSettingsTransaction,
} from './storage.mjs';
import { collectSystemInfo } from './system.mjs';
import { createFetchRequestJson, fetchWeather, geocodeCity, isValidLocation, safeError } from './weather.mjs';

export const SYSTEM_REFRESH_MS = 5 * 60_000;
export const RETRY_MIN_GAP_MS = 60_000;

function isAttemptTooRecent(lastAttemptAt, nowMs, minGapMs = RETRY_MIN_GAP_MS) {
  if (!Number.isFinite(lastAttemptAt) || lastAttemptAt <= 0) return false;
  if (isFutureTimestamp(lastAttemptAt, nowMs)) return false;
  return nowMs - lastAttemptAt < minGapMs;
}

export function assessRefreshNeeds(rawCache, settings, nowMs) {
  const sCache = rawCache?.system ?? null;
  const wCache = rawCache?.weather ?? null;

  const needSystemData = Boolean(
    settings.injectBattery ||
      settings.injectDevice ||
      settings.injectTime ||
      settings.injectTimezone ||
      settings.injectWeekday,
  );
  const sysFetchedAt = Number(sCache?.fetchedAt) || 0;
  const sysLastAttempt = Number(sCache?.lastAttemptAt) || 0;
  const sysClockInvalid = isFutureTimestamp(sysFetchedAt, nowMs);
  const systemCold = needSystemData && (!sCache?.info || sysFetchedAt <= 0 || sysClockInvalid);
  const systemDue =
    needSystemData &&
    (systemCold
      ? !isAttemptTooRecent(sysLastAttempt, nowMs)
      : nowMs - sysFetchedAt >= SYSTEM_REFRESH_MS && !isAttemptTooRecent(sysLastAttempt, nowMs, SYSTEM_REFRESH_MS));

  const wKey = weatherCacheKey(settings);
  const sameWeather = wCache && wCache.key === wKey ? wCache : null;
  const wFetchedAt = Number(sameWeather?.weatherFetchedAt) || 0;
  const wLastAttempt = Number(sameWeather?.lastAttemptAt) || 0;
  const wClockInvalid = isFutureTimestamp(wFetchedAt, nowMs);
  const refreshMs = settings.weatherRefreshMinutes * 60_000;
  const weatherExpired = Boolean(
    sameWeather?.weather && (wClockInvalid || nowMs - wFetchedAt >= refreshMs + WEATHER_GRACE_MS),
  );
  const weatherCold = settings.injectWeather && (!sameWeather || !sameWeather.weather || weatherExpired);
  const weatherDue =
    settings.injectWeather &&
    (!sameWeather
      ? true
      : weatherCold
        ? !isAttemptTooRecent(wLastAttempt, nowMs)
        : nowMs - wFetchedAt >= refreshMs && !isAttemptTooRecent(wLastAttempt, nowMs, RETRY_MIN_GAP_MS));

  return {
    needSystem: systemDue,
    needWeather: weatherDue,
    systemCold,
    weatherCold,
  };
}

const ALLOWED_MODEL_ERROR_CODES = new Set([
  'geocode_failed',
  'weather_fetch_failed',
  'sensor_failed',
  'storage_failed',
  'settings_unreadable',
  'timeout',
]);

function classifyErrorCode(error, fallbackCode) {
  const safeFallback = ALLOWED_MODEL_ERROR_CODES.has(fallbackCode) ? fallbackCode : 'sensor_failed';
  if (!error) return '';
  if (typeof error === 'object') {
    if (error.code === 'ETIMEDOUT' || /timeout|aborted/i.test(String(error.message || ''))) {
      return 'timeout';
    }
    if (error.code === 'STORAGE_FAILED') {
      return 'storage_failed';
    }
  }
  return safeFallback;
}

/**
 * Projects raw refresh outcomes to model-safe status & strictly allowlisted error codes only (R-B01).
 */
export function toModelRefreshOutcome(rawOutcome) {
  if (!rawOutcome || typeof rawOutcome !== 'object') return null;
  const project = (entry, fallbackCode) => {
    if (!entry || typeof entry !== 'object') return { status: 'skipped' };
    if (entry.status === 'failed') {
      const code = ALLOWED_MODEL_ERROR_CODES.has(entry.errorCode) ? entry.errorCode : fallbackCode;
      return { status: 'failed', errorCode: code };
    }
    return { status: entry.status || 'skipped' };
  };
  return {
    timedOut: Boolean(rawOutcome.timedOut),
    weather: project(rawOutcome.weather, 'weather_fetch_failed'),
    system: project(rawOutcome.system, 'sensor_failed'),
  };
}

export function createCollector(options = {}) {
  const dataDir = options.dataDir ?? resolveDataDir();
  const now = options.now ?? (() => Date.now());
  const requestJson = options.requestJson ?? createFetchRequestJson(options.fetchImpl ?? globalThis.fetch);
  const collectSystem =
    options.collectSystem ??
    ((nowMs) =>
      collectSystemInfo({
        platform: options.platform,
        nowMs,
        runProcess: options.runProcess,
        readLinuxBattery: options.readLinuxBattery,
      }));

  let systemInFlight = null;
  let weatherInFlight = null;

  function getSettingsDetailed() {
    return loadSettingsDetailed(dataDir);
  }

  function getSettings() {
    return getSettingsDetailed().settings;
  }

  async function saveSettings(patch, txOptions = {}) {
    return updateSettingsTransaction(
      dataDir,
      (current) => ({
        ...current.settings,
        ...(patch || {}),
      }),
      { ...txOptions, now },
    );
  }

  async function resetSettings(txOptions = {}) {
    return updateSettingsTransaction(
      dataDir,
      () => ({ ...DEFAULT_SETTINGS }),
      { ...txOptions, allowCorruptOverwrite: true, forceWrite: true, now },
    );
  }

  function readSnapshot(settingsOverride = null) {
    const live = getSettingsDetailed();
    let effectiveSettings = live.settings;
    if (settingsOverride && live.ok) {
      const requested = normalizeSettings(settingsOverride);
      // Overrides can only narrow live settings, never enable permissions disabled on disk (R4-B06)
      effectiveSettings = {
        ...requested,
        enabled: Boolean(live.settings.enabled && requested.enabled),
        injectWeather: Boolean(live.settings.injectWeather && requested.injectWeather),
        injectBattery: Boolean(live.settings.injectBattery && requested.injectBattery),
        injectDevice: Boolean(live.settings.injectDevice && requested.injectDevice),
      };
    }
    const rawCache = loadRawCache(dataDir);
    const state = cacheToEnvironmentState(rawCache, effectiveSettings);
    return {
      settings: effectiveSettings,
      settingsOk: live.ok,
      settingsStatus: live.status,
      settingsError: live.error,
      configEpoch: live.epoch ?? 1,
      configVersion: live.version,
      rawCache,
      state,
    };
  }

  function refreshSystem() {
    if (systemInFlight) return systemInFlight;
    const promise = (async () => {
      const initialSnap = readSnapshot();
      if (!initialSnap.settingsOk || !initialSnap.settings.enabled) {
        return { status: 'skipped', errorCode: '', error: '' };
      }
      const startedAt = now();
      let genRec;
      try {
        genRec = await allocateRefreshGeneration(dataDir, 'system', { now });
      } catch (err) {
        return { status: 'failed', errorCode: 'storage_failed', error: safeError(err) };
      }

      // Re-verify plugin is still enabled after waiting for generation lock (R4-B06)
      const afterAlloc = getSettingsDetailed();
      if (!afterAlloc.ok || !afterAlloc.settings.enabled) {
        return { status: 'skipped', errorCode: '', error: '' };
      }

      let nextInfo = null;
      let errorText = '';
      let errorCode = '';

      try {
        nextInfo = await collectSystem(startedAt);
      } catch (error) {
        errorText = safeError(error);
        errorCode = classifyErrorCode(error, 'sensor_failed');
        if (error?.partialSystem) {
          nextInfo = { ...error.partialSystem, battery: null };
        }
      }

      let commit;
      try {
        commit = await commitSystemCache(
          dataDir,
          (latest, activeGen) => {
            // Fail closed when gen record is missing/corrupt or belongs to a newer random epochId (R4-B03).
            if (!activeGen || activeGen.epochId !== genRec.epochId) {
              return null;
            }
            const sameEpochCommitted =
              latest?.generationEpochId === genRec.epochId && Number.isSafeInteger(latest?.generation)
                ? latest.generation
                : 0;
            if (genRec.generation <= sameEpochCommitted) {
              return null;
            }
            const nowMs = now();
            const prevInfo = latest?.info ?? null;
            const resolvedInfo = nextInfo ?? (prevInfo ? { ...prevInfo, battery: null } : null);
            const measuredAt = Math.min(startedAt, nowMs);
            return {
              generationEpochId: genRec.epochId,
              generation: genRec.generation,
              info: resolvedInfo,
              fetchedAt: nextInfo ? measuredAt : (latest?.fetchedAt ?? 0),
              startedAt,
              lastAttemptAt: startedAt,
              error: errorText,
            };
          },
          { now },
        );
      } catch (err) {
        return { status: 'failed', errorCode: 'storage_failed', error: safeError(err) };
      }

      if (!commit.committed) {
        return { status: 'stale_rejected', errorCode: '', error: '' };
      }
      return errorText
        ? { status: 'failed', errorCode: errorCode || 'sensor_failed', error: errorText }
        : { status: 'ok', errorCode: '', error: '' };
    })().finally(() => {
      if (systemInFlight === promise) systemInFlight = null;
    });
    systemInFlight = promise;
    return promise;
  }

  function refreshWeather(settingsOverride = null, { force = false, regeocode = false } = {}) {
    const liveInitial = getSettingsDetailed();
    if (!liveInitial.ok) {
      return Promise.resolve({ status: 'skipped', errorCode: 'settings_unreadable', error: liveInitial.error });
    }
    const requested = settingsOverride ? normalizeSettings(settingsOverride) : liveInitial.settings;
    // Live persisted settings are strictly authoritative; overrides can never bypass disable/city switches (R4-B06)
    if (
      !liveInitial.settings.enabled ||
      !liveInitial.settings.injectWeather ||
      !requested.enabled ||
      !requested.injectWeather ||
      weatherCacheKey(requested) !== weatherCacheKey(liveInitial.settings)
    ) {
      return Promise.resolve({ status: 'skipped', errorCode: '', error: '' });
    }
    const settings = liveInitial.settings;
    const issuedConfigEpoch = liveInitial.epoch;
    const issuedConfigVersion = liveInitial.version;
    const key = weatherCacheKey(settings);
    const lKey = locationCacheKey(settings);

    const isWeatherStillAuthorized = () => {
      const verified = getSettingsDetailed();
      return Boolean(
        verified.ok &&
          verified.settings.enabled &&
          verified.settings.injectWeather &&
          String(verified.epoch) === String(issuedConfigEpoch) &&
          verified.version === issuedConfigVersion &&
          weatherCacheKey(verified.settings) === key,
      );
    };

    if (weatherInFlight && weatherInFlight.key === key && !force) {
      return weatherInFlight.promise;
    }

    const promise = (async () => {
      const startedAt = now();
      let genRec;
      try {
        genRec = await allocateRefreshGeneration(dataDir, 'weather', { now });
      } catch (err) {
        return { status: 'failed', errorCode: 'storage_failed', error: safeError(err) };
      }

      if (!isWeatherStillAuthorized()) {
        return { status: 'stale_rejected', errorCode: '', error: '' };
      }

      // Gate EVERY outgoing HTTP request (geocoding and every fallback provider) against live settings (R4-B06)
      const guardedRequestJson = async (url, reqOptions) => {
        if (!isWeatherStillAuthorized()) {
          const err = new Error('Refresh cancelled due to settings update or disable.');
          err.code = 'REFRESH_CANCELLED';
          throw err;
        }
        return requestJson(url, reqOptions);
      };

      const oldCache = loadRawCache(dataDir).weather;
      const rawKnown = oldCache?.locationKey === lKey ? oldCache.location : null;
      const knownLocation = isValidLocation(rawKnown) ? rawKnown : null;

      let location = knownLocation;
      let fetched = null;
      let weatherError = '';
      let errorCode = '';
      let geocodeWarning = '';

      try {
        if (!location || regeocode) {
          try {
            location = await geocodeCity(settings.city, settings.language, guardedRequestJson);
          } catch (geoErr) {
            if (geoErr?.code === 'REFRESH_CANCELLED') throw geoErr;
            if (!knownLocation) {
              errorCode = 'geocode_failed';
              throw geoErr;
            }
            geocodeWarning = safeError(geoErr);
            location = knownLocation;
          }
        }
        if (!isWeatherStillAuthorized()) {
          return { status: 'stale_rejected', errorCode: '', error: '' };
        }
        fetched = await fetchWeather(settings.weatherProvider, location, settings.language, guardedRequestJson);
      } catch (error) {
        if (error?.code === 'REFRESH_CANCELLED') {
          return { status: 'stale_rejected', errorCode: '', error: '' };
        }
        weatherError = safeError(error);
        if (!errorCode) errorCode = 'weather_fetch_failed';
      }

      let commit;
      try {
        commit = await commitWeatherCache(
          dataDir,
          (latest, activeGen) => {
            if (!isWeatherStillAuthorized()) {
              return null;
            }
            // Fail closed when gen record is missing/corrupt or belongs to a newer random epochId (R4-B03).
            if (!activeGen || activeGen.epochId !== genRec.epochId) {
              return null;
            }
            const sameEpochCommitted =
              latest?.generationEpochId === genRec.epochId && Number.isSafeInteger(latest?.generation)
                ? latest.generation
                : 0;
            if (genRec.generation <= sameEpochCommitted) {
              return null;
            }

            const nowMs = now();
            const same = latest?.key === key ? latest : null;
            const measuredAt = Math.min(startedAt, nowMs);
            return {
              generationEpochId: genRec.epochId,
              generation: genRec.generation,
              key,
              locationKey: lKey,
              location: isValidLocation(location) ? location : (isValidLocation(same?.location) ? same.location : knownLocation),
              weather: fetched ?? same?.weather ?? null,
              weatherFetchedAt: fetched ? measuredAt : (same?.weatherFetchedAt ?? 0),
              weatherStartedAt: fetched ? startedAt : (same?.weatherStartedAt ?? startedAt),
              weatherError,
              geocodeWarning,
              lastAttemptAt: startedAt,
            };
          },
          { now, withSettingsLock: true },
        );
      } catch (err) {
        return { status: 'failed', errorCode: 'storage_failed', error: safeError(err) };
      }

      if (!commit.committed) {
        return { status: 'stale_rejected', errorCode: '', error: '' };
      }
      return weatherError
        ? { status: 'failed', errorCode: errorCode || 'weather_fetch_failed', error: weatherError }
        : { status: 'ok', errorCode: '', error: '' };
    })().finally(() => {
      if (weatherInFlight?.promise === promise) weatherInFlight = null;
    });

    weatherInFlight = { key, promise };
    return promise;
  }

  async function refreshDue({ force = false, weather = true, system = true, regeocode = false, timeoutMs = null } = {}) {
    const snap = readSnapshot();
    if (!snap.settingsOk) {
      return {
        ...snap,
        refreshOutcome: {
          timedOut: false,
          weather: { status: 'skipped', errorCode: 'settings_unreadable', error: snap.settingsError },
          system: { status: 'skipped', errorCode: 'settings_unreadable', error: snap.settingsError },
        },
      };
    }

    const settings = snap.settings;
    if (!settings.enabled) {
      return {
        ...snap,
        refreshOutcome: {
          timedOut: false,
          weather: { status: 'skipped', errorCode: '', error: '' },
          system: { status: 'skipped', errorCode: '', error: '' },
        },
      };
    }

    const needs = assessRefreshNeeds(snap.rawCache, settings, now());
    const runWeather = Boolean(weather && settings.injectWeather && (force || needs.needWeather));
    const needSysFields = Boolean(
      settings.injectBattery || settings.injectDevice || settings.injectTime || settings.injectTimezone || settings.injectWeekday,
    );
    const runSystem = Boolean(system && needSysFields && (force || needs.needSystem));

    const outcome = {
      timedOut: false,
      weather: { status: 'skipped', errorCode: '', error: '' },
      system: { status: 'skipped', errorCode: '', error: '' },
    };

    const jobs = [];
    if (runWeather) {
      jobs.push(
        refreshWeather(null, { force, regeocode }).then(
          (res) => {
            outcome.weather = res;
          },
          (err) => {
            outcome.weather = { status: 'failed', errorCode: 'weather_fetch_failed', error: safeError(err) };
          },
        ),
      );
    }
    if (runSystem) {
      jobs.push(
        refreshSystem().then(
          (res) => {
            outcome.system = res;
          },
          (err) => {
            outcome.system = { status: 'failed', errorCode: 'sensor_failed', error: safeError(err) };
          },
        ),
      );
    }

    if (jobs.length > 0) {
      const allDone = Promise.all(jobs);
      allDone.catch(() => {});
      if (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs)) {
        if (timeoutMs <= 0) {
          outcome.timedOut = true;
        } else {
          let timer;
          const timed = new Promise((resolveTimeout) => {
            timer = setTimeout(() => {
              outcome.timedOut = true;
              resolveTimeout();
            }, timeoutMs);
          });
          await Promise.race([allDone, timed]);
          clearTimeout(timer);
        }
      } else {
        await allDone;
      }
    }

    return {
      ...readSnapshot(),
      refreshOutcome: outcome,
    };
  }

  /**
   * Privileged payload for ui:// MCP App panel ONLY (never returned by model-visible tools).
   */
  function buildAppPayload(refreshOutcome = null) {
    const nowMs = now();
    const snap = readSnapshot();
    const { settings, state, rawCache, configEpoch, configVersion, settingsOk, settingsStatus, settingsError } = snap;
    const offset = utcOffsetOf(state, nowMs);
    const freshness = weatherFreshness(state, settings, nowMs);
    const batExpired = isBatteryExpired(state, nowMs);
    const preview = settingsOk ? formatEnvironment(state, settings, nowMs) : '';
    const summaryLine = formatSummaryLine(state, settings, nowMs, {
      includeCity: true,
      respectFieldToggles: false,
    });

    return {
      ok: settingsOk,
      nowMs,
      configEpoch,
      configVersion,
      settingsStatus,
      settingsError,
      dataDir,
      supportedOptions: SUPPORTED_OPTIONS,
      settings,
      summaryLine,
      preview,
      refreshOutcome,
      freshness: {
        weather: freshness,
        batteryExpired: batExpired,
        weatherCapturedAt: formatStamp(state.weatherFetchedAt, offset),
        systemCapturedAt: formatStamp(state.systemFetchedAt, offset),
      },
      state: {
        location: state.location,
        weather: freshness === 'expired' ? null : state.weather,
        battery: batExpired ? null : state.system?.battery ?? null,
        device: state.system?.device ?? null,
        timeZoneName: state.system?.timeZoneName ?? '',
        utcOffsetMinutes: offset,
      },
      diagnostics: {
        weatherSource: state.weather?.source ?? '',
        weatherFallbackErrors: state.weather?.fallbackErrors ?? [],
        weatherError: state.weatherError || '',
        systemError: state.systemError || '',
        weatherKey: rawCache.weather?.key ?? '',
        expectedWeatherKey: weatherCacheKey(settings),
        clockSkewToleranceMs: CLOCK_SKEW_TOLERANCE_MS,
      },
    };
  }

  /**
   * Strictly field-filtered projection safe for model-visible MCP tools.
   * Never leaks disabled fields, hidden city/coordinates, raw error details, or local dataDir.
   */
  function buildModelPayload(refreshOutcome = null) {
    const nowMs = now();
    const snap = readSnapshot();
    const { settings, state, configEpoch, configVersion, settingsOk, settingsStatus } = snap;
    const safeOutcome = toModelRefreshOutcome(refreshOutcome);

    if (!settingsOk) {
      return {
        ok: false,
        enabled: false,
        nowMs,
        settingsStatus,
        configEpoch,
        configVersion,
        preview: '',
        summaryLine: settings.language === 'zh' ? '配置文件读取异常，已暂停注入' : 'Settings unreadable; injection paused',
        refreshOutcome: safeOutcome,
      };
    }

    if (!settings.enabled) {
      return {
        ok: true,
        enabled: false,
        nowMs,
        language: settings.language,
        injectionMode: settings.injectionMode,
        configEpoch,
        configVersion,
        preview: '',
        summaryLine: settings.language === 'zh' ? '环境注入已关闭' : 'Environment injection disabled',
        refreshOutcome: safeOutcome,
      };
    }

    const offset = utcOffsetOf(state, nowMs);
    const freshness = settings.injectWeather ? weatherFreshness(state, settings, nowMs) : null;
    const batExpired = settings.injectBattery ? isBatteryExpired(state, nowMs) : false;
    const preview = formatEnvironment(state, settings, nowMs);
    const summaryLine = formatSummaryLine(state, settings, nowMs, {
      includeCity: Boolean(settings.injectWeather && settings.showLocation),
      respectFieldToggles: true,
    });

    const filteredState = {};
    if (settings.injectTimezone) {
      filteredState.timeZoneName = state.system?.timeZoneName ?? '';
      filteredState.utcOffsetMinutes = offset;
    }
    if (settings.injectWeather) {
      const w = freshness === 'expired' ? null : state.weather;
      if (settings.showLocation && state.location) {
        filteredState.location = { label: state.location.label, city: state.location.city };
      }
      if (w) {
        const wOut = { source: w.source, freshness };
        if (settings.showCondition) wOut.condition = formatWeatherCondition(w, settings.language);
        if (settings.showTemperature) {
          wOut.temperature = w.temperature;
          if (settings.showFeelsLike) wOut.feelsLike = w.feelsLike;
        }
        if (settings.showHumidity) wOut.humidity = w.humidity;
        if (settings.showWind) {
          wOut.windSpeed = w.windSpeed;
          wOut.windDirection = w.windDirection;
        }
        filteredState.weather = wOut;
      }
    }
    if (settings.injectBattery) {
      const b = batExpired ? null : state.system?.battery ?? null;
      if (b) {
        filteredState.battery = settings.showCharging
          ? { percentage: b.percentage, state: b.state, charging: b.charging }
          : { percentage: b.percentage };
      } else {
        filteredState.battery = null;
      }
    }
    if (settings.injectDevice && (settings.showDeviceName || settings.showDeviceModel || settings.showDevicePlatform)) {
      const d = state.system?.device;
      const dOut = {};
      if (settings.showDeviceName) dOut.name = settings.customDeviceName || d?.name || '';
      if (settings.showDeviceModel) dOut.model = d?.model || '';
      if (settings.showDevicePlatform) dOut.platform = d?.platform || '';
      filteredState.device = dOut;
    }

    return {
      ok: true,
      enabled: true,
      language: settings.language,
      injectionMode: settings.injectionMode,
      minIntervalMinutes: settings.minIntervalMinutes,
      weatherProvider: settings.weatherProvider,
      weatherRefreshMinutes: settings.weatherRefreshMinutes,
      nowMs,
      configEpoch,
      configVersion,
      summaryLine,
      preview,
      state: filteredState,
      freshness: {
        weather: freshness,
        batteryExpired: batExpired,
      },
      refreshOutcome: safeOutcome,
    };
  }

  return {
    dataDir,
    getSettingsDetailed,
    getSettings,
    saveSettings,
    resetSettings,
    readSnapshot,
    refreshSystem,
    refreshWeather,
    refreshDue,
    buildAppPayload,
    buildModelPayload,
    buildViewPayload: buildAppPayload,
  };
}
