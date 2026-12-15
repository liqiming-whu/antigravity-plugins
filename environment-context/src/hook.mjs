// Antigravity SessionStart & PreInvocation hook entrypoint.
// Reads local disk cache without blocking on network/PowerShell, enforces
// exclusive session lock ownership before reading or writing state, and fails open safely.
import { spawn } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessRefreshNeeds } from './collector.mjs';
import {
  cacheToEnvironmentState,
  getSessionStateLockPath,
  loadRawCache,
  loadSessionState,
  loadSettingsDetailed,
  resolveDataDir,
  resolveSessionStatePath,
  saveSessionState,
  tryAcquireExclusiveLockSync,
  tryClaimRefreshWorkerSlot,
  withFileLockAsync,
} from './storage.mjs';
import { decideInjection, parseInvocationNum } from './throttle.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REFRESH_WORKER_PATH = join(__dirname, 'refresh-worker.mjs');
export const MAX_STDIN_BYTES = 256 * 1024;
export const DEFAULT_STDIN_TIMEOUT_MS = 1000;

export function readStdinSafe(options = {}) {
  const stdin = options.stdin ?? process.stdin;
  const timeoutMs = options.timeoutMs ?? DEFAULT_STDIN_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_STDIN_BYTES;

  return new Promise((resolveRead) => {
    const chunks = [];
    let totalBytes = 0;
    let done = false;

    const cleanup = () => {
      clearTimeout(timer);
      stdin.off('data', onData);
      stdin.off('end', onEnd);
      // Keep onError attached until stdin closes so delayed stream errors after oversize/timeout never crash (R6-W02).
    };

    const finish = (text, stopStream) => {
      if (done) return;
      done = true;
      cleanup();
      if (stopStream) {
        try {
          stdin.pause();
          stdin.unref?.();
        } catch {
          // ignore stream teardown errors
        }
      }
      resolveRead(text);
    };

    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        finish('', true);
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      finish(Buffer.concat(chunks, totalBytes).toString('utf8'), false);
    };

    const onError = () => {
      finish('', true);
    };

    const timer = setTimeout(() => {
      finish('', true);
    }, timeoutMs);
    timer.unref?.();

    if (stdin.readableEnded) {
      finish('', false);
      return;
    }

    stdin.on('data', onData);
    stdin.on('end', onEnd);
    stdin.on('error', onError);
    stdin.resume?.();
  });
}

export function spawnBackgroundRefresh(dataDir, nowMs, options = {}) {
  const spawnImpl = options.spawnImpl ?? spawn;
  const lock = tryClaimRefreshWorkerSlot(dataDir, nowMs, 30_000);
  if (!lock.acquired) return false;

  try {
    const child = spawnImpl(process.execPath, [REFRESH_WORKER_PATH], {
      cwd: __dirname,
      env: { ...process.env, ENV_CONTEXT_DATA_DIR: dataDir },
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    });
    child.on?.('error', () => {
      lock.release();
    });
    child.unref?.();
    return true;
  } catch {
    lock.release();
    return false;
  }
}

function precheckAndLoadContext(payload, options) {
  const nowMs = options.nowMs ?? Date.now();
  const dataDir = options.dataDir ?? resolveDataDir(options.env ?? process.env, payload);
  const triggerRefresh = options.triggerRefresh ?? spawnBackgroundRefresh;

  const hookEventName = String(payload?.hookEventName || '');
  if (hookEventName !== 'SessionStart' && hookEventName !== 'PreInvocation') {
    return { done: true, result: { response: {}, reason: 'ignored_event' } };
  }

  if (hookEventName === 'PreInvocation') {
    const parsedInvocation = parseInvocationNum(payload?.invocationNum);
    if (parsedInvocation === null) {
      return { done: true, result: { response: {}, reason: 'invalid_invocation_num' } };
    }
    if (parsedInvocation > 0) {
      return { done: true, result: { response: {}, reason: 'mid_turn_invocation' } };
    }
  }

  const settingsRes = loadSettingsDetailed(dataDir);
  if (!settingsRes.ok) {
    return { done: true, result: { response: {}, reason: `settings_${settingsRes.status}` } };
  }
  const settings = settingsRes.settings;
  if (!settings.enabled) {
    return { done: true, result: { response: {}, reason: 'disabled' } };
  }

  const rawCache = loadRawCache(dataDir);
  const needs = assessRefreshNeeds(rawCache, settings, nowMs);
  if (needs.needWeather || needs.needSystem) {
    triggerRefresh(dataDir, nowMs);
  }

  const state = cacheToEnvironmentState(rawCache, settings);
  const sessionPath = resolveSessionStatePath({
    conversationId: payload?.conversationId,
    artifactDirectoryPath: payload?.artifactDirectoryPath,
    dataDir,
  });

  return {
    done: false,
    ctx: {
      nowMs,
      dataDir,
      triggerRefresh,
      hookEventName,
      settings,
      configVersion: settingsRes.version,
      state,
      sessionPath,
      lockPath: getSessionStateLockPath(sessionPath),
    },
  };
}

function runSessionCriticalSection(payload, ctx) {
  // Always re-read latest settings AND rebuild cache state INSIDE the exclusive session lock,
  // even when _version did not change (guards same-version external replacement, R4-B05 / R3-B08).
  const latestSettingsRes = loadSettingsDetailed(ctx.dataDir);
  if (!latestSettingsRes.ok) {
    return { response: {}, reason: `settings_${latestSettingsRes.status}` };
  }
  const activeSettings = latestSettingsRes.settings;
  if (!activeSettings.enabled) {
    return { response: {}, reason: 'disabled' };
  }

  const activeConfigVersion = latestSettingsRes.version;
  const freshCache = loadRawCache(ctx.dataDir);
  const needs = assessRefreshNeeds(freshCache, activeSettings, ctx.nowMs);
  if (needs.needWeather || needs.needSystem) {
    ctx.triggerRefresh(ctx.dataDir, ctx.nowMs);
  }
  const activeState = cacheToEnvironmentState(freshCache, activeSettings);

  const sessionState = loadSessionState(ctx.sessionPath);
  const decision = decideInjection({
    hookEventName: ctx.hookEventName,
    invocationNum: payload?.invocationNum,
    initialNumSteps: payload?.initialNumSteps,
    settings: activeSettings,
    configVersion: activeConfigVersion,
    state: activeState,
    sessionState,
    nowMs: ctx.nowMs,
  });

  if (decision.persistState && decision.nextSessionState) {
    saveSessionState(ctx.sessionPath, decision.nextSessionState);
  }

  if (!decision.shouldInject || !decision.text) {
    return { response: {}, reason: decision.reason };
  }

  return {
    reason: decision.reason,
    response: {
      injectSteps: [
        {
          systemMessage: {
            systemMessage: decision.text,
          },
        },
      ],
    },
  };
}

/**
 * Synchronous hook evaluation: strictly refuses to read, write, or inject if
 * the exclusive session lock cannot be acquired (R-B03).
 */
export function processHookPayload(payload, options = {}) {
  const pre = precheckAndLoadContext(payload, options);
  if (pre.done) return pre.result;
  const { ctx } = pre;

  const lockNow = options.now ?? (() => ctx.nowMs);
  const sessionLock = tryAcquireExclusiveLockSync(ctx.lockPath, {
    staleMs: 5_000,
    now: lockNow,
  });
  if (!sessionLock.acquired) {
    return { response: {}, reason: 'session_lock_busy' };
  }

  try {
    return runSessionCriticalSection(payload, ctx);
  } catch {
    return { response: {}, reason: 'session_state_error' };
  } finally {
    sessionLock.release();
  }
}

/**
 * Async hook evaluation for CLI entrypoint: performs bounded wait (default 250ms)
 * for the exclusive session lock, then skips cleanly without writing if still contended.
 */
export async function processHookPayloadAsync(payload, options = {}) {
  const pre = precheckAndLoadContext(payload, options);
  if (pre.done) return pre.result;
  const { ctx } = pre;

  const lockNow = options.now ?? (options.nowMs !== undefined ? () => ctx.nowMs : () => Date.now());
  try {
    return await withFileLockAsync(
      ctx.lockPath,
      async () => runSessionCriticalSection(payload, ctx),
      {
        staleMs: 5_000,
        waitMs: options.lockWaitMs ?? 250,
        retryMs: 15,
        now: lockNow,
      },
    );
  } catch {
    return { response: {}, reason: 'session_lock_busy' };
  }
}

export async function runHookCli(options = {}) {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const onStdinError = () => {};
  const onStdoutError = () => {};
  stdin?.on?.('error', onStdinError);
  stdout?.on?.('error', onStdoutError);

  let wrote = false;
  const writeOnceSafe = (text) => {
    if (wrote) return;
    wrote = true;
    try {
      if (stdout && !stdout.destroyed && stdout.writable) {
        stdout.write(text, 'utf8', () => {});
      }
    } catch {
      // ignore broken pipe on hook output (R6-W02)
    }
  };

  try {
    const raw = await readStdinSafe({
      stdin,
      timeoutMs: options.timeoutMs,
      maxBytes: options.maxBytes,
    });
    let payload = {};
    if (raw.trim()) {
      try {
        payload = JSON.parse(raw);
      } catch {
        payload = {};
      }
    }
    const { response } = await processHookPayloadAsync(payload, options.processOptions);
    writeOnceSafe(`${JSON.stringify(response)}\n`);
  } catch {
    writeOnceSafe('{}\n');
  }
}

const isMain =
  process.argv[1] &&
  resolve(fileURLToPath(import.meta.url)).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isMain) {
  runHookCli().catch(() => {});
}
