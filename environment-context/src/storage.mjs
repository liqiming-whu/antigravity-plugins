import { randomBytes } from 'node:crypto';
import {
  closeSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { rename, unlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import {
  areSettingsEqual,
  compareConfigEpoch,
  DEFAULT_SETTINGS,
  incrementConfigEpoch,
  isPlainObject,
  isValidConfigEpoch,
  locationCacheKey,
  normalizeSettings,
  validateStoredSettingsObject,
  weatherCacheKey,
} from './settings.mjs';

const RETRYABLE_LOCK_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);
const LOCK_CONTENDED_CODES = new Set(['EEXIST', 'ENOTEMPTY', 'ENOTDIR', 'EPERM', 'EACCES', 'EBUSY']);
const OWNER_FILE_RE = /^owner-([0-9]+)-[a-f0-9]{16}\.json$/;
const EPOCH_ID_RE = /^[a-f0-9]{24}$/;
const MAX_SAFE_COUNTER = Number.MAX_SAFE_INTEGER;
const knownSettingsStampByDir = new Map();

function parseOwnerFilePid(fileName) {
  const match = typeof fileName === 'string' ? OWNER_FILE_RE.exec(fileName) : null;
  if (!match) return 0;
  const pid = Number(match[1]);
  return Number.isSafeInteger(pid) && pid > 0 ? pid : 0;
}

function expandLeadingTilde(rawPath) {
  const trimmed = rawPath.trim();
  if (trimmed === '~') return os.homedir();
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return join(os.homedir(), trimmed.slice(2));
  }
  return trimmed;
}

function isLikelyAntigravityAppDir(dirPath) {
  const name = basename(dirPath);
  if (/^antigravity(?:-[a-z0-9_-]+)?$/i.test(name)) return true;
  const parent = dirname(dirPath);
  if (parent && parent !== dirPath && basename(parent).toLowerCase() === '.gemini') {
    return true;
  }
  return false;
}

export function inferAppDataDirFromPath(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim()) return null;
  let current = resolve(expandLeadingTilde(filePath));
  while (true) {
    if (basename(current).toLowerCase() === 'brain') {
      const parent = dirname(current);
      if (parent && parent !== current && isLikelyAntigravityAppDir(parent)) {
        return parent;
      }
    }
    const parent = dirname(current);
    if (!parent || parent === current) break;
    current = parent;
  }
  return null;
}

export function resolveDataDir(env = process.env, payload = null) {
  const candidates = [env.ENV_CONTEXT_DATA_DIR, env.PLUGIN_DATA];
  for (const raw of candidates) {
    if (typeof raw === 'string' && raw.trim() && !raw.includes('${')) {
      return resolve(expandLeadingTilde(raw));
    }
  }
  const appDataDir =
    inferAppDataDirFromPath(payload?.artifactDirectoryPath) ??
    inferAppDataDirFromPath(payload?.transcriptPath);
  if (appDataDir) {
    return resolve(join(appDataDir, 'plugin_data', 'environment-context'));
  }
  return resolve(join(os.homedir(), '.gemini', 'antigravity', 'plugin_data', 'environment-context'));
}

export function readJsonDetailed(filePath, readFn = readFileSync) {
  let raw;
  try {
    raw = readFn(filePath, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { status: 'missing', data: null, error: '' };
    }
    return {
      status: 'error',
      code: error?.code || 'READ_ERROR',
      data: null,
      error: error instanceof Error ? error.message : String(error),
    };
  }
  const cleaned = raw.replace(/^\uFEFF/, '');
  if (!cleaned.trim()) {
    return { status: 'corrupt', data: null, error: 'Empty JSON file' };
  }
  try {
    const parsed = JSON.parse(cleaned);
    if (!isPlainObject(parsed)) {
      return { status: 'corrupt', data: null, error: 'JSON root must be an object' };
    }
    return { status: 'ok', data: parsed, error: '' };
  } catch (error) {
    return {
      status: 'corrupt',
      data: null,
      error: error instanceof Error ? error.message : 'Invalid JSON',
    };
  }
}

export function readJsonSafe(filePath) {
  const res = readJsonDetailed(filePath);
  return res.status === 'ok' ? res.data : null;
}

export function writeJsonAtomicSync(filePath, data) {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  try {
    // Wrap BOTH writeFileSync and renameSync so partial ENOSPC writes always clean up .tmp (R5-W02)
    writeFileSync(tmpPath, payload, 'utf8');
    renameSync(tmpPath, filePath);
  } catch (error) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw error;
  }
}

/**
 * Active-work async sleep: intentionally keeps the Node event loop alive (no unref)
 * so in-flight lock retries and atomic write backoffs never exit silently on stdin EOF.
 */
function sleepActiveMs(ms) {
  return new Promise((resolveSleep) => {
    setTimeout(resolveSleep, ms);
  });
}

export async function writeJsonAtomicAsync(filePath, data, options = {}) {
  const verifyStillOwned = typeof options.verifyStillOwned === 'function' ? options.verifyStillOwned : null;
  const deadlineMs = typeof options.deadlineMs === 'number' && Number.isFinite(options.deadlineMs) ? options.deadlineMs : null;
  const waitNow = options.waitNow ?? (() => Date.now());
  const assertCanCommit = () => {
    if (deadlineMs !== null && waitNow() > deadlineMs) {
      const err = new Error('Request timed out before commit.');
      err.code = 'REQUEST_TIMEOUT';
      throw err;
    }
    if (verifyStillOwned && !verifyStillOwned()) {
      const err = new Error('Lost exclusive lock ownership before commit.');
      err.code = 'LOCK_LOST';
      throw err;
    }
    // Re-check absolute deadline AFTER lock-ownership check right before atomic rename (R4-W02)
    if (deadlineMs !== null && waitNow() > deadlineMs) {
      const err = new Error('Request timed out before commit.');
      err.code = 'REQUEST_TIMEOUT';
      throw err;
    }
  };
  assertCanCommit();
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const backoffs = options.backoffsMs ?? [15, 35, 70];
  let lastError = null;
  try {
    // Include writeFile inside cleanup scope so ENOSPC/partial failures never leak .tmp debris (R5-W02)
    await writeFile(tmpPath, payload, 'utf8');
    for (let attempt = 0; attempt <= backoffs.length; attempt++) {
      try {
        assertCanCommit();
        await rename(tmpPath, filePath);
        return;
      } catch (error) {
        lastError = error;
        if (error?.code === 'LOCK_LOST' || error?.code === 'REQUEST_TIMEOUT') break;
        if (attempt < backoffs.length && RETRYABLE_LOCK_CODES.has(error?.code)) {
          await sleepActiveMs(backoffs[attempt]);
          continue;
        }
        break;
      }
    }
  } catch (error) {
    lastError = error;
  }
  await unlink(tmpPath).catch(() => {});
  throw lastError;
}

export const writeJsonAtomic = writeJsonAtomicSync;

function readLockMeta(filePath, options = {}) {
  const fallbackPid = parseOwnerFilePid(options.fileNameHint || basename(filePath));
  const res = readJsonDetailed(filePath, options.readFileSyncImpl ?? readFileSync);
  if (res.status === 'ok') {
    const acquiredAt = Number(res.data.acquiredAt);
    const token = typeof res.data.token === 'string' ? res.data.token : '';
    const pid = Number.isSafeInteger(res.data.pid) && res.data.pid > 0 ? res.data.pid : fallbackPid;
    return { status: 'ok', acquiredAt: Number.isFinite(acquiredAt) ? acquiredAt : 0, token, pid };
  }
  if (res.status === 'missing') {
    return { status: 'missing', acquiredAt: 0, token: '', pid: 0 };
  }
  if (res.status === 'error') {
    // I/O read failure (e.g. EIO): never degrade to stat_only; ordinary transaction locks fail closed (R4-B02).
    let mtimeMs = 0;
    try {
      mtimeMs = statSync(filePath).mtimeMs;
    } catch {
      mtimeMs = 0;
    }
    return { status: 'io_error', acquiredAt: mtimeMs, token: '', pid: fallbackPid };
  }
  try {
    const st = statSync(filePath);
    return { status: 'stat_only', acquiredAt: st.mtimeMs, token: '', pid: fallbackPid };
  } catch {
    return { status: 'unreadable', acquiredAt: 0, token: '', pid: fallbackPid };
  }
}

function isPidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function isLockStale(meta, nowMs, staleMs, osNowMs = Date.now(), allowLivePidReclaim = false) {
  if (!meta || meta.status === 'missing') return false;
  if (meta.status === 'unreadable') return false;
  // Ordinary transaction locks conservatively refuse reclaim when owner metadata hits an I/O error (R4-B02).
  if (meta.status === 'io_error') {
    if (!allowLivePidReclaim) return false;
    if (meta.acquiredAt <= 0) return false;
    const age = osNowMs - meta.acquiredAt;
    return age > staleMs || age < -60_000;
  }
  // Never reclaim a confirmed-live process's transaction lock (even if JSON was corrupt, using filename PID) (R4-B02).
  // Time-based cooldown locks (e.g. refresh-worker.lock) explicitly opt in via allowLivePidReclaim: true.
  if (!allowLivePidReclaim && meta.pid > 0 && isPidAlive(meta.pid)) {
    return false;
  }
  const refNow = meta.status === 'stat_only' ? osNowMs : nowMs;
  const age = refNow - meta.acquiredAt;
  return meta.acquiredAt <= 0 || age > staleMs || age < -60_000;
}

function writeFileExclusive(filePath, content) {
  let fd = null;
  try {
    fd = openSync(filePath, 'wx');
    writeSync(fd, content, 0, 'utf8');
    closeSync(fd);
    fd = null;
    return { ok: true, code: '' };
  } catch (error) {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    return { ok: false, code: error?.code || 'LOCK_ERROR', error };
  }
}

function cleanupStageDir(stageDir, stageOwnerPath) {
  try {
    unlinkSync(stageOwnerPath);
  } catch {
    // ignore
  }
  try {
    rmdirSync(stageDir);
  } catch {
    // ignore
  }
}

function makeLockHandle(lockPath, token, ownerFileName) {
  let released = false;
  const ownerPath = join(lockPath, ownerFileName);
  return {
    acquired: true,
    token,
    isStillOwned() {
      if (released) return false;
      try {
        return lstatSync(ownerPath).isFile();
      } catch {
        return false;
      }
    },
    release() {
      if (released) return;
      released = true;
      // Only remove our own token-named owner file; if lock was reclaimed by another holder,
      // ownerFileName does not exist (ENOENT) and we never touch the new holder's lock.
      try {
        unlinkSync(ownerPath);
      } catch {
        return;
      }
      // rmdirSync atomically refuses to remove non-empty directories (ENOTEMPTY),
      // so even a delayed rmdir can never delete another holder's lock.
      try {
        rmdirSync(lockPath);
      } catch {
        // ENOTEMPTY or ENOENT -> safe no-op
      }
    },
  };
}

function tryPublishStageDir(stageDir, lockPath) {
  try {
    renameSync(stageDir, lockPath);
    return { ok: true, code: '' };
  } catch (error) {
    return { ok: false, code: error?.code || 'LOCK_ERROR', error };
  }
}

/**
 * Race-free cross-process exclusive lock using atomic non-empty directory publication
 * (stageDir containing token-named owner-<token>.json renamed to lockPath).
 * - Acquire: renameSync(nonEmptyStageDir, lockPath) fails atomically on existing non-empty lockPath (POSIX & Windows).
 * - Release: unlinkSync(lockPath/owner-<myToken>.json) + rmdirSync(lockPath) cannot remove another holder's file or non-empty dir.
 * - Reclaim: unlinks ONLY specific stale owner-<oldToken>.json entries verified stale, then rmdirSync(lockPath),
 *   so a concurrent fresh holder's owner-<newToken>.json is never deleted or moved (R-B04).
 */
export function tryAcquireExclusiveLockSync(lockPath, options = {}) {
  const now = options.now ?? (() => Date.now());
  const staleMs = options.staleMs ?? 15_000;
  const allowLivePidReclaim = options.allowLivePidReclaim === true;
  mkdirSync(dirname(lockPath), { recursive: true });
  const token = `${process.pid}-${randomBytes(8).toString('hex')}`;
  const nowMs = now();
  const ownerFileName = `owner-${token}.json`;
  const stageDir = `${lockPath}.stage.${token}`;
  const stageOwnerPath = join(stageDir, ownerFileName);

  try {
    mkdirSync(stageDir);
    const created = writeFileExclusive(
      stageOwnerPath,
      `${JSON.stringify({ token, pid: process.pid, acquiredAt: nowMs })}\n`,
    );
    if (!created.ok) {
      cleanupStageDir(stageDir, stageOwnerPath);
      return { acquired: false, token: '', error: created.error, isStillOwned: () => false, release() {} };
    }
  } catch (error) {
    cleanupStageDir(stageDir, stageOwnerPath);
    return { acquired: false, token: '', error, isStillOwned: () => false, release() {} };
  }

  let acquired = false;
  const notAcquired = (error) => ({
    acquired: false,
    token: '',
    ...(error ? { error } : {}),
    isStillOwned: () => false,
    release() {},
  });
  try {
    const first = tryPublishStageDir(stageDir, lockPath);
    if (first.ok) {
      acquired = true;
      return makeLockHandle(lockPath, token, ownerFileName);
    }
    if (!LOCK_CONTENDED_CODES.has(first.code)) {
      return notAcquired(first.error);
    }

    // Inspect existing lockPath safely
    let st;
    try {
      st = lstatSync(lockPath);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        const retry = tryPublishStageDir(stageDir, lockPath);
        if (retry.ok) {
          acquired = true;
          return makeLockHandle(lockPath, token, ownerFileName);
        }
        return notAcquired();
      }
      return notAcquired(err);
    }

    const osNowMs = Date.now();
    if (st.isFile()) {
      // Legacy plain-file lock migration (R4-B01):
      // unlinkSync refuses to delete directories (EISDIR/EPERM on POSIX & Windows),
      // so if another contender already migrated lockPath to a directory lock, it is untouched.
      const meta = readLockMeta(lockPath, { readFileSyncImpl: options._readLockFileSync });
      if (!isLockStale(meta, nowMs, staleMs, osNowMs, allowLivePidReclaim)) {
        return notAcquired();
      }
      try {
        unlinkSync(lockPath);
      } catch {
        // ENOENT / EISDIR / EPERM -> already migrated or replaced by a directory lock
      }
    } else if (st.isDirectory()) {
      let entries;
      try {
        entries = readdirSync(lockPath);
      } catch {
        return notAcquired();
      }

      if (entries.length === 0) {
        if (!isLockStale({ status: 'stat_only', acquiredAt: st.mtimeMs }, nowMs, staleMs, osNowMs, allowLivePidReclaim)) {
          return notAcquired();
        }
      } else {
        // Strictly validate owner-<pid>-<hex>.json naming; refuse to touch unknown files (R4-B01)
        const staleEntries = [];
        for (const entryName of entries) {
          if (!OWNER_FILE_RE.test(entryName)) {
            return notAcquired();
          }
          const entryPath = join(lockPath, entryName);
          let entryStat;
          try {
            entryStat = lstatSync(entryPath);
          } catch (err) {
            if (err?.code === 'ENOENT') continue;
            return notAcquired();
          }
          if (!entryStat.isFile()) {
            return notAcquired();
          }
          const meta = readLockMeta(entryPath, {
            fileNameHint: entryName,
            readFileSyncImpl: options._readLockFileSync,
          });
          if (!isLockStale(meta, nowMs, staleMs, osNowMs, allowLivePidReclaim)) {
            return notAcquired();
          }
          staleEntries.push(entryName);
        }

        for (const entryName of staleEntries) {
          try {
            unlinkSync(join(lockPath, entryName));
          } catch (err) {
            if (err?.code !== 'ENOENT') {
              return notAcquired();
            }
          }
        }
      }

      // Removes lockPath ONLY if empty; fails safely with ENOTEMPTY if a fresh holder published
      try {
        rmdirSync(lockPath);
      } catch {
        // ENOTEMPTY / ENOENT handled by final publish attempt
      }
    } else {
      return notAcquired();
    }

    const second = tryPublishStageDir(stageDir, lockPath);
    if (second.ok) {
      acquired = true;
      return makeLockHandle(lockPath, token, ownerFileName);
    }
    return notAcquired();
  } finally {
    if (!acquired) {
      cleanupStageDir(stageDir, stageOwnerPath);
    }
  }
}

export async function withFileLockAsync(lockPath, fn, options = {}) {
  const lockNow = options.now ?? (() => Date.now());
  const waitNow = options.waitNow ?? (() => Date.now());
  const staleMs = options.staleMs ?? 15_000;
  const waitMs = Math.max(0, options.waitMs ?? 3_000);
  const retryMs = options.retryMs ?? 20;
  const allowLivePidReclaim = options.allowLivePidReclaim === true;
  const hardDeadlineMs =
    typeof options.deadlineMs === 'number' && Number.isFinite(options.deadlineMs) ? options.deadlineMs : null;
  const deadline = hardDeadlineMs !== null ? Math.min(waitNow() + waitMs, hardDeadlineMs) : waitNow() + waitMs;

  if (hardDeadlineMs !== null && waitNow() > hardDeadlineMs) {
    const err = new Error('Request timed out before acquiring lock.');
    err.code = 'REQUEST_TIMEOUT';
    throw err;
  }

  let handle = tryAcquireExclusiveLockSync(lockPath, {
    staleMs,
    now: lockNow,
    allowLivePidReclaim,
    _readLockFileSync: options._readLockFileSync,
  });
  while (!handle.acquired && !handle.error && waitNow() < deadline) {
    const remaining = deadline - waitNow();
    if (remaining <= 0) break;
    await sleepActiveMs(Math.min(retryMs, remaining));
    // Re-check absolute deadline AFTER waking from sleep before acquiring lock (R4-W02)
    if (hardDeadlineMs !== null && waitNow() > hardDeadlineMs) {
      const err = new Error('Request timed out while waiting for lock.');
      err.code = 'REQUEST_TIMEOUT';
      throw err;
    }
    handle = tryAcquireExclusiveLockSync(lockPath, {
      staleMs,
      now: lockNow,
      allowLivePidReclaim,
      _readLockFileSync: options._readLockFileSync,
    });
  }
  if (!handle.acquired) {
    const err = handle.error ?? new Error(`Timed out waiting for file lock: ${basename(lockPath)}`);
    if (!err.code) err.code = hardDeadlineMs !== null && waitNow() > hardDeadlineMs ? 'REQUEST_TIMEOUT' : 'LOCK_TIMEOUT';
    throw err;
  }
  // Final deadline check immediately after acquisition (R4-W02)
  if (hardDeadlineMs !== null && waitNow() > hardDeadlineMs) {
    handle.release();
    const err = new Error('Request timed out after acquiring lock.');
    err.code = 'REQUEST_TIMEOUT';
    throw err;
  }
  try {
    return await fn(handle);
  } finally {
    handle.release();
  }
}

export function getSettingsPath(dataDir) {
  return join(dataDir, 'settings.json');
}

export function getSettingsEpochPath(dataDir) {
  return join(dataDir, 'settings-epoch.json');
}

export function getSettingsLockPath(dataDir) {
  return join(dataDir, 'settings.lock');
}

export function getWeatherCachePath(dataDir) {
  return join(dataDir, 'weather-cache.json');
}

export function getWeatherLockPath(dataDir) {
  return join(dataDir, 'weather-cache.lock');
}

export function getSystemCachePath(dataDir) {
  return join(dataDir, 'system-cache.json');
}

export function getSystemLockPath(dataDir) {
  return join(dataDir, 'system-cache.lock');
}

export function getLegacyCachePath(dataDir) {
  return join(dataDir, 'cache.json');
}

export function getRefreshWorkerLockPath(dataDir) {
  return join(dataDir, 'refresh-worker.lock');
}

export function getGenerationPath(dataDir, channel) {
  return join(dataDir, `${channel}-gen.json`);
}

function newEpochId() {
  return randomBytes(12).toString('hex');
}

function parseGenerationRecord(data) {
  if (!isPlainObject(data)) return null;
  const generation =
    Number.isSafeInteger(data.generation) && data.generation >= 1 ? data.generation : null;
  if (generation === null) return null;
  const rawEpochId = data.epochId ?? data.generationEpochId;
  if (typeof rawEpochId !== 'string' || !EPOCH_ID_RE.test(rawEpochId)) return null;
  return { epochId: rawEpochId, generation };
}

/**
 * Allocates a cross-process persistent (epochId, generation) pair inside the channel lock (R4-B03, R4-W07):
 * - Fails closed on I/O read errors.
 * - Uses a cryptographically unique random 96-bit epochId on creation, corruption recovery, or MAX_SAFE_INTEGER rollover,
 *   so consecutive corruptions can NEVER reuse an old epoch and pre-recovery in-flight requests are always invalidated.
 */
export async function allocateRefreshGeneration(dataDir, channel, options = {}) {
  const lockPath = channel === 'weather' ? getWeatherLockPath(dataDir) : getSystemLockPath(dataDir);
  const cachePath = channel === 'weather' ? getWeatherCachePath(dataDir) : getSystemCachePath(dataDir);
  const genPath = getGenerationPath(dataDir, channel);
  return withFileLockAsync(
    lockPath,
    async (lockHandle) => {
      const current = readJsonDetailed(genPath);
      if (current.status === 'error') {
        const err = new Error('Generation state is unreadable');
        err.code = 'STORAGE_FAILED';
        throw err;
      }
      const cacheRes = readJsonDetailed(cachePath);
      if (cacheRes.status === 'error') {
        const err = new Error('Channel cache is unreadable');
        err.code = 'STORAGE_FAILED';
        throw err;
      }

      const fileRec = current.status === 'ok' ? parseGenerationRecord(current.data) : null;
      const cacheRec = cacheRes.status === 'ok' ? parseGenerationRecord(cacheRes.data) : null;

      let nextEpochId;
      let nextGen;
      if (!fileRec) {
        // Missing, corrupt, or legacy gen file: mint a fresh non-reusable epochId starting at generation 1
        nextEpochId = newEpochId();
        nextGen = 1;
      } else {
        // Within the same active epochId, take max(fileRec, matching-epoch cacheRec) and rollover with fresh epochId at MAX_SAFE_INTEGER
        const sameEpochCacheGen =
          cacheRec && cacheRec.epochId === fileRec.epochId ? cacheRec.generation : 0;
        const baseGen = Math.max(fileRec.generation, sameEpochCacheGen);
        if (baseGen >= MAX_SAFE_COUNTER) {
          nextEpochId = newEpochId();
          nextGen = 1;
        } else {
          nextEpochId = fileRec.epochId;
          nextGen = baseGen + 1;
        }
      }

      const nextRecord = { epochId: nextEpochId, generation: nextGen };
      await writeJsonAtomicAsync(genPath, nextRecord, {
        verifyStillOwned: () => lockHandle.isStillOwned(),
        deadlineMs: options.deadlineMs,
        waitNow: options.waitNow,
      });
      return nextRecord;
    },
    options,
  );
}

function compareSettingsStamp(a, b) {
  const eCmp = compareConfigEpoch(a?.epoch ?? 1, b?.epoch ?? 1);
  if (eCmp !== 0) return eCmp;
  const va = Number.isSafeInteger(a?.version) ? a.version : 0;
  const vb = Number.isSafeInteger(b?.version) ? b.version : 0;
  return va < vb ? -1 : va > vb ? 1 : 0;
}

function rememberSettingsStamp(dataDir, epoch, version) {
  if (!isValidConfigEpoch(epoch) || !Number.isSafeInteger(version) || version < 0) return;
  const key = resolve(dataDir);
  const prev = knownSettingsStampByDir.get(key) ?? { epoch: 1, version: 0 };
  const next = { epoch, version };
  if (compareSettingsStamp(next, prev) > 0) {
    knownSettingsStampByDir.set(key, next);
  }
}

function readBestEffortPersistedEpoch(dataDir) {
  const res = readJsonDetailed(getSettingsEpochPath(dataDir));
  if (res.status === 'ok' && isValidConfigEpoch(res.data.epoch)) {
    return res.data.epoch;
  }
  return 1;
}

function maxConfigEpoch(...epochs) {
  let best = 1;
  for (const e of epochs) {
    if (isValidConfigEpoch(e) && compareConfigEpoch(e, best) > 0) {
      best = e;
    }
  }
  return best;
}

function extractStampHintFromCorruptFile(filePath) {
  try {
    const raw = readFileSync(filePath, 'utf8');
    const em = raw.match(/"_epoch"\s*:\s*(?:"([1-9]\d*)"|([1-9]\d{0,15}))/);
    const vm = raw.match(/"_version"\s*:\s*(\d+)/);
    const epochRaw = em ? (em[1] ?? Number(em[2])) : 1;
    const epoch = isValidConfigEpoch(epochRaw) ? epochRaw : 1;
    const parsedVer = vm ? Number(vm[1]) : 0;
    const version = Number.isSafeInteger(parsedVer) && parsedVer >= 0 ? parsedVer : 0;
    return { epoch, version };
  } catch {
    return { epoch: 1, version: 0 };
  }
}

export function loadSettingsDetailed(dataDir) {
  const res = readJsonDetailed(getSettingsPath(dataDir));
  if (res.status === 'missing') {
    const known = knownSettingsStampByDir.get(resolve(dataDir));
    const persisted = readBestEffortPersistedEpoch(dataDir);
    const epoch = maxConfigEpoch(1, known?.epoch, persisted);
    return { ok: true, status: 'default', settings: { ...DEFAULT_SETTINGS }, epoch, version: 0, error: '' };
  }
  if (res.status === 'ok') {
    const validated = validateStoredSettingsObject(res.data);
    const epoch = isValidConfigEpoch(res.data._epoch) ? res.data._epoch : 1;
    const version = Number.isSafeInteger(res.data._version) && res.data._version >= 0 ? res.data._version : 0;
    if (!validated.ok) {
      const persisted = readBestEffortPersistedEpoch(dataDir);
      const highEpoch = maxConfigEpoch(epoch, persisted, knownSettingsStampByDir.get(resolve(dataDir))?.epoch);
      rememberSettingsStamp(dataDir, highEpoch, version);
      return {
        ok: false,
        status: 'corrupt',
        settings: { ...DEFAULT_SETTINGS, enabled: false },
        epoch: highEpoch,
        version: 0,
        error: validated.error,
      };
    }
    rememberSettingsStamp(dataDir, epoch, version);
    return { ok: true, status: 'ok', settings: validated.settings, epoch, version, error: '' };
  }
  const persisted = readBestEffortPersistedEpoch(dataDir);
  const corruptHint = res.status === 'corrupt' ? extractStampHintFromCorruptFile(getSettingsPath(dataDir)) : { epoch: 1, version: 0 };
  const highEpoch = maxConfigEpoch(persisted, corruptHint.epoch, knownSettingsStampByDir.get(resolve(dataDir))?.epoch);
  return {
    ok: false,
    status: res.status,
    settings: { ...DEFAULT_SETTINGS, enabled: false },
    epoch: highEpoch,
    version: 0,
    error: res.error || 'Failed to read settings',
  };
}

export function loadSettings(dataDir) {
  return loadSettingsDetailed(dataDir).settings;
}

export function saveSettingsFile(dataDir, settings, version = 1, epoch = 1) {
  const normalized = normalizeSettings(settings);
  const nextEpoch = isValidConfigEpoch(epoch) ? epoch : 1;
  const nextVersion = Number.isSafeInteger(version) && version >= 1 ? version : 1;
  // Persist monotonic epoch upper bound alongside settings.json for cross-process corrupt recovery (R4-B04)
  const highEpoch = maxConfigEpoch(nextEpoch, readBestEffortPersistedEpoch(dataDir));
  writeJsonAtomicSync(getSettingsEpochPath(dataDir), { epoch: highEpoch });
  writeJsonAtomicSync(getSettingsPath(dataDir), { ...normalized, _epoch: nextEpoch, _version: nextVersion });
  rememberSettingsStamp(dataDir, nextEpoch, nextVersion);
  return { settings: normalized, epoch: nextEpoch, version: nextVersion };
}

/**
 * Transactional settings mutation:
 * - Strictly requires options.allowCorruptOverwrite === true to recover corrupt files (R-B02).
 * - Always refuses to overwrite when the underlying filesystem returned an I/O read error.
 * - Persists an independent monotonic epoch upper bound (settings-epoch.json) inside settings.lock so
 *   even full truncation + process restart never lowers _epoch (R4-B04, R4-W07).
 * - Avoids bumping _version or writing on no-op patches even on default settings (R-N05).
 */
export async function updateSettingsTransaction(dataDir, mutator, options = {}) {
  const allowCorruptOverwrite = options.allowCorruptOverwrite === true;
  const forceWrite = options.forceWrite === true;
  return withFileLockAsync(
    getSettingsLockPath(dataDir),
    async (lockHandle) => {
      const epochFileRes = readJsonDetailed(getSettingsEpochPath(dataDir));
      if (epochFileRes.status === 'error') {
        const err = new Error('Settings epoch state is temporarily unreadable; refusing to overwrite.');
        err.code = 'SETTINGS_UNREADABLE';
        throw err;
      }
      const persistedEpoch =
        epochFileRes.status === 'ok' && isValidConfigEpoch(epochFileRes.data.epoch)
          ? epochFileRes.data.epoch
          : 1;

      const current = loadSettingsDetailed(dataDir);
      if (!current.ok) {
        if (current.status === 'error') {
          const err = new Error('Settings file is temporarily unreadable; refusing to overwrite.');
          err.code = 'SETTINGS_UNREADABLE';
          throw err;
        }
        if (!allowCorruptOverwrite) {
          const err = new Error('Settings file is corrupt; reset defaults explicitly to recover.');
          err.code = 'SETTINGS_CORRUPT';
          throw err;
        }
      }

      const nextRaw = await mutator(current);
      const normalized = normalizeSettings(nextRaw);

      if (current.ok && !forceWrite && areSettingsEqual(current.settings, normalized)) {
        return {
          before: current.settings,
          beforeEpoch: current.epoch,
          beforeVersion: current.version,
          settings: current.settings,
          epoch: current.epoch,
          version: current.version,
          changed: false,
        };
      }

      const knownHigh = knownSettingsStampByDir.get(resolve(dataDir)) ?? { epoch: 1, version: 0 };
      const corruptHint = !current.ok ? extractStampHintFromCorruptFile(getSettingsPath(dataDir)) : { epoch: 1, version: 0 };
      const currentStamp = current.ok ? { epoch: current.epoch, version: current.version } : { epoch: 1, version: 0 };
      const persistedStamp = { epoch: persistedEpoch, version: 0 };
      let base = currentStamp;
      if (compareSettingsStamp(knownHigh, base) > 0) base = knownHigh;
      if (compareSettingsStamp(corruptHint, base) > 0) base = corruptHint;
      if (compareSettingsStamp(persistedStamp, base) > 0) base = persistedStamp;

      const settingsVanished =
        current.status === 'default' &&
        (epochFileRes.status === 'ok' || compareConfigEpoch(base.epoch, 1) > 0 || base.version > 0);

      let nextEpoch = base.epoch;
      let nextVersion;
      if (forceWrite || !current.ok || settingsVanished || base.version >= MAX_SAFE_COUNTER) {
        // Explicit reset, corrupt/deletion recovery, or MAX_SAFE_INTEGER rollover advances _epoch monotonically (R4-B04, R4-W07)
        nextEpoch = incrementConfigEpoch(base.epoch);
        nextVersion = 1;
      } else {
        nextVersion = base.version + 1;
      }

      const commitWriteOpts = {
        verifyStillOwned: () => lockHandle.isStillOwned(),
        deadlineMs: options.deadlineMs,
        waitNow: options.waitNow,
      };
      if (epochFileRes.status !== 'ok' || compareConfigEpoch(nextEpoch, persistedEpoch) > 0) {
        // Persist epoch upper bound BEFORE settings.json so crashes remain strictly monotonic (R4-B04)
        await writeJsonAtomicAsync(getSettingsEpochPath(dataDir), { epoch: nextEpoch }, commitWriteOpts);
      }
      await writeJsonAtomicAsync(
        getSettingsPath(dataDir),
        { ...normalized, _epoch: nextEpoch, _version: nextVersion },
        commitWriteOpts,
      );
      rememberSettingsStamp(dataDir, nextEpoch, nextVersion);
      return {
        before: current.settings,
        beforeEpoch: current.epoch,
        beforeVersion: current.version,
        settings: normalized,
        epoch: nextEpoch,
        version: nextVersion,
        changed: true,
      };
    },
    options,
  );
}

export function loadWeatherCache(dataDir) {
  const direct = readJsonDetailed(getWeatherCachePath(dataDir));
  if (direct.status === 'ok') return direct.data;
  if (direct.status === 'missing') {
    const legacy = readJsonSafe(getLegacyCachePath(dataDir));
    if (isPlainObject(legacy?.weather)) return legacy.weather;
  }
  return null;
}

export function loadSystemCache(dataDir) {
  const direct = readJsonDetailed(getSystemCachePath(dataDir));
  if (direct.status === 'ok') return direct.data;
  if (direct.status === 'missing') {
    const legacy = readJsonSafe(getLegacyCachePath(dataDir));
    if (isPlainObject(legacy?.system)) return legacy.system;
  }
  return null;
}

export function loadRawCache(dataDir) {
  return {
    weather: loadWeatherCache(dataDir),
    system: loadSystemCache(dataDir),
  };
}

export function saveRawCache(dataDir, cache) {
  if (isPlainObject(cache?.weather)) {
    writeJsonAtomicSync(getWeatherCachePath(dataDir), cache.weather);
  }
  if (isPlainObject(cache?.system)) {
    writeJsonAtomicSync(getSystemCachePath(dataDir), cache.system);
  }
}

function readCommitChannelContext(dataDir, channel) {
  const cachePath = channel === 'weather' ? getWeatherCachePath(dataDir) : getSystemCachePath(dataDir);
  const genPath = getGenerationPath(dataDir, channel);
  const cacheRes = readJsonDetailed(cachePath);
  if (cacheRes.status === 'error') {
    const err = new Error('Channel cache is unreadable');
    err.code = 'STORAGE_FAILED';
    throw err;
  }
  const genRes = readJsonDetailed(genPath);
  if (genRes.status === 'error') {
    const err = new Error('Generation state is unreadable');
    err.code = 'STORAGE_FAILED';
    throw err;
  }
  let current = cacheRes.status === 'ok' ? cacheRes.data : null;
  if (cacheRes.status === 'missing') {
    const legacy = readJsonSafe(getLegacyCachePath(dataDir));
    if (channel === 'weather' && isPlainObject(legacy?.weather)) current = legacy.weather;
    if (channel === 'system' && isPlainObject(legacy?.system)) current = legacy.system;
  }
  const activeGen = genRes.status === 'ok' ? parseGenerationRecord(genRes.data) : null;
  return { current, activeGen };
}

/**
 * Commits weather cache inside canonical lock order:
 * settings.lock (when withSettingsLock === true) -> weather-cache.lock (R-B05, R4-B02, R4-B03).
 * Fails closed on commit-phase I/O errors and verifies lock ownership & deadline right before atomic rename.
 */
export async function commitWeatherCache(dataDir, updater, options = {}) {
  const runCommit = (settingsHandle = null) =>
    withFileLockAsync(
      getWeatherLockPath(dataDir),
      async (weatherHandle) => {
        const { current, activeGen } = readCommitChannelContext(dataDir, 'weather');
        const next = await updater(current, activeGen);
        if (next === null || next === undefined) return { committed: false, cache: current };
        await writeJsonAtomicAsync(getWeatherCachePath(dataDir), next, {
          verifyStillOwned: () =>
            weatherHandle.isStillOwned() && (!settingsHandle || settingsHandle.isStillOwned()),
          deadlineMs: options.deadlineMs,
          waitNow: options.waitNow,
        });
        return { committed: true, cache: next };
      },
      options,
    );

  if (options.withSettingsLock === true) {
    return withFileLockAsync(getSettingsLockPath(dataDir), (settingsHandle) => runCommit(settingsHandle), options);
  }
  return runCommit();
}

export async function commitSystemCache(dataDir, updater, options = {}) {
  return withFileLockAsync(
    getSystemLockPath(dataDir),
    async (systemHandle) => {
      const { current, activeGen } = readCommitChannelContext(dataDir, 'system');
      const next = await updater(current, activeGen);
      if (next === null || next === undefined) return { committed: false, cache: current };
      await writeJsonAtomicAsync(getSystemCachePath(dataDir), next, {
        verifyStillOwned: () => systemHandle.isStillOwned(),
        deadlineMs: options.deadlineMs,
        waitNow: options.waitNow,
      });
      return { committed: true, cache: next };
    },
    options,
  );
}

export function cacheToEnvironmentState(rawCache, settings) {
  const wCache = isPlainObject(rawCache?.weather) ? rawCache.weather : null;
  const sCache = isPlainObject(rawCache?.system) ? rawCache.system : null;

  const wKey = weatherCacheKey(settings);
  const lKey = locationCacheKey(settings);
  const sameWeather = wCache && wCache.key === wKey ? wCache : null;
  const sameLocation =
    sameWeather?.location ??
    (wCache && wCache.locationKey === lKey && isPlainObject(wCache.location) ? wCache.location : null);

  return {
    system: isPlainObject(sCache?.info) ? sCache.info : null,
    systemFetchedAt: typeof sCache?.fetchedAt === 'number' && Number.isFinite(sCache.fetchedAt) ? sCache.fetchedAt : 0,
    systemError: typeof sCache?.error === 'string' ? sCache.error : '',
    location: isPlainObject(sameLocation) ? sameLocation : null,
    weather: isPlainObject(sameWeather?.weather) ? sameWeather.weather : null,
    weatherFetchedAt:
      typeof sameWeather?.weatherFetchedAt === 'number' && Number.isFinite(sameWeather.weatherFetchedAt)
        ? sameWeather.weatherFetchedAt
        : 0,
    weatherError: typeof sameWeather?.weatherError === 'string' ? sameWeather.weatherError : '',
  };
}

export function sanitizeSessionId(value) {
  const cleaned = String(value ?? '')
    .trim()
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 96);
  return cleaned || 'default';
}

export function resolveSessionStatePath({ conversationId, artifactDirectoryPath, dataDir }) {
  if (typeof conversationId === 'string' && conversationId.trim()) {
    return join(dataDir, 'sessions', `${sanitizeSessionId(conversationId)}.json`);
  }
  if (typeof artifactDirectoryPath === 'string' && artifactDirectoryPath.trim()) {
    return join(resolve(expandLeadingTilde(artifactDirectoryPath)), 'scratch', '.env-context-state.json');
  }
  return join(dataDir, 'sessions', 'default.json');
}

export function getSessionStateLockPath(sessionPath) {
  return `${sessionPath}.lock`;
}

export function loadSessionState(filePath) {
  return readJsonSafe(filePath);
}

export function saveSessionState(filePath, sessionState) {
  if (!isPlainObject(sessionState)) return;
  writeJsonAtomicSync(filePath, sessionState);
}

export function tryClaimRefreshWorkerSlot(dataDir, nowMs, cooldownMs = 30_000) {
  const lockPath = getRefreshWorkerLockPath(dataDir);
  return tryAcquireExclusiveLockSync(lockPath, {
    staleMs: cooldownMs,
    now: () => nowMs,
    allowLivePidReclaim: true,
  });
}
