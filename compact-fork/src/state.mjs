import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  isCompactCommand,
  isPlainObject,
  normalizeStepType,
  parseTranscriptRowsFromText,
  readTailUtf8FromFd,
  stripSystemWrappers,
  truncateText,
} from './text-utils.mjs';

export { isPlainObject, stripSystemWrappers };

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const COMPACTION_TYPES = new Set(['CHECKPOINT', 'COMPACTION', 'CONTEXT_COMPACTION']);
const ALLOWED_TRANSCRIPT_NAMES = new Set(['transcript.jsonl', 'transcript_full.jsonl']);
const RETRYABLE_FS_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);
const MAX_SUMMARY_READ_BYTES = 2 * 1024 * 1024;
const HOOK_STALE_TOLERANCE_MS = 2000;
const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms) {
  try {
    Atomics.wait(SLEEP_BUF, 0, 0, ms);
  } catch {
    // ignore if Atomics.wait unavailable
  }
}

export function isValidConversationId(value) {
  return typeof value === 'string' && UUID_RE.test(value.trim());
}

function expandTilde(raw) {
  const s = raw.trim();
  if (s === '~') return os.homedir();
  if (s.startsWith('~/') || s.startsWith('~\\')) {
    return path.join(os.homedir(), s.slice(2));
  }
  return s;
}

function pathKey(value) {
  const normalized = path.resolve(value);
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
}

function samePath(a, b) {
  return pathKey(a) === pathKey(b);
}

// Start at a system anchor, never at a caller-supplied app or brain directory.
// In particular, don't canonicalize an untrusted parent before testing for links.
function checkDirectoryChain(dir, create = false) {
  const target = path.resolve(dir);
  let current = path.parse(target).root;
  for (const anchor of [os.tmpdir(), os.homedir()]) {
    if (pathKey(target).startsWith(pathKey(anchor) + path.sep)) {
      current = path.resolve(anchor);
      break;
    }
  }
  const parts = path.relative(current, target).split(path.sep).filter(Boolean);
  for (const part of ['', ...parts]) {
    if (part) current = path.join(current, part);
    let st;
    try {
      st = fs.lstatSync(current);
    } catch (error) {
      if (!create || !part || error.code !== 'ENOENT') throw error;
      try {
        fs.mkdirSync(current, { mode: 0o700 });
      } catch (mkdirError) {
        if (mkdirError.code !== 'EEXIST') throw mkdirError;
      }
      st = fs.lstatSync(current);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) throw new Error('Unsafe directory chain');
  }
}

function configured(raw) {
  return typeof raw === 'string' && raw.trim() && !raw.includes('${')
    ? path.resolve(expandTilde(raw)) : null;
}

// Hook payloads never select a writable directory. Both processes use the
// same environment precedence, including when only a brain override is set.
export function resolveDataDir(env = process.env) {
  const data = configured(env.COMPACT_FORK_DATA_DIR) ||
    configured(env.COMPACT_FORK_PLUGIN_DATA) || configured(env.PLUGIN_DATA);
  if (data) return data;
  const brain = configured(env.COMPACT_FORK_BRAIN_ROOT);
  const app = brain ? path.dirname(brain) : path.join(os.homedir(), '.gemini', 'antigravity');
  return path.join(app, 'plugin_data', 'compact-fork');
}

function clientBrain(dataDir) {
  let dir = path.resolve(dataDir);
  let app = null;
  while (path.dirname(dir) !== dir) {
    if (path.basename(dir).toLowerCase() === 'plugin_data') return path.join(path.dirname(dir), 'brain');
    if (!app && /^antigravity(?:-[a-z0-9_-]+)?$/i.test(path.basename(dir))) app = dir;
    dir = path.dirname(dir);
  }
  return app && path.join(app, 'brain');
}

const CLIENTS = ['antigravity', 'antigravity-cli', 'antigravity-ide'];

export function resolveBrainRoots(dataDir, env = process.env) {
  const primary = configured(env.COMPACT_FORK_BRAIN_ROOT) || clientBrain(dataDir || resolveDataDir(env));
  if (!primary) return [];
  const candidates = [primary];
  const app = path.dirname(primary);
  if (env.COMPACT_FORK_ALL_CLIENTS === '1' && /^antigravity(?:-[a-z0-9_-]+)?$/i.test(path.basename(app))) {
    for (const name of CLIENTS) candidates.push(path.join(path.dirname(app), name, 'brain'));
  }
  const seen = new Set();
  return candidates.filter((dir) => {
    if (seen.has(pathKey(dir))) return false;
    seen.add(pathKey(dir));
    try {
      checkDirectoryChain(dir);
      return true;
    } catch {
      return false;
    }
  });
}

function clientIdentity(root) {
  const app = path.basename(path.dirname(root)).toLowerCase();
  return {
    clientId: createHash('sha256').update(pathKey(root)).digest('hex').slice(0, 24),
    clientLabel: CLIENTS.includes(app) ? app : 'local',
  };
}

function regularFile(filePath) {
  checkDirectoryChain(path.dirname(filePath));
  const st = fs.lstatSync(filePath, { bigint: true });
  if (st.isSymbolicLink() || !st.isFile()) throw new Error('Unsafe file');
  return st;
}

function sameFile(a, b) {
  return String(a.dev) === String(b.dev) && String(a.ino) === String(b.ino);
}

function openCheckedFile(filePath, expected) {
  const before = regularFile(filePath);
  if (expected && !sameFile(before, expected)) throw new Error('File changed before open');
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd, { bigint: true });
    if (!st.isFile() || !sameFile(before, st) || !sameFile(regularFile(filePath), st) ||
        st.size > BigInt(Number.MAX_SAFE_INTEGER) || !Number.isFinite(Number(st.mtimeMs))) {
      throw new Error('File changed during open');
    }
    return { fd, size: Number(st.size), mtimeMs: Number(st.mtimeMs) };
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}

function inspectTranscript(root, cid, fileName) {
  const filePath = path.join(root, cid, '.system_generated', 'logs', fileName);
  try {
    const expected = regularFile(filePath);
    if (expected.size <= 0n) return null;
    const canonicalRoot = fs.realpathSync(root);
    if (!samePath(fs.realpathSync(filePath), path.join(canonicalRoot, cid, '.system_generated', 'logs', fileName))) {
      return null;
    }
    return {
      transcriptPath: filePath,
      expected: { dev: String(expected.dev), ino: String(expected.ino) },
      updatedAtMs: Number(expected.mtimeMs),
    };
  } catch {
    return null;
  }
}

function locateTranscript(cid, roots, suppliedPath = null) {
  if (!isValidConversationId(cid) || !Array.isArray(roots)) return null;
  cid = cid.trim();
  for (const root of roots) {
    let requested = null;
    if (suppliedPath !== null) {
      if (typeof suppliedPath !== 'string' || !path.isAbsolute(suppliedPath)) return null;
      requested = path.basename(suppliedPath).toLowerCase();
      // Lexical gate before *any* I/O, including sibling/realpath probes.
      if (!ALLOWED_TRANSCRIPT_NAMES.has(requested) ||
          !samePath(suppliedPath, path.join(root, cid, '.system_generated', 'logs', requested))) continue;
    }
    for (const fileName of ALLOWED_TRANSCRIPT_NAMES) {
      const found = inspectTranscript(root, cid, fileName);
      if (found) return { ...found, conversationId: cid, root, ...clientIdentity(root) };
      if (requested === fileName) break;
    }
  }
  return null;
}

export function resolveTrustedTranscriptForUuid(conversationId, brainRoots) {
  return locateTranscript(conversationId, brainRoots)?.transcriptPath ?? null;
}

export function verifyTrustedTranscriptPath(transcriptPath, expectedConversationId, brainRoots) {
  if (typeof transcriptPath !== 'string') return null;
  return locateTranscript(expectedConversationId, brainRoots, transcriptPath.trim())?.transcriptPath ?? null;
}

// The caller owns the returned descriptor. The MCP route supplies its resolved
// root and identity. Standalone callers supply an explicit local JSONL file.
export function openTrustedTranscript(transcriptPath, { root, conversationId, expected } = {}) {
  if (typeof transcriptPath !== 'string' || !transcriptPath.trim()) return null;
  const target = path.resolve(transcriptPath);
  if (!ALLOWED_TRANSCRIPT_NAMES.has(path.basename(target))) return null;
  let filePath = target;
  if (root) {
    const entry = locateTranscript(conversationId, [root], target);
    if (!entry || (expected && !sameFile(entry.expected, expected))) return null;
    filePath = entry.transcriptPath;
    expected = entry.expected;
  } else if (path.basename(target) === 'transcript_full.jsonl') {
    const sibling = path.join(path.dirname(target), 'transcript.jsonl');
    try {
      const st = regularFile(sibling);
      if (st.size > 0n) {
        filePath = sibling;
        expected = st;
      }
    } catch (error) {
      if (error.code !== 'ENOENT') return null;
    }
  }
  try {
    const opened = openCheckedFile(filePath, expected);
    if (opened.size > 0) return opened;
    fs.closeSync(opened.fd);
  } catch {
    // Missing, swapped or unsafe.
  }
  return null;
}

function readJsonFileSafe(filePath) {
  let opened;
  try {
    opened = openCheckedFile(filePath);
    if (opened.size > 512 * 1024) return null;
    const buf = Buffer.alloc(opened.size);
    if (fs.readSync(opened.fd, buf, 0, buf.length, 0) !== buf.length) return null;
    const parsed = JSON.parse(buf.toString('utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  } finally {
    if (opened) fs.closeSync(opened.fd);
  }
}

function writeJsonAtomic(filePath, data) {
  const dir = path.dirname(filePath);
  try {
    checkDirectoryChain(dir, true);
    try {
      regularFile(filePath);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  } catch {
    return { ok: false, error: 'Unsafe or unavailable state path.' };
  }

  const tmpPath = path.join(
    dir,
    `${path.basename(filePath)}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`,
  );
  const body = JSON.stringify(data, null, 2) + '\n';
  let createdTmp = false;
  try {
    const fd = fs.openSync(tmpPath, 'wx', 0o600);
    createdTmp = true;
    try {
      const bytes = Buffer.from(body, 'utf8');
      for (let offset = 0; offset < bytes.length;) {
        const n = fs.writeSync(fd, bytes, offset, bytes.length - offset);
        if (n <= 0) throw new Error('Incomplete state write');
        offset += n;
      }
    } finally {
      fs.closeSync(fd);
    }

    const backoffs = [0, 15, 35, 75];
    for (let attempt = 0; attempt < backoffs.length; attempt++) {
      if (backoffs[attempt] > 0) sleepSyncMs(backoffs[attempt]);
      try {
        fs.renameSync(tmpPath, filePath);
        createdTmp = false;
        return { ok: true };
      } catch (err) {
        if (!RETRYABLE_FS_CODES.has(err?.code) || attempt === backoffs.length - 1) {
          return { ok: false, error: err instanceof Error ? err.message : 'Atomic rename failed.' };
        }
      }
    }
    return { ok: false, error: 'Atomic rename failed.' };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Atomic write failed.' };
  } finally {
    if (createdTmp) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // best-effort temp cleanup
      }
    }
  }
}

export function readActiveSession(dataDir) {
  if (!dataDir) return null;
  const raw = readJsonFileSafe(path.join(dataDir, 'active-session.json'));
  if (!raw || !isValidConversationId(raw.conversationId)) return null;
  const updatedAtMs =
    typeof raw.updatedAtMs === 'number' && Number.isFinite(raw.updatedAtMs) && raw.updatedAtMs > 0 && raw.updatedAtMs <= Date.now() + 5000
      ? raw.updatedAtMs
      : 0;
  return {
    conversationId: raw.conversationId.trim(),
    transcriptPath: typeof raw.transcriptPath === 'string' ? raw.transcriptPath.trim() : null,
    artifactDirectoryPath: typeof raw.artifactDirectoryPath === 'string' ? raw.artifactDirectoryPath.trim() : null,
    cwd: typeof raw.cwd === 'string' ? raw.cwd.trim() : null,
    workspacePaths: Array.isArray(raw.workspacePaths)
      ? raw.workspacePaths.filter((p) => typeof p === 'string').slice(0, 8)
      : [],
    hookEventName: typeof raw.hookEventName === 'string' ? raw.hookEventName.trim() : null,
    updatedAtMs,
  };
}

/**
 * UUID-scoped atomic active session update.
 * When conversationId changes, starts a fresh snapshot so no paths from a prior session can ever bleed over.
 */
export function writeActiveSession(dataDir, patch) {
  if (!dataDir || !isPlainObject(patch)) return false;
  if (!isValidConversationId(patch.conversationId)) return false;

  const filePath = path.join(dataDir, 'active-session.json');
  const now = performance.timeOrigin + performance.now();
  const updatedAtMs = Number.isFinite(patch.updatedAtMs) && patch.updatedAtMs > 0 && patch.updatedAtMs <= now + 5000
    ? patch.updatedAtMs : now;
  const lockPath = filePath + '.lock';
  let lock;
  try {
    checkDirectoryChain(dataDir, true);
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        lock = fs.openSync(lockPath, 'wx', 0o600);
        break;
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
        sleepSyncMs(10);
      }
    }
    if (lock === undefined) return false;
    const prev = readActiveSession(dataDir);
    if (prev && prev.updatedAtMs > updatedAtMs) return false;
    return writeSnapshot(filePath, patch, prev, updatedAtMs);
  } catch {
    return false;
  } finally {
    if (lock !== undefined) {
      try { fs.closeSync(lock); } finally { fs.unlinkSync(lockPath); }
    }
  }
}

function writeSnapshot(filePath, patch, prev, updatedAtMs) {
  const nextCid = patch.conversationId.trim();
  const sameSession = Boolean(prev && prev.conversationId.toLowerCase() === nextCid.toLowerCase());

  const next = sameSession
    ? { ...prev, conversationId: nextCid, updatedAtMs }
    : { conversationId: nextCid, updatedAtMs };

  const pathMatchesCid = (p) =>
    typeof p === 'string' && p.toLowerCase().includes(nextCid.toLowerCase());

  if (typeof patch.hookEventName === 'string' && patch.hookEventName.trim()) {
    next.hookEventName = patch.hookEventName.trim();
  }
  if (typeof patch.transcriptPath === 'string' && patch.transcriptPath.trim() && pathMatchesCid(patch.transcriptPath)) {
    next.transcriptPath = patch.transcriptPath.trim();
  } else if (!sameSession) {
    delete next.transcriptPath;
  }
  if (
    typeof patch.artifactDirectoryPath === 'string' &&
    patch.artifactDirectoryPath.trim() &&
    pathMatchesCid(patch.artifactDirectoryPath)
  ) {
    next.artifactDirectoryPath = patch.artifactDirectoryPath.trim();
  } else if (!sameSession) {
    delete next.artifactDirectoryPath;
  }
  if (typeof patch.cwd === 'string' && patch.cwd.trim()) {
    next.cwd = patch.cwd.trim();
  }
  if (Array.isArray(patch.workspacePaths) && patch.workspacePaths.length > 0) {
    next.workspacePaths = patch.workspacePaths.filter((p) => typeof p === 'string').slice(0, 8);
  }

  return writeJsonAtomic(filePath, next).ok;
}

export function readPrefs(dataDir) {
  if (!dataDir) return { lang: 'zh' };
  const raw = readJsonFileSafe(path.join(dataDir, 'prefs.json'));
  const lang = raw?.lang === 'en' ? 'en' : 'zh';
  return { lang };
}

export function writePrefs(dataDir, patch) {
  if (!dataDir || !isPlainObject(patch)) {
    return { ok: false, lang: 'zh', error: 'Invalid preferences update.' };
  }
  const prev = readPrefs(dataDir);
  const lang = patch.lang === 'en' ? 'en' : patch.lang === 'zh' ? 'zh' : prev.lang;
  const next = { lang };
  const res = writeJsonAtomic(path.join(dataDir, 'prefs.json'), next);
  if (!res.ok) {
    return { ok: false, lang: prev.lang, error: res.error || 'Failed to persist preferences.' };
  }
  return { ok: true, lang };
}

function summarizeTranscriptFast(entry) {
  const opened = openTrustedTranscript(entry.transcriptPath, entry);
  if (!opened) return null;
  const { fd, size, mtimeMs } = opened;
  try {
    let title = null;
    if (size > MAX_SUMMARY_READ_BYTES) {
      // Scan head (256 KiB) specifically to capture the earliest session title
      const headSize = 256 * 1024;
      const headBuf = Buffer.allocUnsafe(headSize);
      const headRead = fs.readSync(fd, headBuf, 0, headSize, 0);
      const headText = headBuf.subarray(0, headRead).toString('utf8');
      const { rows: headRows } = parseTranscriptRowsFromText(headText);
      for (const { obj } of headRows) {
        if (normalizeStepType(obj.type) !== 'USER_INPUT' || typeof obj.content !== 'string') continue;
        const cleaned = stripSystemWrappers(obj.content).replace(/\s+/g, ' ').trim();
        if (cleaned && !isCompactCommand(cleaned)) {
          title = truncateText(cleaned, 64);
          break;
        }
      }
    }

    const { text, partial } = readTailUtf8FromFd(fd, size, MAX_SUMMARY_READ_BYTES);
    const { rows } = parseTranscriptRowsFromText(text);

    let userMessages = 0;
    let compactions = 0;
    let steps = 0;

    for (const { obj } of rows) {
      steps++;
      const type = normalizeStepType(obj.type);
      if (COMPACTION_TYPES.has(type)) {
        compactions++;
      } else if (type === 'USER_INPUT') {
        userMessages++;
        if (!title && typeof obj.content === 'string') {
          const cleaned = stripSystemWrappers(obj.content).replace(/\s+/g, ' ').trim();
          if (cleaned && !isCompactCommand(cleaned)) {
            title = truncateText(cleaned, 64);
          }
        }
      }
    }

    return { title, userMessages, compactions, steps, sampled: partial, mtimeMs };
  } catch {
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

export function findTranscriptForConversation(conversationId, brainRoots) {
  return resolveTrustedTranscriptForUuid(conversationId, brainRoots);
}

function withSummary(item) {
  const meta = summarizeTranscriptFast(item);
  if (!meta) return null;
  return {
    ...item,
    shortId: item.conversationId.slice(0, 8),
    title: meta.title,
    userMessages: meta.userMessages,
    compactions: meta.compactions,
    steps: meta.steps,
    sampled: meta.sampled,
    updatedAtMs: meta.mtimeMs,
  };
}

export function discoverRecentSessions({ dataDir = null, env = process.env, limit = 12 } = {}) {
  const candidates = [];
  for (const root of resolveBrainRoots(dataDir, env)) {
    let entries;
    try {
      entries = fs.readdirSync(root, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (!ent.isDirectory() || ent.isSymbolicLink() || !UUID_RE.test(ent.name)) continue;
      const item = locateTranscript(ent.name, [root]);
      if (item) candidates.push(item);
    }
  }
  return candidates.sort((a, b) => b.updatedAtMs - a.updatedAtMs)
    .slice(0, Math.max(1, Math.min(30, limit))).map(withSummary).filter(Boolean);
}

function sameSource(a, b) {
  return a.clientId === b.clientId && a.conversationId.toLowerCase() === b.conversationId.toLowerCase();
}

// Without a trusted Hook hint a bare UUID uses the newest matching client.
// An explicit client is pinned,
// even if another client subsequently records a newer copy of the same UUID.
function findSource(cid, roots, recent, clientId, hint) {
  if (clientId) roots = roots.filter((root) => clientIdentity(root).clientId === clientId);
  const hinted = hint && locateTranscript(cid, roots, hint);
  const matches = hinted ? [hinted] : roots.map((root) => {
    const known = recent.find((s) => samePath(s.root, root) && s.conversationId.toLowerCase() === cid.toLowerCase());
    return locateTranscript(known?.conversationId || cid, [root]);
  }).filter(Boolean);
  const item = matches.sort((a, b) => b.updatedAtMs - a.updatedAtMs)[0];
  if (!item) return null;
  return recent.find((s) => sameSource(s, item) && sameFile(s.expected, item.expected)) || withSummary(item);
}

export function resolveTargetSession({
  conversationId = null, clientId = null, dataDir = null, env = process.env, recentSessions = null,
} = {}) {
  const roots = resolveBrainRoots(dataDir, env);
  const recent = recentSessions ?? discoverRecentSessions({ dataDir, env });
  const active = readActiveSession(dataDir);
  const hook = active && findSource(active.conversationId, roots, recent, null, active.transcriptPath);
  const latest = recent[0];
  const hookStale = Boolean(hook && latest && !sameSource(hook, latest) &&
    latest.updatedAtMs > Math.max(hook.updatedAtMs, active.updatedAtMs) + HOOK_STALE_TOLERANCE_MS);
  const hookSource = hookStale ? null : hook;
  const status = { hookStale, hookSource };

  if (conversationId != null && conversationId !== '') {
    if (!isValidConversationId(conversationId)) {
      return { ...status, ok: false, error: 'Invalid conversationId format (expected UUID).' };
    }
    const cid = conversationId.trim();
    const selected = clientId == null && hookSource?.conversationId.toLowerCase() === cid.toLowerCase()
      ? hookSource : findSource(cid, roots, recent, clientId);
    if (!selected) return { ...status, ok: false, error: 'Requested source transcript not found.' };
    return { ...status, ...selected, ok: true, source: 'explicit' };
  }

  if (hookSource) return { ...status, ...hookSource, ok: true, source: 'hook' };
  if (latest) return { ...status, ...latest, ok: true, source: 'latest-brain' };
  return { ...status, ok: false, error: 'No local Antigravity conversation transcript found yet.' };
}
