// Lightweight, zero-dependency Antigravity SessionStart & PreInvocation hook
// for Persona Memory Bridge.
//
// Design invariants:
//   - ~15ms Node.js fast path (ZERO Python cold-start on regular turns).
//   - NEVER persists raw user messages or model replies.
//   - NEVER triggers `force_continue` or tool guards.
//   - Injects a compact Chinese systemMessage ONLY on:
//       1) SessionStart (or first-turn PreInvocation backfill), or
//       2) A newly observed Antigravity `/compact` CHECKPOINT in transcriptPath.
//   - Returns `{}` on all other turns to preserve prompt prefix cache.

import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const PROFILE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const MAX_STDIN_BYTES = 256 * 1024;
export const DEFAULT_STDIN_TIMEOUT_MS = 1000;
const TRANSCRIPT_CHUNK_BYTES = 128 * 1024;
const TRANSCRIPT_MAX_SCAN_BYTES = 8 * 1024 * 1024;
const FIRST_TURN_MAX_STEPS = 4;
const LOCK_STALE_MS = 5000;

export function resolveMemoryHome(env = process.env) {
  const override = String(env?.PERSONA_MEMORY_HOME || '').trim();
  if (override) return resolve(override);
  return resolve(join(homedir(), '.gemini', 'config', 'agent-data', 'persona-memory'));
}

export function validateProfileId(raw) {
  const cleaned = String(raw || '').trim().toLowerCase();
  if (!PROFILE_ID_RE.test(cleaned)) {
    throw new Error(`Invalid profile_id: ${raw}`);
  }
  return cleaned;
}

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

export function parseCliArgs(argv = process.argv.slice(2)) {
  let profileId = '';
  let serverName = '';
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--profile' && i + 1 < argv.length) {
      profileId = argv[++i];
    } else if (arg.startsWith('--profile=')) {
      profileId = arg.slice('--profile='.length);
    } else if (arg === '--server-name' && i + 1 < argv.length) {
      serverName = argv[++i];
    } else if (arg.startsWith('--server-name=')) {
      serverName = arg.slice('--server-name='.length);
    }
  }
  return { profileId, serverName };
}

/**
 * Scan backwards from EOF in bounded chunks to locate the latest Antigravity
 * `/compact` CHECKPOINT record (`{"type":"CHECKPOINT","step_index":...}`).
 * Returns `{ key, stepIndex, createdAt }` or `{ key: 'gen0', stepIndex: null, createdAt: '' }`.
 */
export function findLatestCheckpoint(transcriptPath) {
  const fallback = { key: 'gen0', stepIndex: null, createdAt: '' };
  if (!transcriptPath || typeof transcriptPath !== 'string') return fallback;

  let fd = null;
  try {
    const st = statSync(transcriptPath);
    if (!st.isFile() || st.size === 0) return fallback;

    fd = openSync(transcriptPath, 'r');
    let cursor = st.size;
    let scanned = 0;
    let carry = Buffer.alloc(0);

    while (cursor > 0 && scanned < TRANSCRIPT_MAX_SCAN_BYTES) {
      const readSize = Math.min(TRANSCRIPT_CHUNK_BYTES, cursor, TRANSCRIPT_MAX_SCAN_BYTES - scanned);
      cursor -= readSize;
      scanned += readSize;

      const chunk = Buffer.allocUnsafe(readSize);
      const bytesRead = readSync(fd, chunk, 0, readSize, cursor);
      if (bytesRead <= 0) break;

      const combined = carry.length > 0 ? Buffer.concat([chunk.subarray(0, bytesRead), carry]) : chunk.subarray(0, bytesRead);
      const text = combined.toString('utf8');
      const lines = text.split(/\r?\n/);

      if (cursor > 0 && scanned < TRANSCRIPT_MAX_SCAN_BYTES) {
        carry = Buffer.from(lines[0], 'utf8');
        lines.shift();
      } else {
        carry = Buffer.alloc(0);
      }

      for (let i = lines.length - 1; i >= 0; i--) {
        const line = lines[i].trim();
        if (!line || !line.includes('"CHECKPOINT"')) continue;
        try {
          const parsed = JSON.parse(line);
          if (parsed && parsed.type === 'CHECKPOINT') {
            const stepIndex = Number.isSafeInteger(parsed.step_index) ? parsed.step_index : null;
            const createdAt = typeof parsed.created_at === 'string' ? parsed.created_at : '';
            const key = stepIndex !== null ? `cp:${stepIndex}:${createdAt}` : `cp:${createdAt || 'unknown'}`;
            return { key, stepIndex, createdAt };
          }
        } catch {
          // ignore malformed/partial JSON lines
        }
      }
    }
    return fallback;
  } catch {
    return fallback;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

export function loadBootCache(stateDir) {
  const path = join(stateDir, 'boot-cache.json');
  try {
    if (!existsSync(path)) return null;
    const raw = readFileSync(path, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function conversationHash(payload) {
  const raw = String(payload?.conversationId || payload?.artifactDirectoryPath || 'default').trim() || 'default';
  return createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 16);
}

function loadHookState(statePath) {
  try {
    if (!existsSync(statePath)) return null;
    const raw = readFileSync(statePath, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function saveHookState(statePath, data) {
  const tmp = `${statePath}.tmp.${process.pid}.${Date.now()}`;
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
  renameSync(tmp, statePath);
}

function acquireLock(lockDir, nowMs) {
  const token = `${process.pid}-${nowMs}-${Math.random().toString(16).slice(2, 8)}`;
  const ownerFile = join(lockDir, 'owner');
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      mkdirSync(lockDir);
      writeFileSync(ownerFile, token, 'utf8');
      let released = false;
      return {
        acquired: true,
        release() {
          if (released) return;
          let stillOwned = false;
          try {
            stillOwned = readFileSync(ownerFile, 'utf8') === token;
          } catch {
            stillOwned = false;
          }
          released = true;
          if (stillOwned) {
            try {
              unlinkSync(ownerFile);
            } catch {
              // ignore
            }
            try {
              rmSync(lockDir, { recursive: true, force: true });
            } catch {
              // ignore
            }
          }
        },
      };
    } catch (err) {
      if (err?.code !== 'EEXIST') return { acquired: false, release() {} };
      try {
        const st = statSync(lockDir);
        if (nowMs - st.mtimeMs > LOCK_STALE_MS) {
          rmSync(lockDir, { recursive: true, force: true });
          continue;
        }
      } catch {
        continue;
      }
      return { acquired: false, release() {} };
    }
  }
  return { acquired: false, release() {} };
}

export function formatHookMessage({ reason, serverName, bootCache, contextGeneration }) {
  const mcpLabel = serverName || 'persona-memory';
  const totalCount = Number.isSafeInteger(bootCache?.total_count) ? bootCache.total_count : 0;
  const bootNodes = Array.isArray(bootCache?.boot_nodes) ? bootCache.boot_nodes : [];
  const commitments = Array.isArray(bootCache?.active_commitments) ? bootCache.active_commitments : [];

  if (reason === 'compact_recovery') {
    const lines = [
      `【长期记忆提醒 · 压缩后恢复】本会话刚刚完成了上下文压缩（第 ${contextGeneration} 代上下文），早期读入的记忆正文可能已不在当前上下文中。`,
      `专属离线记忆服务 \`${mcpLabel}\` 保持在线（当前共 ${totalCount} 条记忆）。请先调用 \`memory_boot\` 恢复核心启动记忆与未完成约定，再自然接着聊。`,
    ];
    if (bootNodes.length > 0) {
      lines.push(`核心锚点：${bootNodes.slice(0, 6).map((n) => n.name).join('、')}`);
    }
    return lines.join('\n');
  }

  if (totalCount === 0) {
    return [
      `【长期记忆就绪 · 离线本机】当前角色的专属记忆库已挂载（MCP：\`${mcpLabel}\`，当前尚为空库，零外发）。`,
      '对话中若遇到对方明确交代记住的事、长期偏好、重要约定或创作设定，请先调用 `memory_remember` 写入并确认返回 `ok: true`，再自然回应。',
    ].join('\n');
  }

  const lines = [
    `【长期记忆就绪 · 离线本机】当前角色的专属记忆库已挂载（MCP：\`${mcpLabel}\`，共 ${totalCount} 条记忆，零外发）。`,
  ];
  if (bootNodes.length > 0) {
    lines.push(`核心启动锚点（boot）：${bootNodes.slice(0, 6).map((n) => n.name).join('、')}`);
  }
  if (commitments.length > 0) {
    lines.push(`进行中的约定：${commitments.slice(0, 4).map((c) => c.name).join('、')}`);
  }
  lines.push(
    '新对话开场请先调用 `memory_boot` 读取完整启动记忆；后续聊到往事、偏好或创作伏笔时按需用 `memory_search` / `memory_read` 召回。',
  );
  return lines.join('\n');
}

export function decideMemoryHook({
  hookEventName,
  invocationNum,
  initialNumSteps,
  checkpointKey,
  bootCache,
  prevState,
  serverName,
  nowMs,
}) {
  const isSessionStart = hookEventName === 'SessionStart';
  const isPreInvocation = hookEventName === 'PreInvocation';
  if (!isSessionStart && !isPreInvocation) {
    return { shouldInject: false, persistState: false, reason: 'ignored_event', text: '', nextState: prevState };
  }

  const parsedInv = isPreInvocation ? parseInvocationNum(invocationNum) : 0;
  if (parsedInv === null || (isPreInvocation && parsedInv > 0)) {
    return { shouldInject: false, persistState: false, reason: 'mid_turn_invocation', text: '', nextState: prevState };
  }

  const parsedSteps = parseInitialNumSteps(initialNumSteps);
  const bootRev = Number.isSafeInteger(bootCache?.boot_revision) ? bootCache.boot_revision : 0;
  const cpKey = checkpointKey || 'gen0';

  if (isSessionStart) {
    if (prevState?.sessionStartDone === true && prevState?.lastCheckpointKey === cpKey) {
      return { shouldInject: false, persistState: false, reason: 'duplicate_session_start', text: '', nextState: prevState };
    }
    const gen = Number.isSafeInteger(prevState?.contextGeneration) ? prevState.contextGeneration : 1;
    const text = formatHookMessage({ reason: 'session_start', serverName, bootCache, contextGeneration: gen });
    return {
      shouldInject: true,
      persistState: true,
      reason: 'session_start',
      text,
      nextState: {
        sessionStartDone: true,
        pendingFirstPreInvocation: true,
        contextGeneration: gen,
        lastCheckpointKey: cpKey,
        lastBootRevision: bootRev,
        lastInjectedAt: nowMs,
      },
    };
  }

  // --- PreInvocation (invocationNum === 0) ---
  if (!prevState || !prevState.lastInjectedAt) {
    const gen = 1;
    const text = formatHookMessage({ reason: 'first_turn_backfill', serverName, bootCache, contextGeneration: gen });
    return {
      shouldInject: true,
      persistState: true,
      reason: 'first_turn_backfill',
      text,
      nextState: {
        sessionStartDone: Boolean(prevState?.sessionStartDone),
        pendingFirstPreInvocation: false,
        contextGeneration: gen,
        lastCheckpointKey: cpKey,
        lastBootRevision: bootRev,
        lastInjectedAt: nowMs,
      },
    };
  }

  // Consume the first PreInvocation right after SessionStart if no compaction occurred.
  if (prevState.pendingFirstPreInvocation === true) {
    const isInitialStep = parsedSteps === null || parsedSteps <= FIRST_TURN_MAX_STEPS;
    if (isInitialStep && prevState.lastCheckpointKey === cpKey) {
      return {
        shouldInject: false,
        persistState: true,
        reason: 'consumed_first_pre_invocation',
        text: '',
        nextState: { ...prevState, pendingFirstPreInvocation: false },
      };
    }
  }

  // Detect `/compact` via new CHECKPOINT key.
  if (cpKey !== prevState.lastCheckpointKey && cpKey !== 'gen0') {
    const nextGen = (Number.isSafeInteger(prevState.contextGeneration) ? prevState.contextGeneration : 1) + 1;
    const text = formatHookMessage({ reason: 'compact_recovery', serverName, bootCache, contextGeneration: nextGen });
    return {
      shouldInject: true,
      persistState: true,
      reason: 'compact_recovery',
      text,
      nextState: {
        ...prevState,
        pendingFirstPreInvocation: false,
        contextGeneration: nextGen,
        lastCheckpointKey: cpKey,
        lastBootRevision: bootRev,
        lastInjectedAt: nowMs,
      },
    };
  }

  // Regular turn: return empty `{}` to preserve prompt prefix cache!
  return {
    shouldInject: false,
    persistState: false,
    reason: 'throttled_cache_friendly',
    text: '',
    nextState: prevState,
  };
}

export function processHookPayload(payload, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const profileId = validateProfileId(options.profileId);
  const serverName = options.serverName || `memory-${profileId}`;
  const memoryHome = options.memoryHome ? resolve(options.memoryHome) : resolveMemoryHome(options.env);

  const hookEventName = String(payload?.hookEventName || '');
  if (hookEventName !== 'SessionStart' && hookEventName !== 'PreInvocation') {
    return { response: {}, reason: 'ignored_event' };
  }
  if (hookEventName === 'PreInvocation') {
    const inv = parseInvocationNum(payload?.invocationNum);
    if (inv === null || inv > 0) {
      return { response: {}, reason: 'mid_turn_invocation' };
    }
  }

  const stateDir = join(memoryHome, 'profiles', profileId, 'state');
  try {
    mkdirSync(stateDir, { recursive: true });
  } catch {
    // Even if stateDir cannot be created (e.g. restricted sandbox), fail open with `{}`.
    return { response: {}, reason: 'state_dir_unavailable' };
  }

  const convKey = conversationHash(payload);
  const statePath = join(stateDir, `hook-${convKey}.json`);
  const lockDir = join(stateDir, `hook-${convKey}.lock`);

  const lock = acquireLock(lockDir, nowMs);
  if (!lock.acquired) {
    return { response: {}, reason: 'lock_busy' };
  }

  try {
    const prevState = loadHookState(statePath);
    const bootCache = loadBootCache(stateDir);
    const cp = findLatestCheckpoint(payload?.transcriptPath);

    const decision = decideMemoryHook({
      hookEventName,
      invocationNum: payload?.invocationNum,
      initialNumSteps: payload?.initialNumSteps,
      checkpointKey: cp.key,
      bootCache,
      prevState,
      serverName,
      nowMs,
    });

    if (decision.persistState && decision.nextState) {
      saveHookState(statePath, decision.nextState);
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
  } catch {
    return { response: {}, reason: 'hook_error' };
  } finally {
    lock.release();
  }
}

export function readStdinSafe(options = {}) {
  const stdin = options.stdin ?? process.stdin;
  const timeoutMs = options.timeoutMs ?? DEFAULT_STDIN_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_STDIN_BYTES;
  return new Promise((resolveRead) => {
    const chunks = [];
    let totalBytes = 0;
    let done = false;

    const finish = (text, stopStream) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      stdin.off('data', onData);
      stdin.off('end', onEnd);
      if (stopStream) {
        try {
          stdin.pause();
          stdin.unref?.();
        } catch {
          // ignore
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
    const onEnd = () => finish(Buffer.concat(chunks, totalBytes).toString('utf8'), false);
    const onError = () => finish('', true);
    const timer = setTimeout(() => finish('', true), timeoutMs);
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

export async function runHookCli(options = {}) {
  const cli = parseCliArgs(options.argv);
  const stdout = options.stdout ?? process.stdout;
  const writeOnce = (text) => {
    try {
      if (stdout && !stdout.destroyed && stdout.writable) stdout.write(text, 'utf8');
    } catch {
      // ignore
    }
  };

  try {
    if (!cli.profileId) {
      writeOnce('{}\n');
      return;
    }
    const raw = await readStdinSafe({ stdin: options.stdin, timeoutMs: options.timeoutMs });
    let payload = {};
    if (raw.trim()) {
      try {
        payload = JSON.parse(raw);
      } catch {
        payload = {};
      }
    }
    const { response } = processHookPayload(payload, {
      profileId: cli.profileId,
      serverName: cli.serverName,
      memoryHome: options.memoryHome,
      env: options.env,
    });
    writeOnce(`${JSON.stringify(response)}\n`);
  } catch {
    writeOnce('{}\n');
  }
}

const isMain =
  process.argv[1] &&
  resolve(fileURLToPath(import.meta.url)).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isMain) {
  runHookCli().catch(() => {});
}
