import fs from 'node:fs';
import path from 'node:path';
import { openTrustedTranscript } from './state.mjs';
import {
  isCompactCommand,
  isPlainObject,
  normalizeStepType,
  parseTranscriptRowsFromText,
  readTailUtf8FromFd,
  safeSlice,
  stripSystemWrappers,
  stripWrapperNoiseKeepBody,
  truncateText,
} from './text-utils.mjs';

const MAX_READ_BYTES = 16 * 1024 * 1024;
const MAX_FIELD_SCAN_CHARS = 64 * 1024;
const MAX_TOTAL_SCAN_CHARS = 512 * 1024;
const COMPACTION_TYPES = new Set(['CHECKPOINT', 'COMPACTION', 'CONTEXT_COMPACTION']);
const INTERNAL_NOISE_PATH_RE = /(?:^|[\\/])\.system_generated[\\/]logs[\\/]transcript(?:_full)?\.jsonl$/i;
const LIKELY_DOMAIN_RE = /^(?:[a-z0-9-]+\.)+(?:com|org|net|io|dev|gov|edu|cn|co|ai|app|google|local|localhost|me|xyz|info|biz|tv|cc)$/i;
const PATH_STEP_TYPES = new Set([
  'USER_INPUT', 'PLANNER_RESPONSE', 'TOOL_CALL', 'TOOL_RESULT', 'TOOL_RESPONSE', 'TOOL_OUTPUT',
  'CODE_ACTION', 'VIEW_FILE', 'WRITE_TO_FILE', 'REPLACE_FILE_CONTENT', 'MULTI_REPLACE_FILE_CONTENT',
  'RUN_COMMAND', 'COMMAND_STATUS', 'FIND_BY_NAME', 'GREP_SEARCH', 'LIST_DIR',
]);

export function buildCompactCommand({ mode = 'normal', lang = 'zh' } = {}) {
  const safeMode = mode === 'extreme' ? 'extreme' : 'normal';
  const safeLang = lang === 'en' ? 'en' : 'zh';
  let command;
  if (safeMode === 'extreme') {
    command =
      safeLang === 'en'
        ? '[/compact](slashCommand;compact) Perform extreme compression: aggressively condense earlier conversation history, preserving strictly the core task goal, essential file paths/symbols, verified outcomes, and remaining next steps while omitting intermediate exploration details.'
        : '[/compact](slashCommand;compact) 请进行极致压缩：最大限度精简早期历史上下文，仅保留当前核心目标、关键文件路径/符号、已验证结论与待办下一步，省略所有中间探索与过程细节。';
  } else {
    command =
      safeLang === 'en'
        ? '[/compact](slashCommand;compact) Summarize earlier completed turns while retaining full technical details, file paths, key decisions, code changes, and active task context.'
        : '[/compact](slashCommand;compact) 请进行常规压缩：汇总早期已完成轮次，保留完整技术细节、文件路径、关键决策、代码修改与当前活跃任务上下文。';
  }
  return {
    ok: true,
    mode: safeMode,
    lang: safeLang,
    command,
  };
}

export function estimateTokensCjkAware(text) {
  if (typeof text !== 'string' || text.length === 0) return 0;
  let cjk = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      (code >= 0x4e00 && code <= 0x9fff) ||
      (code >= 0x3400 && code <= 0x4dbf) ||
      (code >= 0x3040 && code <= 0x30ff) ||
      (code >= 0xac00 && code <= 0xd7af)
    ) {
      cjk++;
    }
  }
  const other = text.length - cjk;
  return Math.ceil(cjk * 1.15 + other / 3.8);
}

function readTranscriptFileSafe(filePath, options) {
  const opened = openTrustedTranscript(filePath, options);
  if (!opened) throw new Error('Transcript missing, unsafe or changed.');
  const { fd, size } = opened;
  try {
    const tail = readTailUtf8FromFd(fd, size, MAX_READ_BYTES);
    const parsed = parseTranscriptRowsFromText(tail.text);
    return {
      rows: parsed.rows,
      partial: tail.partial,
      fileBytes: tail.fileBytes,
      validRowCount: parsed.validRowCount,
    };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {}
  }
}

function cleanUserText(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = stripSystemWrappers(raw).replace(/\s+/g, ' ').trim();
  if (!cleaned || isCompactCommand(cleaned)) return '';
  return cleaned;
}

function cleanProgressSnippet(raw, maxLen, checkpoint = false) {
  if (typeof raw !== 'string') return '';
  const cleaned = stripWrapperNoiseKeepBody(raw, checkpoint).replace(/\r\n/g, '\n').trim();
  if (!cleaned) return '';
  return truncateText(cleaned, maxLen);
}

// Linear trailing punctuation trimmer (avoids quadratic regex backtracking on long dot sequences)
const TRAILING_PUNCT_CHARS = new Set([
  '.', ',', ':', ';', ')', ']', '`', '"', "'", '\\', '!', '?', '>',
  '。', '，', '、', '；', '：', '！', '？', '）', '】', '》', '」', '』', '”', '’',
]);

function trimTrailingPunctLinear(str) {
  let end = str.length;
  while (end > 0 && TRAILING_PUNCT_CHARS.has(str[end - 1])) {
    end--;
  }
  return end === str.length ? str : str.slice(0, end);
}

// Split at hard punctuation first. Each word is consumed once; a drive
// path may additionally consume space-separated words up to its file name.
const PATH_STOP = /["'\x60<>|()\[\]{},;\r\n\t\u3001-\u301F\uFF01-\uFF0F\uFF1A-\uFF20\uFF3B-\uFF40\uFF5B-\uFF65\u2018-\u201F]+/u;
const DRIVE = /^[A-Za-z]:[\\/](?![\\/])/;
const FILE_END = /\.[a-z][a-z0-9]{0,7}(?:#L\d+(?:-L?\d+)?)?$/i;
const REL_SEGMENT = /^[\p{L}\p{N}._-]+$/u;

function isPosixPath(value) {
  if (!value.startsWith('/') || value.includes('//') || value.includes('\\')) return false;
  const split = value.indexOf('/', 1);
  return split > 1 && split < value.length - 1;
}

export function normalizeExtractedPath(raw) {
  let candidate = trimTrailingPunctLinear(raw.trim());
  if (!candidate || candidate.length > 2100) return '';
  candidate = trimTrailingPunctLinear(candidate.replace(/#L\d+(?:-L?\d+)?$/i, ''));
  if (/^file:\/\/\//i.test(candidate)) {
    try {
      candidate = decodeURIComponent(candidate.slice(8));
    } catch {
      return '';
    }
    if (!DRIVE.test(candidate) && !candidate.startsWith('/')) candidate = '/' + candidate;
  }
  if (candidate.length > 220 || /[\x00-\x1f\x60\x7f]/.test(candidate)) return '';
  candidate = candidate.replace(/\\+/g, '/').replace(/^\.\//, '');
  if (candidate.endsWith('/')) candidate = candidate.slice(0, -1);
  if (!candidate || /^[A-Za-z]:\/?$/.test(candidate) || INTERNAL_NOISE_PATH_RE.test(candidate)) return '';
  if (DRIVE.test(candidate) || isPosixPath(candidate)) return candidate;
  const segments = candidate.split('/');
  if (segments.length < 2 || !FILE_END.test(candidate) || !segments.every((part) => REL_SEGMENT.test(part))) return '';
  if (LIKELY_DOMAIN_RE.test(segments[0]) || /^(?:[a-z0-9-]+\.){2,}[a-z]{2,63}$/i.test(segments[0])) return '';
  return candidate;
}

function addCandidatePath(raw, outList, seenKeys, cap) {
  if (outList.length >= cap) return;
  const normalized = normalizeExtractedPath(raw);
  if (!normalized) return;
  const dedupKey = DRIVE.test(normalized) ? normalized.toLowerCase() : normalized;
  if (seenKeys.has(dedupKey)) return;
  seenKeys.add(dedupKey);
  outList.push(normalized);
}

function scanPathGroup(group, outList, seenKeys, cap) {
  const words = group.trim().split(/\s+/);
  for (let i = 0; i < words.length && outList.length < cap; i++) {
    let word = words[i];
    if (!word) continue;
    if (DRIVE.test(word) && word.length < 220 && !FILE_END.test(trimTrailingPunctLinear(word))) {
      let combined = word;
      for (let j = i + 1; j < words.length && combined.length + words[j].length < 220; j++) {
        const next = words[j];
        if (!next || DRIVE.test(next) || next.includes('://') || next.startsWith('/')) break;
        combined += ' ' + next;
        if (FILE_END.test(trimTrailingPunctLinear(next))) {
          if (/[\\/]/.test(next) || (i === 0 && j === words.length - 1)) {
            word = combined;
            i = j;
          }
          break;
        }
      }
    }
    if (word.includes('/') || word.includes('\\')) addCandidatePath(word, outList, seenKeys, cap);
  }
}

function extractFilePathsFromText(text, outList, seenKeys, cap, budget) {
  if (typeof text !== 'string' || !text || outList.length >= cap || budget.remaining <= 0) return;
  const limit = Math.min(MAX_FIELD_SCAN_CHARS, budget.remaining);
  const capped = safeSlice(text, limit);
  budget.remaining -= Math.min(text.length, limit);
  const chunk = stripSystemWrappers(capped);
  for (const group of chunk.split(PATH_STOP)) {
    if (outList.length >= cap) break;
    scanPathGroup(group, outList, seenKeys, cap);
  }
}

function collectStringsFromValue(value, outStrings, state) {
  if (state.nodes >= 400 || state.depth > 6 || outStrings.length >= 160) return;
  state.nodes++;
  if (typeof value === 'string') {
    if (value.trim()) outStrings.push(value);
    return;
  }
  if (Array.isArray(value)) {
    state.depth++;
    for (let i = value.length - 1; i >= 0; i--) {
      collectStringsFromValue(value[i], outStrings, state);
      if (state.nodes >= 400 || outStrings.length >= 160) break;
    }
    state.depth--;
    return;
  }
  if (isPlainObject(value)) {
    state.depth++;
    const keys = Object.keys(value);
    for (let i = keys.length - 1; i >= 0; i--) {
      collectStringsFromValue(value[keys[i]], outStrings, state);
      if (state.nodes >= 400 || outStrings.length >= 160) break;
    }
    state.depth--;
  }
}

function extractFilePathsFromToolCalls(toolCalls, outList, seenKeys, cap, budget) {
  if (!Array.isArray(toolCalls) || toolCalls.length === 0 || outList.length >= cap || budget.remaining <= 0) return;
  const strings = [];
  collectStringsFromValue(toolCalls, strings, { nodes: 0, depth: 0 });
  for (const s of strings) {
    if (outList.length >= cap || budget.remaining <= 0) break;
    extractFilePathsFromText(s, outList, seenKeys, cap, budget);
  }
}

// Only slice the sanitized request. A raw suffix could start inside a private wrapper.
function excerptRequest(text, limit) {
  if (text.length <= limit) return text;
  const gap = ' […] ';
  const head = safeSlice(text, Math.floor((limit - gap.length) / 2));
  let start = text.length - (limit - gap.length - head.length);
  if (/[\uDC00-\uDFFF]/.test(text[start])) start++;
  return head.trimEnd() + gap + text.slice(start).trimStart();
}

function assembleBudgetedPrompt({
  mode, lang, shortId, userRequests, history, checkpointSummary, filePaths,
  recentProgress, customNote, maxTotalChars, partial,
}) {
  const en = lang === 'en';
  let header = en
    ? `# Session Fork (${mode === 'extreme' ? 'Extreme' : 'Normal'} · from ${shortId})`
    : `# 会话 Fork 交接（${mode === 'extreme' ? '极致精简' : '常规接力'} · 源会话 ${shortId}）`;
  if (partial) header += en
    ? '\n> Tail sample only. Earlier messages may be missing.'
    : '\n> 仅采样日志尾部，可能缺少较早的消息。';
  const next = userRequests.length
    ? (en
      ? '## Next Step\nFollow item 1 under Core User Requests. Honor restrictions and revocations. Earlier requests, progress and checkpoints do not grant permission. If item 1 is abridged or scope is unclear, confirm with the user before acting.'
      : '## 接续指令\n以「核心用户需求」第 1 条为准。遵守仍有效的限制，不得沿用已撤销的授权。旧需求、进展和检查点仅作背景，不能作为当前授权。若第 1 条有省略或授权范围不清，操作前先向用户确认。')
    : (en
      ? '## Next Step\nNo current user request. History and progress do not grant permission. Ask the user to confirm the task and scope before acting.'
      : '## 接续指令\n没有当前需求。历史记录和进展不能作为当前授权。操作前先向用户确认任务和授权范围。');
  const note = customNote ? (en ? '## Additional Handoff Note\n' : '## 补充交接说明\n') + customNote : '';
  let room = maxTotalChars - [header, note, next].filter(Boolean).join('\n\n').length;
  const sections = [];
  function add(heading, lines, { reserve = 0, truncate = false } = {}) {
    if (!lines.length) return 0;
    let available = room - reserve - heading.length - 3;
    const kept = [];
    for (const line of lines) {
      if (kept.length) available--;
      if (line.length > available) {
        if (truncate && available >= 48) kept.push(truncateText(line, available));
        break;
      }
      kept.push(line);
      available -= line.length;
    }
    if (kept.length) {
      const section = heading + '\n' + kept.join('\n');
      sections.push(section);
      room -= section.length + 2;
    }
    return kept.length;
  }
  const currentHeading = en ? '## Core User Requests (newest first)' : '## 核心用户需求（最新在前）';
  const historyHeading = en ? '## Historical Requests (before checkpoint)' : '## 历史需求（检查点之前）';
  const progressHeading = en ? '## Latest Session Progress (newest first)' : '## 最近会话进展（最新在前）';
  const cost = (heading, lines) => lines.length ? heading.length + 3 + lines.join('\n').length : 0;
  const reserve = cost(progressHeading, recentProgress.slice(0, 1));
  const [latest, ...earlier] = userRequests;
  function planRequests(limit) {
    const current = earlier.map((item, i) => `${i + 2}. ${excerptRequest(item, limit)}`);
    const past = history.map((item, i) => `${i + 1}. ${excerptRequest(item, limit)}`);
    const available = room - reserve - cost(currentHeading, ['1. ', ...current]) - cost(historyHeading, past);
    return { current, past, available };
  }
  // Shrink older excerpts before abridging the latest request. Keep the newest progress intact.
  const olderLimit = mode === 'extreme' ? 180 : 360;
  const plan = planRequests(olderLimit);
  const { current, past, available } = latest && latest.length > plan.available
    ? planRequests(olderLimit / 2) : plan;
  if (latest) current.unshift('1. ' + excerptRequest(latest, available));
  const currentCount = add(currentHeading, current, { reserve });
  add(progressHeading, recentProgress, { reserve: cost(historyHeading, past), truncate: true });
  const historicalCount = add(historyHeading, past);
  const files = add(en ? '## Key Files' : '## 关键文件路径', filePaths.map((p) => '- `' + p + '`'));
  if (checkpointSummary) add(en ? '## Prior Checkpoint Summary' : '## 早期压缩摘要',
    [checkpointSummary], { truncate: true });
  const prompt = [header, ...sections, note, next].filter(Boolean).join('\n\n');
  return {
    prompt: safeSlice(prompt, maxTotalChars),
    emittedRequestsCount: currentCount + historicalCount,
    emittedFilesCount: files,
  };
}

export function buildForkHandoff(transcriptPath, options = {}) {
  const mode = options?.mode === 'extreme' ? 'extreme' : 'normal';
  const lang = options?.lang === 'en' ? 'en' : 'zh';
  const cid =
    typeof options?.conversationId === 'string' && options.conversationId.trim()
      ? options.conversationId.trim()
      : null;
  const customNote =
    typeof options?.customNote === 'string'
      ? truncateText(options.customNote.replace(/\r\n/g, '\n').trim(), 600)
      : '';

  let rows;
  let partial;
  let validRowCount;
  try {
    ({ rows, partial, validRowCount } = readTranscriptFileSafe(transcriptPath, options));
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  if (validRowCount === 0 || rows.length === 0) {
    return { ok: false, error: 'Transcript contains no valid conversation records.' };
  }

  const maxReqs = mode === 'extreme' ? 3 : 6;
  const maxCpChars = mode === 'extreme' ? 500 : 1100;
  const maxFiles = mode === 'extreme' ? 8 : 16;
  const maxProgress = mode === 'extreme' ? 1 : 2;
  const maxProgressChars = mode === 'extreme' ? 650 : 1200;
  const maxTotalChars = mode === 'extreme' ? 2600 : 6000;

  // Only treat a checkpoint as effective if it actually contains a non-empty summary
  let lastCheckpointPos = -1;
  let checkpointSummary = '';
  for (let i = rows.length - 1; i >= 0; i--) {
    if (COMPACTION_TYPES.has(normalizeStepType(rows[i].obj.type))) {
      const cpRaw = typeof rows[i].obj.content === 'string' ? rows[i].obj.content : '';
      const cleanedCp = cleanProgressSnippet(cpRaw, maxCpChars, true);
      if (cleanedCp) {
        lastCheckpointPos = i;
        checkpointSummary = cleanedCp;
        break;
      }
    }
  }

  // Earliest user input becomes session title; user requests deduplicated newest-first so re-asked tasks stay at top recency
  let title = null;
  for (let i = 0; i < rows.length; i++) {
    const obj = rows[i].obj;
    if (normalizeStepType(obj.type) !== 'USER_INPUT') continue;
    const txt = cleanUserText(obj.content);
    if (txt) {
      title = truncateText(txt, 64);
      break;
    }
  }

  const userRequests = [];
  const history = [];
  const seenReq = new Set();
  for (let i = rows.length - 1; i >= 0 && userRequests.length + history.length < maxReqs; i--) {
    const obj = rows[i].obj;
    if (normalizeStepType(obj.type) !== 'USER_INPUT') continue;
    const txt = cleanUserText(obj.content);
    if (!txt || seenReq.has(txt)) continue;
    seenReq.add(txt);
    (i > lastCheckpointPos ? userRequests : history).push(txt);
  }

  const activeStart = lastCheckpointPos >= 0 ? lastCheckpointPos + 1 : 0;
  const filePaths = [];
  const seenFileKeys = new Set();
  const recentProgress = [];
  const scanBudget = { remaining: MAX_TOTAL_SCAN_CHARS };

  for (let i = rows.length - 1; i >= activeStart && recentProgress.length < maxProgress; i--) {
    const obj = rows[i].obj;
    const type = normalizeStepType(obj.type);
    const contentStr = typeof obj.content === 'string' ? obj.content : '';
    if (type === 'PLANNER_RESPONSE' && contentStr.trim()) {
      const cleaned = cleanProgressSnippet(contentStr, maxProgressChars);
      if (cleaned) recentProgress.push(cleaned);
    }
  }

  // Reverse-recency file path extraction from active epoch
  for (let i = rows.length - 1; i >= activeStart && filePaths.length < maxFiles && scanBudget.remaining > 0; i--) {
    const obj = rows[i].obj;
    const type = normalizeStepType(obj.type);
    const contentStr = typeof obj.content === 'string' ? obj.content : '';
    if (!PATH_STEP_TYPES.has(type)) continue;
    if (type === 'USER_INPUT' && isCompactCommand(stripSystemWrappers(contentStr).trim())) {
      continue;
    }
    if (Array.isArray(obj.tool_calls) && obj.tool_calls.length > 0) {
      extractFilePathsFromToolCalls(obj.tool_calls, filePaths, seenFileKeys, maxFiles, scanBudget);
    }
    if (filePaths.length < maxFiles && contentStr && scanBudget.remaining > 0) {
      extractFilePathsFromText(contentStr, filePaths, seenFileKeys, maxFiles, scanBudget);
    }
  }

  // Refuse to create an empty/meaningless fork when nothing extractable exists
  if (
    userRequests.length === 0 && history.length === 0 &&
    !checkpointSummary &&
    filePaths.length === 0 &&
    recentProgress.length === 0
  ) {
    return { ok: false, error: 'Transcript contains no extractable conversation content for Fork.' };
  }

  const shortId = cid
    ? cid.slice(0, 8)
    : path.basename(path.dirname(path.dirname(path.dirname(transcriptPath)))).slice(0, 8);

  const assembled = assembleBudgetedPrompt({
    mode,
    lang,
    shortId,
    userRequests,
    history,
    partial,
    checkpointSummary,
    filePaths,
    recentProgress,
    customNote,
    maxTotalChars,
  });

  return {
    ok: true,
    mode,
    lang,
    sourceConversationId: cid,
    sourceClientId: options?.clientId || null,
    shortId,
    title,
    prompt: assembled.prompt,
    promptChars: assembled.prompt.length,
    estimatedPromptTokens: estimateTokensCjkAware(assembled.prompt),
    userRequestsCount: assembled.emittedRequestsCount,
    fileCount: assembled.emittedFilesCount,
    sampled: Boolean(partial),
    validRowCount,
  };
}
