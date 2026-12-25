// Shared linear-time XML wrapper sanitizer, Unicode-safe truncator, and bounded transcript row parser.
import fs from 'node:fs';

export const COMPACT_CMD_RE = /^(?:\/compact(?:\s|$)|\[\/compact\]\(slashCommand;compact\)(?:\s|$))/i;
const MAX_SCAN_CHARS = 256 * 1024;
const SYSTEM_BLOCK_TAGS = new Set([
  'context_summary',
  'additional_metadata',
  'user_settings_change',
  'system_message',
  'attachment',
  'attachments',
  'system',
  'metadata',
  'hook',
]);
const LEAD_IN_PREFIX = 'the following is a <system_message> not actually sent by the user.';

export function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

export function nonNegInt(value) {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? value : null;
  }
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    const parsed = Number(value);
    return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
  }
  return null;
}

export function normalizeStepType(rawType) {
  return (typeof rawType === 'string' ? rawType : '').toUpperCase().replace(/^CORTEX_STEP_TYPE_/, '');
}

export function isCompactCommand(text) {
  return typeof text === 'string' && COMPACT_CMD_RE.test(text.trim());
}

/**
 * Unicode-safe slice that never leaves an unpaired UTF-16 surrogate at either end.
 */
export function safeSlice(text, maxUnits) {
  if (typeof text !== 'string' || maxUnits <= 0) return '';
  let end = Math.min(text.length, maxUnits);
  if (end < text.length && /[\uD800-\uDBFF]/.test(text[end - 1]) && /[\uDC00-\uDFFF]/.test(text[end])) {
    end--;
  }
  const slice = text.slice(0, end);
  return typeof slice.toWellFormed === 'function' ? slice.toWellFormed() : slice.replace(/[\uD800-\uDFFF]/gu, '\uFFFD');
}

export function truncateText(text, maxUnits, ellipsis = '…') {
  if (typeof text !== 'string' || !text) return '';
  if (text.length <= maxUnits) return safeSlice(text, maxUnits);
  if (maxUnits <= ellipsis.length) return safeSlice(ellipsis, maxUnits);
  return safeSlice(text, maxUnits - ellipsis.length).trimEnd() + ellipsis;
}

function sensitive(name) {
  return SYSTEM_BLOCK_TAGS.has(name) || name.endsWith('memory_cue');
}

function isTagNameChar(code) {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code === 45 // -
  );
}

// Unknown markup stays in plain text. Never jump over another '<' while
// parsing attributes. A recognized but malformed boundary poisons the tail.
function parseTagAt(text, start) {
  const closing = text[start + 1] === '/';
  const begin = start + (closing ? 2 : 1);
  let i = begin;
  while (isTagNameChar(text.charCodeAt(i))) i++;
  if (i === begin) return null;
  const name = text.slice(begin, i).toLowerCase();
  const system = sensitive(name);
  if (!system && name !== 'user_request') return null;
  const invalid = system ? { invalid: true } : null;
  if (!/[\s/>]/.test(text[i] || '')) return invalid;
  let quote = '';
  for (; i < text.length && i - start < 512; i++) {
    const ch = text[i];
    if (ch === '<') return invalid;
    if (quote) {
      if (ch === quote) quote = '';
    } else if (ch === '>') {
      return { name, closing, selfClosing: text[i - 1] === '/', end: i + 1 };
    } else if (closing && !/\s/.test(ch)) {
      return invalid;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    }
  }
  return invalid;
}

function scanSystemWrappers(raw, { preferUserRequest = true } = {}) {
  if (typeof raw !== 'string' || !raw) return '';
  const text = safeSlice(raw, MAX_SCAN_CHARS);
  const stack = [];
  const depths = new Map();
  const plain = [];
  const requests = [];
  let userDepth = 0;
  let sawRequest = false;
  let chunkStart = 0;
  let cursor = 0;
  const emit = (piece) => {
    if (stack.length) return;
    plain.push(piece);
    if (userDepth) requests.push(piece);
  };
  const flushPlain = (end) => {
    if (end > chunkStart && !stack.length) emit(text.slice(chunkStart, end));
  };
  const markerOffset = LEAD_IN_PREFIX.indexOf('<');
  while (cursor < text.length) {
    const lt = text.indexOf('<', cursor);
    if (lt < 0) break;
    cursor = lt + 1;
    // Compare only the fixed window around this marker. Never rescan a
    // growing plain-text prefix or use offsets from a Unicode-folded string.
    const start = lt - markerOffset;
    const end = start + LEAD_IN_PREFIX.length;
    if (!stack.length && start >= chunkStart && text.slice(start, end).toLowerCase() === LEAD_IN_PREFIX) {
      flushPlain(start);
      cursor = chunkStart = end;
      continue;
    }
    const tag = parseTagAt(text, lt);
    if (!tag) continue;
    flushPlain(lt);
    if (tag.invalid) {
      chunkStart = text.length;
      break;
    }
    cursor = chunkStart = tag.end;
    const { name, closing, selfClosing } = tag;
    if (name === 'user_request') {
      if (stack.length) continue;
      if (!closing && !selfClosing) {
        sawRequest = true;
        userDepth++;
        if (requests.length) requests.push('\n');
      } else if (closing && userDepth) {
        userDepth--;
      }
      plain.push(' ');
      continue;
    }
    const depth = depths.get(name) || 0;
    if (closing && depth) {
      // A crossed close must never pop an unrelated, still private block.
      if (stack.at(-1) !== name) {
        chunkStart = text.length;
        break;
      }
      stack.pop();
      depths.set(name, depth - 1);
    } else if (!closing && !selfClosing) {
      stack.push(name);
      depths.set(name, depth + 1);
    }
    emit(' ');
  }
  flushPlain(text.length);
  return preferUserRequest && sawRequest ? requests.join('') : plain.join('');
}

export function stripSystemWrappers(raw) {
  return scanSystemWrappers(raw);
}

// Only a complete outer summary on a checkpoint row can supply summary text.
// Nested summaries and all such wrappers on ordinary progress rows stay private.
export function stripWrapperNoiseKeepBody(raw, checkpoint = false) {
  if (typeof raw !== 'string') return '';
  let text = raw;
  if (checkpoint) {
    text = raw.trim();
    const tag = text.startsWith('<') && parseTagAt(text, 0);
    const close = '</context_summary>';
    if (tag?.name === 'context_summary' && !tag.closing && !tag.selfClosing &&
        text.slice(-close.length).toLowerCase() === close) {
      text = text.slice(tag.end, -close.length);
    }
  }
  return scanSystemWrappers(text, { preferUserRequest: false });
}

/**
 * Reads up to `maxBytes` from the tail of an already-opened regular file descriptor.
 * Checks the preceding byte so exact line-boundary tails never drop their first complete row,
 * and drops partial leading lines at raw byte boundaries before UTF-8 decoding.
 */
export function readTailUtf8FromFd(fd, fileBytes, maxBytes) {
  if (fileBytes <= 0) {
    return { text: '', partial: false, fileBytes: 0 };
  }
  if (fileBytes <= maxBytes) {
    const buf = Buffer.allocUnsafe(fileBytes);
    let offset = 0;
    while (offset < fileBytes) {
      const n = fs.readSync(fd, buf, offset, fileBytes - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return {
      text: buf.subarray(0, offset).toString('utf8'),
      partial: false,
      fileBytes,
    };
  }

  const startOffset = fileBytes - maxBytes;
  // Read 1 extra sentinel byte before startOffset to check whether startOffset aligns with '\n'
  const readStart = startOffset - 1;
  const totalWant = maxBytes + 1;
  const buf = Buffer.allocUnsafe(totalWant);
  let got = 0;
  while (got < totalWant) {
    const n = fs.readSync(fd, buf, got, totalWant - got, readStart + got);
    if (n <= 0) break;
    got += n;
  }
  const prevByte = got > 0 ? buf[0] : 0;
  let payload = got > 1 ? buf.subarray(1, got) : Buffer.alloc(0);

  if (prevByte !== 0x0a) {
    const firstNl = payload.indexOf(0x0a);
    payload = firstNl >= 0 ? payload.subarray(firstNl + 1) : Buffer.alloc(0);
  }

  return {
    text: payload.toString('utf8'),
    partial: true,
    fileBytes,
  };
}

/**
 * Unified JSONL row parser used by both state summaries and fork handoff.
 * - Normalizes numeric and numeric-string step_index identically.
 * - Deduplicates repeated step_index keeping the latest row.
 * - When all rows have step_index, orders by step_index ascending;
 *   when rows have mixed indexed/unindexed entries, preserves exact file order
 *   so unindexed tail entries never sort ahead of indexed checkpoints.
 */
export function parseTranscriptRowsFromText(text) {
  const lines = text.split(/\r?\n/);
  const entries = [];
  const idxToPos = new Map();
  let allIndexed = true;
  let validRowCount = 0;
  let skippedLines = 0;

  for (const line of lines) {
    if (!line.trim()) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      skippedLines++;
      continue;
    }
    if (!isPlainObject(obj)) {
      skippedLines++;
      continue;
    }
    validRowCount++;
    const stepIdx = nonNegInt(obj.step_index);
    if (stepIdx === null) {
      allIndexed = false;
      entries.push({ stepIdx: null, seq: entries.length, obj });
    } else {
      if (idxToPos.has(stepIdx)) entries[idxToPos.get(stepIdx)] = null;
      const pos = entries.length;
      idxToPos.set(stepIdx, pos);
      entries.push({ stepIdx, seq: pos, obj });
    }
  }

  const rows = entries.filter(Boolean);
  if (allIndexed && rows.length > 1) {
    rows.sort((a, b) => a.stepIdx - b.stepIdx);
  }

  return {
    rows,
    validRowCount,
    skippedLines,
  };
}
