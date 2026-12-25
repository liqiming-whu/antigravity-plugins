import { StringDecoder } from 'node:string_decoder';
import { isValidConversationId, resolveDataDir, writeActiveSession } from './state.mjs';

const MAX_STDIN_BYTES = 512 * 1024;
const STDIN_TIMEOUT_MS = 1500;

const FIELDS = new Map([
  ['conversationId', 'conversationId'], ['conversation_id', 'conversationId'],
  ['transcriptPath', 'transcriptPath'], ['transcript_path', 'transcriptPath'],
  ['workspacePaths', 'workspacePaths'], ['workspace_paths', 'workspacePaths'],
  ['artifactDirectoryPath', 'artifactDirectoryPath'], ['hookEventName', 'hookEventName'], ['cwd', 'cwd'],
]);

// Streaming projection of the root object. Ignore nested keys even inside
// arrays, and skip large strings without retaining their contents.
function fieldScanner() {
  const result = {};
  let depth = 0;
  let phase = 'root';
  let field = null;
  let workspace = false;
  let inString = false;
  let escaped = false;
  let token = null;
  let done = false;

  function endString() {
    let value;
    if (token !== null) {
      try { value = JSON.parse(token + '"'); } catch { /* ignore invalid token */ }
    }
    if (depth === 1 && phase === 'key') {
      field = FIELDS.get(value);
      phase = 'colon';
    } else if (depth === 1 && phase === 'value') {
      if (field && field !== 'workspacePaths' && typeof value === 'string') result[field] = value;
      phase = 'separator';
    } else if (workspace && depth === 2 && typeof value === 'string' && result.workspacePaths.length < 8) {
      result.workspacePaths.push(value);
    }
    token = null;
  }

  function feed(text) {
    for (let i = 0; i < text.length && !done; i++) {
      const ch = text[i];
      if (inString) {
        if (!escaped && ch === '"') {
          inString = false;
          endString();
        } else {
          if (token !== null) token = token.length < 8192 ? token + ch : null;
          escaped = !escaped && ch === '\\';
        }
      } else if (phase === 'root') {
        if (/\s/.test(ch)) continue;
        if (ch !== '{') { done = true; break; }
        depth = 1;
        phase = 'key';
      } else if (ch === '"') {
        inString = true;
        escaped = false;
        token = (depth === 1 && (phase === 'key' || field)) || (workspace && depth === 2) ? '"' : null;
      } else if (ch === '{' || ch === '[') {
        if (depth === 1) {
          workspace = ch === '[' && field === 'workspacePaths' && phase === 'value';
          if (workspace) result.workspacePaths = [];
          phase = 'separator';
        }
        depth++;
      } else if (ch === '}' || ch === ']') {
        depth--;
        if (depth === 1) workspace = false;
        if (depth === 0) done = true;
      } else if (depth === 1 && ch === ',') {
        phase = 'key';
        field = null;
      } else if (depth === 1 && ch === ':' && phase === 'colon') {
        phase = 'value';
      }
    }
  }
  return { feed, result };
}

function readStdinBounded() {
  return new Promise((resolve) => {
    const scanner = fieldScanner();
    const decoder = new StringDecoder('utf8');
    let small = '';
    let bytes = 0;
    let done = false;
    function onData(chunk) {
      const text = decoder.write(chunk);
      bytes += chunk.length;
      small = bytes <= MAX_STDIN_BYTES ? small + text : '';
      scanner.feed(text);
    }
    function finish() {
      if (done) return;
      done = true;
      clearTimeout(timer);
      process.stdin.off('data', onData);
      process.stdin.destroy();
      scanner.feed(decoder.end());
      if (bytes <= MAX_STDIN_BYTES) {
        try { JSON.parse(small); } catch { return resolve({}); }
      }
      resolve(scanner.result);
    }
    const timer = setTimeout(finish, STDIN_TIMEOUT_MS);
    process.stdin.on('data', onData);
    process.stdin.once('end', finish);
    process.stdin.once('error', finish);
    process.stdin.once('close', finish);
    if (process.stdin.readableEnded) finish();
  });
}

function safeWriteEmptyJson() {
  process.stdout.on('error', () => {
    // Ignore EPIPE when host closes hook stdout early
  });
  try {
    if (!process.stdout.destroyed && process.stdout.writable) {
      process.stdout.write('{}\n', () => {});
    }
  } catch {
    // ignore synchronous write failure
  }
}

async function main() {
  const updatedAtMs = performance.timeOrigin;
  const payload = await readStdinBounded();
  if (isValidConversationId(payload.conversationId)) {
    writeActiveSession(resolveDataDir(process.env), { ...payload, updatedAtMs });
  }
  safeWriteEmptyJson();
}

main()
  .catch(() => {
    safeWriteEmptyJson();
  })
  .finally(() => {
    process.exitCode = 0;
  });
