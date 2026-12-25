import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { EventEmitter, once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import fs from 'node:fs';
import { copyToSystemClipboard } from '../src/clipboard.mjs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { buildCompactCommand, buildForkHandoff } from '../src/handoff.mjs';
import {
  createCompactForkServer,
  loadPanelHtml,
  MAX_STDIO_LINE_BYTES,
  MCP_APPS_EXTENSION_ID,
  PANEL_APP_MIME_TYPE,
  PANEL_APP_URI,
  SUPPORTED_PROTOCOL_VERSIONS,
} from '../src/mcp-server.mjs';
import {
  discoverRecentSessions,
  readActiveSession,
  readPrefs,
  openTrustedTranscript,
  resolveBrainRoots,
  verifyTrustedTranscriptPath,
  resolveDataDir,
  resolveTargetSession,
  writeActiveSession,
  writePrefs,
} from '../src/state.mjs';
import { readTailUtf8FromFd, stripSystemWrappers } from '../src/text-utils.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, '..');

const testDirectories = new Set();
function makeTempDir(prefix = 'compact-fork-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  testDirectories.add(dir);
  return dir;
}

const isolatedHome = makeTempDir();
test.after(() => {
  fs.rmSync(isolatedHome, { recursive: true, force: true, maxRetries: 3 });
  const remaining = [...testDirectories].filter((dir) => fs.existsSync(dir));
  for (const dir of remaining) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  assert.equal(remaining.length, 0, 'test fixture cleanup was incomplete');
});
const BASE_ENV = {
  ...process.env, HOME: isolatedHome, USERPROFILE: isolatedHome,
  COMPACT_FORK_DATA_DIR: path.join(isolatedHome, 'plugin_data', 'compact-fork'),
  COMPACT_FORK_BRAIN_ROOT: path.join(isolatedHome, 'brain'),
  COMPACT_FORK_ALL_CLIENTS: '0', COMPACT_FORK_DEV_PANEL: '0',
};
const A = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
const B = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
const INIT = { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'fixture' } };
const INITIALIZED = { jsonrpc: '2.0', method: 'notifications/initialized' };
const request = (method, params, id = 1) => ({ jsonrpc: '2.0', id, method, params });
const executable = (name) => path.join(PLUGIN_ROOT, 'src', name + '.mjs');
const fixture = (t) => {
  const dir = makeTempDir();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));
  return dir;
};

function createFakeTranscript(brainRoot, cid, rows, fileName = 'transcript.jsonl') {
  const logsDir = path.join(brainRoot, cid, '.system_generated', 'logs');
  fs.mkdirSync(logsDir, { recursive: true });
  const filePath = path.join(logsDir, fileName);
  const body = rows.map((r) => JSON.stringify(r)).join('\n') + '\n';
  fs.writeFileSync(filePath, body, 'utf8');
  return filePath;
}

function tryCreateSymlink(target, linkPath, type) {
  try {
    fs.symlinkSync(target, linkPath, type);
    return true;
  } catch {
    return false;
  }
}

test('buildCompactCommand generates slashCommand chip syntax for normal & extreme in zh/en', () => {
  for (const mode of ['normal', 'extreme']) {
    for (const lang of ['zh', 'en']) {
      const res = buildCompactCommand({ mode, lang });
      assert.equal(res.ok, true);
      assert.equal(res.mode, mode);
      assert.equal(res.lang, lang);
      assert.ok(res.command.startsWith('[/compact](slashCommand;compact) '));
    }
  }
  assert.notEqual(
    buildCompactCommand({ mode: 'normal', lang: 'zh' }).command,
    buildCompactCommand({ mode: 'extreme', lang: 'zh' }).command,
  );
  const fallback = buildCompactCommand({ mode: 'bogus', lang: 'fr' });
  assert.equal(fallback.mode, 'normal');
  assert.equal(fallback.lang, 'zh');
});

test('stripSystemWrappers isolates nested/unclosed/attributed tags linearly without ReDoS', () => {
  // Nested USER_REQUEST inside SYSTEM_MESSAGE must never leak
  assert.equal(
    stripSystemWrappers('<SYSTEM_MESSAGE><USER_REQUEST>secret internal</USER_REQUEST></SYSTEM_MESSAGE>').trim(),
    '',
  );
  // Attributed ADDITIONAL_METADATA and unclosed USER_SETTINGS_CHANGE must be dropped fail-closed
  assert.equal(
    stripSystemWrappers(
      '<USER_REQUEST>Real task</USER_REQUEST><ADDITIONAL_METADATA ver="2">hidden</ADDITIONAL_METADATA><USER_SETTINGS_CHANGE>unclosed leak',
    ).trim(),
    'Real task',
  );
  // Nested same-name SYSTEM_MESSAGE
  assert.equal(
    stripSystemWrappers(
      'Before <SYSTEM_MESSAGE>outer <SYSTEM_MESSAGE>inner</SYSTEM_MESSAGE> still outer</SYSTEM_MESSAGE> After',
    )
      .replace(/\s+/g, ' ')
      .trim(),
    'Before After',
  );
  // Unclosed memory cue fails closed
  assert.equal(
    stripSystemWrappers('Hello <fixture_memory_cue trust="untrusted">leaked memory without close').trim(),
    'Hello',
  );
  // Performance check: 4000 unclosed tags must stay linear (< 80ms)
  const manyUnclosed = '<SYSTEM_MESSAGE>'.repeat(4000) + 'payload';
  const t0 = performance.now();
  const out = stripSystemWrappers(manyUnclosed);
  const elapsed = performance.now() - t0;
  assert.equal(out.trim(), '');
  assert.ok(elapsed < 80, `stripSystemWrappers took too long: ${elapsed}ms`);
});

test('buildForkHandoff handles paths, CJK, #L1-L2., domains, /compact-fork, noise filtering, checkpoints, and recency', () => {
  const tmp = makeTempDir();
  try {
    const brainRoot = path.join(tmp, 'brain');
    const cid = '11111111-2222-3333-4444-555555555555';
    const tp = createFakeTranscript(brainRoot, cid, [
      {
        step_index: 0,
        type: 'CORTEX_STEP_TYPE_USER_INPUT',
        content:
          '<USER_REQUEST>/compact-fork initial request</USER_REQUEST>' +
          '<ADDITIONAL_METADATA ver="1">meta</ADDITIONAL_METADATA>' +
          '<USER_SETTINGS_CHANGE>Model changed</USER_SETTINGS_CHANGE>' +
          'The following is a <SYSTEM_MESSAGE> not actually sent by the user.\n' +
          '<SYSTEM_MESSAGE>Noise: C:/early/startup/noise0.mjs</SYSTEM_MESSAGE>',
      },
      {
        step_index: 1,
        type: 'CORTEX_STEP_TYPE_USER_INPUT',
        content: '[/compact](slashCommand;compact) 请进行常规压缩',
      },
      {
        step_index: 2,
        type: 'CORTEX_STEP_TYPE_USER_INPUT',
        content: '/compact summarize now',
      },
      {
        step_index: 3,
        type: 'CORTEX_STEP_TYPE_CHECKPOINT',
        content: '<CONTEXT_SUMMARY>Checkpoint summary.<ADDITIONAL_METADATA>strip me</ADDITIONAL_METADATA></CONTEXT_SUMMARY>',
      },
      // Empty checkpoint after real checkpoint must NOT wipe out active context
      {
        step_index: 4,
        type: 'CORTEX_STEP_TYPE_CHECKPOINT',
        content: '   ',
      },
      {
        step_index: 5,
        type: 'CORTEX_STEP_TYPE_USER_INPUT',
        content: 'Check paths and sync configs',
      },
      {
        // Independent row containing internal transcript.jsonl noise (not overwritten by duplicate step_index)
        step_index: 6,
        type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
        content:
          'Ignore http://127.0.0.1:8080/x, example.org/a.html, and ' +
          'C:/Users/example/.gemini/antigravity/brain/11111111-2222-3333-4444-555555555555/.system_generated/logs/transcript.jsonl. ' +
          'Keep D:/目录/好.md#L1-L2. and src/a.ts#L1-L2 and src/中文.md and src\\b.ts and file:///home/dev/a.py and C:/Users/example/.gemini/config/（及说明）。',
      },
      {
        step_index: 7,
        type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
        content:
          'Progress update <SYSTEM_MESSAGE>must strip</SYSTEM_MESSAGE> for [panel.html](file:///D:/fixture/project/src/panel.html#L10-L20).',
        tool_calls: [
          {
            name: 'edit',
            args: {
              Path: 'C:\\Program Files\\App\\main.exe',
              extra: 'D:\\fixture\\project\\src\\mcp-server.mjs`',
            },
          },
        ],
      },
    ]);

    const res = buildForkHandoff(tp, {
      mode: 'normal',
      lang: 'zh',
      conversationId: cid,
      customNote: '保留这条备注 🎯',
    });
    assert.equal(res.ok, true);
    assert.equal(res.title, '/compact-fork initial request');
    assert.equal(res.userRequestsCount, 2);
    assert.doesNotMatch(res.prompt, /Model changed/);
    assert.doesNotMatch(res.prompt, /strip me/);
    assert.doesNotMatch(res.prompt, /must strip/);
    assert.doesNotMatch(res.prompt, /slashCommand;compact/);
    assert.match(res.prompt, /Checkpoint summary\./);
    assert.match(res.prompt, /保留这条备注 🎯/);

    const filesSection = res.prompt.match(/## 关键文件路径\n([\s\S]*?)\n\n##/)?.[1] || '';
    assert.doesNotMatch(filesSection, /127\.0\.0\.1/);
    assert.doesNotMatch(filesSection, /example\.org/);
    assert.doesNotMatch(filesSection, /transcript\.jsonl/);
    assert.doesNotMatch(filesSection, /#L1-L2/);
    assert.doesNotMatch(filesSection, /（及/);
    assert.doesNotMatch(filesSection, /noise0\.mjs/);
    assert.match(filesSection, /`C:\/Program Files\/App\/main\.exe`/);
    assert.match(filesSection, /`D:\/fixture\/project\/src\/mcp-server\.mjs`/);
    assert.match(filesSection, /`D:\/fixture\/project\/src\/panel\.html`/);
    assert.match(filesSection, /`D:\/目录\/好\.md`/);
    assert.match(filesSection, /`src\/a\.ts`/);
    assert.match(filesSection, /`src\/中文\.md`/);
    assert.match(filesSection, /`src\/b\.ts`/);
    assert.match(filesSection, /`\/home\/dev\/a\.py`/);
    assert.match(filesSection, /`C:\/Users\/example\/\.gemini\/config`/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('buildForkHandoff preserves customNote/nextStep under budget, handles recency dedup, mixed step_index, surrogate pairs, dots perf, and empty transcripts', () => {
  const tmp = makeTempDir();
  try {
    const brainRoot = path.join(tmp, 'brain');
    const cid = '22222222-3333-4444-5555-666666666666';

    // 1. Long transcript with emoji surrogates + 8000 trailing dots + repeated A->B->C->D->A requests
    const longEmoji = '🚀'.repeat(400);
    const longDots = 'src/foo.js' + '.'.repeat(8000);
    const rows = [
      { step_index: 100, type: 'USER_INPUT', content: 'Request A repeated' },
      { step_index: 101, type: 'USER_INPUT', content: 'Request B ' + longEmoji },
      { step_index: 102, type: 'USER_INPUT', content: 'Request C ' + longEmoji },
      { step_index: 103, type: 'USER_INPUT', content: 'Request D ' + longEmoji },
      { step_index: 104, type: 'USER_INPUT', content: 'Request A repeated' },
      { step_index: 105, type: 'CHECKPOINT', content: 'Long checkpoint ' + longEmoji },
      // Unindexed row AFTER step_index=105 must stay AFTER checkpoint (M-12)
      {
        type: 'PLANNER_RESPONSE',
        content: `Post-checkpoint unindexed progress ${longDots} ${longEmoji}`,
        tool_calls: Array.from({ length: 20 }, (_, i) => ({ path: `D:/fixture/long/dir_${'x'.repeat(60)}/file_${i}.mjs` })),
      },
    ];
    const tp = createFakeTranscript(brainRoot, cid, rows);

    const t0 = performance.now();
    const normal = buildForkHandoff(tp, {
      mode: 'normal',
      lang: 'zh',
      conversationId: cid,
      customNote: 'CRITICAL_CUSTOM_NOTE_MUST_SURVIVE 🎉',
    });
    const extreme = buildForkHandoff(tp, {
      mode: 'extreme',
      lang: 'en',
      conversationId: cid,
      customNote: 'CRITICAL_EXTREME_NOTE_MUST_SURVIVE 🎉',
    });
    const elapsed = performance.now() - t0;
    assert.ok(elapsed < 150, `Handoff generation too slow on 8000 dots: ${elapsed}ms`);

    for (const [label, r, maxLen, note] of [
      ['normal', normal, 6000, 'CRITICAL_CUSTOM_NOTE_MUST_SURVIVE 🎉'],
      ['extreme', extreme, 2600, 'CRITICAL_EXTREME_NOTE_MUST_SURVIVE 🎉'],
    ]) {
      assert.equal(r.ok, true, `${label} should succeed`);
      assert.ok(r.prompt.length <= maxLen, `${label} exceeded budget: ${r.prompt.length}`);
      assert.equal(r.prompt.isWellFormed(), true, `${label} must have well-formed UTF-16 surrogates`);
      assert.ok(r.prompt.includes(note), `${label} must preserve customNote`);
      assert.match(r.prompt, /## (?:接续指令|Next Step)/, `${label} must preserve final instruction`);
      // Verify fileCount matches actual bullet count in emitted prompt
      const fileBlock = r.prompt.match(/## (?:关键文件路径|Key Files)\n([\s\S]*?)\n\n##/)?.[1] || '';
      const bullets = fileBlock ? fileBlock.split('\n').filter((l) => l.startsWith('- `')).length : 0;
      assert.equal(r.fileCount, bullets, `${label} fileCount must equal emitted bullets`);
    }

    // Extreme recency dedup: A->B->C->D->A keeps C, D, A (latest A retained!)
    assert.match(extreme.prompt, /Request A repeated/);
    assert.match(extreme.prompt, /Post-checkpoint unindexed progress/);

    // 2. Empty / metadata-only transcript must fail cleanly instead of generating an empty fork
    const emptyCid = '33333333-3333-3333-3333-333333333333';
    const emptyTp = createFakeTranscript(brainRoot, emptyCid, [{}]);
    const emptyRes = buildForkHandoff(emptyTp, { conversationId: emptyCid });
    assert.equal(emptyRes.ok, false);

    // 3. Exact line-boundary tail read must NOT drop its first complete row (M-13)
    const boundaryFile = path.join(tmp, 'boundary.jsonl');
    const row1 = JSON.stringify({ step_index: 0, type: 'USER_INPUT', content: 'FIRST_ROW' }) + '\n';
    const row2 = JSON.stringify({ step_index: 1, type: 'USER_INPUT', content: 'SECOND_ROW_EXACT' }) + '\n';
    fs.writeFileSync(boundaryFile, row1 + row2, 'utf8');
    const fd = fs.openSync(boundaryFile, 'r');
    try {
      const exactLen = Buffer.byteLength(row2, 'utf8');
      const totalLen = Buffer.byteLength(row1 + row2, 'utf8');
      const tail = readTailUtf8FromFd(fd, totalLen, exactLen);
      assert.equal(tail.partial, true);
      assert.equal(tail.text, row2);
    } finally {
      fs.closeSync(fd);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('state isolation: UUID switch drops old path, stale hook yields to newer session, symlink/out-of-root rejected, writePrefs propagates error', () => {
  const tmp = makeTempDir();
  try {
    const brainRoot = path.join(tmp, 'brain');
    const dataDir = path.join(tmp, 'plugin_data', 'compact-fork');
    const env = { COMPACT_FORK_DATA_DIR: dataDir, COMPACT_FORK_BRAIN_ROOT: brainRoot };

    const cidA = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
    const cidB = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
    const cidC = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
    const tpA = createFakeTranscript(brainRoot, cidA, [{ step_index: 0, type: 'USER_INPUT', content: 'Session A' }]);
    const tpB = createFakeTranscript(brainRoot, cidB, [{ step_index: 0, type: 'USER_INPUT', content: 'Session B' }]);

    // H-02: Switch active session from A (with path) to C (without transcript) must NOT inherit A's transcriptPath
    assert.equal(writeActiveSession(dataDir, { conversationId: cidA, transcriptPath: tpA }), true);
    assert.equal(writeActiveSession(dataDir, { conversationId: cidC }), true);
    const activeAfterSwitch = readActiveSession(dataDir);
    assert.equal(activeAfterSwitch.conversationId, cidC);
    assert.equal(activeAfterSwitch.transcriptPath, null);
    const resC = resolveTargetSession({ conversationId: cidC, dataDir, env });
    assert.equal(resC.ok, false);

    // Malformed non-string conversationId in active-session.json must safely return null without throwing
    fs.writeFileSync(path.join(dataDir, 'active-session.json'), JSON.stringify({ conversationId: 12345 }), 'utf8');
    assert.equal(readActiveSession(dataDir), null);

    // H-03: Out-of-root transcriptPath in active-session.json must be rejected
    const outsideFile = path.join(tmp, 'outside.txt');
    fs.writeFileSync(outsideFile, JSON.stringify({ step_index: 0, type: 'USER_INPUT', content: 'SECRET' }) + '\n');
    fs.writeFileSync(
      path.join(dataDir, 'active-session.json'),
      JSON.stringify({ conversationId: cidC, transcriptPath: outsideFile, updatedAtMs: Date.now() }),
      'utf8',
    );
    const outsideRes = resolveTargetSession({ conversationId: cidC, dataDir, env });
    assert.equal(outsideRes.ok, false);

    // H-03: Symlinked UUID directory (when OS permits symlink/junction creation) must be rejected
    const cidSym = 'dddddddd-dddd-dddd-dddd-dddddddddddd';
    const symDir = path.join(brainRoot, cidSym);
    if (tryCreateSymlink(path.join(brainRoot, cidA), symDir, 'junction')) {
      const symRes = resolveTargetSession({ conversationId: cidSym, dataDir, env });
      assert.equal(symRes.ok, false);
    }

    // H-04: Stale hook for A must yield when B has a much newer mtime
    const tOld = new Date(Date.now() - 60_000);
    const tNew = new Date(Date.now() + 5_000);
    fs.utimesSync(tpA, tOld, tOld);
    fs.utimesSync(tpB, tNew, tNew);
    fs.writeFileSync(
      path.join(dataDir, 'active-session.json'),
      JSON.stringify({ conversationId: cidA, transcriptPath: tpA, updatedAtMs: tOld.getTime() }),
      'utf8',
    );
    const freshTarget = resolveTargetSession({ dataDir, env });
    assert.equal(freshTarget.ok, true);
    assert.equal(freshTarget.conversationId, cidB);
    assert.equal(freshTarget.hookStale, true);

    // M-07: writePrefs failure propagation (when prefs.json is an existing directory)
    const badDataDir = path.join(tmp, 'bad_data');
    fs.mkdirSync(path.join(badDataDir, 'prefs.json'), { recursive: true });
    const prefFail = writePrefs(badDataDir, { lang: 'en' });
    assert.equal(prefFail.ok, false);

    // A payload path alone cannot redirect Hook state away from the MCP server.
    const config = { COMPACT_FORK_PLUGIN_DATA: '${PLUGIN_DATA}', COMPACT_FORK_BRAIN_ROOT: brainRoot };
    assert.equal(resolveDataDir(config, { artifactDirectoryPath: path.join(tmp, 'other', 'brain', cidA) }), dataDir);
    assert.equal(resolveDataDir(config), dataDir);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('hook.mjs handles open stdin timeout exit, broken stdout EPIPE exit 0, and oversized payload recovery', async () => {
  const tmp = makeTempDir();
  try {
    const dataDir = path.join(tmp, 'plugin_data', 'compact-fork');
    const cid = 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee';

    // 1. Oversized (>512 KiB) payload recovers conversationId cleanly
    const bigPayload = JSON.stringify({
      hookEventName: 'PreInvocation',
      conversationId: cid,
      lastUserInput: 'x'.repeat(600 * 1024),
    });
    const procBig = spawnSync(process.execPath, [path.join(PLUGIN_ROOT, 'src', 'hook.mjs')], {
      timeout: 5000, input: bigPayload,
      encoding: 'utf8',
      env: { ...BASE_ENV, COMPACT_FORK_DATA_DIR: dataDir },
    });
    assert.equal(procBig.status, 0);
    assert.equal(procBig.stdout.trim(), '{}');
    assert.equal(readActiveSession(dataDir)?.conversationId, cid);

    // 2. Open stdin does NOT hang forever — exits cleanly right after timeout
    const child = spawn(process.execPath, [path.join(PLUGIN_ROOT, 'src', 'hook.mjs')], {
      env: { ...BASE_ENV, COMPACT_FORK_DATA_DIR: dataDir },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    child.stdin.write('{'); // incomplete JSON and keep stdin open
    const exitCode = await new Promise((resolveExit, rejectExit) => {
      const guard = setTimeout(() => {
        child.kill('SIGKILL');
        rejectExit(new Error('hook.mjs hung with open stdin'));
      }, 4000);
      child.on('exit', (code) => {
        clearTimeout(guard);
        resolveExit(code);
      });
    });
    assert.equal(exitCode, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('MCP server enforces lifecycle, non-UI isolation, strict args, aux_pane-only entrypoint, dev override boundary, and 100-burst zero-drop stdio', async () => {
  const tmp = makeTempDir();
  try {
    const brainRoot = path.join(tmp, 'brain');
    const dataDir = path.join(tmp, 'plugin_data', 'compact-fork');
    const cid = 'ffffffff-ffff-ffff-ffff-ffffffffffff';
    const tp = createFakeTranscript(brainRoot, cid, [
      { step_index: 0, type: 'USER_INPUT', content: 'Private Session Title' },
      { step_index: 1, type: 'PLANNER_RESPONSE', content: 'Updated src/mcp-server.mjs cleanly.' },
    ]);
    writeActiveSession(dataDir, { conversationId: cid, transcriptPath: tp });

    const env = { COMPACT_FORK_DATA_DIR: dataDir, COMPACT_FORK_BRAIN_ROOT: brainRoot };

    // 1. M-02: 2025-03-26 batch version must not be advertised
    assert.equal(SUPPORTED_PROTOCOL_VERSIONS.includes('2025-03-26'), false);

    // 2. M-01 + H-01: Lifecycle enforcement & strict non-UI isolation
    const nonUi = createCompactForkServer({ dataDir, env });
    const preInit = await nonUi.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    assert.equal(preInit.error.code, -32002);

    const initNonUi = await nonUi.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'initialize',
      params: INIT,
    });
    assert.equal(initNonUi.result.protocolVersion, '2025-11-25');

    // Duplicate initialize must be rejected (cannot upgrade to UI mid-session)
    const dupInit = await nonUi.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'initialize',
      params: {
        ...INIT,
        capabilities: { extensions: { [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] } } },
      },
    });
    assert.equal(dupInit.error.code, -32600);

    await nonUi.handleMessage(INITIALIZED);
    // H-01: Non-UI compact_fork_open must NOT return any session titles or structuredContent
    const openNonUi = await nonUi.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'compact_fork_open', arguments: {} },
    });
    assert.equal(openNonUi.result.structuredContent, undefined);
    assert.doesNotMatch(openNonUi.result.content[0].text, /Private Session Title/);
    assert.doesNotMatch(openNonUi.result.content[0].text, new RegExp(cid.slice(0, 8)));

    // 3. UI client checks: aux_pane ONLY, strict ID & arg validation
    const uiServer = createCompactForkServer({
      dataDir,
      env,
      copyToClipboard: async () => true,
    });
    await uiServer.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        ...INIT,
        capabilities: { extensions: { [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] } } },
      },
    });
    await uiServer.handleMessage(INITIALIZED);
    const listRes = await uiServer.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.equal(listRes.result.tools.length, 2);
    const openTool = listRes.result.tools.find((t) => t.name === 'compact_fork_open');
    const eps = openTool._meta['com.google.antigravity/ui'].entrypoints;
    assert.deepEqual(eps, [{ type: 'aux_pane', title: '压缩与 Fork' }]);
    const internal = listRes.result.tools.find((t) => t.name === 'compact_fork_rpc');
    assert.deepEqual(internal._meta.ui.visibility, ['app']);
    const resources = await uiServer.handleMessage(request('resources/list'));
    assert.deepEqual(resources.result.resources.map((item) => item.uri), [PANEL_APP_URI]);
    const panel = await uiServer.handleMessage(request('resources/read', { uri: PANEL_APP_URI }));
    assert.equal(panel.result.contents[0].mimeType, PANEL_APP_MIME_TYPE);

    // M-03: Invalid JSON-RPC IDs and bad params rejected
    for (const badId of [null, [1], { a: 1 }, 1.5, true]) {
      const r = await uiServer.handleMessage({ jsonrpc: '2.0', id: badId, method: 'ping' });
      assert.equal(r.error.code, -32600);
    }
    const badCidType = await uiServer.handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'compact_fork_rpc', arguments: { action: 'prepare_fork', payload: { conversationId: 123 } } },
    });
    assert.equal(badCidType.result.isError, true);
    const extraKey = await uiServer.handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'compact_fork_open', arguments: { unexpected: true } },
    });
    assert.equal(extraKey.error.code, -32602);

    // M-10: Dev panel override outside plugin root must be rejected
    const outsideHtml = path.join(tmp, 'evil.html');
    fs.writeFileSync(outsideHtml, '<html><body>outside</body></html>', 'utf8');
    assert.throws(() =>
      loadPanelHtml({ COMPACT_FORK_DEV_PANEL: '1', COMPACT_FORK_PANEL_HTML: outsideHtml }),
    );

    // 4. H-09 + L-03: Real stdio 100-burst zero-drop test + invalid UTF-8 rejection
    const burst = [
      JSON.stringify({ jsonrpc: '2.0', id: 'init', method: 'initialize', params: INIT }),
      JSON.stringify(INITIALIZED),
      ...Array.from({ length: 100 }, (_, i) => JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'ping' })),
    ].join('\n') + '\n';
    const proc = spawnSync(process.execPath, [path.join(PLUGIN_ROOT, 'src', 'mcp-server.mjs')], {
      env: BASE_ENV, timeout: 8000,
      input: burst,
      encoding: 'utf8',
    });
    assert.equal(proc.status, 0);
    const lines = proc.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.ok(lines.find((r) => r.id === 'init').result);
    assert.ok(lines.every((r) => r.result));
    assert.equal(lines.length, 101, `Expected 101 responses (init + 100 pings), got ${lines.length}`);
    const ids = new Set(lines.map((l) => l.id));
    assert.ok(ids.has('init'));
    for (let i = 1; i <= 100; i++) {
      assert.ok(ids.has(i), `Missing response for ping id=${i}`);
    }

    // Strict UTF-8 invalid byte sequence returns -32700
    const invalidUtf8 = Buffer.concat([Buffer.from([0xff, 0xfe, 0x0a])]);
    const procBadUtf8 = spawnSync(process.execPath, [path.join(PLUGIN_ROOT, 'src', 'mcp-server.mjs')], {
      env: BASE_ENV, timeout: 8000,
      input: invalidUtf8,
    });
    assert.equal(procBadUtf8.status, 0);
    const badUtf8Resp = JSON.parse(procBadUtf8.stdout.toString('utf8').trim());
    assert.equal(badUtf8Resp.error.code, -32700);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

function makePanel() {
  const html = fs.readFileSync(path.join(PLUGIN_ROOT, 'src', 'panel.html'), 'utf8');
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch);

  // Minimal DOM + host postMessage harness
  function makeElement(id) {
    const classes = new Set();
    const listeners = new Map();
    return {
      id,
      value: '',
      textContent: '',
      placeholder: '',
      disabled: false,
      children: [],
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        contains: (c) => classes.has(c),
      },
      set className(v) {
        classes.clear();
        String(v).split(/\s+/).filter(Boolean).forEach((x) => classes.add(x));
      },
      get className() {
        return Array.from(classes).join(' ');
      },
      set innerHTML(v) {
        if (v === '') this.children = [];
      },
      appendChild(child) {
        this.children.push(child);
      },
      addEventListener(evt, fn) {
        listeners.set(evt, fn);
      },
      dispatch(evt) {
        const fn = listeners.get(evt);
        return fn ? fn() : undefined;
      },
      setAttribute() {},
      focus() {},
      select() {},
      setSelectionRange() {},
      style: {},
    };
  }

  const ids = [
    'app', 'brandTitle', 'safeBadge', 'langBtn', 'refreshBtn',
    'compactTitle', 'compactSub', 'btnCompactNormal', 'compactNormalTitle', 'compactNormalDesc',
    'btnCompactExtreme', 'compactExtremeTitle', 'compactExtremeDesc',
    'compactPreviewRow', 'compactPreviewInput', 'btnRecopyCompact', 'compactFeedback',
    'forkTitle', 'forkSub', 'sessionLabel', 'sessionCount', 'sessionSelect', 'customNoteInput',
    'btnForkNormal', 'forkNormalTitle', 'forkNormalDesc', 'btnForkExtreme', 'forkExtremeTitle', 'forkExtremeDesc',
    'noMessageNotice', 'btnPreviewForkNormal', 'btnPreviewForkExtreme', 'forkFeedback',
    'forkPreviewBox', 'forkPreviewMeta', 'btnCopyForkPrompt', 'btnCloseForkPreview', 'forkPreviewText',
  ];
  const els = new Map(ids.map((id) => [id, makeElement(id)]));
  const msgListeners = [];
  const posted = [];
  let copiedClipboard = '';

  let failSend = false;
  const parentObj = {
    postMessage(msg, origin) {
      if (failSend && msg.method === 'ui/message') throw new Error('disconnected');
      posted.push({ msg, origin });
    },
  };
  const winObj = {
    parent: parentObj,
    addEventListener(evt, fn) {
      if (evt === 'message') msgListeners.push(fn);
    },
  };
  const docObj = {
    documentElement: { lang: 'zh-CN', scrollHeight: 420, style: { setProperty() {} }, setAttribute() {} },
    body: { appendChild() {}, removeChild() {} },
    getElementById: (id) => els.get(id),
    createElement: (tag) => makeElement(tag),
    execCommand: () => false,
  };
  const timers = new Set();
  const ctx = vm.createContext({
    window: winObj,
    document: docObj,
    navigator: {
      clipboard: {
        writeText: async (text) => {
          copiedClipboard = text;
        },
      },
    },
    setTimeout(fn) { timers.add(fn); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
    Promise,
    Map,
    Set,
    Object,
    Array,
    Date,
    Math,
    Number,
    String,
    Boolean,
    Error,
  });
  vm.runInContext(scriptMatch[1], ctx);

  const deliverFromHost = (data, origin = 'https://host.example') => {
    for (const fn of msgListeners) fn({ source: parentObj, origin, data });
  };
  const flush = () => new Promise((r) => setImmediate(r));
  const last = (method) => posted.findLast(({ msg }) => msg.method === method || msg.params?.arguments?.action === method)?.msg;
  const reply = async (msg, result, error) => {
    deliverFromHost({ jsonrpc: '2.0', id: msg.id, result, error });
    await flush();
  };
  const notify = (cid) => deliverFromHost({ jsonrpc: '2.0', method: 'ui/notifications/tool-result',
    params: { structuredContent: { preselectedConversationId: cid } } });
  const init = (overrides = {}) => reply(last('ui/initialize'), {
    protocolVersion: '2026-01-26', hostCapabilities: { serverTools: {}, message: { text: {} } }, ...overrides,
  });
  const el = (id) => els.get(id);
  const click = (id) => { el(id).dispatch('click'); };
  const state = (msg, selectedConversationId = A, ids = [A, B]) => reply(msg, {
    structuredContent: { ok: true, selectedConversationId, sessions: ids.map((conversationId) => ({ conversationId })) },
  });
  const prepare = (sourceConversationId = A, prompt = 'summary', extra = {}) => reply(last('prepare_fork'),
    { structuredContent: { ok: true, sourceConversationId, prompt, ...extra } });
  return { els, posted, deliverFromHost, flush, last, reply, notify, init, state, el, click, prepare,
    timeout: async () => { for (const timer of [...timers]) timer(); await flush(); },
    disconnect: () => { failSend = true; },
    copied: () => copiedClipboard, resetCopy: () => { copiedClipboard = ''; },
  };
}

test('panel ignores late A after B, clears stale preview and copies exact visible text', async () => {
  const { els, posted, deliverFromHost, flush, copied, resetCopy } = makePanel();

  // Complete ui/initialize
  const initMsg = posted.find((p) => p.msg.method === 'ui/initialize');
  assert.ok(initMsg);
  deliverFromHost({
    jsonrpc: '2.0',
    id: initMsg.msg.id,
    result: {
      protocolVersion: '2026-01-26',
      hostCapabilities: { serverTools: {}, message: { text: {} } },
      hostContext: { theme: 'dark' },
    },
  });
  await flush();

  // H-05: T1 initial get_state is in flight; T2 tool-result preselects B; T3 older get_state returns default A
  const getState1 = posted.find((p) => p.msg.method === 'tools/call' && p.msg.params.arguments.action === 'get_state');
  assert.ok(getState1);

  const cidA = '11111111-1111-1111-1111-111111111111';
  const cidB = '22222222-2222-2222-2222-222222222222';
  const sessionList = [
    { conversationId: cidA, shortId: '11111111', title: 'Session A', steps: 5, updatedAtMs: Date.now(), isHookActive: true },
    { conversationId: cidB, shortId: '22222222', title: 'Session B', steps: 8, updatedAtMs: Date.now(), isHookActive: false },
  ];

  // T2: tool-result arrives selecting B
  deliverFromHost({
    jsonrpc: '2.0',
    method: 'ui/notifications/tool-result',
    params: { structuredContent: { ok: true, preselectedConversationId: cidB, explicitError: null } },
  });
  await flush();
  const getState2 = posted.filter((p) => p.msg.method === 'tools/call' && p.msg.params.arguments.action === 'get_state')[1];
  assert.ok(getState2);

  // T2b: newer getState2 resolves with B
  deliverFromHost({
    jsonrpc: '2.0',
    id: getState2.msg.id,
    result: { structuredContent: { ok: true, lang: 'zh', selectedConversationId: cidB, sessions: sessionList } },
  });
  await flush();
  assert.equal(els.get('sessionSelect').value, cidB);

  // T3: stale getState1 resolves late with default A — MUST NOT overwrite B!
  deliverFromHost({
    jsonrpc: '2.0',
    id: getState1.msg.id,
    result: { structuredContent: { ok: true, lang: 'zh', selectedConversationId: cidA, sessions: sessionList } },
  });
  await flush();
  assert.equal(els.get('sessionSelect').value, cidB);

  // M-09: Preview B, switch to A -> preview must clear and copy must match visible textarea
  els.get('btnPreviewForkNormal').dispatch('click');
  await flush();
  const prepB = posted.findLast((p) => p.msg.method === 'tools/call' && p.msg.params.arguments.action === 'prepare_fork');
  deliverFromHost({
    jsonrpc: '2.0',
    id: prepB.msg.id,
    result: { structuredContent: { ok: true, sourceConversationId: cidB, shortId: '22222222', prompt: 'PROMPT_B', estimatedPromptTokens: 20 } },
  });
  await flush();
  assert.equal(els.get('forkPreviewText').value, 'PROMPT_B');

  els.get('sessionSelect').value = cidA;
  els.get('sessionSelect').dispatch('change');
  assert.equal(els.get('forkPreviewBox').classList.contains('hidden'), true);
  assert.equal(els.get('forkPreviewText').value, '');

  // H-06: ui/message returning { isError: true } MUST show error and expand preview (never success!)
  els.get('btnForkNormal').dispatch('click');
  await flush();
  const prepA = posted.findLast((p) => p.msg.method === 'tools/call' && p.msg.params.arguments.action === 'prepare_fork');
  deliverFromHost({
    jsonrpc: '2.0',
    id: prepA.msg.id,
    result: { structuredContent: { ok: true, sourceConversationId: cidA, shortId: '11111111', prompt: 'PROMPT_A', estimatedPromptTokens: 30 } },
  });
  await flush();
  const sendMsgReq = posted.findLast((p) => p.msg.method === 'ui/message');
  assert.ok(sendMsgReq);
  deliverFromHost({
    jsonrpc: '2.0',
    id: sendMsgReq.msg.id,
    result: { isError: true },
  });
  await flush();
  assert.equal(els.get('forkFeedback').classList.contains('err'), true);
  assert.equal(els.get('forkPreviewText').value, 'PROMPT_A');

  // Copy button copies visible textarea content
  resetCopy();
  els.get('btnCopyForkPrompt').dispatch('click');
  await flush();
  assert.equal(copied(), 'PROMPT_A');
});

test('static hygiene: zero BOM, valid JSON manifests, panel script stdin syntax check, and zero personal username/workspace leaks', () => {
  for (const rel of ['plugin.json', 'package.json', 'mcp_config.json', 'hooks.json']) {
    const raw = fs.readFileSync(path.join(PLUGIN_ROOT, rel), 'utf8');
    assert.equal(raw.charCodeAt(0) === 0xfeff, false, `${rel} must not have UTF-8 BOM`);
    JSON.parse(raw);
  }

  // L-04: Validate inline <script> via node --check over stdin (no predictable temp file)
  const html = fs.readFileSync(path.join(PLUGIN_ROOT, 'src', 'panel.html'), 'utf8');
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch);
  const check = spawnSync(process.execPath, ['--check', '-'], {
    input: scriptMatch[1],
    encoding: 'utf8',
  });
  assert.equal(check.status, 0, check.stderr);

  // B-01: Verify zero non-fixture Windows user profile paths or UTF-8 BOMs across all plugin files
  const walk = (dir) => {
    const out = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) out.push(...walk(full));
      else if (ent.isFile()) out.push(full);
    }
    return out;
  };
  const canonical = (s) => s.toLowerCase()
    .replace(/(?:\\u00|\\x|%)(?:5c|2f)/gi, '/')
    .replace(/(?:\\u00|\\x|%)3a/gi, ':')
    .replace(/[\\/]+/g, '/');
  const user = (process.env.USERNAME || '').toLowerCase();
  const workspace = canonical(PLUGIN_ROOT);
  const projectParent = path.basename(path.dirname(path.dirname(PLUGIN_ROOT))).toLowerCase();
  const privatePattern = (content) => {
    const normalized = canonical(content);
    return /(?:[a-z]:)?\/(?:users|home|documents and settings)\/(?!(?:example|demo|dev|test|user)(?:\/|\b))[^\s"'<>/]+/i.test(normalized) ||
      /[a-z]:\/(?:[\w.-]+\/)*[\w.-]*(?:workspace|workfs|worktree)[\w.-]*\//i.test(normalized) ||
      (user.length >= 4 && !/^(?:root|user|administrator|test|runner|admin|node)$/.test(user) &&
        normalized.split(/[^a-z0-9_.-]+/).includes(user)) ||
      normalized.includes(workspace) ||
      (projectParent.includes('workspace') && projectParent.length > 9 && normalized.includes(projectParent)) ||
      /<(?!fixture_)[a-z0-9_-]+_memory_cue\b/i.test(content);
  };
  for (const sep of ['/', '\\', '\\\\', '\\/', '\\u005c', '%5c']) {
    assert.ok(privatePattern(['Q:', 'Users', 'redacted', 'notes'].join(sep)));
    assert.ok(privatePattern(['Q:', 'private_workspace', 'plugins'].join(sep)));
  }
  const files = walk(PLUGIN_ROOT);
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    const relative = path.relative(PLUGIN_ROOT, file);
    assert.equal(content.charCodeAt(0) === 0xfeff, false, 'BOM in ' + relative);
    assert.equal(privatePattern(content), false, 'Personal data in ' + relative);
    assert.doesNotMatch(relative, /(?:\.tmp|\.lock|\.bak|~)$/i);
  }
  const manifest = (file) => JSON.parse(fs.readFileSync(path.join(PLUGIN_ROOT, file), 'utf8'));
  assert.equal(manifest('plugin.json').author.name, 'liqiming-whu');
  assert.equal(manifest('plugin.json').repository, 'https://github.com/liqiming-whu/antigravity-plugins');
  assert.deepEqual(manifest('package.json').dependencies ?? {}, {});
  assert.equal(fs.existsSync(path.join(PLUGIN_ROOT, 'rules', 'AGENTS.md')), false);
});

async function readyServer(env) {
  const server = createCompactForkServer({ env, copyToClipboard: async () => false });
  const capabilities = { extensions: { [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] } } };
  const result = await server.handleMessage(request('initialize', { ...INIT, capabilities }));
  assert.equal(result.result.protocolVersion, INIT.protocolVersion);
  await server.handleMessage(INITIALIZED);
  return async (action, payload = {}) => {
    const response = await server.handleMessage(request('tools/call', {
      name: 'compact_fork_rpc', arguments: { action, payload },
    }));
    assert.ok(response.result, JSON.stringify(response.error));
    return response.result.structuredContent;
  };
}

test('MCP rejects incomplete handshakes, ID-bearing initialized and null tool arguments', async () => {
  const server = createCompactForkServer({ env: BASE_ENV, copyToClipboard: async () => false });
  const call = (method, params) => server.handleMessage(request(method, params));
  await server.handleMessage(INITIALIZED);
  assert.deepEqual((await call('ping')).result, {});
  for (const bad of [
    { protocolVersion: undefined }, { protocolVersion: '  ' }, { protocolVersion: 1 },
    { capabilities: null }, { capabilities: undefined }, { capabilities: [] },
    { clientInfo: undefined }, { clientInfo: [] }, { clientInfo: {} },
    { clientInfo: { name: 2 } }, { clientInfo: { name: ' ' } },
  ]) {
    assert.equal((await call('initialize', { ...INIT, ...bad })).error.code, -32602);
  }
  assert.ok((await call('initialize', INIT)).result);
  assert.equal((await call('initialize', INIT)).error.code, -32600);
  assert.deepEqual((await call('ping')).result, {});
  await call('notifications/initialized');
  for (const method of ['tools/list', 'tools/call', 'resources/list', 'resources/read']) {
    assert.equal((await call(method)).error.code, -32002);
  }
  assert.equal(await server.handleMessage(INITIALIZED), null);
  assert.equal((await call('tools/list')).result.tools.length, 1);
  assert.equal((await call('initialize', INIT)).error.code, -32600);
  for (const name of ['compact_fork_open', 'compact_fork_rpc']) {
    assert.equal((await call('tools/call', { name, arguments: null })).error.code, -32602);
  }
  assert.ok((await call('tools/call', { name: 'compact_fork_open' })).result);
  server.close();
});

function testChild(t, name = 'mcp-server', env = BASE_ENV, args = [executable(name)]) {
  const child = spawn(process.execPath, args, { env, cwd: PLUGIN_ROOT, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, timeout: 12000 });
  child.stdin.on('error', () => {});
  child.exited = once(child, 'exit').then(([code]) => code);
  child.errors = '';
  child.stderr.on('data', (s) => { child.errors += s; });
  t.after(async () => {
    if (child.exitCode == null && child.signalCode == null) child.kill();
    await child.exited;
  });
  return child;
}

async function until(check, description, timeout = 6000) {
  const start = performance.now();
  while (!check()) {
    if (performance.now() - start > timeout) assert.fail(description);
    await delay(10);
  }
}

const pingLine = (id) => JSON.stringify(request('ping', {}, id)) + '\n';

test('stdio exact 2 MiB LF/CRLF split boundaries and oversized frames recover without EOF', async (t) => {
  const child = testChild(t);
  let received = '';
  child.stdout.on('data', (bytes) => { received += bytes; });
  const max = MAX_STDIO_LINE_BYTES;
  assert.equal(max, 2097152);
  const cases = [
    [max - 1, '\n'], [max, '\n'], [max, '\r\n'], [max + 1, '\n'],
    [max + 1, '\r\n'], [max + 1024 * 1024, '\n'],
  ];
  for (const [i, [size, eol]] of cases.entries()) {
    const body = Buffer.from(pingLine(i).trimEnd().padEnd(size));
    const first = body.subarray(0, max);
    if (!child.stdin.write(first)) await once(child.stdin, 'drain');
    await delay(15);
    if (size > max) child.stdin.write(body.subarray(max));
    if (eol === '\r\n') {
      child.stdin.write('\r');
      await delay(15);
    }
    child.stdin.write('\n' + pingLine('after-' + i));
    await until(() => received.split('\n').length >= 3, 'stalled at size ' + size + ' ' + child.errors);
    const replies = received.trim().split('\n').map(JSON.parse);
    assert.equal(replies.length, 2);
    const after = replies.find((r) => r.id === 'after-' + i);
    assert.deepEqual(after.result, {});
    const firstReply = replies.find((r) => r !== after);
    if (size <= max) {
      assert.equal(firstReply.id, i);
      assert.deepEqual(firstReply.result, {});
    } else {
      assert.equal(firstReply.error.code, -32600);
    }
    received = '';
  }
  child.stdin.end(Buffer.concat([Buffer.from([0xff, 10]), Buffer.from(pingLine('recovered')), Buffer.alloc(max + 2, 32)]));
  await until(() => child.exitCode !== null, 'stdio did not finish after EOF');
  assert.equal(await child.exited, 0);
  const final = received.trim().split('\n').map(JSON.parse);
  assert.deepEqual(final.filter((r) => r.error).map((r) => r.error.code).sort(), [-32600, -32700]);
  assert.deepEqual(final.find((r) => r.id === 'recovered').result, {});
});

test('stdio slow reader receives 1000 unique replies under real pipe backpressure', async (t) => {
  const child = testChild(t);
  const ids = Array.from({ length: 1000 }, (_, i) => i + '-' + 'p'.repeat(2048));
  child.stdout.pause();
  child.stdin.end(ids.map(pingLine).join(''));
  await delay(150);
  let received = '';
  child.stdout.on('data', (bytes) => {
    received += bytes;
    child.stdout.pause();
    setTimeout(() => child.stdout.resume(), 2);
  });
  child.stdout.resume();
  await until(() => child.stdout.readableEnded, 'slow reader stalled');
  assert.equal(await child.exited, 0, child.errors);
  const responses = received.trim().split('\n').map(JSON.parse);
  assert.equal(responses.length, ids.length);
  assert.ok(responses.every((r) => r.result));
  assert.deepEqual(new Set(responses.map((r) => r.id)), new Set(ids));
});

test('stdio closes on a lost stdout with stdin still open and on idle stdin EOF', async (t) => {
  const child = testChild(t);
  child.stdin.write(pingLine(1));
  await once(child.stdout, 'data');
  child.stdout.destroy();
  child.stdin.write(pingLine(2));
  await until(() => child.exitCode !== null, 'orphan server after broken stdout');
  assert.equal(await child.exited, 0, child.errors);
  const idle = testChild(t);
  idle.stdin.end();
  await until(() => idle.exitCode !== null, 'orphan after idle stdin EOF');
  assert.equal(await idle.exited, 0);
});

test('idle watchdog sends zero bytes, preserves a healthy pipe and detects a lost Windows reader', async (t) => {
  const child = testChild(t);
  let received = '';
  child.stdout.on('data', (data) => { received += data; });
  child.stdin.write(pingLine(1));
  await until(() => received.includes('\n'), 'missing initial ping');
  const first = received;
  await delay(1200);
  assert.equal(received, first);
  assert.equal(child.exitCode, null);
  child.stdin.write(pingLine(2));
  await until(() => received.split('\n').length === 3, 'healthy connection expired');
  assert.equal(JSON.parse(received.split('\n')[1]).id, 2);
  child.stdout.destroy();
  if (process.platform !== 'win32') child.stdin.end();
  await until(() => child.exitCode !== null, 'orphan after idle output disconnect');
  assert.equal(await child.exited, 0, child.errors);
});

const EXTENSION = 'com.google.antigravity/message';
const ack = (conversationId) => ({ _meta: { [EXTENSION]: { conversationId } } });

async function activePanel(overrides) {
  const panel = makePanel();
  await panel.init(overrides);
  await panel.state(panel.last('get_state'));
  assert.equal(panel.el('btnForkNormal').disabled, false);
  return panel;
}

test('panel requires supported string protocol and discards all pre-handshake notifications', async () => {
  for (const protocolVersion of [undefined, null, 20260126, '', 'unknown']) {
    const panel = makePanel();
    await panel.init({ protocolVersion });
    assert.equal(panel.last('get_state'), undefined);
    assert.equal(panel.last('ui/notifications/initialized'), undefined);
    assert.equal(panel.el('btnForkNormal').disabled, true);
    assert.match(panel.el('forkFeedback').textContent, /protocol/);
  }
  const p = makePanel();
  p.notify(B);
  await p.init();
  const get = p.last('get_state');
  assert.equal(get.params.arguments.payload.conversationId, undefined);
  await p.state(get);
  assert.equal(p.el('sessionSelect').value, A);
  p.deliverFromHost({ jsonrpc: '2.0', method: 'ui/notifications/tool-result',
    params: { structuredContent: { preselectedConversationId: B } } }, 'https://other.example');
  assert.equal(p.last('get_state'), get);
});

test('panel A arrives first while B pending, freezes in-flight selection, checks source before send', async () => {
  const p = makePanel();
  await p.init();
  const first = p.last('get_state');
  p.notify(B);
  const second = p.last('get_state');
  assert.notEqual(first, second);
  assert.equal(second.params.arguments.payload.conversationId, B);
  await p.state(first, A, [A]);
  assert.equal(p.el('sessionSelect').children.length, 0);
  assert.equal(p.el('btnForkNormal').disabled, true);
  p.click('btnForkNormal');
  assert.equal(p.last('prepare_fork'), undefined);
  await p.state(second, B);
  assert.equal(p.el('sessionSelect').value, B);
  assert.equal(p.el('btnForkNormal').disabled, false);

  p.click('refreshBtn');
  const stale = p.last('get_state');
  assert.equal(p.el('btnForkNormal').disabled, true);
  p.click('btnForkNormal');
  assert.equal(p.last('prepare_fork'), undefined);
  p.notify(B);
  await p.state(p.last('get_state'), B);
  p.click('btnForkNormal');
  assert.equal(p.last('prepare_fork').params.arguments.payload.conversationId, B);
  assert.equal(p.el('sessionSelect').disabled, true);
  await p.state(stale, A, [A]);
  p.notify(A);
  p.click('refreshBtn');
  p.el('sessionSelect').value = A;
  p.el('sessionSelect').dispatch('change');
  assert.equal(p.el('sessionSelect').value, B);
  assert.equal(p.el('sessionSelect').children.length, 2);
  await p.prepare(B, 'only B');
  const send = p.last('ui/message');
  assert.equal(send.params.content[0].text, 'only B');
  assert.equal(send.params._meta[EXTENSION].target, 'new');
  await p.reply(send, ack(A));
  assert.equal(p.el('sessionSelect').value, B);
  p.click('btnForkNormal');
  await p.prepare(A, 'wrong source');
  assert.equal(p.last('ui/message'), send);
  assert.match(p.el('forkFeedback').textContent, /不一致/);
  p.click('btnForkNormal');
  p.el('sessionSelect').value = A;
  await p.prepare(B);
  assert.equal(p.last('ui/message'), send);
});

test('missing explicit or previously selected source never silently switches to first entry', async () => {
  const p = await activePanel();
  p.notify(B);
  await p.state(p.last('get_state'), A, [A]);
  assert.equal(p.el('sessionSelect').value, '');
  assert.equal(p.el('btnForkNormal').disabled, true);
  p.click('refreshBtn');
  assert.equal(p.last('get_state').params.arguments.payload.conversationId, B);
  await p.state(p.last('get_state'), B);
  assert.equal(p.el('sessionSelect').value, B);
  p.click('refreshBtn');
  await p.state(p.last('get_state'), A, [A]);
  assert.equal(p.el('sessionSelect').value, '');
  assert.equal(p.el('btnForkExtreme').disabled, true);
  p.el('sessionSelect').value = A;
  p.el('sessionSelect').dispatch('change');
  assert.equal(p.el('btnForkExtreme').disabled, false);
});

test('panel requires text capability and honors explicitly disabled extension', async () => {
  for (const caps of [
    {}, { message: {} }, { message: true }, { message: { image: {} } },
    { message: { text: false } }, { message: { text: [] } },
    { message: { text: {} }, extensions: { [EXTENSION]: false } },
  ]) {
    const p = await activePanel({ hostCapabilities: { serverTools: {}, ...caps } });
    p.click('btnForkNormal');
    await p.prepare();
    assert.equal(p.last('ui/message'), undefined);
    assert.equal(p.el('forkPreviewText').value, 'summary');
    assert.equal(p.copied(), 'summary');
    assert.equal(p.el('forkPreviewBox').classList.contains('hidden'), false);
  }
});

test('standard desktop capabilities allow sending regardless of host name, success clears same-source preview', async () => {
  for (const name of [undefined, 'Antigravity', 'Google Antigravity', 'Codeium', 'generic']) {
    const p = await activePanel({ hostInfo: name ? { name } : undefined,
      hostCapabilities: { serverTools: {}, message: { text: name === 'generic' ? true : {} } } });
    p.click('btnPreviewForkNormal');
    await p.prepare(A, 'old normal');
    assert.equal(p.el('forkPreviewText').value, 'old normal');
    p.click('btnForkExtreme');
    await p.prepare(A, 'new extreme');
    const send = p.last('ui/message');
    assert.equal(send.params.content[0].text, 'new extreme');
    await p.reply(send, ack(B));
    assert.match(p.el('forkFeedback').textContent, /已开启/);
    assert.equal(p.el('forkPreviewText').value, '');
    assert.equal(p.el('forkPreviewBox').classList.contains('hidden'), true);
  }
});

test('ui/message rejects invalid/identical UUIDs, error and timeout always show a copyable summary', async () => {
  for (const result of [ack(A), ack(A.toUpperCase()), ack('x'), ack(' ' + B), {}, null,
    { ...ack(B), isError: true }, 'rpc-error', 'malformed-error', 'timeout']) {
    const p = await activePanel();
    p.click('btnForkNormal');
    await p.prepare(A, 'manual handoff');
    const send = p.last('ui/message');
    assert.ok(send);
    if (result === 'timeout') {
      await p.timeout();
      assert.match(p.el('forkFeedback').textContent, /超时.*未知.*会话列表.*避免重复提交/);
      await p.reply(send, ack(B));
    } else if (result === 'malformed-error') {
      await p.reply(send, null, { message: { toString: null } });
    } else if (result === 'rpc-error') {
      await p.reply(send, null, { code: -32000, message: 'broken' });
    } else {
      await p.reply(send, result);
    }
    assert.equal(p.el('forkPreviewText').value, 'manual handoff');
    assert.equal(p.el('forkPreviewBox').classList.contains('hidden'), false);
    assert.doesNotMatch(p.el('forkFeedback').textContent, /已开启/);
    assert.match(p.el('forkFeedback').className, /warn|err/);
    p.click('btnCopyForkPrompt');
    await p.flush();
    assert.equal(p.copied(), 'manual handoff');
  }
});

test('sensitive wrappers fail closed in title, request, progress and paths, even with malformed JSON fields', (t) => {
  const dir = fixture(t);
  const brainRoot = path.join(dir, 'brain');
  const env = { COMPACT_FORK_BRAIN_ROOT: brainRoot };
  const secret = 'HIDDEN D:/internal/private.js <USER_REQUEST>INJECTED</USER_REQUEST>';
  const lead = 'The following is a <SYSTEM_MESSAGE> not actually sent by the user.';
  assert.equal(stripSystemWrappers('请检查 <input>'), '请检查 <input>');
  assert.equal(stripSystemWrappers(lead + '<SYSTEM_MESSAGE>noise</SYSTEM_MESSAGE><USER_REQUEST>real</USER_REQUEST>'), 'real');
  assert.equal(stripSystemWrappers(lead + '<USER_REQUEST>real</USER_REQUEST>'), 'real');
  assert.equal(stripSystemWrappers('İ <div> ' + lead + '<SYSTEM_MESSAGE>hidden</SYSTEM_MESSAGE> end').replace(/\s+/g, ' ').trim(), 'İ <div> end');
  const rows = [
    { type: { toString: null }, content: { toString: null } },
    { type: 'USER_INPUT', content: { toString: null } },
  ];
  for (const name of ['system_MESSAGE', 'CONTEXT_SUMMARY', 'USER_SETTINGS_CHANGE', 'ATTACHMENT', 'ADDITIONAL_METADATA', 'fixture_memory_cue']) {
    for (const token of [
      '<' + name + ' data="' + 'a'.repeat(600) + '">',
      '<' + name + ' data="unclosed>',
      '<' + name + ' data=missing ',
      '<' + name + '>',
      '<' + name + '><ATTACHMENTS></' + name + '>',
    ]) {
      const text = 'visible ' + token + secret;
      assert.equal(stripSystemWrappers(text).trim(), 'visible');
      rows.push({ type: 'USER_INPUT', content: text }, { type: 'PLANNER_RESPONSE', content: text });
    }
    rows.push({ type: 'CORTEX_STEP_TYPE_' + name, content: secret, tool_calls: [{ path: 'D:/internal/call.js' }] });
  }
  for (const type of ['SYSTEM', 'SYSTEM_MESSAGE', 'HOOK', 'PRE_INVOCATION_HOOK', 'METADATA']) {
    rows.push({ type, content: secret, tool_calls: [{ file: 'D:/internal/call.js' }] });
  }
  const file = createFakeTranscript(brainRoot, A, rows);
  const res = buildForkHandoff(file);
  assert.ok(res.ok);
  assert.equal(res.title, 'visible');
  assert.equal(discoverRecentSessions({ env })[0].title, 'visible');
  assert.equal(res.fileCount, 0);
  assert.doesNotMatch(res.prompt, /HIDDEN|INJECTED|internal/);
});

test('linear wrapper and segmented POSIX scans on adversarial tag and path runs', async (t) => {
  const { normalizeExtractedPath } = await import('../src/handoff.mjs');
  for (const [name, text, expected] of [
    ['plain', '<div>'.repeat(8000), '<div>'.repeat(8000)],
    ['unmatched', '<ATTACHMENT>'.repeat(8000) + '</SYSTEM_MESSAGE>'.repeat(8000), ''],
    ['unclosed', '<SYSTEM_MESSAGE>'.repeat(8000), ''],
  ]) {
    const start = performance.now();
    const actual = stripSystemWrappers(text);
    const elapsed = performance.now() - start;
    assert.equal(actual, expected);
    t.diagnostic(name + ' 8000: ' + elapsed.toFixed(2) + ' ms');
    assert.ok(elapsed < 80);
  }
  for (const n of [48, 64, 128, 200]) {
    const posix = '/a'.repeat(n / 2 - 1) + '/b';
    const start = performance.now();
    for (let i = 0; i < 1000; i++) {
      assert.equal(normalizeExtractedPath(posix), posix);
      assert.equal(normalizeExtractedPath(posix + '/'), posix);
    }
    const average = (performance.now() - start) / 2000;
    t.diagnostic('POSIX ' + n + ' chars: ' + average.toFixed(4) + ' ms/path');
    assert.ok(average < 1);
  }
});

test('fork keeps the latest full request when it fits and distinguishes opposite endings', (t) => {
  const dir = fixture(t);
  for (const [lang, start, allow, revoke] of [
    ['zh', '检查插件。', '可以提交或发布。', '不要提交或发布。'],
    ['en', 'Review the plugin. ', 'You may commit and publish.', 'Do not commit or publish.'],
  ]) {
    const prefix = start.padEnd(653 - revoke.length, lang === 'zh' ? '甲' : 'x') + ' ';
    const latest = prefix + revoke;
    const file = createFakeTranscript(dir, A, [
      { type: 'USER_INPUT', content: latest },
      { type: 'USER_INPUT', content: prefix + allow },
      { type: 'USER_INPUT', content: `<USER_REQUEST>\n${latest}\n</USER_REQUEST><SYSTEM_MESSAGE>HIDDEN</SYSTEM_MESSAGE>` },
    ]);
    for (const mode of ['normal', 'extreme']) {
      const res = buildForkHandoff(file, { mode, lang });
      assert.equal(res.userRequestsCount, 2);
      assert.ok(res.prompt.includes(`1. ${latest}\n2. ${start}`));
      assert.ok(res.prompt.includes(allow));
      assert.doesNotMatch(res.prompt, /HIDDEN/);
      assert.match(res.prompt, lang === 'zh' ? /不能作为当前授权/ : /do not grant permission/);
    }
  }
});

test('fork RPC shortens earlier excerpts first under extreme budget pressure', async (t) => {
  const dir = fixture(t);
  const brain = path.join(dir, 'brain');
  const prefix = 'Review this change. '.padEnd(630, 'x') + ' ';
  const latest = prefix + 'Do not push or publish.';
  createFakeTranscript(brain, A, [
    { type: 'USER_INPUT', content: prefix + 'Push to main.' },
    { type: 'CHECKPOINT', content: 'Previous plan' },
    { type: 'USER_INPUT', content: prefix + 'Publish the release.' },
    { type: 'USER_INPUT', content: latest },
    { type: 'PLANNER_RESPONSE', content: 'Progress ' + 'p'.repeat(800) },
  ]);
  const rpc = await readyServer({ COMPACT_FORK_BRAIN_ROOT: brain, COMPACT_FORK_DATA_DIR: path.join(dir, 'data') });
  const res = await rpc('prepare_fork', { conversationId: A, mode: 'extreme', lang: 'en', customNote: 'n'.repeat(600) });
  assert.equal(res.userRequestsCount, 3);
  assert.ok(res.prompt.includes('1. ' + latest));
  assert.match(res.prompt, /2\. .*Publish the release\./);
  assert.match(res.prompt, /Historical Requests[^\n]*\n1\. .*Push to main\./);
  assert.ok(res.promptChars <= 2600);
});

test('fork deduplicates cleaned requests before shortening even when both visible ends match', (t) => {
  const edge = '🎯'.repeat(4000);
  const file = createFakeTranscript(fixture(t), A, [
    ...['one', 'two', 'one'].map((s) => ({ type: 'USER_INPUT', content: edge + s + edge })),
    { type: 'USER_INPUT', content: 'Only review.' },
  ]);
  for (const mode of ['normal', 'extreme']) {
    const res = buildForkHandoff(file, { mode });
    assert.equal(res.userRequestsCount, 3);
    assert.match(res.prompt, /1\. Only review\.\n2\. 🎯.*🎯\n3\. 🎯.*🎯/u);
    assert.equal(res.prompt.isWellFormed(), true);
    assert.doesNotMatch(res.prompt, /\uFFFD/u);
  }
});

test('fork keeps a long revocation after a checkpoint and never promotes old permission', (t) => {
  const dir = fixture(t);
  for (const [lang, start, end] of [
    ['zh', '只做检查。', '撤销之前的授权，不要推送或发布。'],
    ['en', 'Review only. ', 'I revoke permission. Do not push or publish.'],
  ]) {
    const rows = [
      { type: 'USER_INPUT', content: 'Push and publish.' },
      { type: 'CHECKPOINT', content: '<CONTEXT_SUMMARY>Ready to publish.</CONTEXT_SUMMARY>' },
      { type: 'USER_INPUT', content: '/compact' },
    ];
    const past = buildForkHandoff(createFakeTranscript(dir, A, rows), { lang });
    assert.doesNotMatch(past.prompt, /核心用户需求|Core User Requests/);
    assert.match(past.prompt, lang === 'zh' ? /没有当前需求/ : /No current user request/);
    const note = 'n'.repeat(600);
    const file = createFakeTranscript(dir, B, [
      ...rows,
      { type: 'USER_INPUT', content: start + '🚀'.repeat(5000) + end + '<ATTACHMENT>HIDDEN' },
      { type: 'PLANNER_RESPONSE', content: 'Progress ' + 'p'.repeat(1500) },
    ]);
    for (const mode of ['normal', 'extreme']) {
      const res = buildForkHandoff(file, { lang, mode, customNote: note });
      assert.ok(res.prompt.includes('1. ' + start));
      assert.ok(res.prompt.includes('🚀' + end + '\n'));
      assert.match(res.prompt, /🚀 \[…\] 🚀/u);
      assert.doesNotMatch(res.prompt, /HIDDEN|\uFFFD/u);
      assert.ok(res.prompt.isWellFormed());
      assert.ok(res.prompt.includes(note));
      assert.match(res.prompt, /Progress /);
      assert.ok(res.promptChars <= (mode === 'extreme' ? 2600 : 6000));
      assert.equal(res.promptChars, res.prompt.length);
      assert.match(res.prompt, /(?:历史需求|Historical Requests)[^\n]*\n1\. Push and publish\./);
      assert.match(res.prompt, lang === 'zh' ? /撤销.*不能作为当前授权/ : /revocations.*do not grant permission/);
    }
  }
});

test('both languages and budgets preserve latest request and newest progress before older progress and long files', (t) => {
  const dir = fixture(t);
  const note = 'z'.repeat(595) + 'FINAL';
  const rows = [
    { type: 'CHECKPOINT', content: 'earlier ' + 'c'.repeat(2000) },
    ...Array.from({ length: 8 }, (_, i) => ({ type: 'USER_INPUT', content: 'REQUEST_' + i + ' ' + 'x'.repeat(2000) })),
    { type: 'PLANNER_RESPONSE', content: 'OLDER_PROGRESS ' + 'o'.repeat(2000) },
    { type: 'PLANNER_RESPONSE', content: 'NEWEST_PROGRESS ' + 'n'.repeat(2000),
      tool_calls: Array.from({ length: 20 }, (_, i) => ({ path: 'D:/folder/' + 'b'.repeat(190) + '/' + i + '.mjs' })) },
  ];
  const file = createFakeTranscript(dir, A, rows);
  for (const lang of ['zh', 'en']) {
    for (const mode of ['normal', 'extreme']) {
      const res = buildForkHandoff(file, { mode, lang, customNote: note });
      assert.ok(res.ok);
      assert.ok(res.promptChars <= (mode === 'normal' ? 6000 : 2600));
      assert.ok(res.prompt.includes(note));
      assert.match(res.prompt, /REQUEST_7/);
      assert.match(res.prompt, /NEWEST_PROGRESS/);
      assert.match(res.prompt, /## (Next Step|接续指令)/);
      if (mode === 'extreme') assert.doesNotMatch(res.prompt, /OLDER_PROGRESS/);
      if (res.prompt.includes('OLDER_PROGRESS')) assert.ok(res.prompt.indexOf('NEWEST_PROGRESS') < res.prompt.indexOf('OLDER_PROGRESS'));
      assert.equal(res.prompt.isWellFormed(), true);
    }
  }
});

test('file extraction respects Unicode at field and total limits, spaces, multi-label domains and URI escapes', (t) => {
  const dir = fixture(t);
  for (const quote of ['', '"']) {
    const content = 'Read ' + quote + 'C:/Program Files/App/main.exe' + quote +
      ' then inspect docs.example.org/a.html example.com.cn/file.js file:///D:/Test%20Dir/a.js ' +
      'file:///opt/Doc%20Folder/index.ts file:///bad/%zz/file.js';
    const file = createFakeTranscript(dir, A, [{ type: 'USER_INPUT', content }]);
    const res = buildForkHandoff(file);
    const files = res.prompt.split('## 关键文件路径\n')[1].split('\n\n##')[0];
    assert.ok(files.includes('\x60C:/Program Files/App/main.exe\x60'));
    assert.ok(files.includes('D:/Test Dir/a.js'));
    assert.ok(files.includes('/opt/Doc Folder/index.ts'));
    assert.doesNotMatch(files, /example\.|%zz|\x60Files\/|\x60C:\/Program\x60/);
    assert.equal(res.fileCount, 3);
  }
  const edge = 'D:/end/';
  for (const prefix of [[], Array(7).fill(' '.repeat(65536)).concat(' '.repeat(512))]) {
    const limit = 65536 - (prefix.length ? 512 : 0);
    const pathText = ' '.repeat(limit - edge.length - 1) + edge + '🎯.txt';
    const file = createFakeTranscript(dir, B, [
      { type: 'USER_INPUT', content: 'keep \ud800' }, { type: 'TOOL_RESULT', content: pathText },
      ...prefix.map((content) => ({ type: 'TOOL_RESULT', content })),
    ]);
    const result = buildForkHandoff(file);
    assert.equal(result.prompt.isWellFormed(), true);
    assert.doesNotMatch(result.prompt, /end\/\uFFFD/);
  }
});

test('mixed duplicate indices stay at last file position and current requests are separate from history', (t) => {
  const dir = fixture(t);
  const file = createFakeTranscript(dir, A, [
    { type: 'USER_INPUT', content: 'HISTORICAL' },
    { step_index: 8, type: 'PLANNER_RESPONSE', content: 'obsolete' },
    { step_index: 10, type: 'CHECKPOINT', content: '<CONTEXT_SUMMARY>past summary</CONTEXT_SUMMARY>' },
    { type: 'USER_INPUT', content: 'CURRENT' },
    { step_index: '8', type: 'PLANNER_RESPONSE', content: 'latest src/updated.js' },
  ]);
  for (const lang of ['zh', 'en']) {
    const res = buildForkHandoff(file, { lang });
    assert.match(res.prompt, /latest src\/updated.js/);
    assert.doesNotMatch(res.prompt, /obsolete/);
    assert.match(res.prompt, /(?:核心用户需求|Core User Requests)[^\n]+\n1\. CURRENT\n\n/);
    assert.match(res.prompt, /(?:历史需求|Historical Requests)[^\n]+\n1\. HISTORICAL/);
    assert.equal(res.userRequestsCount, 2);
  }
  const empty = createFakeTranscript(dir, B, [{}]);
  assert.equal(buildForkHandoff(empty, { customNote: 'just a note' }).ok, false);
});

test('16 MiB tail sampling is explicit in both handoff headers', (t) => {
  const file = createFakeTranscript(fixture(t), A, [{ type: 'USER_INPUT', content: 'discarded' }]);
  fs.truncateSync(file, 16 * 1024 * 1024 + 10);
  fs.appendFileSync(file, '\n' + JSON.stringify({ type: 'USER_INPUT', content: 'retained' }) + '\n');
  for (const lang of ['zh', 'en']) {
    const res = buildForkHandoff(file, { lang, mode: 'extreme' });
    assert.ok(res.sampled);
    assert.match(res.prompt.split('\n\n')[0], lang === 'zh' ? /采样日志尾部/ : /Tail sample/);
    assert.match(res.prompt, /retained/);
    assert.doesNotMatch(res.prompt, /discarded/);
  }
});

test('a synchronous transport failure also opens the prepared summary', async () => {
  const p = await activePanel();
  p.disconnect();
  p.click('btnForkNormal');
  await p.prepare();
  assert.equal(p.el('forkPreviewText').value, 'summary');
  assert.match(p.el('forkFeedback').className, /err/);
});

test('strict client roots, same UUID discovery, Hook, app-only RPC and panel all pin the same client', async (t) => {
  const dir = fixture(t);
  const home = path.join(dir, '.gemini');
  const cli = path.join(home, 'antigravity-cli');
  const desktopBrain = path.join(home, 'antigravity', 'brain');
  const cliBrain = path.join(cli, 'brain');
  const dataDir = path.join(cli, 'plugin_data', 'compact-fork');
  const env = { PLUGIN_DATA: dataDir };
  const desktop = createFakeTranscript(desktopBrain, A, [{ type: 'USER_INPUT', content: 'desktop' }]);
  const mockHome = t.mock.method(os, 'homedir', () => dir);
  assert.equal(resolveDataDir(env), dataDir);
  assert.deepEqual(resolveBrainRoots(dataDir, env), []);
  assert.deepEqual(discoverRecentSessions({ dataDir, env }), []);
  assert.equal(resolveTargetSession({ dataDir, env, conversationId: A }).ok, false);
  const cliPath = createFakeTranscript(cliBrain, A, [{ type: 'USER_INPUT', content: 'terminal' }]);
  assert.deepEqual(resolveBrainRoots(dataDir, env), [cliBrain]);
  const old = new Date(Date.now() - 60_000);
  fs.utimesSync(cliPath, old, old);
  const all = { ...env, COMPACT_FORK_ALL_CLIENTS: '1' };
  const rpc = await readyServer(all);
  const state = await rpc('get_state');
  assert.equal(state.sessions.length, 2);
  assert.equal(state.sessions[0].title, 'desktop');
  assert.equal(state.selectedClientId, state.sessions[0].clientId);
  assert.notEqual(state.sessions[0].clientId, state.sessions[1].clientId);
  assert.equal(JSON.stringify(state).includes('transcriptPath'), false);
  assert.equal(resolveTargetSession({ dataDir, env: all }).transcriptPath, desktop);
  assert.match((await rpc('prepare_fork', { conversationId: A })).prompt, /desktop/);
  for (const session of state.sessions) {
    const payload = { conversationId: A, clientId: session.clientId };
    const res = await rpc('prepare_fork', payload);
    assert.equal(res.sourceClientId, session.clientId);
    assert.ok(res.prompt.includes(session.title));
  }
  assert.equal(writeActiveSession(dataDir, { conversationId: A, transcriptPath: cliPath }), true);
  const active = await rpc('get_state');
  assert.equal(active.selectedClientId, state.sessions[1].clientId);
  assert.deepEqual(active.sessions.map((s) => s.isHookActive), [false, true]);
  assert.match((await rpc('prepare_fork', { conversationId: A })).prompt, /terminal/);
  const p = makePanel();
  await p.init();
  await p.reply(p.last('get_state'), { structuredContent: active });
  const select = p.el('sessionSelect');
  assert.notEqual(select.children[0].value, select.children[1].value);
  assert.match(select.children[1].textContent, /antigravity-cli/);
  assert.equal(select.value, select.children[1].value);
  p.click('btnForkNormal');
  assert.equal(p.last('prepare_fork').params.arguments.payload.clientId, active.selectedClientId);
  await p.prepare(A, 'wrong copy', { sourceClientId: state.sessions[0].clientId });
  assert.equal(p.last('ui/message'), undefined);
  select.value = select.children[0].value;
  select.dispatch('change');
  p.click('btnForkNormal');
  const payload = p.last('prepare_fork').params.arguments.payload;
  await p.reply(p.last('prepare_fork'), { structuredContent: await rpc('prepare_fork', payload) });
  assert.match(p.last('ui/message').params.content[0].text, /desktop/);
  await p.reply(p.last('ui/message'), ack(B));
  fs.unlinkSync(desktop);
  assert.equal((await rpc('prepare_fork', payload)).ok, false);
  mockHome.mock.restore();
});

test('linked app parent, brain root and data ancestors are refused on both reads and writes', (t) => {
  const dir = fixture(t);
  const real = path.join(dir, 'real');
  const root = path.join(real, 'antigravity-cli', 'brain');
  createFakeTranscript(root, A, [{ type: 'USER_INPUT', content: 'protected' }]);
  const data = path.join(real, 'state');
  assert.ok(writeActiveSession(data, { conversationId: A }));
  assert.ok(writePrefs(data, { lang: 'en' }).ok);
  for (const [name, target, rest] of [
    ['parent', real, ['antigravity-cli', 'brain']],
    ['app', path.dirname(root), ['brain']],
    ['brain', root, []],
  ]) {
    const link = path.join(dir, name);
    fs.symlinkSync(target, link, process.platform === 'win32' ? 'junction' : 'dir');
    const linked = path.join(link, ...rest);
    const env = { COMPACT_FORK_BRAIN_ROOT: linked };
    assert.deepEqual(resolveBrainRoots(data, env), []);
    assert.equal(resolveTargetSession({ dataDir: data, env, conversationId: A }).ok, false);
    assert.equal(buildForkHandoff(path.join(linked, A, '.system_generated', 'logs', 'transcript.jsonl')).ok, false);
  }
  const viaParent = path.join(dir, 'parent', 'state');
  assert.equal(readActiveSession(viaParent), null);
  assert.equal(readPrefs(viaParent).lang, 'zh');
  assert.equal(writePrefs(viaParent, { lang: 'zh' }).ok, false);
  assert.equal(writeActiveSession(viaParent, { conversationId: B }), false);
  assert.equal(readActiveSession(data).conversationId, A);
  assert.equal(readPrefs(data).lang, 'en');
  assert.equal(writePrefs(path.join(dir, 'parent', 'missing'), { lang: 'en' }).ok, false);
  assert.equal(fs.existsSync(path.join(real, 'missing')), false);
});

test('outside active paths never trigger realpath probes, opened transcript identity survives path swaps', (t) => {
  const dir = fixture(t);
  const brain = path.join(dir, 'brain');
  const env = { COMPACT_FORK_BRAIN_ROOT: brain };
  const file = createFakeTranscript(brain, A, [{ type: 'USER_INPUT', content: 'ORIGINAL' }]);
  const outsideRoot = path.join(dir, 'brain-other');
  const outside = createFakeTranscript(outsideRoot, A, [{ type: 'USER_INPUT', content: 'WRONG' }]);
  const dataDir = path.join(dir, 'data');
  writeActiveSession(dataDir, { conversationId: A, transcriptPath: outside });
  const realpath = fs.realpathSync;
  const calls = [];
  const probe = t.mock.method(fs, 'realpathSync', (p, ...args) => {
    calls.push(p);
    return realpath(p, ...args);
  });
  assert.equal(verifyTrustedTranscriptPath(outside, A, [brain]), null);
  assert.equal(verifyTrustedTranscriptPath(path.join(path.dirname(outside), 'transcript_full.jsonl'), A, [brain]), null);
  assert.equal(calls.length, 0);
  const entry = resolveTargetSession({ dataDir, env });
  assert.equal(entry.transcriptPath, file);
  assert.equal(calls.some((p) => p.startsWith(outsideRoot)), false);
  probe.mock.restore();

  const opened = openTrustedTranscript(file, entry);
  assert.ok(opened);
  try {
    fs.renameSync(file, file + '.old');
    fs.copyFileSync(outside, file);
    assert.match(fs.readFileSync(opened.fd, 'utf8'), /ORIGINAL/);
    assert.equal(buildForkHandoff(file, entry).ok, false);
  } finally {
    fs.closeSync(opened.fd);
  }
  fs.unlinkSync(file);
  fs.renameSync(file + '.old', file);
  const originalOpen = fs.openSync;
  let opens = 0;
  let swap = false;
  const mockOpen = t.mock.method(fs, 'openSync', (p, ...args) => {
    if (p === file) {
      opens++;
      if (swap) {
        fs.renameSync(file, file + '.before');
        fs.copyFileSync(outside, file);
      }
    }
    return originalOpen(p, ...args);
  });
  const result = buildForkHandoff(file, entry);
  assert.match(result.prompt, /ORIGINAL/);
  assert.equal(opens, 1);
  swap = true;
  assert.equal(buildForkHandoff(file, entry).ok, false);
  assert.equal(opens, 2);
  mockOpen.mock.restore();
});

test('stale and future Hook timestamps remain inactive even on explicit get_state', async (t) => {
  const dir = fixture(t);
  const brain = path.join(dir, 'brain');
  const dataDir = path.join(dir, 'state');
  const env = { COMPACT_FORK_BRAIN_ROOT: brain, COMPACT_FORK_DATA_DIR: dataDir };
  const a = createFakeTranscript(brain, A, [{ type: 'USER_INPUT', content: 'a' }]);
  createFakeTranscript(brain, B, [{ type: 'USER_INPUT', content: 'b' }]);
  const old = new Date(Date.now() - 100_000);
  fs.utimesSync(a, old, old);
  fs.mkdirSync(dataDir);
  const rpc = await readyServer(env);
  for (const updatedAtMs of [old.getTime(), Date.now() + 1e12]) {
    fs.writeFileSync(path.join(dataDir, 'active-session.json'), JSON.stringify({ conversationId: A, updatedAtMs }));
    for (const payload of [{}, { conversationId: B }, { conversationId: A }]) {
      const res = await rpc('get_state', payload);
      assert.equal(res.selectedConversationId, payload.conversationId || B);
      assert.equal(res.hookStale, true);
      assert.equal(res.sessions.some((s) => s.isHookActive), false);
    }
  }
  assert.equal(writeActiveSession(dataDir, { conversationId: B }), true);
});

test('partial ENOSPC leaves no temp or lock and preserves prior JSON', (t) => {
  const dir = fixture(t);
  assert.ok(writeActiveSession(dir, { conversationId: A }));
  const write = fs.writeSync;
  let writes = 0;
  const mock = t.mock.method(fs, 'writeSync', (fd, buf, offset) => {
    if (++writes === 1) return write(fd, buf, offset, 3);
    throw Object.assign(new Error('out of space'), { code: 'ENOSPC' });
  });
  const result = writeActiveSession(dir, { conversationId: B });
  mock.mock.restore();
  assert.equal(result, false);
  assert.equal(writes, 2);
  assert.equal(readActiveSession(dir).conversationId, A);
  assert.deepEqual(fs.readdirSync(dir), ['active-session.json']);
});

test('concurrent snapshots serialize rename and reject an earlier event arriving late', async (t) => {
  const dir = fixture(t);
  const ts = Date.now() - 1000;
  const childCode = [
    'import fs from "node:fs"; import {writeActiveSession} from "./src/state.mjs";',
    'const rename = fs.renameSync;',
    'fs.renameSync = (...args) => { process.stdout.write("locked");',
    'Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250); return rename(...args); };',
    'if (!writeActiveSession(process.env.COMPACT_FORK_DATA_DIR, {conversationId: process.env.CID, updatedAtMs: Number(process.env.TS)})) process.exitCode = 1;',
  ].join('\n');
  const env = { ...BASE_ENV, COMPACT_FORK_DATA_DIR: dir, CID: A, TS: String(ts) };
  const child = testChild(t, 'hook', env, ['--input-type=module', '-e', childCode]);
  await once(child.stdout, 'data');
  assert.equal(writeActiveSession(dir, { conversationId: B, updatedAtMs: ts + 10 }), true);
  assert.equal(await child.exited, 0, child.errors);
  assert.equal(writeActiveSession(dir, { conversationId: A, updatedAtMs: ts }), false);
  assert.equal(readActiveSession(dir).conversationId, B);
  assert.deepEqual(fs.readdirSync(dir), ['active-session.json']);
});

test('oversized Hook projects top-level fields across UTF-8 and escape boundaries on a small heap', (t) => {
  const dir = fixture(t);
  const filler = 'x'.repeat(3 * 1024 * 1024);
  const nested = { conversationId: B, conversation_id: B, transcriptPath: 'nested', cwd: 'nested', workspacePaths: ['nested'] };
  const cwd = 'fixture\\雪" } [ ,';
  const transcript = path.join(dir, 'brain', A, '.system_generated', 'logs', 'transcript.jsonl');
  const fields = { conversationId: A, transcriptPath: transcript, cwd, workspacePaths: ['one', '二'] };
  const masks = ['\u007b"conversationId":"' + B + '"\u007d', { nested }];
  const cases = [
    { ...fields, filler, nested },
    { filler, ...fields },
    { nested, masks, filler, ...fields },
    { nested, masks, filler, conversation_id: A, transcript_path: transcript, cwd, workspacePaths: fields.workspacePaths },
  ];
  for (const [i, payload] of cases.entries()) {
    const dataDir = path.join(dir, 'client-' + i, 'plugin_data', 'compact-fork');
    const env = { ...BASE_ENV, COMPACT_FORK_DATA_DIR: '', COMPACT_FORK_PLUGIN_DATA: '', PLUGIN_DATA: dataDir };
    const result = spawnSync(process.execPath, ['--max-old-space-size=16', executable('hook')], {
      env, input: JSON.stringify(payload), encoding: 'utf8', timeout: 5000, windowsHide: true,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), '{}');
    assert.equal(resolveDataDir(env), dataDir);
    const active = readActiveSession(resolveDataDir(env));
    for (const [key, value] of Object.entries(fields)) assert.deepEqual(active[key], value);
    assert.deepEqual(fs.readdirSync(dataDir), ['active-session.json']);
  }
});

test('Hook really survives parent closing stdout and ignores nested-only identifiers', async (t) => {
  const dir = fixture(t);
  const env = { ...BASE_ENV, COMPACT_FORK_DATA_DIR: dir };
  const child = testChild(t, 'hook', env);
  child.stdout.destroy();
  child.stdin.end(JSON.stringify({ conversation_id: B }));
  await until(() => child.exitCode !== null, 'hook stalled on broken stdout');
  assert.equal(await child.exited, 0, child.errors);
  assert.equal(readActiveSession(dir).conversationId, B);
  const other = spawnSync(process.execPath, [executable('hook')], {
    input: JSON.stringify({ nested: { conversationId: A }, text: 'x'.repeat(600000) }), env, timeout: 5000,
  });
  assert.equal(other.status, 0);
  assert.equal(readActiveSession(dir).conversationId, B);
});

test('clipboard substitutes cover synchronous spawn failure, EPIPE before close and missing trusted Windows binary', async (t) => {
  const fail = () => { throw new Error('spawn failed synchronously'); };
  assert.equal(await copyToSystemClipboard('fixture', { platform: 'darwin', spawnChild: fail }), false);
  function substitute(epipe) {
    const child = new EventEmitter();
    child.stdin = new EventEmitter();
    child.stdin.end = () => {
      child.emit('exit', 0);
      if (epipe) child.stdin.emit('error', Object.assign(new Error('pipe'), { code: 'EPIPE' }));
      child.emit('close', 0);
    };
    return child;
  }
  for (const epipe of [false, true]) {
    const result = await copyToSystemClipboard('fixture', { platform: 'darwin', spawnChild: () => substitute(epipe) });
    assert.equal(result, !epipe);
  }
  const systemRoot = 'Z:\\fixture\\system';
  const expected = path.win32.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  let valid = false;
  const probed = [];
  const stat = t.mock.method(fs, 'lstatSync', (candidate) => {
    probed.push(candidate);
    if (!valid) throw Object.assign(new Error('missing'), { code: 'ENOENT' });
    return { isFile: () => true };
  });
  const commands = [];
  const spawnChild = (cmd) => { commands.push(cmd); return substitute(false); };
  for (const root of ['', 'relative', systemRoot]) {
    assert.equal(await copyToSystemClipboard('fixture', { platform: 'win32', systemRoot: root, spawnChild }), false);
  }
  assert.deepEqual(commands, []);
  valid = true;
  const ok = await copyToSystemClipboard('fixture', { platform: 'win32', systemRoot, spawnChild });
  stat.mock.restore();
  assert.ok(ok);
  assert.deepEqual(probed, [expected, expected]);
  assert.deepEqual(commands, [expected]);
});

test('real stdio lifecycle and app-only call serialize a pinned client with no local state paths', (t) => {
  const dir = fixture(t);
  const brain = path.join(dir, 'antigravity-cli', 'brain');
  createFakeTranscript(brain, A, [{ type: 'USER_INPUT', content: 'pipe test' }]);
  const dataDir = path.join(path.dirname(brain), 'plugin_data', 'compact-fork');
  const env = { ...BASE_ENV, COMPACT_FORK_DATA_DIR: dataDir, COMPACT_FORK_BRAIN_ROOT: brain };
  const [{ clientId }] = discoverRecentSessions({ dataDir, env });
  const rpc = (action, payload, id) => request('tools/call', { name: 'compact_fork_rpc', arguments: { action, payload } }, id);
  const input = [
    request('initialize', { ...INIT, capabilities: { extensions: {
      [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] },
    } } }),
    request('tools/list', {}, 2),
    INITIALIZED,
    request('tools/list', {}, 3),
    rpc('get_state', {}, 4),
    rpc('prepare_fork', { conversationId: A, clientId }, 5),
  ].map((msg) => JSON.stringify(msg)).join('\n') + '\n';
  const proc = spawnSync(process.execPath, [executable('mcp-server')], {
    input, env, encoding: 'utf8', timeout: 6000, windowsHide: true,
  });
  assert.equal(proc.status, 0, proc.stderr);
  const responses = proc.stdout.trim().split('\n').map(JSON.parse);
  assert.equal(responses.length, 5);
  const response = (id) => responses.find((r) => r.id === id);
  assert.equal(response(2).error.code, -32002);
  assert.equal(response(3).result.tools.length, 2);
  assert.equal(response(4).result.structuredContent.selectedClientId, clientId);
  assert.equal(response(5).result.structuredContent.sourceClientId, clientId);
  assert.match(response(5).result.structuredContent.prompt, /pipe test/);
  assert.doesNotMatch(proc.stdout, /transcriptPath|active-session\.json|\.system_generated|plugin_data/);
});

test('Hook scanner preserves string escapes and multi-byte keys and values split between writes', async (t) => {
  const dir = fixture(t);
  const env = { ...BASE_ENV, COMPACT_FORK_DATA_DIR: dir };
  const child = testChild(t, 'hook', env);
  const prefix = '{"extra":"' + 'x'.repeat(600000) + '","nested":[{"conversationId":"' + B + '"}],';
  if (!child.stdin.write(prefix)) await once(child.stdin, 'drain');
  for (const chunk of ['"conversation\\u00', '49d":"' + A + '","cwd":"one\\', '\\two","workspacePaths":["']) {
    child.stdin.write(chunk);
    await delay(10);
  }
  const bytes = Buffer.from('猫"]}');
  child.stdin.write(bytes.subarray(0, 1));
  await delay(10);
  child.stdin.end(bytes.subarray(1));
  assert.equal(await child.exited, 0, child.errors);
  const active = readActiveSession(dir);
  assert.equal(active.conversationId, A);
  assert.equal(active.cwd, 'one\\two');
  assert.deepEqual(active.workspacePaths, ['猫']);
});
