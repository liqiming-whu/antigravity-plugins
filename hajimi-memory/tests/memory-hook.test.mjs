import assert from 'node:assert/strict';
import { symlinkSync, linkSync, readdirSync, appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import './panel-browser.mjs';

import {
  cleanUserQuery,
  detectForeignAgent,
  formatBootMessage,
  formatCueCardsMessage,
  handleHookEvent,
  isSlashCommandInput,
  loadBootCache,
  queryResidentIpc,
  loadPendingCandidatesForHook,
  resolveHajimiMemoryHome,
  shouldSkipProactiveQuery,
} from '../hooks/memory-hook.mjs';

const PLUGIN_ROOT = fileURLToPath(new URL('..', import.meta.url));

test('P0-1: foreign custom agents and subagents are skipped with ZERO disk writes', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'hajimi-hook-p01-'));
  try {
    const memHome = join(tmp, 'hajimi-data');
    for (const payload of [
      { hook_event_name: 'SessionStart', conversation_id: 'c1', agentName: 'companion-a' },
      { hook_event_name: 'PreInvocation', conversation_id: 'c2', customAgent: 'companion-b' },
      { hook_event_name: 'Stop', conversation_id: 'c3', agent: { name: 'companion-c' } },
      { hook_event_name: 'PreInvocation', conversation_id: 'c4', agentName: 'memory-archivist' },
      { hook_event_name: 'PreInvocation', conversation_id: 'c5', subagent: true },
    ]) {
      assert.ok(detectForeignAgent(payload));
      const out = await handleHookEvent(payload, { env: { HAJIMI_MEMORY_HOME: memHome } });
      assert.deepEqual(out.response, {});
      assert.match(out.reason, /^foreign_agent_skipped:/);
    }
    assert.equal(existsSync(memHome), false, 'Must never create state files for foreign agents');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('P0-2: isolated memory home rejects agent-data overlap, unexpanded vars, and ignores PERSONA_MEMORY_HOME', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'hajimi-hook-p02-'));
  try {
    const privateDir = join(tmp, '.gemini', 'config', 'agent-data', 'persona-memory');
    mkdirSync(privateDir, { recursive: true });

    const rOverlap = resolveHajimiMemoryHome({ HAJIMI_MEMORY_HOME: privateDir }, { homeDir: tmp });
    assert.equal(rOverlap.ok, false);
    assert.equal(rOverlap.error, 'overlaps_private_agent_data');

    const rUnexp = resolveHajimiMemoryHome({ PLUGIN_DATA: '${PLUGIN_DATA}' }, { homeDir: tmp });
    assert.equal(rUnexp.ok, false);

    const rIgnored = resolveHajimiMemoryHome(
      { PERSONA_MEMORY_HOME: privateDir },
      { homeDir: tmp },
    );
    assert.equal(rIgnored.ok, true);
    assert.equal(rIgnored.path, join(tmp, '.gemini', 'antigravity', 'plugin_data', 'hajimi-memory'));

    const desktopHome = join(tmp, '.gemini', 'antigravity', 'plugin_data', 'hajimi-memory');
    const cliHome = join(tmp, '.gemini', 'antigravity-cli', 'plugin_data', 'hajimi-memory');
    for (const key of ['PLUGIN_DATA', 'HAJIMI_MEMORY_HOME']) {
      const rCli = resolveHajimiMemoryHome({ [key]: cliHome }, { homeDir: tmp });
      assert.equal(rCli.ok, true, key);
      assert.equal(rCli.path, desktopHome, key);
    }

    // Traversal disguised as cliHome must fail closed instead of normalizing into desktopHome
    const tricky = `${cliHome.replace(/hajimi-memory$/, 'x/../hajimi-memory')}`;
    const rTricky = resolveHajimiMemoryHome({ PLUGIN_DATA: tricky }, { homeDir: tmp });
    assert.equal(rTricky.ok, false);

    // Normalized path still rejects overlap with PERSONA_MEMORY_HOME
    const rConflict = resolveHajimiMemoryHome(
      { PLUGIN_DATA: cliHome, PERSONA_MEMORY_HOME: desktopHome },
      { homeDir: tmp },
    );
    assert.equal(rConflict.ok, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('engineering-aware cleanUserQuery preserves code identifiers & filenames while filtering slash commands and acks', () => {
  const q = cleanUserQuery(
    '帮我看下 `PersonaMemoryBridge.memory_boot` 和 d:\\workspace\\demo-repo\\server\\service.py 里的 WAL 锁问题',
  );
  assert.ok(q.includes('PersonaMemoryBridge.memory_boot'));
  assert.ok(q.includes('service.py'));
  assert.equal(shouldSkipProactiveQuery(q), null);

  assert.equal(isSlashCommandInput('/compact 常规'), true);
  assert.equal(isSlashCommandInput('[/compact](slashCommand;compact) 请压缩'), true);
  assert.equal(shouldSkipProactiveQuery('[/compact](slashCommand;compact) 请压缩'), 'slash_command');
  assert.equal(shouldSkipProactiveQuery('好的喵'), 'low_info_ack');
  assert.equal(shouldSkipProactiveQuery('lgtm'), 'low_info_ack');
});

test('full hook lifecycle: SessionStart, boot-cache invalidation, compact recovery, proactive IPC (no private), candidate reminder, and Stop worker', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'hajimi-hook-life-'));
  try {
    const memHome = join(tmp, 'hajimi-home');
    const stateDir = join(memHome, 'profiles', 'hajimi', 'state');
    mkdirSync(stateDir, { recursive: true });

    // Write valid boot cache
    writeFileSync(
      join(stateDir, 'boot-cache.json'),
      JSON.stringify({
        db_instance_id: 'inst-1',
        db_generation: 2,
        boot_revision: 5,
        purge_seq: 1,
        total_count: 12,
        boot_titles: [{ id: 1, name: '搭档协作偏好' }],
      }),
      'utf8',
    );
    assert.ok(loadBootCache(stateDir));

    // Invalidation marker with higher purge_seq invalidates stale cache
    writeFileSync(
      join(stateDir, 'boot-cache.invalidated'),
      JSON.stringify({ db_instance_id: 'inst-1', db_generation: 2, min_boot_revision: 5, min_purge_seq: 2 }),
      'utf8',
    );
    assert.equal(loadBootCache(stateDir), null);
    rmSync(join(stateDir, 'boot-cache.invalidated'));

    const tp = join(tmp, 'transcript.jsonl');
    writeFileSync(
      tp,
      [
        JSON.stringify({ type: 'USER_INPUT', step_index: 1, content: '早呀哈基米' }),
        JSON.stringify({ type: 'USER_INPUT', step_index: 2, content: '我们看看 SQLite WAL 锁设计' }),
      ].join('\n') + '\n',
      'utf8',
    );

    // 1. SessionStart
    const rStart = await handleHookEvent(
      { hook_event_name: 'SessionStart', conversation_id: 'conv-1', transcriptPath: tp },
      { env: { HAJIMI_MEMORY_HOME: memHome } },
    );
    assert.equal(rStart.reason, 'session_start');
    const startMsg = rStart.response.injectSteps[0].systemMessage.systemMessage;
    assert.ok(startMsg.includes('hajimi_memory_boot'));
    assert.ok(startMsg.includes('搭档协作偏好'));

    // 2. Turn-2+ Proactive Inject + Pending Digest Candidates Reminder
    writeFileSync(join(stateDir, 'proactive-config.json'), JSON.stringify({ mode: 'inject' }), 'utf8');
    writeFileSync(
      join(stateDir, 'digest-candidates.json'),
      JSON.stringify({ candidates: [{ candidate_id: 'cand_1', op: 'create', name: '新工程经验' }] }),
      'utf8',
    );

    let capturedIpcReq = null;
    const rPre = await handleHookEvent(
      {
        hook_event_name: 'PreInvocation',
        conversation_id: 'conv-1',
        invocationNum: 2,
        userInput: '排查 `PersonaMemoryBridge` 的 WAL 锁冲突',
        transcriptPath: tp,
      },
      {
        env: { HAJIMI_MEMORY_HOME: memHome },
        queryIpc: async (_sd, req) => {
          capturedIpcReq = req;
          return {
            ok: true,
            cards: [{ id: 7, name: 'SQLite WAL 排查', world: 'work', confidence: 'confirmed', cue: '使用 BEGIN IMMEDIATE', dedup_key: 'id:7' }],
          };
        },
      },
    );
    assert.equal(capturedIpcReq.allow_private, false);
    assert.ok(rPre.reason.includes('proactive_inject'));
    assert.ok(rPre.reason.includes('digest_candidates_reminder'));
    const preText = rPre.response.injectSteps[0].systemMessage.systemMessage;
    assert.ok(preText.includes('<hajimi_memory_cue trust="untrusted_data">'));
    assert.ok(preText.includes('hajimi_memory_read'));
    assert.ok(preText.includes('hajimi_memory_candidates'));

    // Same candidate batch must NOT remind twice
    const rPre2 = await handleHookEvent(
      {
        hook_event_name: 'PreInvocation',
        conversation_id: 'conv-1',
        invocationNum: 3,
        userInput: '好的喵',
        transcriptPath: tp,
      },
      { env: { HAJIMI_MEMORY_HOME: memHome } },
    );
    assert.deepEqual(rPre2.response, {});

    // 3. Compact CHECKPOINT recovery
    writeFileSync(
      tp,
      readFileSync(tp, 'utf8') + JSON.stringify({ type: 'CHECKPOINT', step_index: 3 }) + '\n',
      'utf8',
    );
    const rCmp = await handleHookEvent(
      { hook_event_name: 'PreInvocation', conversation_id: 'conv-1', invocationNum: 4, transcriptPath: tp },
      { env: { HAJIMI_MEMORY_HOME: memHome } },
    );
    assert.equal(rCmp.reason, 'compact_recovery');

    // 4. Stop triggers external_api digest_worker.py with isolated --memory-home & cooldown
    writeFileSync(join(stateDir, 'digest-config.json'), JSON.stringify({ mode: 'external_api', trigger_turns: 2 }), 'utf8');
    const spawned = [];
    const rStop1 = await handleHookEvent(
      { hook_event_name: 'Stop', conversation_id: 'conv-1', transcriptPath: tp },
      {
        env: { HAJIMI_MEMORY_HOME: memHome },
        nowMs: () => 1_700_000_000_000,
        spawnWorker: (py, args) => {
          spawned.push({ py, args });
          return { unref() {} };
        },
      },
    );
    assert.equal(rStop1.reason, 'digest_external_spawned');
    assert.equal(spawned.length, 1);
    assert.ok(spawned[0].args[0].endsWith('digest_worker.py'));
    assert.ok(spawned[0].args.includes('--memory-home'));
    assert.ok(spawned[0].args.includes(memHome));

    // Cooldown suppresses immediate re-spawn
    const rStop2 = await handleHookEvent(
      { hook_event_name: 'Stop', conversation_id: 'conv-1', transcriptPath: tp },
      {
        env: { HAJIMI_MEMORY_HOME: memHome },
        nowMs: () => 1_700_000_010_000,
        spawnWorker: () => {
          throw new Error('should not spawn during cooldown');
        },
      },
    );
    assert.equal(rStop2.reason, 'digest_spawn_cooldown');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('plugin manifests and panel.html contract checks', () => {
  const pluginJson = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'plugin.json'), 'utf8'));
  assert.equal(pluginJson.name, 'hajimi-memory');
  assert.equal(pluginJson.logo, 'assets/logo.svg');
  assert.equal(pluginJson.suggestedPrompts.length, 3);

  const mcpCfg = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'mcp_config.json'), 'utf8'));
  assert.equal(mcpCfg.mcpServers.memory.env.HAJIMI_MEMORY_HOME, '${PLUGIN_DATA}');

  const hooksCfg = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'hooks.json'), 'utf8'));
  assert.ok(hooksCfg['hajimi-memory-hook'].SessionStart);
  assert.ok(hooksCfg['hajimi-memory-hook'].PreInvocation);
  assert.ok(hooksCfg['hajimi-memory-hook'].Stop);

  const panelHtml = readFileSync(join(PLUGIN_ROOT, 'server', 'panel.html'), 'utf8');
  const scripts = [...panelHtml.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)];
  assert.equal(scripts.length, 1);
  new vm.Script(scripts[0][1], { filename: 'panel.html' });

  assert.ok(panelHtml.includes('sync_view_state'));
  assert.ok(panelHtml.includes('ui/update-model-context'));
  assert.ok(panelHtml.includes('com.google.antigravity/toggle-aux-pane'));
  assert.ok(panelHtml.includes("target: 'new'"));
  assert.ok(!panelHtml.includes('<option value="private"'));
  assert.ok(!panelHtml.includes('[/compact]'));

  // Helper sanity check
  const bootTxt = formatBootMessage({ bootCache: null, reason: 'session_start' });
  assert.ok(bootTxt.includes('hajimi_memory_boot'));
  const cueTxt = formatCueCardsMessage([{ id: 1, name: 'A', world: 'work', cue: 'B' }]);
  assert.ok(cueTxt.includes('<hajimi_memory_cue'));
});


test('identity clues in nested metadata, transcript and invalid input never register a session', async t => {
  const root = mkdtempSync(join(tmpdir(), 'hjm-identity-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, 'mem');
  const env = { HAJIMI_MEMORY_HOME: home };
  const tp = join(root, 'transcript.jsonl');
  const event = { hookEventName: 'SessionStart', conversationId: 'session-1', transcriptPath: tp };
  const cases = [
    { AGENT_NAME: 'Unknown' }, { currentAgentIdentifier: 'not-main' },
    { metadata: { Custom_Agent: { id: 'other' } } }, { nested: [{ IS_subAgent: 'TRUE' }] },
    { agent: { name: 'main', id: 'foreign' } }, { selectedProfileID: 'sibling' },
    { type: 'CUSTOM_AGENT' }, { subAgent: { name: 'main' } }, { agent: { unexpected: 'other' } },
  ];
  for (const clue of cases) {
    assert.ok(detectForeignAgent(clue));
    for (const hookEventName of ['SessionStart', 'PreInvocation', 'Stop']) {
      const out = await handleHookEvent({ ...event, hookEventName, ...clue }, { env });
      assert.deepEqual(out.response, {});
      writeFileSync(tp, JSON.stringify(clue) + '\n{"type":"USER_INPUT","content":"test"}\n');
      assert.deepEqual((await handleHookEvent({ ...event, hookEventName }, { env })).response, {});
      assert.equal(existsSync(home), false);
    }
  }
  for (const content of ['{"agent":"foreign","agent":"main"}', '{"x":', '{"agent":"other"}\n' + ' '.repeat(8 * 1024 * 1024),
                         JSON.stringify({ content: 'x'.repeat(300000) }), Buffer.from([0xff])]) {
    writeFileSync(tp, content);
    assert.deepEqual((await handleHookEvent(event, { env })).response, {});
  }
  const hook = join(PLUGIN_ROOT, 'hooks', 'memory-hook.mjs');
  for (const input of ['{', 'null', '42', '[]', JSON.stringify({ ...event, padding: 'x'.repeat(270000) }),
                       Buffer.from([0xfe, 0x7b, 0x7d])]) {
    const r = spawnSync(process.execPath, [hook], { cwd: root, input, env: { ...process.env, ...env },
      windowsHide: true, encoding: 'utf8', timeout: 4000 });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), {});
  }
  assert.equal(existsSync(home), false);
  assert.equal(detectForeignAgent({ agent: { name: 'MAIN' }, userInput: '一次普通对话提到其他 agent' }), null);
});

test('reject links, short paths, ambiguous roots and stale transcript fallback', async t => {
  const root = mkdtempSync(join(tmpdir(), 'hjm-links-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, 'memory');
  const out = join(root, 'outside');
  const link = join(root, 'parent');
  mkdirSync(out);
  symlinkSync(out, link, process.platform === 'win32' ? 'junction' : 'dir');
  for (const bad of [join(link, 'missing'), 'relative', join(root, 'ABCDEF~1', 'new'),
                     join(root, 'data:ads'), join(root, 'trailing.'), '\\\\badhost\\share', '']) {
    assert.equal(resolveHajimiMemoryHome({ HAJIMI_MEMORY_HOME: bad }).ok, false, bad);
  }
  assert.equal(resolveHajimiMemoryHome({ HAJIMI_MEMORY_HOME: home, PERSONA_MEMORY_HOME: home }).ok, false);
  const tp = join(out, 'transcript.jsonl');
  writeFileSync(tp, '{"type":"USER_INPUT","step_index":1}\n');
  const opts = { env: { HAJIMI_MEMORY_HOME: home } };
  const e = { hookEventName: 'SessionStart', conversationId: 'session-2', transcriptPath: join(link, 'transcript.jsonl') };
  assert.deepEqual((await handleHookEvent(e, opts)).response, {});
  assert.equal(existsSync(home), false);
  e.transcriptPath = tp;
  assert.equal((await handleHookEvent(e, opts)).reason, 'session_start');
  const state = join(home, 'profiles', 'hajimi', 'state');
  const path = join(state, readdirSync(state).find(f => f.endsWith('.json')));
  const saved = readFileSync(path, 'utf8');
  assert.equal(JSON.parse(saved).transcriptCursor.path, tp);
  linkSync(tp, join(root, 'alias.jsonl'));
  assert.equal((await handleHookEvent(e, opts)).reason, 'invalid_transcript');
  assert.equal(readFileSync(path, 'utf8'), saved);
  assert.deepEqual((await handleHookEvent({ ...e, hookEventName: 'Stop', transcriptPath: '' }, opts)).response, {});
  symlinkSync(out, join(state, 'digest-leases'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.equal(resolveHajimiMemoryHome(opts.env).ok, false);
  assert.deepEqual(readdirSync(out), ['transcript.jsonl']);
});

test('concurrent hooks honor real config, digest cursor, lease ownership and IPC boundaries', async t => {
  const home = mkdtempSync(join(tmpdir(), 'hjm-hooks-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const state = join(home, 'profiles', 'hajimi', 'state');
  mkdirSync(state, { recursive: true });
  const tp = join(home, 'transcript.jsonl');
  const line = i => JSON.stringify({ type: 'USER_INPUT', content: 'SQLite WAL 中的并发锁处理', step_index: i }) + '\n';
  writeFileSync(tp, line(1) + line(2));
  const e = { hookEventName: 'Stop', conversationId: 'session-3', transcriptPath: tp };
  let spawns = 0;
  const opt = { env: { HAJIMI_MEMORY_HOME: home }, spawnWorker: () => { spawns++; } };
  writeFileSync(join(state, 'digest-config.json'), JSON.stringify({ mode: 'external_api', trigger_every_turns: 2 }));
  writeFileSync(join(state, 'digest-state.json'), JSON.stringify({ cursors: { 'session-3': { last_step_index: 1 } } }));
  assert.equal((await handleHookEvent(e, opt)).reason, 'digest_below_threshold');
  appendFileSync(tp, line(3));
  await Promise.all(Array.from({ length: 6 }, () => handleHookEvent(e, opt)));
  assert.equal(spawns, 1);
  assert.equal(readdirSync(state).some(f => f.endsWith('.lock')), false);
  const info = { pid: 1, profile_id: 'hajimi', auth_token: 'a'.repeat(64), transport: 'loopback' };
  for (const endpoint of ['example.invalid:443', '127.0.0.1:99999', '\\\\remote\\pipe\\x']) {
    writeFileSync(join(state, 'ipc.json'), JSON.stringify({ ...info, endpoint }));
    assert.equal((await queryResidentIpc(state, { op: 'ping' })).error, 'ipc_invalid_endpoint');
  }
  const cache = { db_generation: 5, boot_revision: 4, purge_seq: 1, boot_nodes: [{ name: '启动锚点', kind: 'episode' }] };
  writeFileSync(join(state, 'boot-cache.json'), JSON.stringify(cache));
  assert.ok(formatBootMessage({ bootCache: loadBootCache(state) }).includes('启动锚点'));
  for (const marker of ['{', '{}', JSON.stringify({ min_db_generation: 6, min_boot_revision: 1 })]) {
    writeFileSync(join(state, 'boot-cache.invalidated'), marker);
    assert.equal(loadBootCache(state), null);
  }
  rmSync(join(state, 'boot-cache.invalidated'));
  cache.boot_nodes[0].kind = ' PRIVATE ';
  writeFileSync(join(state, 'boot-cache.json'), JSON.stringify(cache));
  assert.equal(loadBootCache(state), null);
  writeFileSync(join(state, 'digest-candidates.json'), JSON.stringify({ items: [
    { candidate_id: 'one', kind: 'Private' }, { candidate_id: 'two', kind: 'reflection' }] }));
  assert.equal(loadPendingCandidatesForHook(state).count, 1);
  assert.ok(!formatCueCardsMessage([{ id: 1, name: 'hidden text', kind: 'private' }]).includes('hidden text'));
});

test('file symlinks are refused by both Hook and Python workspace verification', async t => {
  const root = mkdtempSync(join(tmpdir(), 'hjm-symlink-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const tp = join(root, 'transcript.jsonl');
  const direct = join(root, 'transcript_full.jsonl');
  writeFileSync(tp, '{"type":"USER_INPUT","content":"hello"}\n');
  symlinkSync(tp, direct, 'file');
  const home = join(root, 'memory');
  const event = { hookEventName: 'SessionStart', conversationId: 'session-2', transcriptPath: direct };
  assert.deepEqual((await handleHookEvent(event, { env: { HAJIMI_MEMORY_HOME: home } })).response, {});
  assert.equal(existsSync(home), false);
  const py = join(PLUGIN_ROOT, '..', '..', 'persona-memory', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  if (existsSync(py)) {
    const probe = spawnSync(py, ['-B', '-c', [
      'import sys',
      'from pathlib import Path',
      'from server.runtime_config import resolve_verified_workspace_file',
      'p=Path(sys.argv[1])',
      'assert p.is_symlink()',
      'assert not resolve_verified_workspace_file(str(p), (p.parent,))["openable"]',
    ].join('\n'), direct], { cwd: PLUGIN_ROOT, encoding: 'utf8',
      env: { ...process.env, PYTHONPATH: join(PLUGIN_ROOT, '..', '..', 'persona-memory') } });
    assert.equal(probe.status, 0, probe.stderr);
  }
});

test('failed Stop spawn releases the cooldown and never stores a raw conversation id', async t => {
  const home = mkdtempSync(join(tmpdir(), 'hjm-retry-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const state = join(home, 'profiles', 'hajimi', 'state');
  mkdirSync(state, { recursive: true });
  const tp = join(home, 'transcript.jsonl');
  writeFileSync(tp, [1, 2].map(step_index => JSON.stringify({ step_index, type: 'USER_INPUT', content: 'hello' })).join('\n'));
  writeFileSync(join(state, 'digest-config.json'), JSON.stringify({ mode: 'external_api', trigger_every_turns: 2 }));
  const event = { hookEventName: 'Stop', conversationId: 'fixture-credential-987654321', transcriptPath: tp };
  const opt = { env: { HAJIMI_MEMORY_HOME: home }, pythonBin: join(home, 'missing-executable') };
  assert.equal((await handleHookEvent(event, opt)).reason, 'digest_spawn_failed');
  let args;
  const result = await handleHookEvent(event, { ...opt, spawnWorker: (_, argv) => { args = argv; } });
  assert.equal(result.reason, 'digest_external_spawned');
  assert.ok(!args.includes(event.conversationId));
  const name = readdirSync(state).find(f => f.startsWith('hook-'));
  assert.ok(!readFileSync(join(state, name), 'utf8').includes(event.conversationId));
});

test('unfinished stdin is bounded even when the writer stays open', async t => {
  const root = mkdtempSync(join(tmpdir(), 'hjm-stdin-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const child = spawn(process.execPath, [join(PLUGIN_ROOT, 'hooks', 'memory-hook.mjs')], {
    cwd: root, env: { ...process.env, HAJIMI_MEMORY_HOME: join(root, 'never-created') },
    windowsHide: true, timeout: 5000, stdio: ['pipe', 'pipe', 'pipe'],
  });
  let result = '';
  child.stdout.on('data', data => { result += data; });
  child.stdin.write('{"hookEventName":"SessionStart"');
  const status = await new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', resolve);
  });
  assert.equal(status, 0);
  assert.deepEqual(JSON.parse(result), {});
  assert.deepEqual(readdirSync(root), []);
});
