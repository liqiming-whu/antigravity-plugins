import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  assertNoSymlinkPath,
  baseDir,
  canonicalCliDataDir,
  canonicalDesktopDataDir,
  normalizeCharacterId,
} from '../src/common.mjs';
import {
  credential,
  deleteCharacter,
  getCharacter,
  getCharacterById,
  importCharactersBatch,
  initial,
  listCharacters,
  publicConfig,
  resolveCharacterSpeech,
  saveCharacter,
  status,
  updateSettings,
  validateConfig,
} from '../src/config.mjs';
import { discoverLocalCharacters } from '../src/discovery.mjs';
import {
  audioInfo,
  deleteNote,
  editNote,
  filePath,
  importAudio,
  listNotes,
  note,
  openMailbox,
  readAudioChunk,
  storeNote,
} from '../src/library.mjs';
import { createVoiceMailboxServer } from '../src/mcp-server.mjs';
import { startServer } from '../src/server.mjs';
import { directions } from '../src/services.mjs';
import { runSpeech, speak, speechPlan, translate } from '../src/services.mjs';
import {
  ALL_SPECS_WITH_UI,
  APP_MIME_TYPE,
  callAppRpc,
  callTool,
  createUploadManager,
  PANEL_APP_URI,
  PLAYER_APP_URI,
  PUBLIC_SPECS_WITH_UI,
} from '../src/tools.mjs';
import { decode, downloadTarget, publicAddress, request, turbo } from '../src/transport.mjs';

const pluginRoot = fileURLToPath(new URL('../', import.meta.url));

function makeWav(seconds = 1) {
  const dataLen = 16000 * seconds;
  const b = Buffer.alloc(44 + dataLen);
  b.write('RIFF');
  b.writeUInt32LE(b.length - 8, 4);
  b.write('WAVEfmt ', 8);
  b.writeUInt32LE(16, 16);
  b.writeUInt16LE(1, 20);
  b.writeUInt16LE(1, 22);
  b.writeUInt32LE(8000, 24);
  b.writeUInt32LE(16000, 28);
  b.writeUInt16LE(2, 32);
  b.writeUInt16LE(16, 34);
  b.write('data', 36);
  b.writeUInt32LE(dataLen, 40);
  return b;
}

const wavBytes = makeWav(1);
const authToken = 'fixture-token-001';
const fakeCred = () => authToken;
const jsonBuf = (x) => Buffer.from(JSON.stringify(x));

function makeBox(t) {
  const root = mkdtempSync(join(tmpdir(), 'vm-agy-test-'));
  const box = openMailbox(join(root, 'voice-mailbox'));
  t.after(() => {
    box.close();
    rmSync(root, { recursive: true, force: true });
  });
  return box;
}

const setProvider = (box, id, values, other = {}) =>
  updateSettings(box.db, { id, values, ...other });

function scanTree(rootDir, forbiddenPatterns) {
  const hits = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else {
        const text = readFileSync(full, 'utf8');
        for (const re of forbiddenPatterns) {
          if (re.test(entry.name) || re.test(text)) {
            hits.push({ file: full, pattern: String(re) });
          }
        }
      }
    }
  };
  walk(rootDir);
  return hits;
}

test('Antigravity packaging, manifest fields, and MCP schema hygiene', () => {
  const readJson = (f) => JSON.parse(readFileSync(join(pluginRoot, f), 'utf8'));
  const manifest = readJson('plugin.json');
  const allowedTop = new Set([
    'name',
    'displayName',
    'version',
    'description',
    'author',
    'logo',
    'homepage',
    'repository',
    'suggestedPrompts',
    'disabled',
  ]);
  assert.equal(manifest.name, 'voice-mailbox');
  assert.ok(Object.keys(manifest).every((k) => allowedTop.has(k)));
  assert.ok(existsSync(join(pluginRoot, manifest.logo)));
  assert.ok(existsSync(join(pluginRoot, 'skills/voice-mailbox/SKILL.md')));
  assert.ok(existsSync(join(pluginRoot, 'src/panel.html')));
  assert.ok(existsSync(join(pluginRoot, 'src/player.html')));

  const mcpCfg = readJson('mcp_config.json').mcpServers.mailbox;
  assert.equal(mcpCfg.command, 'node');
  assert.deepEqual(mcpCfg.args, ['${PLUGIN_ROOT}/src/mcp-server.mjs']);
  assert.equal(mcpCfg.env.VOICE_MAILBOX_DATA_DIR, '${PLUGIN_DATA}');

  assert.ok(ALL_SPECS_WITH_UI.length <= 20);
  assert.equal(new Set(ALL_SPECS_WITH_UI.map((s) => s.name)).size, ALL_SPECS_WITH_UI.length);

  const serialized = JSON.stringify(ALL_SPECS_WITH_UI);
  assert.ok(!serialized.includes('"anyOf"'));
  assert.ok(!serialized.includes('"oneOf"'));
  assert.ok(!serialized.includes('"allOf"'));
  for (const spec of PUBLIC_SPECS_WITH_UI) {
    for (const [k, prop] of Object.entries(spec.inputSchema.properties)) {
      assert.ok(!/key|token|secret|url|path/i.test(k), `Forbidden public param: ${spec.name}.${k}`);
      if (Array.isArray(prop.enum)) {
        assert.ok(prop.enum.every((v) => v !== ''), `Empty enum in ${spec.name}.${k}`);
      }
    }
  }
});

test('baseDir unifies Desktop and agy CLI, rejects traversal, UNC, symlinks, and NTFS junctions', (t) => {
  const fakeHome = mkdtempSync(join(tmpdir(), 'vm-home-'));
  t.after(() => rmSync(fakeHome, { recursive: true, force: true }));
  const desktop = canonicalDesktopDataDir(fakeHome);
  const cli = canonicalCliDataDir(fakeHome);

  assert.equal(baseDir({}, fakeHome), desktop);
  assert.equal(baseDir({ VOICE_MAILBOX_DATA_DIR: '${PLUGIN_DATA}' }, fakeHome), desktop);
  assert.equal(baseDir({ VOICE_MAILBOX_DATA_DIR: cli }, fakeHome), desktop);
  assert.equal(baseDir({ VOICE_MAILBOX_DATA_DIR: desktop }, fakeHome), desktop);

  const custom = join(fakeHome, 'custom-vm');
  assert.equal(baseDir({ VOICE_MAILBOX_HOME: custom, VOICE_MAILBOX_DATA_DIR: cli }, fakeHome), custom);

  assert.throws(() => baseDir({ VOICE_MAILBOX_HOME: 'relative/path' }, fakeHome));
  assert.throws(() => baseDir({ VOICE_MAILBOX_DATA_DIR: cli + '/..//escape' }, fakeHome));
  assert.throws(() => baseDir({ VOICE_MAILBOX_DATA_DIR: cli + '\\..\\escape' }, fakeHome));
  assert.throws(() => assertNoSymlinkPath('\\\\server\\share\\vm'));
  assert.throws(() => assertNoSymlinkPath('\\\\?\\C:\\temp'));

  // Test Windows NTFS junction rejection when available
  if (process.platform === 'win32') {
    const targetDir = join(fakeHome, 'real-target');
    const junctionDir = join(fakeHome, 'junc-link');
    mkdirSync(targetDir, { recursive: true });
    symlinkSync(targetDir, junctionDir, 'junction');
    assert.throws(() => assertNoSymlinkPath(junctionDir), /符号链接|联接点/);
    assert.throws(() => assertNoSymlinkPath(join(junctionDir, 'nested')), /符号链接|联接点/);

    // Broken junction (target removed)
    rmSync(targetDir, { recursive: true, force: true });
    assert.throws(() => assertNoSymlinkPath(junctionDir), /符号链接|联接点|无法校验/);
  }
});

test('multi-character voice + per-provider model isolation, cache ownership, and batch rollback', async (t) => {
  const box = makeBox(t);
  assert.equal(listCharacters(box.db).length, 1);
  assert.equal(listCharacters(box.db)[0].id, 'default');
  assert.throws(() => deleteCharacter(box.db, 'default'));
  assert.throws(() => normalizeCharacterId('../bad'));

  setProvider(box, 'elevenlabs', { model: 'eleven_v4' }, { select: true });
  setProvider(box, 'minimax', { model: 'speech-2.8-hd', region: 'cn' });
  setProvider(box, 'qwen', { model: 'qwen3-tts-flash', region: 'cn', workspace: '' });

  saveCharacter(box.db, { id: 'alice', name: '爱丽丝', voice: 'el_voice_alice', model: 'eleven_v3' });
  saveCharacter(box.db, {
    id: 'bob',
    name: '鲍勃',
    provider: 'minimax',
    voice: 'mm_voice_bob',
    note: '沉稳男声',
  });

  // Duplicate display name ambiguity check
  saveCharacter(box.db, { id: 'alice2', name: '爱丽丝', voice: 'el_voice_2' });
  assert.throws(() => getCharacter(box.db, '爱丽丝'), /多个名为/);
  assert.equal(getCharacter(box.db, 'alice').id, 'alice');
  deleteCharacter(box.db, 'alice2');

  // Batch import atomicity: invalid second item rolls back first item too
  assert.throws(() =>
    importCharactersBatch(box.db, [
      { id: 'carol', name: '卡罗尔' },
      { id: '../bad', name: '坏标识' },
    ]),
  );
  assert.equal(getCharacterById(box.db, 'carol'), null);

  const used = [];
  const deps = {
    credential: fakeCred,
    http: async (url, opts) => {
      used.push({ host: new URL(url).hostname, path: new URL(url).pathname, body: JSON.parse(opts.body) });
      if (url.includes('minimax')) {
        return jsonBuf({ base_resp: { status_code: 0 }, data: { audio: wavBytes.toString('hex') } });
      }
      return wavBytes;
    },
  };

  // Same line spoken by alice and bob produces distinct notes & voices
  const a1 = await callTool(box, 'voice_speak', { character: 'alice', text: '早安世界' }, deps);
  const b1 = await callTool(box, 'voice_speak', { character: '鲍勃', text: '早安世界' }, deps);
  assert.equal(a1.character, 'alice');
  assert.equal(b1.character, 'bob');
  assert.notEqual(a1.id, b1.id);
  assert.equal(used[0].body.model_id, 'eleven_v3');
  assert.equal(used[1].body.voice_setting.voice_id, 'mm_voice_bob');

  // P1-02 regression: reassigning a1 from alice -> bob invalidates cache so alice NEVER hits b's note
  editNote(box, { id: a1.id, character: 'bob' });
  const a2 = await callTool(box, 'voice_speak', { character: 'alice', text: '早安世界' }, deps);
  assert.equal(a2.reused, false);
  assert.equal(a2.character, 'alice');
  assert.notEqual(a2.id, a1.id);

  // P2-14 regression: when newest cached file is missing on disk, falls back to older intact cached note
  const a3 = await callTool(box, 'voice_speak', { character: 'alice', text: '早安世界', fresh: true }, deps);
  assert.equal(a3.reused, false);
  unlinkSync(filePath(box, a3));
  const beforeCount = used.length;
  const fallbackHit = await callTool(box, 'voice_speak', { character: 'alice', text: '早安世界' }, deps);
  assert.equal(fallbackHit.reused, true);
  assert.equal(fallbackHit.id, a2.id);
  assert.equal(used.length, beforeCount);

  // P2-01 regression: switching global default to qwen does NOT leak alice's eleven_v3 model
  setProvider(box, 'qwen', { model: 'qwen3-tts-flash', region: 'cn', workspace: '' }, { select: true });
  const qwenPlan = resolveCharacterSpeech(box.db, { characterId: 'alice' });
  assert.equal(qwenPlan.providerId, 'qwen');
  assert.equal(qwenPlan.cfg.model, 'qwen3-tts-flash');
  assert.equal(qwenPlan.voice, 'Cherry');

  // Switching global default to minimax does NOT leak alice's elevenlabs voice or model
  setProvider(box, 'minimax', { model: 'speech-2.8-hd', region: 'cn' }, { select: true });
  assert.equal(getCharacterById(box.db, 'alice').effectiveVoice, '');
  assert.equal(getCharacterById(box.db, 'alice').model, '');
  await assert.rejects(
    callTool(box, 'voice_speak', { character: 'alice', text: '换服务测试' }, deps),
    /角色音色/,
  );

  // Switching back to elevenlabs restores alice's original voice AND model
  setProvider(box, 'elevenlabs', { model: 'eleven_v4' }, { select: true });
  assert.equal(getCharacterById(box.db, 'alice').effectiveVoice, 'el_voice_alice');
  assert.equal(getCharacterById(box.db, 'alice').model, 'eleven_v3');
});

test('P1-01 & P1-03 unified character lock enforced across MCP, App RPC, HTTP, and CLI', async (t) => {
  const box = makeBox(t);
  setProvider(box, 'elevenlabs', { model: 'eleven_v4' }, { select: true });
  saveCharacter(box.db, { id: 'alice', name: '爱丽丝', voice: 'v_alice' });
  saveCharacter(box.db, { id: 'bob', name: 'ghost', voice: 'v_bob' }); // display name intentionally equals missing ID "ghost"

  // P1-02 import separation per character
  const impA = importAudio(box, wavBytes, { character: 'alice', title: 'A audio' });
  const impB = importAudio(box, wavBytes, { character: 'bob', title: 'B audio' });
  assert.notEqual(impA.id, impB.id);
  assert.equal(impA.character, 'alice');
  assert.equal(impB.character, 'bob');

  const lockedEnv = { VOICE_MAILBOX_ALLOWED_CHARACTER: 'alice' };

  // App RPC fails closed unless allowAppRpc === true
  await assert.rejects(
    callTool(box, 'voice_app_rpc', { action: 'get_state', payload: {} }, { env: lockedEnv }),
    /仅限留声匣界面/,
  );

  // Locked App RPC sees ONLY alice and rejects all cross-character / global-admin actions
  const st = await callAppRpc(box, 'get_state', {}, { env: lockedEnv });
  assert.equal(st.lockedCharacter, 'alice');
  assert.deepEqual(st.characters.map((c) => c.id), ['alice']);
  assert.equal(st.totalNotes, 1);

  const list = await callAppRpc(box, 'list_notes', {}, { env: lockedEnv });
  assert.equal(list.total, 1);
  assert.equal(list.rows[0].character, 'alice');

  await assert.rejects(callAppRpc(box, 'list_notes', { character: 'bob' }, { env: lockedEnv }), /锁定/);
  await assert.rejects(callAppRpc(box, 'get_note', { id: impB.id }, { env: lockedEnv }), /仅允许访问/);
  await assert.rejects(callAppRpc(box, 'get_audio', { id: impB.id }, { env: lockedEnv }), /仅允许访问/);
  await assert.rejects(callAppRpc(box, 'edit_note', { id: impB.id, title: 'x' }, { env: lockedEnv }), /仅允许访问/);
  await assert.rejects(callAppRpc(box, 'edit_note', { id: impA.id, character: 'bob' }, { env: lockedEnv }), /锁定/);
  await assert.rejects(callAppRpc(box, 'delete_note', { id: impB.id }, { env: lockedEnv }), /仅允许访问/);
  await assert.rejects(callAppRpc(box, 'save_provider', { id: 'elevenlabs', values: {} }, { env: lockedEnv }), /禁止/);
  await assert.rejects(callAppRpc(box, 'save_character', { id: 'alice', name: 'x' }, { env: lockedEnv }), /禁止/);
  await assert.rejects(callAppRpc(box, 'delete_character', { id: 'bob' }, { env: lockedEnv }), /禁止/);
  await assert.rejects(callAppRpc(box, 'discover_characters', {}, { env: lockedEnv }), /禁止/);
  await assert.rejects(callAppRpc(box, 'import_characters', { items: [] }, { env: lockedEnv }), /禁止/);
  await assert.rejects(callAppRpc(box, 'open_browser', {}, { env: lockedEnv }), /禁止/);

  // P1-03 regression: locked to missing ID "ghost" must NOT resolve to bob (whose display name is "ghost")
  const ghostEnv = { VOICE_MAILBOX_ALLOWED_CHARACTER: 'ghost' };
  const ghostStatus = await callTool(box, 'voice_status', {}, { env: ghostEnv });
  assert.equal(ghostStatus.characters.length, 0);
  assert.equal(ghostStatus.notes, 0);
  await assert.rejects(
    callTool(box, 'voice_speak', { text: 'test' }, { env: ghostEnv, credential: fakeCred }),
    /未找到角色/,
  );

  // HTTP server also enforces character lock on /api/audio/:id and /api/rpc
  const { server, url } = await startServer(box, { deps: { env: lockedEnv } });
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const origin = new URL(url).origin;
  const session = new URL(url).hash.slice(1);
  const headers = { 'X-Mailbox-Session': session, 'Content-Type': 'application/json' };
  assert.equal((await fetch(origin + '/api/audio/' + impA.id, { headers })).status, 200);
  assert.equal((await fetch(origin + '/api/audio/' + impB.id, { headers })).status, 400);

  // CLI respects character lock and refuses unknown commands before creating DB
  const cliChars = spawnSync(process.execPath, [join(pluginRoot, 'src/cli.mjs'), 'characters'], {
    encoding: 'utf8',
    windowsHide: true,
    env: { ...process.env, VOICE_MAILBOX_HOME: box.dir, ...lockedEnv },
    timeout: 10000,
  });
  assert.equal(cliChars.status, 0);
  const parsedChars = JSON.parse(cliChars.stdout);
  assert.deepEqual(parsedChars.map((c) => c.id), ['alice']);

  const fixture = join(box.dir, 'fixture.wav');
  writeFileSync(fixture, wavBytes);
  const cliImport = (...args) => spawnSync(process.execPath, [join(pluginRoot, 'src/cli.mjs'), 'import', fixture, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    env: { ...process.env, VOICE_MAILBOX_HOME: box.dir, ...lockedEnv },
    timeout: 10000,
  });
  const imported = cliImport();
  assert.equal(imported.status, 0, imported.stderr);
  assert.equal(JSON.parse(imported.stdout).character, 'alice');
  const deniedImport = cliImport('--character', 'bob');
  assert.notEqual(deniedImport.status, 0);
  assert.match(deniedImport.stderr, /锁定/);

  // P3-06: unknown command does not initialize a new DB
  const emptyDir = mkdtempSync(join(tmpdir(), 'vm-cli-empty-'));
  t.after(() => rmSync(emptyDir, { recursive: true, force: true }));
  const badCli = spawnSync(process.execPath, [join(pluginRoot, 'src/cli.mjs'), 'bogus-cmd'], {
    encoding: 'utf8',
    windowsHide: true,
    env: { ...process.env, VOICE_MAILBOX_HOME: join(emptyDir, 'never-created') },
    timeout: 10000,
  });
  assert.notEqual(badCli.status, 0);
  assert.ok(!existsSync(join(emptyDir, 'never-created')));
});

test('Locked translation cannot update a note reassigned by the global mailbox', async (t) => {
  const box = makeBox(t);
  const { id } = importAudio(box, wavBytes, { character: 'alice', transcript: 'test' });
  setProvider(box, 'translator', { endpoint: 'https://vendor.example/v1/chat', model: 'mock' });
  const deps = {
    env: { VOICE_MAILBOX_ALLOWED_CHARACTER: 'alice' },
    credential: fakeCred,
    http: async () => {
      editNote(box, { id, character: 'bob' });
      return jsonBuf({ choices: [{ message: { content: '译文' } }] });
    },
  };
  await assert.rejects(callAppRpc(box, 'translate_note', { id }, deps), /翻译期间角色/);
  assert.equal(note(box, id).character, 'bob');
  assert.equal(note(box, id).translation, '');
  await assert.rejects(callAppRpc(box, 'translate_note', { id }, deps), /仅允许访问/);
});

test('P1-04 & R2 P1-01/P1-02 credential binding (first setup + same-origin path) and custom template secret rejection', (t) => {
  const box = makeBox(t);
  const prevEnv = process.env.VOICE_MAILBOX_COMPAT_KEY;
  process.env.VOICE_MAILBOX_COMPAT_KEY = 'env-secret-demo-999';
  t.after(() => {
    if (prevEnv === undefined) delete process.env.VOICE_MAILBOX_COMPAT_KEY;
    else process.env.VOICE_MAILBOX_COMPAT_KEY = prevEnv;
  });

  // First-time endpoint configuration defaults allow_env=0 (must explicitly opt in)
  setProvider(box, 'compatible', { endpoint: 'https://first.example/v1/a', model: 'm1' });
  assert.equal(credential(box.db, 'compatible'), '');

  // Explicit opt-in enables env fallback for that exact URL
  setProvider(
    box,
    'compatible',
    { endpoint: 'https://first.example/v1/a', model: 'm1' },
    { allowEnv: true },
  );
  assert.equal(credential(box.db, 'compatible'), 'env-secret-demo-999');

  // Changing same-origin path (/v1/a -> /v1/b) revokes env fallback automatically
  setProvider(box, 'compatible', { endpoint: 'https://first.example/v1/b', model: 'm1' });
  assert.equal(credential(box.db, 'compatible'), '');

  // Re-authorizing works, then clearKey pauses env fallback again
  setProvider(
    box,
    'compatible',
    { endpoint: 'https://first.example/v1/b', model: 'm1' },
    { allowEnv: true },
  );
  assert.equal(credential(box.db, 'compatible'), 'env-secret-demo-999');
  setProvider(
    box,
    'compatible',
    { endpoint: 'https://first.example/v1/b', model: 'm1' },
    { clearKey: true },
  );
  assert.equal(credential(box.db, 'compatible'), '');

  // R2 P1-02 + R3 P1-01: custom JSON templates reject credential keys AND redact arbitrary literals in publicConfig/get_state
  assert.throws(
    () => validateConfig('custom', { body: '{"text":"$text","api_key":"secret-val"}' }),
    /密钥/,
  );
  assert.throws(
    () => validateConfig('custom', { body: '{"text":"$text","nested":{"token":"abc"}}' }),
    /密钥/,
  );
  assert.throws(
    () => validateConfig('custom', { body: '{"text":"$text","x":"Bearer abcdef123456"}' }),
    /密钥/,
  );
  setProvider(box, 'custom', {
    endpoint: 'https://custom.example/tts',
    body: '{"text":"$text","voice":"$voice","x":"unrecognized-opaque-literal-123"}',
  });
  const pubCustom = publicConfig(box.db).providers.find((p) => p.id === 'custom');
  assert.ok(!JSON.stringify(pubCustom).includes('unrecognized-opaque-literal-123'));
  assert.ok(pubCustom.values.body.includes('[redacted]'));
  assert.ok(pubCustom.values.body.includes('$text'));
  // Submitting blank body preserves existing stored template intact
  setProvider(box, 'custom', {
    endpoint: 'https://custom.example/tts',
    body: '',
  });
  assert.ok(
    JSON.parse(box.db.prepare("SELECT settings FROM providers WHERE id='custom'").get().settings)
      .body.includes('unrecognized-opaque-literal-123'),
  );
});

test('R2 P2-05/P2-06 & R3 P1-02 true v1 schema migration (missing allow_env + models_json) and future version guard', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'vm-mig-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, 'voice-mailbox');
  mkdirSync(join(dir, 'audio'), { recursive: true });

  // Manually construct a genuine pre-v2 SQLite schema WITHOUT allow_env, models_json, state, or deleted_files
  const { DatabaseSync } = process.getBuiltinModule('node:sqlite');
  const rawDb = new DatabaseSync(join(dir, 'mailbox.sqlite'));
  rawDb.exec(`
    CREATE TABLE providers(id TEXT PRIMARY KEY, settings TEXT NOT NULL, secret TEXT);
    CREATE TABLE characters(id TEXT PRIMARY KEY, name TEXT NOT NULL, provider TEXT NOT NULL DEFAULT '', voice TEXT NOT NULL DEFAULT '', voices_json TEXT NOT NULL DEFAULT '{}', model TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 100, created INTEGER NOT NULL);
    CREATE TABLE preferences(key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE notes(id TEXT PRIMARY KEY, title TEXT NOT NULL, transcript TEXT NOT NULL, translation TEXT NOT NULL DEFAULT '', character TEXT NOT NULL DEFAULT 'default', folder TEXT NOT NULL DEFAULT '', favorite INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, voice TEXT NOT NULL DEFAULT '', ext TEXT NOT NULL, seconds REAL, cache TEXT);
    CREATE TABLE pending(cache TEXT PRIMARY KEY, ticket TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE translations(cache TEXT PRIMARY KEY, text TEXT NOT NULL);
    INSERT INTO preferences VALUES ('active', 'elevenlabs');
    INSERT INTO providers(id, settings, secret) VALUES ('compatible', '{"model":"m1","endpoint":"https://old.example/v1/audio/speech"}', NULL);
    INSERT INTO providers(id, settings, secret) VALUES ('elevenlabs', '{"model":"eleven_v4"}', NULL);
    INSERT INTO characters(id,name,provider,voice,voices_json,model,note,sort_order,created) VALUES ('default','默认角色','','v1','{"elevenlabs":"v1"}','eleven_v3','',0,1);
    PRAGMA user_version = 1;
  `);
  rawDb.close();

  const prevEnv = process.env.VOICE_MAILBOX_COMPAT_KEY;
  process.env.VOICE_MAILBOX_COMPAT_KEY = 'legacy-compat-env-key';
  t.after(() => {
    if (prevEnv === undefined) delete process.env.VOICE_MAILBOX_COMPAT_KEY;
    else process.env.VOICE_MAILBOX_COMPAT_KEY = prevEnv;
  });

  // Reopen migrates genuine v1 DB: compatible gets allow_env=0 (pauses env fallback), elevenlabs keeps allow_env=1, legacy model migrates
  const box2 = openMailbox(dir);
  assert.equal(box2.db.prepare('PRAGMA user_version').get().user_version, 3);
  assert.equal(credential(box2.db, 'compatible'), '');
  assert.equal(
    box2.db.prepare("SELECT allow_env FROM providers WHERE id='compatible'").get().allow_env,
    0,
  );
  assert.equal(
    box2.db.prepare("SELECT allow_env FROM providers WHERE id='elevenlabs'").get().allow_env,
    1,
  );
  assert.equal(getCharacterById(box2.db, 'default').models.elevenlabs, 'eleven_v3');

  // Future schema v99 must refuse to open or downgrade
  box2.db.exec('PRAGMA user_version = 99');
  box2.close();
  assert.throws(() => openMailbox(dir), /版本/);
});

test('P2-10 local discovery supports both agent layouts, default mainAgent, and never reads body', (t) => {
  const fakeCfg = mkdtempSync(join(tmpdir(), 'vm-disc-'));
  t.after(() => rmSync(fakeCfg, { recursive: true, force: true }));

  mkdirSync(join(fakeCfg, 'plugins', 'alpha-persona'), { recursive: true });
  writeFileSync(
    join(fakeCfg, 'plugins', 'alpha-persona', 'plugin.json'),
    JSON.stringify({ name: 'alpha-persona', displayName: '阿尔法 (测试拍档)' }),
  );
  mkdirSync(join(fakeCfg, 'plugins', 'utility-plugin'), { recursive: true });
  writeFileSync(
    join(fakeCfg, 'plugins', 'utility-plugin', 'plugin.json'),
    JSON.stringify({ name: 'utility-plugin', displayName: 'Utility' }),
  );
  // Layout 1: agents/<name>/agent.md with implicit default mainAgent=true (omitted!)
  mkdirSync(join(fakeCfg, 'agents', 'beta'), { recursive: true });
  writeFileSync(
    join(fakeCfg, 'agents', 'beta', 'agent.md'),
    '---\nname: beta\ndisplayName: 贝塔\n---\n# SECRET_BODY_SHOULD_NEVER_BE_USED\n',
  );
  // Layout 2: agents/<name>.md
  writeFileSync(
    join(fakeCfg, 'agents', 'gamma.md'),
    '---\nname: gamma\n---\n# SECRET_GAMMA_BODY\n',
  );
  // Subagent only should be skipped
  mkdirSync(join(fakeCfg, 'agents', 'helper-sub'), { recursive: true });
  writeFileSync(
    join(fakeCfg, 'agents', 'helper-sub', 'agent.md'),
    '---\nname: helper-sub\nsubagent: true\n---\n# Helper\n',
  );

  const list = discoverLocalCharacters({ configRoot: fakeCfg, existingIds: new Set(['alpha']) });
  assert.deepEqual(
    list.map((c) => [c.id, c.name, c.source, c.alreadyAdded]),
    [
      ['alpha', '阿尔法', 'persona-plugin', true],
      ['beta', '贝塔', 'custom-agent', false],
      ['gamma', 'gamma', 'custom-agent', false],
    ],
  );
});

test('inbox import, chunked upload/download, delete with translation cleanup, and audio containers', async (t) => {
  const box = makeBox(t);
  const x = importAudio(box, wavBytes, { title: 'Morning', transcript: '[laughs] Hello', favorite: true });
  assert.equal(x.seconds, 1);
  assert.equal(x.ext, 'wav');
  assert.equal(importAudio(box, wavBytes, { title: 'Duplicate' }).id, x.id);

  // Chunked audio read
  const c1 = readAudioChunk(box, x.id, { offset: 0, chunkSize: 8192 });
  assert.equal(c1.done, false);
  const c2 = readAudioChunk(box, x.id, { offset: c1.nextOffset, chunkSize: 32768 });
  assert.equal(c2.done, true);
  assert.deepEqual(Buffer.concat([Buffer.from(c1.base64, 'base64'), Buffer.from(c2.base64, 'base64')]), wavBytes);

  // Chunked upload manager
  const wav2 = makeWav(2);
  const uploader = createUploadManager();
  t.after(() => uploader.dispose());
  const half = Math.floor(wav2.length / 2);
  const p1 = uploader.handleImport(box, {
    chunkIndex: 0,
    totalChunks: 2,
    chunk: wav2.subarray(0, half).toString('base64'),
  });
  assert.equal(p1.done, false);
  const p2 = uploader.handleImport(box, {
    uploadId: p1.uploadId,
    chunkIndex: 1,
    totalChunks: 2,
    chunk: wav2.subarray(half).toString('base64'),
    note: { title: 'Chunked 2s', folder: 'Test' },
  });
  assert.equal(p2.done, true);
  assert.equal(p2.seconds, 2);

  // Translation cache cleanup on deleteNote
  box.db.prepare("INSERT INTO translations VALUES ('t:demo', '早晨好')").run();
  editNote(box, { id: x.id, folder: 'Field notes', favorite: false, title: 'Sunday', translation: '早晨好' });
  const p = filePath(box, x);
  assert.ok(existsSync(p));
  deleteNote(box, x.id);
  assert.ok(!existsSync(p));
  assert.throws(() => note(box, x.id));
  assert.equal(box.db.prepare("SELECT COUNT(*) AS n FROM translations WHERE text='早晨好'").get().n, 0);

  // Container validation
  for (const bad of [
    Buffer.alloc(0),
    Buffer.alloc(300),
    Buffer.from('ID3' + 'x'.repeat(100)),
    Buffer.from('<html>'.repeat(150)),
    wavBytes.subarray(0, 1644),
  ]) {
    assert.throws(() => storeNote(box, bad, {}), /音频/);
  }
  const frame = Buffer.alloc(417);
  frame.set([0xff, 0xfb, 0x90, 0]);
  const mp3 = Buffer.concat([frame, frame]);
  const ogg = Buffer.alloc(100);
  ogg.write('OggS');
  ogg[26] = 1;
  ogg[27] = 72;
  const flac = Buffer.alloc(100);
  flac.write('fLaC');
  flac[4] = 128;
  flac[7] = 34;
  flac[42] = 255;
  flac[43] = 248;
  const m4a = Buffer.alloc(100);
  m4a.writeUInt32BE(16, 0);
  m4a.write('ftypM4A ', 4);
  m4a.writeUInt32BE(84, 16);
  m4a.write('mdat', 20);
  for (const [ext, buf] of Object.entries({ mp3, ogg, flac, m4a })) {
    assert.equal(audioInfo(buf).ext, ext);
  }
  const badFlac = Buffer.from(flac);
  badFlac[4] = 0;
  badFlac[42] = 132;
  badFlac[45] = 80;
  for (const bad of [mp3.subarray(0, -1), ogg.subarray(0, -1), badFlac, m4a.subarray(0, -1)]) {
    assert.throws(() => audioInfo(bad), /音频/);
  }
});

test('P2-04 IANA IPv4/IPv6 SSRF, P3-02 custom template values, P2-02 lease renewal & uncertain state', async (t) => {
  // IPv4 special ranges blocked, public allowed
  for (const priv of ['0.0.0.1', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.0.0.1', '192.0.2.1', '192.88.99.1', '192.168.1.1', '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1']) {
    assert.equal(publicAddress(priv), false, `Should block IPv4 ${priv}`);
  }
  assert.equal(publicAddress('8.8.8.8'), true);
  assert.equal(publicAddress('1.1.1.1'), true);

  // IPv6 special ranges blocked (incl. RFC 9637 3fff::/20), real global unicast (incl. 2001:4860::) allowed
  for (const bad6 of ['::', '::1', '::ffff:127.0.0.1', '::ffff:8.8.8.8', '64:ff9b::1', '64:ff9b:1::1', '100::1', '2001:0::1', '2001:2::1', '2001:db8::1', '2002::1', '3fff::1', '3fff:0fff::1', 'fc00::1', 'fd12::1', 'fe80::1', 'ff02::1']) {
    assert.equal(publicAddress(bad6), false, `Should block IPv6 ${bad6}`);
  }
  assert.equal(publicAddress('2001:4860:4860::8888'), true);
  assert.equal(publicAddress('2606:4700:4700::1111'), true);
  assert.equal(publicAddress('3fff:1000::1'), true);

  for (const address of ['http://example.org/', 'file:///a', 'https://key@example.org/', 'https://host/path?token=abc']) {
    assert.throws(() => validateConfig('custom', { endpoint: address }));
  }
  for (const host of ['http://localhost:8888/x', 'https://10.23.0.1/x', 'https://[::1]/x', 'file:///a', 'http://example.org/x']) {
    assert.throws(() => downloadTarget(host, 'https://vendor.example'));
  }
  assert.equal(downloadTarget('https://cdn.example/file', 'https://api.example').publicOnly, true);
  assert.equal(downloadTarget('https://api.example/file', 'https://api.example').publicOnly, true);
  assert.equal(downloadTarget('http://127.0.0.1:3056/data', 'http://127.0.0.1:3056/tts').publicOnly, false);

  // P3-02: $text as object KEY instead of VALUE must be rejected
  assert.throws(() => validateConfig('custom', { body: '{"$text":"static"}' }), /\$text/);
  assert.ok(validateConfig('custom', { body: '{"nested":{"msg":"$text"}}' }));

  // ElevenLabs Turbo WS + Qwen/MOSS download checks
  function fakeSocket(cb) {
    return (endpoint) => {
      const frames = [];
      const ws = {
        send: (txt) => {
          frames.push(JSON.parse(txt));
          if (frames.length === 3) queueMicrotask(() => cb(ws, frames, endpoint));
        },
        close: () => {},
      };
      queueMicrotask(() => ws.onopen());
      return ws;
    };
  }
  const turboPlan = speechPlan('elevenlabs', initial('elevenlabs'), { voice: 'v_one', text: '你好' }, authToken);
  const out = await runSpeech(turboPlan, {
    socket: fakeSocket((ws) => {
      for (const part of [wavBytes.subarray(0, 75), wavBytes.subarray(75)]) {
        ws.onmessage({ data: JSON.stringify({ audio: part.toString('base64') }) });
      }
      ws.onmessage({ data: '{"is_final":true}' });
    }),
  });
  assert.deepEqual(out, wavBytes);

  // P2-02: uncertain billing hold blocks silent retry unless fresh: true
  const box = makeBox(t);
  setProvider(box, 'elevenlabs', { model: 'eleven_v4' }, { select: true });
  saveCharacter(box.db, { id: 'default', name: '默认角色', voice: 'v_def' });
  let hits = 0;
  await assert.rejects(
    speak(
      box,
      { text: 'Timeout test' },
      {
        credential: fakeCred,
        http: async () => {
          hits++;
          throw Object.assign(new Error('timeout'), { uncertainBilling: true });
        },
      },
    ),
  );
  assert.equal(hits, 1);
  await assert.rejects(
    speak(box, { text: 'Timeout test' }, { credential: fakeCred, http: async () => { hits++; return wavBytes; } }),
    /未能确认计费结果/,
  );
  assert.equal(hits, 1);
  // Explicit fresh=true overrides uncertain hold
  const confirmed = await speak(
    box,
    { text: 'Timeout test', fresh: true },
    { credential: fakeCred, http: async () => { hits++; return wavBytes; } },
  );
  assert.equal(hits, 2);
  assert.equal(confirmed.reused, false);
});

test('P3-10 Windows DPAPI key encryption, redaction across SQLite + WAL/SHM, and clear on change', { skip: process.platform !== 'win32' }, (t) => {
  const box = makeBox(t);
  const secretVal = 'mock-dpapi-' + Date.now();
  setProvider(box, 'custom', { endpoint: 'https://vendor.example/speech' }, { key: secretVal });
  assert.equal(credential(box.db, 'custom'), secretVal);
  assert.ok(!JSON.stringify(publicConfig(box.db)).includes(secretVal));
  assert.ok(!JSON.stringify(status(box.db)).includes(secretVal));
  for (const f of readdirSync(box.dir)) {
    if (f.startsWith('mailbox.sqlite')) {
      assert.ok(!readFileSync(join(box.dir, f)).includes(secretVal), `Secret leaked in ${f}`);
    }
  }
  setProvider(box, 'custom', { endpoint: 'https://other.example/speech' });
  assert.equal(box.db.prepare('SELECT secret FROM providers WHERE id=?').get('custom').secret, null);
});

function assertMailboxTools(tools, { ui, locked = false }) {
  const names = ['voice_open_mailbox', 'voice_status', 'voice_speak', 'voice_find', 'voice_tags', 'voice_edit'];
  const metadata = {};
  if (ui) {
    names.push('voice_app_rpc');
    metadata.voice_open_mailbox = { ui: { resourceUri: PANEL_APP_URI }, 'ui/resourceUri': PANEL_APP_URI };
    if (!locked) {
      metadata.voice_open_mailbox['com.google.antigravity/ui'] = {
        entrypoints: [
          { type: 'aux_pane', title: '留声匣', hideFloatingComposer: true },
          { type: 'global', title: '留声匣' },
        ],
      };
    }
    metadata.voice_speak = { ui: { resourceUri: PLAYER_APP_URI }, 'ui/resourceUri': PLAYER_APP_URI };
    metadata.voice_app_rpc = { ui: { visibility: ['app'] } };
  }
  assert.deepEqual(tools.map((tool) => tool.name).sort(), names.sort());
  assert.deepEqual(
    Object.fromEntries(tools.filter((t) => Object.hasOwn(t, '_meta')).map((t) => [t.name, t._meta])),
    metadata,
  );
}

for (const ui of [true, false]) {
  test('Single-character mailbox enforces ownership over MCP, UI=' + ui, async (t) => {
    const box = makeBox(t);
    setProvider(box, 'elevenlabs', { model: 'eleven_v4' }, { select: true });
    saveCharacter(box.db, { id: 'alice', name: 'Alice', voice: 'v_alice' });
    saveCharacter(box.db, { id: 'bob', name: 'Bob', voice: 'v_bob' });
    const own = importAudio(box, wavBytes, { character: 'alice', title: 'A' });
    const other = importAudio(box, wavBytes, { character: 'bob', title: 'B' });
    let requests = 0;
    const server = createVoiceMailboxServer({
      box,
      env: { VOICE_MAILBOX_ALLOWED_CHARACTER: 'alice' },
      deps: { credential: fakeCred, http: async () => { requests++; return wavBytes; } },
    });
    t.after(() => server.close());
    let id = 0;
    const rpc = async (method, params) =>
      (await server.handleMessage({ jsonrpc: '2.0', id: ++id, method, params })).result;
    const call = (name, args = {}) => rpc('tools/call', { name, arguments: args });
    const deny = async (name, args, pattern) => {
      const result = await call(name, args);
      assert.equal(result.isError, true, name);
      assert.match(result.content[0].text, pattern);
      assert.equal(result.structuredContent, undefined);
    };
    const extensions = ui ? { 'io.modelcontextprotocol/ui': { mimeTypes: [APP_MIME_TYPE] } } : {};
    await rpc('initialize', { capabilities: { extensions } });
    assertMailboxTools((await rpc('tools/list')).tools, { ui, locked: true });
    assert.deepEqual((await rpc('resources/list')).resources.map((r) => r.uri), ui ? [PANEL_APP_URI, PLAYER_APP_URI] : []);
    const panel = (await call('voice_open_mailbox')).structuredContent;
    assert.equal(panel.character, 'alice');
    assert.equal(panel.totalNotes, 1);
    assert.equal(panel.opened, ui);
    const status = (await call('voice_status')).structuredContent;
    assert.deepEqual(status.characters.map((item) => item.id), ['alice']);
    assert.equal(status.notes, 1);
    const found = (await call('voice_find')).structuredContent;
    assert.equal(found.total, 1);
    assert.deepEqual(found.items.map((item) => item.id), [own.id]);
    for (const name of ['voice_open_mailbox', 'voice_status', 'voice_find']) {
      await deny(name, { character: 'bob' }, /锁定/);
    }
    await deny('voice_speak', { character: 'bob', text: 'test' }, /锁定/);
    await deny('voice_edit', { id: other.id, title: 'changed' }, /仅允许访问/);
    await deny('voice_edit', { id: own.id, character: 'bob' }, /锁定/);
    assert.equal(note(box, other.id).title, 'B');
    assert.equal((await call('voice_edit', { id: own.id, title: 'new' })).structuredContent.character, 'alice');
    if (ui) {
      await deny('voice_app_rpc', { action: 'get_note', payload: { id: other.id } }, /仅允许访问/);
      await deny('voice_app_rpc', { action: 'save_provider', payload: { id: 'elevenlabs', values: {} } }, /禁止/);
    } else {
      await deny('voice_app_rpc', { action: 'get_state' }, /仅限/);
    }
    await deny('voice_speak', { text: 'test', emotion: 'happy' }, /不支持的参数/);
    await deny('voice_speak', { text: 'test', voice_setting: {} }, /不支持的参数/);
    assert.equal(requests, 0);
    const spoken = (await call('voice_speak', { text: 'test' })).structuredContent;
    assert.equal(spoken.character, 'alice');
    assert.equal(note(box, spoken.id).voice, 'v_alice');
    assert.equal(requests, 1);
  });
}

test('SEP-1865 MCP server: UI vs non-UI honesty, no double serialization, error safety, oversize stdio', async (t) => {
  const box = makeBox(t);
  setProvider(box, 'elevenlabs', { model: 'eleven_v4' }, { select: true });
  saveCharacter(box.db, { id: 'default', name: '默认角色', voice: 'v_def' });
  const uiSrv = createVoiceMailboxServer({
    box,
    deps: { credential: fakeCred, http: async () => wavBytes },
  });
  t.after(() => uiSrv.close());

  const initUi = await uiSrv.handleMessage({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-11-25',
      capabilities: {
        extensions: { 'io.modelcontextprotocol/ui': { mimeTypes: [APP_MIME_TYPE] } },
      },
    },
  });
  assert.equal(initUi.result.protocolVersion, '2025-11-25');
  assert.ok(initUi.result.capabilities.resources);

  const toolsUi = await uiSrv.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assertMailboxTools(toolsUi.result.tools, { ui: true });

  const resList = await uiSrv.handleMessage({ jsonrpc: '2.0', id: 3, method: 'resources/list' });
  assert.equal(resList.result.resources.length, 2);

  const playerRes = await uiSrv.handleMessage({
    jsonrpc: '2.0',
    id: 4,
    method: 'resources/read',
    params: { uri: PLAYER_APP_URI },
  });
  assert.equal(playerRes.result.contents[0]._meta['com.google.antigravity/ui'].scrollable, false);

  // P2-11: UI voice_speak hides local OS path/fileUrl
  const spoken = await uiSrv.handleMessage({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: { name: 'voice_speak', arguments: { text: '你好呀' } },
  });
  assert.ok(!spoken.result.isError);
  assert.equal(spoken.result.structuredContent.path, undefined);
  assert.equal(spoken.result.structuredContent.fileUrl, undefined);

  // P1-07: voice_app_rpc get_audio does NOT duplicate base64 inside content[0].text
  const audioRpc = await uiSrv.handleMessage({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: {
      name: 'voice_app_rpc',
      arguments: { action: 'get_audio', payload: { id: spoken.result.structuredContent.id } },
    },
  });
  assert.ok(audioRpc.result.structuredContent.base64.length > 10000);
  assert.ok(audioRpc.result.content[0].text.length < 120);

  // P2-13: missing HTML resource returns clean JSON-RPC error instead of unhandled rejection
  const brokenSrv = createVoiceMailboxServer({
    box,
    assumeUiClient: true,
    env: { VOICE_MAILBOX_PANEL_HTML: join(tmpdir(), 'definitely-missing-panel.html') },
  });
  t.after(() => brokenSrv.close());
  const missingRes = await brokenSrv.handleMessage({
    jsonrpc: '2.0',
    id: 7,
    method: 'resources/read',
    params: { uri: PANEL_APP_URI },
  });
  assert.equal(missingRes.error.code, -32603);

  // P2-09: non-UI client reports opened: false honestly and exposes fileUrl on speak
  const cliSrv = createVoiceMailboxServer({
    box,
    deps: { credential: fakeCred, http: async () => wavBytes },
  });
  t.after(() => cliSrv.close());
  await cliSrv.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  const cliTools = await cliSrv.handleMessage({ jsonrpc: '2.0', id: 11, method: 'tools/list' });
  assertMailboxTools(cliTools.result.tools, { ui: false });
  const openRes = await cliSrv.handleMessage({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'voice_open_mailbox', arguments: {} },
  });
  assert.equal(openRes.result.structuredContent.opened, false);
  assert.equal(openRes.result.structuredContent.uiAvailable, false);
  const cliSpeak = await cliSrv.handleMessage({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'voice_speak', arguments: { text: '你好呀' } },
  });
  assert.ok(cliSpeak.result.structuredContent.fileUrl.startsWith('file:///'));

  // Real stdio subprocess smoke test including secret rejection
  const packets = [
    ['initialize', { protocolVersion: '2025-06-18' }],
    ['notifications/initialized', {}],
    ['tools/list', {}],
    ['tools/call', { name: 'voice_status', arguments: {} }],
    ['tools/call', { name: 'voice_speak', arguments: { api_key: 'leaked-secret', text: 'demo' } }],
  ].map(([method, params], i) => JSON.stringify({ jsonrpc: '2.0', id: i === 1 ? undefined : i, method, params }));
  const res = spawnSync(process.execPath, [join(pluginRoot, 'src/mcp-server.mjs')], {
    input: packets.join('\n') + '\n',
    encoding: 'utf8',
    windowsHide: true,
    env: { ...process.env, VOICE_MAILBOX_HOME: box.dir },
    timeout: 10000,
  });
  assert.equal(res.status, 0);
  const lines = res.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  assert.equal(lines.length, 4);
  assert.equal(lines.find((x) => x.id === 4).result.isError, true);
  assert.ok(!res.stdout.includes('leaked-secret'));
});

test('loopback browser server enforces session secret, explicit nonce CSP, body limits, and /api/import', async (t) => {
  const box = makeBox(t);
  const { server, url } = await startServer(box);
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const origin = new URL(url).origin;
  const session = new URL(url).hash.slice(1);
  const headers = { 'X-Mailbox-Session': session, 'Content-Type': 'application/json' };

  const page1 = await fetch(origin + '/');
  const page2 = await fetch(origin + '/');
  assert.equal(page1.status, 200);
  assert.equal(page1.headers.get('x-frame-options'), 'DENY');
  const csp1 = page1.headers.get('content-security-policy');
  const csp2 = page2.headers.get('content-security-policy');
  assert.notEqual(csp1, csp2);
  assert.ok(csp1.includes("script-src 'nonce-"));
  assert.ok(!csp1.includes('unsafe-inline'));
  const html = await page1.text();
  assert.ok(!html.includes(session));
  assert.ok(html.includes('<style nonce="'));
  assert.ok(html.includes('<script nonce="'));

  assert.equal((await fetch(origin + '/api/rpc', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"action":"get_state"}' })).status, 403);
  assert.equal((await fetch(origin + '/api/rpc', { method: 'POST', headers: { ...headers, Origin: 'https://evil.example' }, body: '{"action":"get_state"}' })).status, 403);

  // /api/rpc rejects import_audio (must go through /api/import) and enforces 256 KiB cap
  assert.equal(
    (await fetch(origin + '/api/rpc', { method: 'POST', headers, body: JSON.stringify({ action: 'import_audio', payload: {} }) })).status,
    400,
  );
  assert.equal(
    (await fetch(origin + '/api/rpc', { method: 'POST', headers, body: JSON.stringify({ action: 'get_state', payload: { pad: 'x'.repeat(300 * 1024) } }) })).status,
    400,
  );

  const impRes = await fetch(origin + '/api/import', {
    method: 'POST',
    headers,
    body: JSON.stringify({ bytes: wavBytes.toString('base64'), note: { title: 'HTTP import' } }),
  });
  assert.equal(impRes.status, 200);
  const imp = await impRes.json();
  assert.equal((await fetch(origin + '/api/audio/' + imp.id)).status, 403);
  const audioRes = await fetch(origin + '/api/audio/' + imp.id, { headers });
  assert.equal(audioRes.headers.get('content-type'), 'audio/wav');
  assert.deepEqual(Buffer.from(await audioRes.arrayBuffer()), wavBytes);
  await assert.rejects(request(origin + '/api/ping', { headers, limit: 1 }), /超过/);
});

test('P0-01 zero-exemption hygiene scan catches synthetic secrets and confirms clean public package', (t) => {
  // 1) Prove the scanner itself detects forbidden patterns on a synthetic directory (no self-exemption!)
  const synthetic = mkdtempSync(join(tmpdir(), 'vm-scan-'));
  t.after(() => rmSync(synthetic, { recursive: true, force: true }));
  writeFileSync(join(synthetic, 'sample.txt'), 'safe content');
  assert.equal(scanTree(synthetic, [/SYNTHETIC_SECRET_MARKER_999/]).length, 0);
  writeFileSync(join(synthetic, 'leak.txt'), 'oops SYNTHETIC_SECRET_MARKER_999 here');
  assert.equal(scanTree(synthetic, [/SYNTHETIC_SECRET_MARKER_999/]).length, 1);

  // 2) Scan EVERY file in voice-mailbox/ (including this test file itself!) for hardcoded user paths or live API keys
  const genericPatterns = [
    /[A-Za-z]:\\Users\\(?!<your_user>|demo)[A-Za-z0-9._-]+/i,
    /\/Users\/(?!<your_user>|demo)[A-Za-z0-9._-]+/,
    /\bsk-[A-Za-z0-9]{20,}\b/,
  ];
  const hits = scanTree(pluginRoot, genericPatterns);
  assert.deepEqual(hits, [], `Unexpected personal path or key literal: ${JSON.stringify(hits)}`);
});

test('directions() provides grouped ElevenLabs & MiniMax tags and empty lists for other providers', () => {
  const el = directions('elevenlabs', 'eleven_v4_turbo');
  assert.equal(el.groups.length, 4);
  assert.ok(el.samples.includes('[short pause]'));
  assert.ok(el.samples.includes('[mischievously]'));
  assert.ok(el.samples.includes('[softly]'));
  assert.ok(el.samples.includes('[clears throat]'));
  assert.equal(el.example, '[softly] 过来。[short pause] 我在。');
  assert.match(el.note, /不在列表/);

  const mm28 = directions('minimax', 'speech-2.8-hd');
  assert.equal(mm28.samples.length, 19);
  assert.ok(mm28.samples.includes('(sighs)'));
  assert.ok(mm28.samples.includes('(lip-smacking)'));
  assert.equal(mm28.example, '过来。(sighs) 我在。');
  for (const { note } of [mm28, directions('minimax', 'speech-2.6-hd')]) {
    assert.match(note, /底层 API.*voice_speak 未开放.*禁止传入 emotion 或 voice_setting/);
    assert.doesNotMatch(note, /voice_setting\.emotion/);
  }
  assert.match(mm28.note, /2\.8 不支持 whisper/);

  for (const [id, model] of [
    ['qwen', 'qwen3-tts-flash'],
    ['moss', 'moss-tts-1.5-flash'],
    ['compatible', 'tts-1'],
    ['custom', ''],
  ]) {
    const d = directions(id, model);
    assert.deepEqual(d.samples, [], `Expected empty tag list for ${id}`);
  }
});
