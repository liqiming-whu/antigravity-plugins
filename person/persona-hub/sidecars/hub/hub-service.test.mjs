import assert from 'node:assert/strict';
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  createHubService,
  extractModelFromContent,
  findAppDataDir,
  isPathInsideDir,
  SVG_CSP_HEADER,
} from './hub-service.mjs';

function makeTempWorkspace(prefix = 'persona-hub-test-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

function createPersonaFixture(rootDir, dirName, { manifest, assets = {}, withRules = true, bom = false } = {}) {
  const pluginDir = join(rootDir, dirName);
  mkdirSync(join(pluginDir, 'assets'), { recursive: true });
  if (withRules) {
    mkdirSync(join(pluginDir, 'rules'), { recursive: true });
    writeFileSync(join(pluginDir, 'rules', 'AGENTS.md'), '# Persona\n', 'utf-8');
  }
  if (manifest !== undefined) {
    const body = typeof manifest === 'string' ? manifest : JSON.stringify(manifest, null, 2);
    writeFileSync(join(pluginDir, 'plugin.json'), (bom ? '\uFEFF' : '') + body, 'utf-8');
  }
  for (const [name, content] of Object.entries(assets)) {
    const filePath = join(pluginDir, 'assets', name);
    mkdirSync(join(filePath, '..'), { recursive: true });
    writeFileSync(filePath, content);
  }
  return pluginDir;
}

function tryCreateSymlink(target, linkPath, type) {
  try {
    symlinkSync(target, linkPath, type);
    return true;
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EACCES')) {
      return false;
    }
    throw err;
  }
}

test('resolveImageAsset blocks drive-letter escapes, dot segments, non-image extensions, and oversized files', async (t) => {
  const tmp = makeTempWorkspace();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const pluginsRoot = join(tmp, 'plugins');
  mkdirSync(pluginsRoot, { recursive: true });

  createPersonaFixture(pluginsRoot, 'hajimi-persona', {
    manifest: { name: 'hajimi-persona', displayName: '哈基米' },
    assets: {
      'logo.jpg': Buffer.from([0xff, 0xd8, 0xff, 0xd9]),
      'icon.svg': '<svg xmlns="http://www.w3.org/2000/svg"></svg>',
      'secret.js': 'console.log("nope")',
      'big.jpg': Buffer.alloc(128, 0xaa),
    },
  });

  const service = createHubService({
    pluginsRoot,
    configJsonPath: join(tmp, 'config.json'),
    appDataDir: null,
    maxImageBytes: 64,
  });

  // Valid JPG
  const okJpg = await service.resolveImageAsset('hajimi-persona', 'logo.jpg');
  assert.equal(okJpg.ok, true);
  assert.equal(okJpg.status, 200);
  assert.equal(okJpg.contentType, 'image/jpeg');
  assert.equal(okJpg.headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(okJpg.headers['Content-Security-Policy'], undefined);

  // Valid SVG includes sandboxed CSP + nosniff
  const okSvg = await service.resolveImageAsset('hajimi-persona', 'icon.svg');
  assert.equal(okSvg.ok, true);
  assert.equal(okSvg.contentType, 'image/svg+xml');
  assert.equal(okSvg.headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(okSvg.headers['Content-Security-Policy'], SVG_CSP_HEADER);

  // Windows drive-letter escape & dot / traversal / control char inputs
  for (const [plugin, file] of [
    ['D:', 'logo.jpg'],
    ['C:', 'logo.jpg'],
    ['D:-persona', 'logo.jpg'],
    ['.', 'logo.jpg'],
    ['..', 'logo.jpg'],
    ['hajimi-persona', '.'],
    ['hajimi-persona', '..'],
    ['hajimi-persona', 'sub/logo.jpg'],
    ['hajimi-persona', '..\\plugin.json'],
    ['hajimi-persona', 'logo.jpg\0.png'],
    ['ordinary-plugin', 'logo.jpg'],
    ['-persona', 'logo.jpg'],
    [null, 'logo.jpg'],
    ['hajimi-persona', undefined],
  ]) {
    const res = await service.resolveImageAsset(plugin, file);
    assert.equal(res.ok, false, `Expected failure for plugin=${String(plugin)} file=${String(file)}`);
    assert.equal(res.status, 403, `Expected 403 for plugin=${String(plugin)} file=${String(file)}`);
  }

  // Valid persona name that does not exist or lacks rules/AGENTS.md returns 404
  createPersonaFixture(pluginsRoot, 'no-rules-persona', {
    manifest: { name: 'no-rules-persona', displayName: '无规则' },
    assets: { 'logo.jpg': Buffer.from([1, 2, 3]) },
    withRules: false,
  });
  const ghost = await service.resolveImageAsset('ghost-persona', 'logo.jpg');
  assert.equal(ghost.ok, false);
  assert.equal(ghost.status, 404);
  const noRules = await service.resolveImageAsset('no-rules-persona', 'logo.jpg');
  assert.equal(noRules.ok, false);
  assert.equal(noRules.status, 404);

  // Non-image file extension rejected
  const blockedExt = await service.resolveImageAsset('hajimi-persona', 'secret.js');
  assert.equal(blockedExt.ok, false);
  assert.equal(blockedExt.status, 403);

  // Oversized image rejected with 413
  const oversized = await service.resolveImageAsset('hajimi-persona', 'big.jpg');
  assert.equal(oversized.ok, false);
  assert.equal(oversized.status, 413);

  // Missing valid image returns 404
  const missing = await service.resolveImageAsset('hajimi-persona', 'missing.jpg');
  assert.equal(missing.ok, false);
  assert.equal(missing.status, 404);
});

test('resolveImageAsset blocks symlink escape out of assets while allowing junction/symlink plugin dir', async (t) => {
  const tmp = makeTempWorkspace();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const pluginsRoot = join(tmp, 'plugins');
  const externalDir = join(tmp, 'external');
  mkdirSync(pluginsRoot, { recursive: true });
  mkdirSync(externalDir, { recursive: true });

  const outsideSecret = join(externalDir, 'stolen.jpg');
  writeFileSync(outsideSecret, Buffer.from('SECRET'));

  // Create an external persona folder and link it into pluginsRoot (junction on Windows, dir symlink on POSIX)
  const linkedSource = createPersonaFixture(externalDir, 'linked-persona', {
    manifest: { name: 'linked-persona', displayName: '链接人设' },
    assets: { 'logo.jpg': Buffer.from([0xff, 0xd8, 0xff, 0xd9]) },
  });
  const linkedPluginPath = join(pluginsRoot, 'linked-persona');
  const linkedDirOk = tryCreateSymlink(
    linkedSource,
    linkedPluginPath,
    process.platform === 'win32' ? 'junction' : 'dir',
  );

  // Create an escaping file symlink inside assets/
  const normalPlugin = createPersonaFixture(pluginsRoot, 'hajimi-persona', {
    manifest: { name: 'hajimi-persona', displayName: '哈基米' },
    assets: { 'logo.jpg': Buffer.from([0xff, 0xd8, 0xff, 0xd9]) },
  });
  const escapedFileLink = join(normalPlugin, 'assets', 'escape.jpg');
  const fileLinkOk = tryCreateSymlink(outsideSecret, escapedFileLink, 'file');

  // Create an escaping assets/ directory junction
  const badAssetsPlugin = createPersonaFixture(pluginsRoot, 'evil-persona', {
    manifest: { name: 'evil-persona', displayName: '坏插件' },
  });
  rmSync(join(badAssetsPlugin, 'assets'), { recursive: true, force: true });
  const badAssetsLinkOk = tryCreateSymlink(
    externalDir,
    join(badAssetsPlugin, 'assets'),
    process.platform === 'win32' ? 'junction' : 'dir',
  );

  // Create an in-directory symlink from .jpg to .txt (must be excluded by both listSafeAssetFiles and resolveImageAsset)
  const fakeExtPlugin = createPersonaFixture(pluginsRoot, 'spoof-persona', {
    manifest: { name: 'spoof-persona', displayName: '伪装后缀', logo: './assets/logo.jpg' },
    assets: { 'secret.txt': 'plain text' },
  });
  const spoofLinkOk = tryCreateSymlink(
    join(fakeExtPlugin, 'assets', 'secret.txt'),
    join(fakeExtPlugin, 'assets', 'logo.jpg'),
    'file',
  );

  const service = createHubService({
    pluginsRoot,
    configJsonPath: join(tmp, 'config.json'),
    appDataDir: null,
  });

  if (linkedDirOk) {
    const snap = service.getPersonasSnapshot(new Date('2026-12-15T00:00:00Z'));
    assert.ok(snap.allPersonas.some((p) => p.id === 'linked-persona'));
    const okRes = await service.resolveImageAsset('linked-persona', 'logo.jpg');
    assert.equal(okRes.ok, true);
    assert.equal(okRes.status, 200);
  }

  if (fileLinkOk) {
    const escapeRes = await service.resolveImageAsset('hajimi-persona', 'escape.jpg');
    assert.equal(escapeRes.ok, false);
    assert.equal(escapeRes.status, 403);
    const snap = service.getPersonasSnapshot(new Date('2026-12-15T00:00:00Z'));
    const hajimi = snap.allPersonas.find((p) => p.id === 'hajimi-persona');
    assert.ok(!hajimi.secondaryUrl?.includes('escape.jpg'));
  }

  if (badAssetsLinkOk) {
    const badRes = await service.resolveImageAsset('evil-persona', 'stolen.jpg');
    assert.equal(badRes.ok, false);
    assert.equal(badRes.status, 403);
  }

  if (spoofLinkOk) {
    const snap = service.getPersonasSnapshot(new Date('2026-12-15T00:00:00Z'));
    const spoof = snap.allPersonas.find((p) => p.id === 'spoof-persona');
    assert.equal(spoof.logoUrl, null);
    const spoofRes = await service.resolveImageAsset('spoof-persona', 'logo.jpg');
    assert.equal(spoofRes.ok, false);
    assert.equal(spoofRes.status, 403);
  }
});

test('getPersonasSnapshot handles UTF-8 BOM, malformed manifests, unsafe manifest.logo, and deterministic sorting', (t) => {
  const tmp = makeTempWorkspace();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const pluginsRoot = join(tmp, 'plugins');
  mkdirSync(pluginsRoot, { recursive: true });

  // Config with UTF-8 BOM
  writeFileSync(
    join(tmp, 'config.json'),
    '\uFEFF' + JSON.stringify({ plugins: { 'zeta-persona': { enabled: false } } }),
    'utf-8',
  );

  // Valid plugin with BOM + unsafe manifest.logo + non-string displayName + mixed suggestedPrompts
  createPersonaFixture(pluginsRoot, 'alpha-persona', {
    bom: true,
    manifest: {
      name: 'alpha-persona',
      displayName: 12345,
      description: null,
      logo: 'assets/../plugin.json',
      suggestedPrompts: ['  ', 42, '第一句', '第二句', '第三句', '第四句'],
    },
    assets: {
      'logo.jpg': Buffer.from([1, 2, 3]),
      'realistic.jpg': Buffer.from([4, 5, 6]),
      'readme.txt': 'ignored',
    },
  });

  // Malformed JSON plugin (must not break snapshot)
  createPersonaFixture(pluginsRoot, 'broken-persona', {
    manifest: '{ not valid json',
  });

  // Array JSON plugin (must be ignored because not a plain object)
  createPersonaFixture(pluginsRoot, 'array-persona', {
    manifest: '["unexpected"]',
  });

  // Disabled plugin for sorting verification
  createPersonaFixture(pluginsRoot, 'zeta-persona', {
    manifest: { name: 'zeta-persona', displayName: 'Zeta' },
    assets: { 'logo.jpg': Buffer.from([1]) },
  });

  // Another enabled plugin to verify deterministic tie-breaking and ./assets/ logo prefix
  createPersonaFixture(pluginsRoot, 'beta-persona', {
    manifest: { name: 'beta-persona', displayName: 'Beta', logo: './assets/custom.jpg' },
    assets: { 'custom.jpg': Buffer.from([1]) },
  });

  const service = createHubService({
    pluginsRoot,
    configJsonPath: join(tmp, 'config.json'),
    appDataDir: null,
  });

  const snap = service.getPersonasSnapshot(new Date('2026-12-15T00:00:00Z'));
  assert.deepEqual(
    snap.allPersonas.map((p) => p.id),
    ['alpha-persona', 'beta-persona', 'zeta-persona'],
  );
  assert.equal(snap.mode, 'conflict');
  assert.equal(snap.activeCount, 2);

  const alpha = snap.allPersonas[0];
  assert.equal(alpha.displayName, 'alpha-persona');
  assert.equal(alpha.description, '');
  assert.equal(alpha.logoUrl, '/api/image?plugin=alpha-persona&file=logo.jpg');
  assert.deepEqual(alpha.suggestedPrompts, ['第一句', '第二句', '第三句']);
  assert.equal(snap.allPersonas[1].logoUrl, '/api/image?plugin=beta-persona&file=custom.jpg');
});

test('findAppDataDir handles trailing slashes and avoids partial suffix false positives', (t) => {
  const tmp = makeTempWorkspace();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const appData = join(tmp, 'antigravity');
  const sidecarDir = join(appData, 'sidecar_data', 'persona-hub');
  mkdirSync(join(appData, 'brain'), { recursive: true });
  mkdirSync(sidecarDir, { recursive: true });

  // Trailing separator must still resolve cleanly
  const withTrailingSlash = `${sidecarDir}${process.platform === 'win32' ? '\\' : '/'}`;
  assert.equal(
    findAppDataDir({ env: { ANTIGRAVITY_EXECUTABLE_DATA_DIR: withTrailingSlash }, homeDir: tmp }),
    appData,
  );

  // Suffix collision like foo_sidecar_data must NOT match
  const fakeParent = join(tmp, 'fake_root');
  const fakeSidecar = join(fakeParent, 'foo_sidecar_data', 'hub');
  mkdirSync(join(fakeParent, 'brain'), { recursive: true });
  mkdirSync(fakeSidecar, { recursive: true });
  assert.equal(
    findAppDataDir({ env: { ANTIGRAVITY_EXECUTABLE_DATA_DIR: fakeSidecar }, homeDir: tmp }),
    null,
  );
  // Case-insensitive match for Windows sidecar_data casing
  const mixedParent = join(tmp, 'win_appdata');
  const mixedSidecar = join(mixedParent, 'Sidecar_Data', 'hub');
  mkdirSync(join(mixedParent, 'brain'), { recursive: true });
  mkdirSync(mixedSidecar, { recursive: true });
  assert.equal(
    findAppDataDir({
      env: { ANTIGRAVITY_EXECUTABLE_DATA_DIR: mixedSidecar },
      homeDir: tmp,
      caseInsensitive: true,
    }),
    mixedParent,
  );
  assert.equal(
    findAppDataDir({
      env: { ANTIGRAVITY_EXECUTABLE_DATA_DIR: mixedSidecar },
      homeDir: tmp,
      caseInsensitive: false,
    }),
    null,
  );

  // isPathInsideDir allows ..foo.jpg inside parent while rejecting parent/sibling escapes
  assert.equal(isPathInsideDir(join(appData, '..foo.jpg'), appData), true);
  assert.equal(isPathInsideDir(join(appData, '..'), appData), false);
  assert.equal(isPathInsideDir(join(appData, '..', 'other.jpg'), appData), false);
});

test('extractModelFromContent preserves version dots and stops at sentence end or tag', () => {
  assert.equal(
    extractModelFromContent(
      '<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from None to Gemini 2.5 Pro (High). No need to comment.\n</USER_SETTINGS_CHANGE>',
    ),
    'Gemini 2.5 Pro (High)',
  );
  assert.equal(
    extractModelFromContent(
      'The user changed setting `Model Selection` from Gemini 2.5 Flash to Gemini 4 Neon (XHigh).\nNext line',
    ),
    'Gemini 4 Neon (XHigh)',
  );
  assert.equal(
    extractModelFromContent(
      '<USER_SETTINGS_CHANGE>The user changed setting `Model Selection` from None to Claude 3.7 Sonnet</USER_SETTINGS_CHANGE>',
    ),
    'Claude 3.7 Sonnet',
  );
  assert.equal(
    extractModelFromContent(
      '<USER_SETTINGS_CHANGE>The user changed setting `Model Selection` from None to Gemini 2.5 Pro.</USER_SETTINGS_CHANGE>',
    ),
    'Gemini 2.5 Pro',
  );
});

test('getUsageTelemetry parses JSONL accurately, scopes today metrics to local calendar day, caches reads, and preserves empty contract', async (t) => {
  const tmp = makeTempWorkspace();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  // 1. Unavailable appData contract includes convImages: 0
  const emptyService = createHubService({
    pluginsRoot: join(tmp, 'plugins'),
    configJsonPath: join(tmp, 'config.json'),
    appDataDir: null,
  });
  const emptyUsage = await emptyService.getUsageTelemetry('', new Date('2026-12-15T10:00:00'));
  assert.equal(emptyUsage.available, false);
  assert.equal(emptyUsage.convImages, 0);

  // 2. Real brain directory with cross-day transcript
  const appData = join(tmp, 'appData');
  const convLogDir = join(appData, 'brain', 'conv-1', '.system_generated', 'logs');
  mkdirSync(convLogDir, { recursive: true });
  const convLogPath = join(convLogDir, 'transcript.jsonl');

  const now = new Date(2026, 11, 15, 10, 0, 0); // local 2026-12-15 10:00:00
  const yesterdayIso = new Date(2026, 11, 14, 22, 0, 0).toISOString();
  const todayIso = new Date(2026, 11, 15, 9, 30, 0).toISOString();
  const tomorrowIso = new Date(2026, 11, 16, 1, 0, 0).toISOString();

  const lines = [
    // Yesterday user input (contains literal "USER_INPUT" and "image-generator" prose to verify no false positives)
    JSON.stringify({
      type: 'USER_INPUT',
      created_at: yesterdayIso,
      content: 'Mentions "USER_INPUT" and "image-generator" in text only.',
    }),
    // Yesterday planner response with model change + 1 real image call
    JSON.stringify({
      type: 'PLANNER_RESPONSE',
      created_at: yesterdayIso,
      model: 'gemini-2.5-pro',
      tool_calls: [{ name: 'invoke_subagent', args: { TypeName: '"image-generator"' } }],
    }),
    // Today user input with versioned model selection
    JSON.stringify({
      type: 'USER_INPUT',
      created_at: todayIso,
      content:
        '<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from None to Gemini 2.5 Pro (High). No need to comment.\n</USER_SETTINGS_CHANGE>',
    }),
    // Today planner response with direct generate_image call
    JSON.stringify({
      type: 'PLANNER_RESPONSE',
      created_at: todayIso,
      tool_calls: [{ name: 'generate_image', args: { Prompt: 'cat' } }],
    }),
    // Future-day step (must NOT be counted toward today's [dayStartMs, dayEndMs) window)
    JSON.stringify({
      type: 'PLANNER_RESPONSE',
      created_at: tomorrowIso,
      tool_calls: [{ name: 'generate_image', args: { Prompt: 'future' } }],
    }),
    // Corrupted trailing line should be ignored gracefully
    '{"broken": ',
  ];

  writeFileSync(convLogPath, '\uFEFF' + lines.join('\n') + '\n', 'utf-8');
  utimesSync(convLogPath, now, now);

  const service = createHubService({
    pluginsRoot: join(tmp, 'plugins'),
    configJsonPath: join(tmp, 'config.json'),
    appDataDir: appData,
  });

  const usage = await service.getUsageTelemetry('conv-1', now);
  assert.equal(usage.available, true);
  assert.equal(usage.convId, 'conv-1');
  assert.equal(usage.currentModel, 'Gemini 2.5 Pro (High)');
  assert.equal(usage.convSteps, 5);
  assert.equal(usage.convUserTurns, 2);
  assert.equal(usage.convImages, 3);
  // Only the 2 steps created today (and 1 image call today) should count toward today stats
  assert.equal(usage.todaySteps, 2);
  assert.equal(usage.todayImages, 1);
  assert.equal(usage.todayConvs, 1);
  assert.equal(service._transcriptCache.size, 1);

  // Coalesced concurrent /api/status calls share the same promise
  const p1 = service.getStatusPayload('conv-1', now);
  const p2 = service.getStatusPayload('conv-1', now);
  assert.strictEqual(p1, p2);
  const status = await p1;
  assert.equal(status.timestamp, now.toISOString());
  assert.equal(status.usage.convId, 'conv-1');
});

test('getStatusPayload does not trigger unhandledRejection when a rejection occurs', async (t) => {
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on('unhandledRejection', onUnhandled);
  t.after(() => process.off('unhandledRejection', onUnhandled));

  const tmp = makeTempWorkspace();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const service = createHubService({
    pluginsRoot: join(tmp, 'plugins'),
    configJsonPath: join(tmp, 'config.json'),
    appDataDir: null,
  });

  // Pass a malformed Date whose toISOString() throws RangeError inside the async IIFE
  const invalidDate = new Date('invalid');
  await assert.rejects(() => service.getStatusPayload('err-conv', invalidDate), RangeError);

  // Yield a turn to ensure no orphaned .finally() chain emits unhandledRejection
  await new Promise((resolveTimer) => setTimeout(resolveTimer, 20));
  assert.equal(unhandled.length, 0);

  // Subsequent valid call on the same key succeeds (inFlightStatus was cleaned up)
  const recovered = await service.getStatusPayload('err-conv', new Date('2026-12-15T00:00:00Z'));
  assert.equal(recovered.timestamp, '2026-12-15T00:00:00.000Z');
});
