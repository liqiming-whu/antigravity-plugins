import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHubService } from '../sidecars/hub/hub-service.mjs';
import {
  createPersonaHubMcpServer,
  MCP_APPS_EXTENSION_ID,
  PANEL_APP_MIME_TYPE,
  PANEL_APP_URI,
} from './mcp-server.mjs';

const SRC_DIR = dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_SCRIPT = join(SRC_DIR, 'mcp-server.mjs');
const PANEL_HTML_PATH = join(SRC_DIR, 'panel.html');

function makeFixture() {
  const root = mkdtempSync(join(tmpdir(), 'persona-hub-mcp-test-'));
  const configRoot = join(root, '.gemini', 'config');
  const pluginsRoot = join(configRoot, 'plugins');
  const appDataDir = join(root, '.gemini', 'antigravity');
  mkdirSync(join(pluginsRoot, 'hajimi-persona', 'rules'), { recursive: true });
  mkdirSync(join(pluginsRoot, 'hajimi-persona', 'assets'), { recursive: true });
  mkdirSync(join(appDataDir, 'brain'), { recursive: true });

  writeFileSync(
    join(configRoot, 'config.json'),
    JSON.stringify({ plugins: { 'hajimi-persona': { enabled: true } } }),
    'utf8',
  );
  writeFileSync(
    join(pluginsRoot, 'hajimi-persona', 'plugin.json'),
    JSON.stringify({
      name: 'hajimi-persona',
      displayName: '哈基米 (Hajimi)',
      description: '猫娘工作搭档测试人设',
      logo: 'assets/logo.svg',
      suggestedPrompts: ['早呀搭档！'],
    }),
    'utf8',
  );
  writeFileSync(join(pluginsRoot, 'hajimi-persona', 'rules', 'AGENTS.md'), '# Hajimi\n', 'utf8');
  writeFileSync(
    join(pluginsRoot, 'hajimi-persona', 'assets', 'logo.svg'),
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4"/></svg>',
    'utf8',
  );
  writeFileSync(
    join(pluginsRoot, 'hajimi-persona', 'assets', 'realistic.jpg'),
    Buffer.from([0xff, 0xd8, 0xff, 0xd9]),
  );

  return { root, configRoot, pluginsRoot, appDataDir };
}

test('persona-hub MCP App registers global left-sidebar entrypoint, serves panel HTML, and loads images safely', async () => {
  const fx = makeFixture();
  try {
    const service = createHubService({
      homeDir: fx.root,
      configRoot: fx.configRoot,
      pluginsRoot: fx.pluginsRoot,
      configJsonPath: join(fx.configRoot, 'config.json'),
      appDataDir: fx.appDataDir,
    });
    const server = createPersonaHubMcpServer({ service, panelHtmlPath: PANEL_HTML_PATH });

    const init = await server.handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {
          extensions: {
            [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] },
          },
        },
      },
    });
    assert.equal(init.result.serverInfo.name, 'persona-hub');
    assert.ok(init.result.capabilities.resources);

    const listed = await server.handleJsonRpcMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = listed.result.tools;
    assert.equal(tools.length, 2);

    const openTool = tools.find((t) => t.name === 'persona_hub_open_panel');
    assert.ok(openTool);
    assert.equal(openTool._meta.ui.resourceUri, PANEL_APP_URI);
    const eps = openTool._meta['com.google.antigravity/ui'].entrypoints;
    assert.deepEqual(eps, [{ type: 'global', title: '人设控制台' }]);

    const rpcTool = tools.find((t) => t.name === 'persona_hub_app_rpc');
    assert.ok(rpcTool);
    assert.deepEqual(rpcTool._meta.ui.visibility, ['app']);

    // Read panel HTML and verify inline JS parses cleanly with node --check
    const resRead = await server.handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'resources/read',
      params: { uri: PANEL_APP_URI },
    });
    const html = resRead.result.contents[0].text;
    assert.equal(resRead.result.contents[0].mimeType, PANEL_APP_MIME_TYPE);
    assert.match(html, /人设控制台/);
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch);
    const tmpJs = join(fx.root, 'panel-check.js');
    writeFileSync(tmpJs, scriptMatch[1], 'utf8');
    const syntaxCheck = spawnSync(process.execPath, ['--check', tmpJs], { encoding: 'utf8' });
    assert.equal(syntaxCheck.status, 0, syntaxCheck.stderr);

    // Call persona_hub_open_panel & persona_hub_app_rpc(get_status)
    const opened = await server.handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'persona_hub_open_panel', arguments: {} },
    });
    assert.equal(opened.result.structuredContent.ok, true);
    assert.equal(opened.result.structuredContent.personas.mode, 'single');
    assert.equal(opened.result.structuredContent.personas.activePersonas[0].id, 'hajimi-persona');
    assert.deepEqual(opened.result.structuredContent.personas.activePersonas[0].realisticAsset, {
      plugin: 'hajimi-persona',
      file: 'realistic.jpg',
    });

    // Safe image loading + traversal rejection
    const imgOk = await server.handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'persona_hub_app_rpc',
        arguments: { action: 'get_image', payload: { plugin: 'hajimi-persona', file: 'realistic.jpg' } },
      },
    });
    assert.equal(imgOk.result.structuredContent.ok, true);
    assert.match(imgOk.result.structuredContent.dataUrl, /^data:image\/jpeg;base64,/);

    const imgBad = await server.handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'persona_hub_app_rpc',
        arguments: { action: 'get_image', payload: { plugin: '../secret', file: 'realistic.jpg' } },
      },
    });
    assert.equal(imgBad.result.structuredContent.ok, false);
    assert.equal(imgBad.result.structuredContent.status, 403);
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

test('persona-hub stdio subprocess starts cleanly and responds to initialize + tools/list', () => {
  const reqs = [
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {
          extensions: { [MCP_APPS_EXTENSION_ID]: { mimeTypes: [PANEL_APP_MIME_TYPE] } },
        },
      },
    },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  ];
  const proc = spawnSync(process.execPath, [MCP_SERVER_SCRIPT], {
    input: `${reqs.map((r) => JSON.stringify(r)).join('\n')}\n`,
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.equal(proc.status, 0, proc.stderr);
  const lines = proc.stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].result.serverInfo.name, 'persona-hub');
  assert.equal(lines[1].result.tools.length, 2);
  assert.ok(readFileSync(PANEL_HTML_PATH, 'utf8').includes('人设控制台'));
});
