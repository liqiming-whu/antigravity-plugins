// Run the shipped panel in a real DOM with an isolated fake parent. No remote endpoints.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';

const browser = [
  join(process.env.ProgramFiles || '', 'Google/Chrome/Application/chrome.exe'),
  join(process.env['ProgramFiles(x86)'] || '', 'Microsoft/Edge/Application/msedge.exe'),
  '/usr/bin/chromium', '/usr/bin/google-chrome',
].find(existsSync);

async function host() {
  const report = document.querySelector('output');
  const frame = document.querySelector('iframe');
  const events = [];
  const evil = '<img src=x onerror="window.hacked=true"><svg onload="window.hacked=true"></svg>';
  let active = 0, peak = 0;
  const fixture = { id: 1, name: evil, content: '</textarea>' + evil, when_to_read: evil, is_boot: true,
    meta: { kind: 'reflection', revision: 3, world: 'work' },
    verified_file_refs: [{ raw: evil, display: evil, openable: true, uri: 'file:///C:/fixture.txt' }] };
  let marker = '';
  const post = data => frame.contentWindow.postMessage({ jsonrpc: '2.0', ...data }, '*');
  const nav = options => post({ method: 'ui/notifications/tool-result',
    params: { structuredContent: { navigation_command: options } } });
  const count = name => events.filter(e => e.params?.arguments?.action === name).length;
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  async function until(predicate, label) {
    for (let i = 0; i < 80; i++) {
      if (predicate()) return;
      await sleep(15);
    }
    throw new Error('timeout ' + label);
  }

  window.addEventListener('message', ({ data: msg }) => {
    if (!msg.method) return;
    events.push(msg);
    const { id, method, params } = msg;
    if (id == null) return;
    if (method === 'ui/initialize') {
      post({ method: 'ping', id });
      post({ id, result: { hostCapabilities: { serverTools: {}, message: {}, updateModelContext: {} },
        hostContext: { theme: 'light', styles: { variables: { '--color-background-primary': '#ffeedd' } } } } });
      return;
    }
    if (method.includes('toggle-aux-pane')) {
      post({ id, error: { code: -32601, message: '方法不可用' } });
      return;
    }
    if (method !== 'tools/call') { post({ id, result: {} }); return; }
    const { action, payload } = params.arguments;
    active++;
    peak = Math.max(peak, active);
    const result = { ok: true };
    if (action === 'status') result.status = { active_memories: 1, total_memories: 1,
      worlds: [{ world: 'work', count: 1 }], projects: [{ project: 'demo', count: 1 }] };
    if (action === 'list_memories') result.items = [fixture];
    if (action === 'search') result.results = [{ ...fixture, name: payload.query }];
    if (action === 'get_memory') result.memory = { ...fixture, id: payload.memory_id, content: marker || fixture.content };
    if (action === 'build_handoff_prompt') result.prompt = 'handoff';
    if (action === 'candidates_list') result.candidates = [{ candidate_id: 'item', name: evil, content: evil, dismiss_only: true }];
    if (action === 'reviews') result.items = [{ concept_id: 1, concept_name: evil, revision: 3, changes: [{ field: 'content' }] }];
    if (action === 'backups') result.backups = [{ filename: 'a.db', size_bytes: 10 }];
    if (action === 'purge_memory' && !payload.confirm_token) {
      Object.assign(result, { needs_confirmation: true, confirm_token: 'proof', message: evil });
    }
    if (action === 'create_memory') result.action = 'duplicate_suspected';
    if (action === 'job_status') result.job = { status: 'succeeded' };
    const delay = action === 'search' && payload.query === 'old' ? 350 : 15;
    setTimeout(() => {
      active--;
      post({ id, result: { structuredContent: result } });
    }, delay);
  });
  frame.srcdoc = new TextDecoder().decode(Uint8Array.from(atob(document.body.dataset.html), c => c.charCodeAt(0)));
  document.body.removeAttribute('data-html');
  try {
    const doc = () => frame.contentDocument;
    const el = id => doc().getElementById(id);
    const query = sel => doc().querySelector(sel);
    const click = id => el(id).click();
    await until(() => query('[data-mid]'), 'empty boot');
    check(events[0].params.protocolVersion === '2026-01-26', 'app handshake');
    check(doc().documentElement.style.colorScheme === 'light', 'light scheme');
    post({ method: 'ui/notifications/host-context-changed', params: { theme: 'dark' } });
    nav({ requested: false });
    await until(() => count('list_memories') >= 2, 'repeat open');
    check(doc().documentElement.style.colorScheme === 'dark', 'dark scheme');
    nav({ requested: true, tab: 'library', query: 'old' });
    await until(() => count('search') === 1, 'old search');
    nav({ requested: true, tab: 'library', query: 'latest', world: 'work', project: 'demo', memory_id: 1 });
    await until(() => el('eBoot'), 'open drawer');
    await sleep(400);
    check(el('memoryList').textContent.includes('latest'), 'late response won');
    check(el('filterProject').value === 'demo' && el('eBoot').checked, 'navigation filters and boot');
    check(!query('img,svg[onload]') && !frame.contentWindow.hacked, 'unsafe drawer HTML');
    query('[data-open-uri]').click();
    await until(() => query('[data-copy-ref]'), 'localized -32601 fallback');
    for (let i = 0; i < 10; i++) click('btnPinFromDrawer');
    await until(() => query('[data-unpin]'), 'pin');
    await sleep(160);
    check(peak >= 2 && peak <= 4, 'tool concurrency ' + peak);
    marker = 'fresh-body';
    click('btnPushCapsules');
    await until(() => events.some(e => e.method === 'ui/update-model-context'), 'capsule');
    const updated = events.find(e => e.method === 'ui/update-model-context');
    const block = updated.params.content[0];
    check(block.type === 'text' && block.text.includes(marker) && block._meta['com.google.antigravity/ui'].label, 'capsule format');
    click('btnHandoffCapsules');
    await until(() => events.some(e => e.method === 'ui/message'), 'handoff');
    const handoff = events.find(e => e.method === 'ui/message');
    check(handoff.params._meta['com.google.antigravity/message'].target === 'new' && !handoff._meta, 'target level');
    click('btnPurgeMem'); click('btnPurgeMem');
    await until(() => el('confirmDialog').open, 'confirm');
    check(count('purge_memory') === 1 && !query('img,svg[onload]'), 'reentrant confirmation or XSS');
    el('confirmDialog').dispatchEvent(new Event('cancel'));
    el('confirmDialog').close();
    click('btnConfirmOk');
    check(count('purge_memory') === 1, 'cancelled confirmation used');
    click('btnPurgeMem');
    await until(() => el('confirmDialog').open, 'second confirm');
    click('btnConfirmOk'); click('btnConfirmOk');
    await until(() => count('purge_memory') === 3, 'purge');
    await sleep(130);
    check(count('purge_memory') === 3 && !query('[data-unpin]'), 'duplicate submit or stale capsule');
    nav({ requested: true, tab: 'digest' });
    await until(() => query('[data-cand-approve]'), 'candidate');
    check(query('[data-cand-approve]').disabled && !query('img,svg[onload]'), 'private or unsafe candidate');
    nav({ requested: true, tab: 'health' });
    await until(() => query('[data-rev-ok]'), 'review');
    check(query('[data-rev-ok]').dataset.revOk === '1' && query('[data-rev-ok]').dataset.revNum === '3', 'review mapping');
    nav({ requested: true, tab: 'backups' });
    await until(() => query('[data-restore]'), 'backups');
    query('[data-restore]').click();
    await sleep(100);
    check(!el('confirmDialog').open && count('backup_restore') === 1, 'missing token accepted');
    click('btnOpenCreate');
    el('cName').value = 'duplicate';
    click('btnSubmitCreate');
    await sleep(100);
    check(el('createDialog').open && el('cName').value === 'duplicate', 'duplicate form cleared');
    await until(() => count('sync_view_state') > 0, 'view sync');
    check(!query('img,svg[onload]') && !frame.contentWindow.hacked, 'unsafe HTML');
    report.textContent = 'PASS peak=' + peak;
  } catch (e) {
    report.textContent = 'FAIL ' + e.message + ' ' + events.map(x => x.params?.arguments?.action || x.method).join(',');
  }
}

test('real browser panel with isolated host covers DOM, RPC scheduling, navigation, context and confirmations',
  { skip: !browser && 'Chromium executable unavailable' }, t => {
    const root = mkdtempSync(join(tmpdir(), 'hjm-browser-'));
    t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 }));
    const html = readFileSync(new URL('../server/panel.html', import.meta.url)).toString('base64');
    const target = join(root, 'fixture.html');
    writeFileSync(target, '<!doctype html><body data-html="' + html + '"><output>WAIT</output><iframe></iframe><script>(' +
      host.toString() + ')();</script></body>');
    const result = spawnSync(browser, [
      '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-background-networking',
      '--disable-sync', '--disable-gpu', '--host-resolver-rules=MAP * ~NOTFOUND', '--user-data-dir=' + join(root, 'profile'),
      '--virtual-time-budget=8500', '--dump-dom', pathToFileURL(target).href,
    ], { windowsHide: true, cwd: root, encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
    assert.equal(result.status, 0, result.error?.message || result.stderr.slice(-400));
    const report = result.stdout.match(/<output>([^<]+)<\/output>/)?.[1];
    assert.match(report || result.stderr.slice(-400), /^PASS peak=[234]$/);
  });
