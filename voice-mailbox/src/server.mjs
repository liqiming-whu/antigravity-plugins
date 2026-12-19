import { fork, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { check, limitBytes, Notice, safeMessage } from './common.mjs';
import { openSafeAudioStream } from './library.mjs';
import {
  assertNoteAuthorized,
  callAppRpc,
  createUploadManager,
  getLockedCharacter,
} from './tools.mjs';

const RPC_BODY_LIMIT = 256 * 1024;
const IMPORT_BODY_LIMIT = Math.ceil((limitBytes * 4) / 3) + 262144;
const MAX_CONCURRENT_IMPORTS = 1;

const json = (res, value, code = 200) => {
  if (res.destroyed || res.headersSent) return;
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(value));
};

async function readJsonBody(req, limit) {
  check(req.headers['content-type']?.split(';')[0] === 'application/json', '请使用 JSON');
  check(!(Number(req.headers['content-length']) > limit), '文件过大');
  const chunks = [];
  let size = 0;
  for await (const data of req) {
    size += data.length;
    check(size <= limit, '请求过大');
    chunks.push(data);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new Notice('无效的请求数据');
  }
}

function injectNonces(templateHtml, nonce) {
  let styleHits = 0;
  let scriptHits = 0;
  const out = templateHtml
    .replace(/<style data-csp-nonce>/g, () => {
      styleHits++;
      return `<style nonce="${nonce}">`;
    })
    .replace(/<script data-csp-nonce>/g, () => {
      scriptHits++;
      return `<script nonce="${nonce}">`;
    });
  check(styleHits === 1 && scriptHits === 1, '页面安全模板校验失败');
  return out;
}

export async function startServer(box, { idleMs = 30 * 60 * 1000, deps = {} } = {}) {
  const token = randomBytes(32).toString('hex');
  const uploader = createUploadManager();
  const env = deps.env ?? process.env;
  const locked = getLockedCharacter(env);
  let origin;
  let last = Date.now();
  let activeRequests = 0;
  let activeImports = 0;

  const server = createServer(async (req, res) => {
    const nonce = randomBytes(16).toString('hex');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; connect-src 'self'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self' data:; media-src 'self' blob: data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
    );
    if (
      !origin ||
      'http://' + req.headers.host !== origin ||
      (req.headers.origin && req.headers.origin !== origin)
    ) {
      return json(res, { error: '访问来源无效' }, 403);
    }
    activeRequests++;
    let handedOffToStream = false;
    try {
      const route = req.url;
      if (req.method === 'GET' && route === '/') {
        const rawHtml = readFileSync(new URL('./panel.html', import.meta.url), 'utf8');
        const html = injectNonces(rawHtml, nonce);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }
      if (req.headers['x-mailbox-session'] !== token) {
        return json(res, { error: '请从留声匣重新打开信箱。' }, 403);
      }
      last = Date.now();
      if (req.method === 'GET') {
        if (route === '/api/ping') return json(res, { ok: true });
        if (route.startsWith('/api/audio/')) {
          const noteId = route.slice('/api/audio/'.length);
          assertNoteAuthorized(box, noteId, locked);
          const { size, contentType, stream } = openSafeAudioStream(box, noteId);
          handedOffToStream = true;
          let released = false;
          const releaseActive = () => {
            if (released) return;
            released = true;
            last = Date.now();
            activeRequests = Math.max(0, activeRequests - 1);
          };
          res.once('finish', releaseActive);
          res.once('close', releaseActive);
          stream.once('error', () => {
            releaseActive();
            res.destroy();
          });
          res.writeHead(200, { 'Content-Type': contentType, 'Content-Length': size });
          stream.pipe(res);
          return;
        }
      }
      if (req.method === 'POST' && route === '/api/import') {
        if (activeImports >= MAX_CONCURRENT_IMPORTS) {
          return json(res, { error: '已有录音正在导入，请等待完成后再试' }, 429);
        }
        activeImports++;
        try {
          const input = await readJsonBody(req, IMPORT_BODY_LIMIT);
          const result = await callAppRpc(box, 'import_audio', input || {}, {
            ...deps,
            env,
            uploader,
          });
          return json(res, result);
        } finally {
          activeImports = Math.max(0, activeImports - 1);
        }
      }
      if (req.method === 'POST' && route === '/api/rpc') {
        const input = await readJsonBody(req, RPC_BODY_LIMIT);
        check(typeof input?.action === 'string', '缺少操作类型');
        check(input.action !== 'import_audio', '请通过 /api/import 提交本地音频导入');
        const result = await callAppRpc(box, input.action, input.payload || {}, {
          ...deps,
          env,
          uploader,
        });
        return json(res, result);
      }
      return json(res, { error: '未知地址' }, 404);
    } catch (e) {
      json(res, { error: safeMessage(e) }, e instanceof Notice ? 400 : 500);
    } finally {
      if (!handedOffToStream) {
        activeRequests = Math.max(0, activeRequests - 1);
      }
    }
  });

  server.requestTimeout = 120000;
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  origin = 'http://127.0.0.1:' + server.address().port;
  const timer = setInterval(() => {
    if (!activeRequests && Date.now() - last >= idleMs) server.close();
  }, Math.min(idleMs, 30000));
  timer.unref();
  server.on('close', () => {
    clearInterval(timer);
    uploader.dispose();
  });
  return { server, url: origin + '/#' + token };
}

export async function browser(url) {
  check(/^http:\/\/127\.0\.0\.1:\d+\/#[0-9a-f]{64}$/.test(url), '无效的本地地址');
  const cmd =
    process.platform === 'win32'
      ? join(process.env.SystemRoot || 'C:\\Windows', 'explorer.exe')
      : process.platform === 'darwin'
        ? '/usr/bin/open'
        : 'xdg-open';
  const child = spawn(cmd, [url], { windowsHide: true, detached: true, stdio: 'ignore' });
  await once(child, 'spawn');
  child.unref();
}

export function openInBrowser(env = process.env) {
  check(!getLockedCharacter(env), '单角色锁定模式下禁止打开全局浏览器信箱');
  return new Promise((resolve, reject) => {
    const child = fork(fileURLToPath(new URL('./cli.mjs', import.meta.url)), ['open-child'], {
      stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
      detached: true,
      windowsHide: true,
      execArgv: [],
    });
    let done = false;
    const timer = setTimeout(() => finish(false), 12000);
    function finish(ok) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (child.connected) child.disconnect();
      child.unref();
      if (ok) {
        resolve({
          opened: true,
          message: '已请系统浏览器打开本机留声匣。关闭标签页后，服务空闲 30 分钟自动退出。',
        });
      } else {
        reject(new Notice('浏览器未启动，请在终端运行 node src/cli.mjs serve。'));
      }
    }
    child.once('message', (m) => finish(m?.ready === true));
    child.once('error', () => finish(false));
    child.once('exit', () => finish(false));
  });
}
