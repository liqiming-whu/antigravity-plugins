import { readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SidecarApp, Response } from 'sidecar_sdk';
import { createHubService } from './hub-service.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const INDEX_HTML_PATH = join(__dirname, 'index.html');
const FALLBACK_HTML =
  '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8" /><title>人设控制台</title></head><body><p>人设控制台页面加载失败，请检查插件文件是否完整。</p></body></html>';

let cachedHtml = null;
let cachedHtmlMtimeMs = -1;

function loadIndexHtml() {
  try {
    const st = statSync(INDEX_HTML_PATH);
    if (cachedHtml !== null && st.mtimeMs === cachedHtmlMtimeMs) {
      return cachedHtml;
    }
    cachedHtml = readFileSync(INDEX_HTML_PATH, 'utf-8');
    cachedHtmlMtimeMs = st.mtimeMs;
    return cachedHtml;
  } catch {
    return cachedHtml ?? FALLBACK_HTML;
  }
}

const service = createHubService();
const app = new SidecarApp();

app.page('/', () => loadIndexHtml());

app.api(
  '/api/image',
  async (data) => {
    const result = await service.resolveImageAsset(data?.plugin, data?.file);
    if (!result.ok) {
      return new Response(result.message, {
        status: result.status,
        headers: { 'X-Content-Type-Options': 'nosniff' },
      });
    }
    return new Response(result.body, {
      contentType: result.contentType,
      headers: result.headers,
    });
  },
  'GET',
);

app.api(
  '/api/status',
  async (data) => {
    const convId =
      (typeof data?.conversationId === 'string' && data.conversationId) ||
      (typeof app?.config?.conversationId === 'string' && app.config.conversationId) ||
      '';
    return service.getStatusPayload(convId);
  },
  'GET',
);

app.run();
