import { lookup } from 'node:dns';
import { request as requestHttp } from 'node:http';
import { request as requestHttps } from 'node:https';
import { isIP } from 'node:net';
import { Notice, check, limitBytes } from './common.mjs';

export function decode(value, encoding) {
  check(typeof value === 'string', '响应中没有音频内容');
  let raw = value.trim();
  if (encoding === 'base64') {
    raw = raw.replace(/^data:audio\/[\w.+-]+;base64,/i, '').replace(/\s/g, '');
    check(/^[a-z0-9+/]+={0,2}$/i.test(raw) && raw.length % 4 !== 1, 'Base64 音频格式有误');
  } else {
    check(
      encoding === 'hex' && raw.length % 2 === 0 && /^[0-9a-f]+$/i.test(raw),
      '十六进制音频格式有误',
    );
  }
  const bytes = Buffer.from(raw, encoding);
  check(bytes.length && bytes.length <= limitBytes, '音频为空或超过 32 MiB');
  return bytes;
}

function isPublicIPv4Parts(a, b, c) {
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false; // 0/8, 10/8, 127/8, multicast/reserved 224+
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return false; // Link-local 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return false; // Private 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return false; // IETF Protocol 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return false; // TEST-NET-1 192.0.2.0/24
  if (a === 192 && b === 88 && c === 99) return false; // 6to4 relay 192.88.99.0/24
  if (a === 192 && b === 168) return false; // Private 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return false; // Benchmarking 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return false; // TEST-NET-2 198.51.100.0/24
  if (a === 203 && b === 0 && c === 113) return false; // TEST-NET-3 203.0.113.0/24
  return true;
}

function parseIPv6Groups(raw) {
  const clean = raw.split('%')[0].toLowerCase();
  const doubleCount = clean.split('::').length - 1;
  if (doubleCount > 1) return null;
  const expandSide = (part) => {
    if (!part) return [];
    const tokens = part.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1 || isIP(tok) !== 4) return null;
        const octs = tok.split('.').map(Number);
        out.push((octs[0] << 8) | octs[1], (octs[2] << 8) | octs[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };
  if (doubleCount === 1) {
    const [leftStr, rightStr] = clean.split('::');
    const left = expandSide(leftStr);
    const right = expandSide(rightStr);
    if (!left || !right || left.length + right.length >= 8) return null;
    const fill = new Array(8 - left.length - right.length).fill(0);
    return [...left, ...fill, ...right];
  }
  const full = expandSide(clean);
  return full && full.length === 8 ? full : null;
}

// Accurate IANA IPv4 & IPv6 public unicast check (blocks loopback, private, link-local,
// ULA, CGNAT, NAT64, documentation, Teredo, 6to4, benchmarking, multicast, IPv4-mapped).
export function publicAddress(ip) {
  const ver = isIP(ip);
  if (ver === 4) {
    const [a, b, c] = ip.split('.').map(Number);
    return isPublicIPv4Parts(a, b, c);
  }
  if (ver !== 6) return false;
  const g = parseIPv6Groups(ip);
  if (!g) return false;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g;
  // Unspecified (::) and loopback (::1)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 <= 1) {
    return false;
  }
  // IPv4-mapped (::ffff:0:0/96) and IPv4-translated (::ffff:0:0:0/96)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && (g4 === 0 || g4 === 0xffff) && g5 === 0xffff) {
    return false;
  }
  // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
  if (g0 === 0x0064 && g1 === 0xff9b && (g2 === 0x0001 || (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0))) {
    return false;
  }
  // Discard-only (100::/64)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return false;
  // Only allow Global Unicast range 2000::/3 (0x2000..0x3fff)
  if ((g0 & 0xe000) !== 0x2000) return false;
  // IETF Protocol Assignments 2001:0000::/23 (includes Teredo 2001::/32, Benchmarking 2001:2::/48, ORCHID)
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0x0000) return false;
  // Documentation 2001:db8::/32 and 3fff::/20 (RFC 9637)
  if (g0 === 0x2001 && g1 === 0x0db8) return false;
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return false;
  // 6to4 2002::/16
  if (g0 === 0x2002) return false;
  return true;
}

function publicLookup(host, options, cb) {
  lookup(host, { all: true, verbatim: false }, (err, addresses) => {
    if (err) return cb(err);
    const safe = addresses.filter((x) => publicAddress(x.address));
    if (!safe.length) return cb(new Notice('拒绝连接非公网地址'));
    if (options.all) cb(null, safe);
    else cb(null, safe[0].address, safe[0].family);
  });
}

export function isLoopbackOrigin(urlObj) {
  const host = urlObj.hostname.replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

export function downloadTarget(raw, original) {
  check(typeof raw === 'string' && raw.length < 16384, '语音服务没有返回下载链接');
  let target;
  try {
    target = new URL(raw);
  } catch {
    throw new Notice('音频下载地址无效');
  }
  const orig = new URL(original);
  const host = target.hostname.replace(/^\[|\]$/g, '');
  const same = target.origin === orig.origin;
  const origLoopback = isLoopbackOrigin(orig);
  if (same && origLoopback) {
    check(!target.username && !target.password, '拒绝含凭据的音频下载地址');
    return { url: target, publicOnly: false };
  }
  check(
    !target.username &&
      !target.password &&
      target.protocol === 'https:' &&
      (!target.port || same) &&
      (!isIP(host) || publicAddress(host)),
    '拒绝不安全的跨站或非公网音频下载',
  );
  return { url: target, publicOnly: true };
}

export function request(
  url,
  {
    method = 'GET',
    headers = {},
    body,
    timeout = 60000,
    limit = limitBytes,
    publicOnly = undefined,
    signal = undefined,
  } = {},
) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const enforcePublic = publicOnly !== undefined ? publicOnly : !isLoopbackOrigin(u);
    const host = u.hostname.replace(/^\[|\]$/g, '');
    if (enforcePublic && isIP(host) && !publicAddress(host)) {
      return reject(new Notice('拒绝连接非公网地址'));
    }
    const send = u.protocol === 'https:' ? requestHttps : requestHttp;
    const options = {
      method,
      headers,
      agent: false,
      ...(enforcePublic ? { lookup: publicLookup } : {}),
    };
    let finished = false;
    let sent = false;
    let timer;
    let req;
    const onCancel = () => {
      if (sent) {
        abort(
          Object.assign(
            new Notice('请求在发出后被取消，服务端可能已处理并计费。核对无误后若仍需重录，请显式启用重新合成（fresh）。'),
            { uncertainBilling: true },
          ),
        );
      } else {
        abort(new Notice('请求已取消'));
      }
    };
    const abort = (err) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onCancel);
      req?.destroy();
      reject(
        err instanceof Notice
          ? err
          : Object.assign(new Notice('连接失败。请检查服务地址和网络，未自动重试。'), {
              uncertainBilling: true,
            }),
      );
    };
    if (signal?.aborted) return abort(new Notice('请求已取消'));
    signal?.addEventListener('abort', onCancel, { once: true });
    try {
      req = send(u, options, (res) => {
        const code = res.statusCode;
        res.on('error', abort);
        res.on('aborted', () =>
          abort(Object.assign(new Notice('音频传输中断'), { uncertainBilling: true })),
        );
        if (code < 200 || code >= 300) {
          return abort(
            new Notice(
              '语音服务 HTTP ' +
                code +
                (code === 401 || code === 403
                  ? '，请核对密钥与权限'
                  : code === 429
                    ? '，请检查配额或频率限制'
                    : ''),
            ),
          );
        }
        const chunks = [];
        let size = 0;
        if (Number(res.headers['content-length']) > limit) {
          return abort(new Notice('响应超过大小限制'));
        }
        res.on('data', (b) => {
          size += b.length;
          if (size > limit) return abort(new Notice('响应超过大小限制'));
          chunks.push(b);
        });
        res.on('end', () => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          signal?.removeEventListener('abort', onCancel);
          resolve(Buffer.concat(chunks));
        });
      });
      req.on('error', abort);
      timer = setTimeout(
        () =>
          abort(
            Object.assign(new Notice('请求超时，服务端可能已计费。未自动重试。'), {
              uncertainBilling: true,
            }),
          ),
        timeout,
      );
      req.end(body);
      sent = true;
    } catch (err) {
      abort(err);
    }
  });
}

export function parseJSON(bytes) {
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Notice('接口未返回有效 JSON，请核对服务配置。');
  }
}

// ElevenLabs v4 Turbo uses Text-to-Dialogue WebSocket with one registered voice.
export function turbo(
  { key, voice, text, model },
  socketFactory = (url) => new WebSocket(url),
  timeout = 60000,
  signal = undefined,
) {
  return new Promise((resolve, reject) => {
    const endpoint = new URL('wss://api.elevenlabs.io/v1/text-to-dialogue/stream-input');
    endpoint.searchParams.set('model_id', model);
    endpoint.searchParams.set('output_format', 'mp3_44100_128');
    const sock = socketFactory(endpoint.href);
    const parts = [];
    let size = 0;
    let done = false;
    const onCancel = () => finish('实时语音请求已取消', true);
    const timer = setTimeout(() => finish('实时语音超时，未自动重试。', true), timeout);
    if (signal?.aborted) {
      finish('实时语音请求已取消', false);
      return;
    }
    signal?.addEventListener('abort', onCancel, { once: true });
    function finish(error, uncertain = false) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onCancel);
      try {
        sock.close();
      } catch {}
      if (error || !size) {
        const err = new Notice(error || '实时服务未返回音频');
        if (uncertain) err.uncertainBilling = true;
        reject(err);
      } else {
        resolve(Buffer.concat(parts, size));
      }
    }
    sock.onopen = () => {
      if (done) return;
      try {
        for (const message of [
          { voices: [voice], xi_api_key: key },
          { inputs: [{ voice_id: voice, text, new_turn: false }] },
          { close_socket: true },
        ]) {
          sock.send(JSON.stringify(message));
        }
      } catch {
        finish('无法发送实时语音请求', true);
      }
    };
    sock.onmessage = (evt) => {
      if (done) return;
      try {
        const packet = JSON.parse(evt.data);
        if (packet.error || packet.detail) {
          return finish('实时服务拒绝请求，请检查模型、音色和密钥权限。', false);
        }
        if (packet.audio) {
          const bytes = decode(packet.audio, 'base64');
          size += bytes.length;
          if (size > limitBytes) return finish('实时音频超出大小限制', false);
          parts.push(bytes);
        }
        if (packet.is_final === true) finish();
      } catch {
        finish('实时语音响应无效', true);
      }
    };
    sock.onerror = () => finish('无法连接实时语音服务', true);
    sock.onclose = () => finish('实时语音连接提前关闭，未保存不完整音频。', true);
  });
}
