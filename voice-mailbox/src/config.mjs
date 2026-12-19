import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { allowed, check, field, isObject, normalizeCharacterId } from './common.mjs';

export const providers = {
  elevenlabs: {
    name: 'ElevenLabs',
    env: 'ELEVENLABS_API_KEY',
    model: 'eleven_v4_turbo',
  },
  minimax: {
    name: 'MiniMax',
    env: 'MINIMAX_API_KEY',
    model: 'speech-2.8-hd',
    region: 'cn',
  },
  qwen: {
    name: '通义千问',
    env: 'DASHSCOPE_API_KEY',
    model: 'qwen3-tts-flash',
    defaultVoice: 'Cherry',
    region: 'cn',
    workspace: '',
  },
  moss: {
    name: 'MOSS',
    env: 'MOSS_TTS_API_KEY',
    model: 'moss-tts-1.5-flash',
  },
  compatible: {
    name: 'OpenAI 兼容',
    env: 'VOICE_MAILBOX_COMPAT_KEY',
    model: '',
    endpoint: '',
  },
  custom: {
    name: '自定义 HTTP',
    env: 'VOICE_MAILBOX_HTTP_KEY',
    model: '',
    endpoint: '',
    method: 'POST',
    body: '{"text":"$text","voice":"$voice","model":"$model"}',
    header: 'Authorization',
    result: 'binary',
    path: '',
  },
  translator: {
    name: '中文翻译',
    env: 'VOICE_MAILBOX_TRANSLATE_KEY',
    model: '',
    endpoint: '',
    glossary: '',
  },
};

export const speakers = Object.keys(providers).filter((p) => p !== 'translator');

export function descriptor(id) {
  check(Object.hasOwn(providers, id), '未知的语音或翻译服务');
  return providers[id];
}

export function initial(id) {
  const { name: _name, env: _env, defaultVoice: _dv, ...values } = descriptor(id);
  return { ...values };
}

export function endpointURL(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    check(false, '请填写完整的服务地址');
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  check(
    (url.protocol === 'https:' || (loopback && url.protocol === 'http:')) &&
      !url.username &&
      !url.password &&
      !url.hash &&
      !url.search,
    '请用不含凭据和查询参数的 HTTPS 地址。本机服务可用 HTTP。',
  );
  return url;
}

function hasTextPlaceholderValue(node) {
  if (typeof node === 'string') return /\$text\b/.test(node);
  if (Array.isArray(node)) return node.some(hasTextPlaceholderValue);
  if (isObject(node)) return Object.values(node).some(hasTextPlaceholderValue);
  return false;
}

const SECRET_TEMPLATE_KEY_RE =
  /(?:api[_-]?key|secret|token|password|passwd|auth(?:orization)?|credential|bearer|private[_-]?key)/i;
const SECRET_TEMPLATE_VAL_RE =
  /^(?:bearer\s+\S+|sk-[a-z0-9_-]{16,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,})/i;

function assertNoSecretsInTemplate(node) {
  if (typeof node === 'string') {
    check(
      !SECRET_TEMPLATE_VAL_RE.test(node.trim()),
      '请勿将密钥或 Bearer 凭据写入参数模板，请改用密钥输入框或环境变量。',
    );
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) assertNoSecretsInTemplate(item);
    return;
  }
  if (isObject(node)) {
    for (const [k, val] of Object.entries(node)) {
      check(
        !SECRET_TEMPLATE_KEY_RE.test(k),
        '请勿在参数模板中使用密钥/鉴权类字段（' + k + '），请改用上方密钥设置或环境变量。',
      );
      assertNoSecretsInTemplate(val);
    }
  }
}

export function validateConfig(id, values) {
  const base = initial(id);
  allowed(values, Object.keys(base));
  const v = { ...base, ...values };
  for (const k of Object.keys(v)) {
    const long = ['glossary', 'body'].includes(k);
    v[k] = field(v[k], long ? 8192 : k === 'endpoint' ? 1024 : 200, k, false, long);
  }
  if (v.endpoint) v.endpoint = endpointURL(v.endpoint).href;
  if ('region' in v) check(['cn', 'intl'].includes(v.region), '不支持的地域');
  if (v.workspace) check(/^[a-z0-9-]{1,63}$/i.test(v.workspace), '业务空间 ID 格式有误');
  if (id === 'elevenlabs') {
    check(/^eleven_[a-zA-Z0-9_.-]+$/.test(v.model), '请输入 ElevenLabs 的模型标识');
  }
  if (id === 'custom') {
    check(['GET', 'POST'].includes(v.method), '选择 GET 或 POST');
    check(['binary', 'url', 'base64', 'hex'].includes(v.result), '选择音频返回方式');
    check(
      /^[a-z][a-z0-9-]{0,60}$/i.test(v.header) &&
        !/^(host|origin|referer|cookie|connection|content-.*|transfer-encoding|proxy-.*|sec-.*)$/i.test(
          v.header,
        ),
      '无效的鉴权头',
    );
    check(!v.path || /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/i.test(v.path), '请用点分隔响应路径');
    let obj;
    try {
      obj = JSON.parse(v.body);
    } catch {
      check(false, '参数模板需要合法 JSON');
    }
    check(isObject(obj) && hasTextPlaceholderValue(obj), '请提供在参数值中包含 $text 的 JSON 对象');
    assertNoSecretsInTemplate(obj);
    if (v.method === 'GET') {
      check(
        Object.values(obj).every((x) => ['string', 'boolean', 'number'].includes(typeof x)),
        'GET 参数只支持一层键值',
      );
    }
  }
  if (id === 'translator') {
    check(
      !v.glossary ||
        v.glossary.split(/\r?\n/).every((line) => !line.trim() || /^[^=]+=.+$/.test(line)),
      '固定译名每行写 原名=译名',
    );
  }
  return v;
}

function redactTemplateNode(node) {
  if (typeof node === 'string') {
    if (/^\$(?:text|voice|model)$/.test(node.trim())) return node;
    // Mask arbitrary string literals so custom template values never echo user secrets back over MCP RPC
    return node.replace(/[^$]+|\$(?!(?:text|voice|model)\b)[^$]*/g, (seg) =>
      /^\$(?:text|voice|model)\b/.test(seg) ? seg : '[redacted]',
    );
  }
  if (Array.isArray(node)) return node.map(redactTemplateNode);
  if (isObject(node)) {
    return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, redactTemplateNode(v)]));
  }
  return node;
}

export function redactCustomBody(bodyStr) {
  if (!bodyStr) return '';
  try {
    return JSON.stringify(redactTemplateNode(JSON.parse(bodyStr)));
  } catch {
    return '[redacted]';
  }
}

function targetSignature(id, v) {
  const fullEndpoint = v.endpoint ? new URL(v.endpoint).href : '';
  return `${id}|${fullEndpoint}|${v.region || ''}|${v.workspace || ''}`;
}

function isCustomEndpointProvider(id) {
  return ['compatible', 'custom', 'translator'].includes(id);
}

export function config(db, id) {
  const row = db.prepare('SELECT settings FROM providers WHERE id=?').get(id);
  return validateConfig(id, row ? JSON.parse(row.settings) : {});
}

// Keys are passed strictly over stdin to Windows DPAPI; never CLI args, URLs, or plaintext SQLite.
// Note: when configured via the Antigravity MCP App panel, the key traverses the local host app-only RPC bridge;
// users preferring zero host-bridge transit can set provider environment variables or use the local HTTP page.
export function protect(value, decrypt = false) {
  check(process.platform === 'win32', '此系统请使用环境变量设置密钥。');
  const ps = join(
    process.env.SystemRoot || 'C:\\Windows',
    'System32',
    'WindowsPowerShell',
    'v1.0',
    'powershell.exe',
  );
  const command = [
    "$ErrorActionPreference = 'Stop'",
    'Add-Type -AssemblyName System.Security',
    '$raw = [Console]::In.ReadToEnd()',
    '$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser',
    decrypt
      ? '$value = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($raw), $null, $scope))'
      : '$value = [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($raw), $null, $scope))',
    '[Console]::Out.Write($value)',
  ].join('\n');
  const proc = spawnSync(ps, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command], {
    encoding: 'utf8',
    input: value,
    windowsHide: true,
    timeout: 10000,
    maxBuffer: 64000,
  });
  check(
    proc.status === 0 && proc.stdout,
    '无法使用 Windows 当前用户的密钥保护，请检查系统或使用环境变量。',
  );
  return proc.stdout;
}

function readProviderRow(db, id) {
  descriptor(id);
  return db.prepare('SELECT settings, secret, allow_env FROM providers WHERE id=?').get(id);
}

function envKey(id) {
  return (process.env[descriptor(id).env] || '').trim();
}

export function readProviderSnapshot(db, id) {
  const row = readProviderRow(db, id);
  const cfg = validateConfig(id, row ? JSON.parse(row.settings) : {});
  // Custom-endpoint providers require explicit env-var opt-in; fixed official providers default on.
  const defaultAllowEnv = !isCustomEndpointProvider(id);
  const allowEnv = row ? row.allow_env !== 0 : defaultAllowEnv;
  const hasStored = Boolean(row?.secret);
  const hasEnv = Boolean(envKey(id));
  const source = hasStored ? 'windows' : allowEnv && hasEnv ? 'environment' : '';
  return {
    cfg,
    secretCipher: row?.secret || null,
    allowEnv,
    envDetected: hasEnv,
    keySource: source,
  };
}

export function keySource(db, id) {
  return readProviderSnapshot(db, id).keySource;
}

export function resolveCredentialFromSnapshot(id, snap) {
  const value = snap.secretCipher
    ? protect(snap.secretCipher, true)
    : snap.allowEnv
      ? envKey(id)
      : '';
  check(!value || /^[\x21-\x7e]{1,4096}$/.test(value), '密钥格式不正确');
  return value;
}

export function credential(db, id) {
  return resolveCredentialFromSnapshot(id, readProviderSnapshot(db, id));
}

export function updateSettings(
  db,
  { id, values, key, clearKey = false, select = false, allowEnv = undefined },
) {
  check(isObject(values), '配置参数无效');
  const existingForPatch = readProviderRow(db, id);
  const effectiveValues = { ...values };
  // Allow UI to submit blank body on custom provider to preserve existing stored template without echoing raw literals
  if (id === 'custom' && typeof effectiveValues.body === 'string' && !effectiveValues.body.trim() && existingForPatch) {
    effectiveValues.body = validateConfig(id, JSON.parse(existingForPatch.settings)).body;
  }
  const v = validateConfig(id, effectiveValues);
  check(typeof clearKey === 'boolean' && typeof select === 'boolean', '设置开关无效');
  check(allowEnv === undefined || typeof allowEnv === 'boolean', '环境变量开关无效');
  check(!select || speakers.includes(id), '翻译服务不能用于朗读');
  check(!key || (typeof key === 'string' && /^[\x21-\x7e]{1,4096}$/.test(key)), '密钥格式不正确');
  check(!(key && clearKey), '不能同时替换并移除密钥');
  const encrypted = key ? protect(key) : null;
  db.exec('BEGIN IMMEDIATE');
  try {
    const oldRow = readProviderRow(db, id);
    const oldCfg = validateConfig(id, oldRow ? JSON.parse(oldRow.settings) : {});
    const oldAllowEnv = oldRow ? oldRow.allow_env !== 0 : !isCustomEndpointProvider(id);
    // Any change in full endpoint URL (including first-time setup or same-origin path change),
    // region, or workspace is treated as a target change that revokes old credentials.
    const changed = targetSignature(id, oldCfg) !== targetSignature(id, v);
    const secret = encrypted || (clearKey || changed ? null : oldRow?.secret || null);
    let nextAllowEnv;
    if (allowEnv !== undefined) {
      nextAllowEnv = allowEnv;
    } else if (changed || clearKey) {
      nextAllowEnv = false;
    } else {
      nextAllowEnv = oldAllowEnv;
    }
    db.prepare(
      'INSERT OR REPLACE INTO providers(id,settings,secret,allow_env) VALUES(?,?,?,?)',
    ).run(id, JSON.stringify(v), secret, nextAllowEnv ? 1 : 0);
    if (select) {
      db.prepare("INSERT OR REPLACE INTO preferences VALUES ('active',?)").run(id);
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function active(db) {
  return db.prepare("SELECT value FROM preferences WHERE key='active'").get()?.value || 'elevenlabs';
}

function parseProviderStringMap(raw) {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!isObject(parsed)) return {};
    const out = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (speakers.includes(k) && typeof v === 'string' && v.trim()) {
        out[k] = v.trim();
      }
    }
    return out;
  } catch {
    return {};
  }
}

function hydrateCharacter(row, activeProvider) {
  const voices = parseProviderStringMap(row.voices_json);
  const models = parseProviderStringMap(row.models_json);
  const hasVoiceMap = Object.keys(voices).length > 0;
  const hasModelMap = Object.keys(models).length > 0;
  const effectiveProvider = row.provider || activeProvider;
  const legacyVoice =
    !hasVoiceMap && (!row.provider || row.provider === effectiveProvider) ? row.voice : '';
  const explicitVoice = voices[effectiveProvider] || legacyVoice || '';
  const effectiveVoice = explicitVoice || providers[effectiveProvider]?.defaultVoice || '';
  const legacyModel =
    !hasModelMap && row.provider && row.provider === effectiveProvider ? row.model : '';
  const effectiveModelOverride = models[effectiveProvider] || legacyModel || '';
  return {
    id: row.id,
    name: row.name,
    provider: row.provider,
    effectiveProvider,
    voice: explicitVoice,
    effectiveVoice,
    voices,
    model: effectiveModelOverride,
    models,
    note: row.note || '',
    sortOrder: row.sort_order,
    created: row.created,
  };
}

const CHAR_COLS =
  'id,name,provider,voice,voices_json,model,models_json,note,sort_order,created';

export function listCharacters(db) {
  const currentActive = active(db);
  return db
    .prepare(`SELECT ${CHAR_COLS} FROM characters ORDER BY sort_order ASC, created ASC, id ASC`)
    .all()
    .map((row) => hydrateCharacter(row, currentActive));
}

// Strict exact ID lookup (used by locked mode and internal authorization)
export function getCharacterById(db, id) {
  const currentActive = active(db);
  const cleanId = normalizeCharacterId(id);
  const row = db.prepare(`SELECT ${CHAR_COLS} FROM characters WHERE id=?`).get(cleanId);
  return row ? hydrateCharacter(row, currentActive) : null;
}

// User-friendly lookup: exact ID first, then unambiguous display name match
export function getCharacter(db, idOrName, { strictId = false } = {}) {
  const currentActive = active(db);
  if (!idOrName) {
    const def = db.prepare(`SELECT ${CHAR_COLS} FROM characters WHERE id='default'`).get();
    return def ? hydrateCharacter(def, currentActive) : null;
  }
  const needle = field(String(idOrName), 64, '角色');
  const lower = needle.toLowerCase();
  const byId = db.prepare(`SELECT ${CHAR_COLS} FROM characters WHERE id=?`).get(lower);
  if (byId) return hydrateCharacter(byId, currentActive);
  if (strictId) return null;
  const byName = db
    .prepare(`SELECT ${CHAR_COLS} FROM characters WHERE lower(name)=lower(?)`)
    .all(needle);
  check(byName.length <= 1, `存在多个名为「${needle}」的角色，请改用角色标识 (ID) 指定`);
  return byName.length === 1 ? hydrateCharacter(byName[0], currentActive) : null;
}

function saveCharacterInner(db, params) {
  allowed(params, ['id', 'name', 'provider', 'voice', 'model', 'note', 'sortOrder']);
  const id = normalizeCharacterId(params.id);
  const name = field(params.name ?? '', 48, '角色名称', true);
  const provider = params.provider ? field(params.provider, 32, '语音服务') : '';
  check(!provider || speakers.includes(provider), '请选择有效的语音服务');
  const voice = field(params.voice ?? '', 200, '音色 ID');
  const model = field(params.model ?? '', 200, '模型标识');
  const noteText = field(params.note ?? '', 120, '备注');
  const currentActive = active(db);
  const targetProvider = provider || currentActive;
  if (model && targetProvider === 'elevenlabs') {
    check(/^eleven_[a-zA-Z0-9_.-]+$/.test(model), '请输入 ElevenLabs 的模型标识');
  }
  const existing = db
    .prepare('SELECT voices_json, models_json, sort_order, created FROM characters WHERE id=?')
    .get(id);
  const voices = parseProviderStringMap(existing?.voices_json);
  if (voice) voices[targetProvider] = voice;
  else delete voices[targetProvider];

  const models = parseProviderStringMap(existing?.models_json);
  if (model) models[targetProvider] = model;
  else delete models[targetProvider];

  const sortOrder =
    params.sortOrder !== undefined
      ? (check(
          Number.isInteger(params.sortOrder) &&
            params.sortOrder >= 0 &&
            params.sortOrder <= 9999,
          '排序值无效',
        ),
        params.sortOrder)
      : (existing?.sort_order ?? (id === 'default' ? 0 : 100));
  const created = existing?.created ?? Date.now();
  db.prepare(
    `INSERT OR REPLACE INTO characters(id,name,provider,voice,voices_json,model,models_json,note,sort_order,created)
     VALUES(?,?,?,?,?,?,?,?,?,?)`,
  ).run(
    id,
    name,
    provider,
    voice,
    JSON.stringify(voices),
    model,
    JSON.stringify(models),
    noteText,
    sortOrder,
    created,
  );
  return getCharacterById(db, id);
}

export function saveCharacter(db, params) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const saved = saveCharacterInner(db, params);
    db.exec('COMMIT');
    return saved;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function importCharactersBatch(db, items) {
  check(Array.isArray(items) && items.length <= 50, '导入角色列表无效');
  db.exec('BEGIN IMMEDIATE');
  try {
    const added = [];
    for (const item of items) {
      check(isObject(item), '角色项格式有误');
      allowed(item, ['id', 'name', 'note']);
      const id = normalizeCharacterId(item.id);
      if (getCharacterById(db, id)) continue;
      const name = field(item.name || id, 48, '角色名称', true);
      const charNote = field(item.note || '', 120, '备注');
      added.push(saveCharacterInner(db, { id, name, note: charNote }));
    }
    db.exec('COMMIT');
    return added;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function deleteCharacter(db, id) {
  const cleanId = normalizeCharacterId(id);
  check(cleanId !== 'default', '默认角色不可删除');
  const res = db.prepare('DELETE FROM characters WHERE id=?').run(cleanId);
  check(res.changes > 0, '找不到要删除的角色');
  return { deleted: cleanId };
}

export function resolveCharacterSpeech(
  db,
  { characterId = 'default', providerOverride = '', strictId = false } = {},
) {
  const char = getCharacter(db, characterId, { strictId });
  check(
    char,
    `未找到角色「${characterId}」，请先在留声匣的「角色音色」页面添加该角色并填写音色 ID。`,
  );
  const chosenProvider = providerOverride || char.provider || active(db);
  check(speakers.includes(chosenProvider), '请选择有效的语音服务');
  const snap = readProviderSnapshot(db, chosenProvider);
  const cfg = snap.cfg;
  const hasVoiceMap = Object.keys(char.voices).length > 0;
  const legacyVoice =
    !hasVoiceMap && (!char.provider || char.provider === chosenProvider) ? char.voice : '';
  const voice =
    char.voices[chosenProvider] || legacyVoice || providers[chosenProvider]?.defaultVoice || '';
  const modelOverride = char.models[chosenProvider] || '';
  const model = modelOverride || cfg.model;
  return {
    character: char,
    providerId: chosenProvider,
    providerSnap: snap,
    cfg: { ...cfg, model },
    voice,
  };
}

export function isProviderReady(db, providerId, snap = readProviderSnapshot(db, providerId)) {
  const cfg = snap.cfg;
  const hasKey = Boolean(snap.keySource);
  const needsKey = !['custom', 'compatible'].includes(providerId);
  const hasEndpoint = !('endpoint' in cfg) || Boolean(cfg.endpoint);
  const hasModel = providerId === 'custom' || Boolean(cfg.model);
  return (!needsKey || hasKey) && hasEndpoint && hasModel;
}

export function publicConfig(db, { lockedCharacter = '' } = {}) {
  const allChars = lockedCharacter
    ? [getCharacterById(db, lockedCharacter)].filter(Boolean)
    : listCharacters(db);
  return {
    active: active(db),
    theme: db.prepare("SELECT value FROM preferences WHERE key='theme'").get()?.value || '',
    canStoreKey: process.platform === 'win32',
    lockedCharacter: lockedCharacter || '',
    providers: Object.entries(providers).map(([id, p]) => {
      const snap = readProviderSnapshot(db, id);
      const safeValues =
        id === 'custom'
          ? { ...snap.cfg, body: redactCustomBody(snap.cfg.body) }
          : snap.cfg;
      return {
        id,
        name: p.name,
        env: p.env,
        defaultVoice: p.defaultVoice || '',
        values: safeValues,
        keySource: snap.keySource,
        allowEnv: snap.allowEnv,
        envDetected: snap.envDetected,
      };
    }),
    characters: allChars,
  };
}

export function status(db, { characterFilter = '', strictId = false } = {}) {
  const activeId = active(db);
  const services = speakers.map((id) => {
    const snap = readProviderSnapshot(db, id);
    return {
      id,
      name: providers[id].name,
      model: snap.cfg.model,
      hasKey: Boolean(snap.keySource),
      hasEndpoint: !('endpoint' in snap.cfg) || Boolean(snap.cfg.endpoint),
      ready: isProviderReady(db, id, snap),
    };
  });
  let chars;
  if (characterFilter) {
    const matched = getCharacter(db, characterFilter, { strictId });
    chars = matched ? [matched] : [];
  } else {
    chars = listCharacters(db);
  }
  const characters = chars.map((c) => {
    const snap = readProviderSnapshot(db, c.effectiveProvider);
    const providerReady = isProviderReady(db, c.effectiveProvider, snap);
    const hasVoice = c.effectiveProvider === 'custom' || Boolean(c.effectiveVoice);
    return {
      id: c.id,
      name: c.name,
      provider: c.effectiveProvider,
      followsDefaultProvider: !c.provider,
      hasVoice,
      ready: providerReady && hasVoice,
    };
  });
  const notes = characterFilter
    ? chars[0]
      ? db.prepare('SELECT COUNT(*) AS n FROM notes WHERE character=?').get(chars[0].id).n
      : 0
    : db.prepare('SELECT COUNT(*) AS n FROM notes').get().n;
  return {
    active: activeId,
    services,
    characters,
    notes,
  };
}
