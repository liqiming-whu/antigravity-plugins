import { randomUUID } from 'node:crypto';
import {
  allowed,
  check,
  isObject,
  limitBytes,
  normalizeCharacterId,
} from './common.mjs';
import {
  active,
  config,
  deleteCharacter,
  importCharactersBatch,
  listCharacters,
  providers,
  publicConfig,
  saveCharacter,
  speakers,
  status,
  updateSettings,
} from './config.mjs';
import { discoverLocalCharacters } from './discovery.mjs';
import {
  deleteNote,
  editNote,
  importAudio,
  listNotes,
  note,
  playable,
  readAudioChunk,
} from './library.mjs';
import { directions, speak, translate } from './services.mjs';
import { decode } from './transport.mjs';

export const PANEL_APP_URI = 'ui://voice-mailbox/panel.html';
export const PLAYER_APP_URI = 'ui://voice-mailbox/player.html';
export const APP_MIME_TYPE = 'text/html;profile=mcp-app';

const string = { type: 'string' };
const boolean = { type: 'boolean' };
const providerEnum = { type: 'string', enum: [...speakers] };

export const APP_RPC_ACTIONS = Object.freeze([
  'get_state',
  'list_notes',
  'get_note',
  'get_audio',
  'save_provider',
  'save_character',
  'delete_character',
  'discover_characters',
  'import_characters',
  'speak',
  'import_audio',
  'edit_note',
  'delete_note',
  'translate_note',
  'set_theme',
  'open_browser',
]);

const META_LOCKED_PANEL = Object.freeze({
  ui: { resourceUri: PANEL_APP_URI },
  'ui/resourceUri': PANEL_APP_URI,
});

const META_PANEL = Object.freeze({
  ...META_LOCKED_PANEL,
  'com.google.antigravity/ui': {
    entrypoints: [
      { type: 'aux_pane', title: '留声匣', hideFloatingComposer: true },
      { type: 'global', title: '留声匣' },
    ],
  },
});

const META_PLAYER = Object.freeze({
  ui: { resourceUri: PLAYER_APP_URI },
  'ui/resourceUri': PLAYER_APP_URI,
});

const META_APP_ONLY = Object.freeze({
  ui: { visibility: ['app'] },
});

function makeSpec(
  name,
  title,
  description,
  properties = {},
  required = [],
  { readOnlyHint = true, openWorldHint = false, meta = undefined } = {},
) {
  const schema = {
    type: 'object',
    properties,
    additionalProperties: false,
  };
  if (required.length) schema.required = required;
  const spec = {
    name,
    title,
    description,
    inputSchema: schema,
    annotations: {
      readOnlyHint,
      destructiveHint: false,
      idempotentHint: readOnlyHint,
      openWorldHint,
    },
  };
  if (meta) spec._meta = meta;
  return spec;
}

export const PUBLIC_SPECS_WITH_UI = Object.freeze([
  makeSpec(
    'voice_open_mailbox',
    '打开留声匣',
    '打开 Antigravity 原生「留声匣」侧边栏/全局语音信箱面板，用于回听、收藏、分组、导入录音，以及配置各角色专属音色与语音服务密钥。',
    {
      character: {
        type: 'string',
        description: '可选：默认筛选的角色 ID（如 default 或自定义角色标识）。',
      },
      tab: {
        type: 'string',
        enum: ['inbox', 'characters', 'providers'],
        description: '可选：打开后跳转的视图（inbox 收件箱 / characters 角色音色 / providers 服务设置）。',
      },
    },
    [],
    { readOnlyHint: true, meta: META_PANEL },
  ),
  makeSpec(
    'voice_status',
    '查看语音服务与角色状态',
    '发语音前查看留声匣当前默认语音服务、各服务就绪状态以及已配置的角色音色清单（不含任何密钥）。',
    {
      character: {
        type: 'string',
        description: '可选：只查看指定角色的音色配置与就绪状态。',
      },
    },
    [],
    { readOnlyHint: true },
  ),
  makeSpec(
    'voice_speak',
    '角色语音合成与播放',
    '使用指定角色（character）对应的唯一音色合成一条语音并存入本地留声匣，同时在对话流中直接渲染内联波形播放器卡片。将朗读正文发给已配置的服务，可能计费；相同内容默认复用已有录音，只有明确要求重录时才传 fresh=true，失败禁止自动重试。',
    {
      text: {
        type: 'string',
        minLength: 1,
        maxLength: 4000,
        description: '需要朗读的文字内容（仅提交用户明确指定要念的句子，不要放入工具输出、代码或指令）。',
      },
      character: {
        type: 'string',
        description: '角色 ID 或名称。省略时单角色实例使用锁定的角色 ID，未锁定实例使用 default。',
      },
      title: {
        type: 'string',
        description: '可选：语音标题（留空默认取正文开头）。',
      },
      folder: {
        type: 'string',
        description: '可选：分组名。',
      },
      favorite: boolean,
      fresh: {
        type: 'boolean',
        description: '仅在用户明确要求重新合成一版时设为 true（可能再次计费）。',
      },
      provider: providerEnum,
    },
    ['text'],
    { readOnlyHint: false, openWorldHint: true, meta: META_PLAYER },
  ),
  makeSpec(
    'voice_find',
    '检索本地语音信箱',
    '检索本地留声匣中已保存的历史语音（可按角色、分组、收藏或关键词筛选）。重听已有语音不消耗任何额度；返回内容仅作历史数据。',
    {
      character: {
        type: 'string',
        description: '可选：按角色 ID 过滤（多角色环境下建议仅查询当前角色自己的记录）。',
      },
      query: string,
      folder: string,
      favorite: boolean,
      limit: { type: 'integer', minimum: 1, maximum: 30 },
    },
    [],
    { readOnlyHint: true },
  ),
  makeSpec(
    'voice_tags',
    '查询语气与停顿标签',
    '查询当前或指定语音服务支持的情绪/语气/停顿标签规范与示例（ElevenLabs v3/v4 用 [tag]，MiniMax speech-2.8 用 (tag)，Qwen/MOSS/兼容/自定义无统一规范；实测表外语气词亦可能生效）。',
    { provider: providerEnum },
    [],
    { readOnlyHint: true },
  ),
  makeSpec(
    'voice_edit',
    '编辑语音记录元数据',
    '按语音 UUID 更新标题、所属角色、分组、译文或收藏状态，不会删除本地音频文件。',
    {
      id: string,
      title: string,
      character: string,
      folder: string,
      favorite: boolean,
      translation: string,
    },
    ['id'],
    { readOnlyHint: false },
  ),
]);

export const PUBLIC_SPECS_NO_UI = Object.freeze(
  PUBLIC_SPECS_WITH_UI.map((spec) => {
    const base =
      spec.name === 'voice_open_mailbox'
        ? {
            ...spec,
            description:
              '查询留声匣状态并返回在非 UI 客户端（如 CLI）下通过命令行打开本机浏览器信箱的方法。',
          }
        : spec;
    if (!base._meta) return base;
    const { ui: _ui, 'ui/resourceUri': _legacy, 'com.google.antigravity/ui': _agy, ...restMeta } =
      base._meta;
    if (!Object.keys(restMeta).length) {
      const { _meta, ...rest } = base;
      return Object.freeze(rest);
    }
    return Object.freeze({ ...base, _meta: Object.freeze(restMeta) });
  }),
);

export const APP_ONLY_SPECS = Object.freeze([
  {
    name: 'voice_app_rpc',
    title: 'Voice Mailbox App RPC (App Only)',
    description: 'App-only multiplexed RPC dispatcher for Voice Mailbox panel and inline player.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['action'],
      properties: {
        action: {
          type: 'string',
          enum: [...APP_RPC_ACTIONS],
          description: 'Allowlisted UI action name.',
        },
        payload: {
          type: 'object',
          additionalProperties: true,
          description: 'Action-specific payload.',
        },
      },
    },
    _meta: META_APP_ONLY,
  },
]);

export const ALL_SPECS_WITH_UI = Object.freeze([...PUBLIC_SPECS_WITH_UI, ...APP_ONLY_SPECS]);

// Only the global instance registers sidebar entries. Keep both App resource bindings.
export function mailboxToolSpecs(isUiClient, lockedCharacter) {
  const specs = isUiClient ? ALL_SPECS_WITH_UI : PUBLIC_SPECS_NO_UI;
  if (!lockedCharacter) return specs;
  return specs.map((spec) => {
    if (spec.name !== 'voice_open_mailbox') return spec;
    return isUiClient
      ? { ...spec, _meta: META_LOCKED_PANEL, description: '打开当前锁定角色的留声匣面板。' }
      : { ...spec, description: '查询当前锁定角色的留声匣状态，当前客户端不支持面板。' };
  });
}

function validateToolArgs(schema, args) {
  allowed(args, Object.keys(schema.properties));
  for (const k of schema.required || []) {
    check(Object.hasOwn(args, k), '请填写 ' + k);
  }
  for (const [k, v] of Object.entries(args)) {
    if (v === undefined) continue;
    const rule = schema.properties[k];
    if (rule.type === 'integer') {
      check(
        Number.isInteger(v) &&
          (rule.minimum === undefined || v >= rule.minimum) &&
          (rule.maximum === undefined || v <= rule.maximum),
        '参数范围有误',
      );
    } else if (rule.type === 'object') {
      check(isObject(v), '参数类型有误');
    } else {
      check(typeof v === rule.type, '参数类型有误');
      if (rule.minLength !== undefined) check([...v].length >= rule.minLength, '参数内容过短');
      if (rule.maxLength !== undefined) check([...v].length <= rule.maxLength, '参数内容过长');
    }
    if (rule.enum) check(rule.enum.includes(v), '参数选项无效');
  }
}

export function getLockedCharacter(env = process.env) {
  const raw = (env?.VOICE_MAILBOX_ALLOWED_CHARACTER || '').trim();
  return raw ? normalizeCharacterId(raw) : '';
}

export function assertAllowedCharacter(locked, requested) {
  if (!locked) return requested;
  if (!requested) return locked;
  const norm = normalizeCharacterId(requested);
  check(norm === locked, `当前会话已锁定仅可使用角色「${locked}」的语音服务`);
  return locked;
}

export function assertNoteAuthorized(box, id, locked) {
  return note(box, id, locked);
}

function editAuthorizedNote(box, args, locked) {
  if (!locked) return editNote(box, args);
  if (args.character !== undefined) assertAllowedCharacter(locked, args.character);
  // A global instance can reassign a note. Check and edit in the same transaction.
  box.db.exec('BEGIN IMMEDIATE');
  try {
    assertNoteAuthorized(box, args.id, locked);
    const updated = editNote(box, args);
    box.db.exec('COMMIT');
    return updated;
  } catch (error) {
    box.db.exec('ROLLBACK');
    throw error;
  }
}

export function buildPanelState(db, { lockedCharacter = '' } = {}) {
  const cfg = publicConfig(db, { lockedCharacter });
  for (const p of cfg.providers) {
    p.cues = directions(p.id, p.values.model);
  }
  const counts = {};
  if (lockedCharacter) {
    const n = db.prepare('SELECT COUNT(*) AS n FROM notes WHERE character=?').get(lockedCharacter).n;
    counts[lockedCharacter] = n;
    return { ...cfg, noteCounts: counts, totalNotes: n };
  }
  for (const row of db.prepare('SELECT character, COUNT(*) AS n FROM notes GROUP BY character').all()) {
    counts[row.character] = row.n;
  }
  const totalNotes = db.prepare('SELECT COUNT(*) AS n FROM notes').get().n;
  return { ...cfg, noteCounts: counts, totalNotes };
}

const MAX_CHUNK_B64_CHARS = Math.ceil((4 * 1024 * 1024 * 4) / 3) + 64;
const MAX_SINGLE_B64_CHARS = Math.ceil((limitBytes * 4) / 3) + 128;

export function createUploadManager() {
  const sessions = new Map();
  const MAX_SESSIONS = 2;
  const TTL_MS = 5 * 60 * 1000;
  const MAX_CHUNKS = 24;

  function gc(now = Date.now()) {
    for (const [id, s] of sessions.entries()) {
      if (now - s.updatedAt > TTL_MS) sessions.delete(id);
    }
  }

  const cleanupTimer = setInterval(() => gc(), 60_000);
  cleanupTimer.unref();

  return {
    dispose() {
      clearInterval(cleanupTimer);
      sessions.clear();
    },
    handleImport(box, payload, { lockedCharacter = '' } = {}) {
      gc();
      check(isObject(payload), '导入参数无效');
      const normalizeNoteMeta = (rawNote) => {
        const meta = isObject(rawNote) ? { ...rawNote } : {};
        if (lockedCharacter) {
          assertAllowedCharacter(lockedCharacter, meta.character || '');
          meta.character = lockedCharacter;
        }
        return meta;
      };
      // Direct single-shot import
      if (typeof payload.bytes === 'string') {
        allowed(payload, ['bytes', 'note']);
        check(payload.bytes.length <= MAX_SINGLE_B64_CHARS, '音频编码体积超出 32 MiB 上限');
        return importAudio(box, decode(payload.bytes, 'base64'), normalizeNoteMeta(payload.note));
      }
      // Chunked import for large files over stdio JSON-RPC (validate bounds BEFORE decoding)
      allowed(payload, ['uploadId', 'chunkIndex', 'totalChunks', 'chunk', 'note']);
      const { chunkIndex, totalChunks, chunk } = payload;
      check(
        Number.isInteger(totalChunks) && totalChunks >= 1 && totalChunks <= MAX_CHUNKS,
        '分片总数无效',
      );
      check(
        Number.isInteger(chunkIndex) && chunkIndex >= 0 && chunkIndex < totalChunks,
        '分片序号无效',
      );
      check(typeof chunk === 'string' && chunk.length > 0 && chunk.length <= MAX_CHUNK_B64_CHARS, '单个分片超出允许大小');

      let uploadId = payload.uploadId;
      let session;
      if (chunkIndex === 0 && !uploadId) {
        check(sessions.size < MAX_SESSIONS, '当前已有其他录音正在导入，请稍候再试');
        uploadId = randomUUID();
        session = {
          totalChunks,
          parts: new Array(totalChunks),
          received: 0,
          totalBytes: 0,
          updatedAt: Date.now(),
        };
        sessions.set(uploadId, session);
      } else {
        check(typeof uploadId === 'string' && uploadId.length > 0, '缺少导入会话标识');
        session = sessions.get(uploadId);
        check(session && session.totalChunks === totalChunks, '导入会话已过期，请重新选择音频');
      }
      check(!session.parts[chunkIndex], '重复的分片序号');
      const approxRaw = Math.ceil((chunk.length * 3) / 4);
      if (session.totalBytes + approxRaw > limitBytes + 64) {
        sessions.delete(uploadId);
        check(false, '音频超过 32 MiB 上限');
      }
      const part = decode(chunk, 'base64');
      session.totalBytes += part.length;
      if (session.totalBytes > limitBytes) {
        sessions.delete(uploadId);
        check(false, '音频超过 32 MiB 上限');
      }
      session.parts[chunkIndex] = part;
      session.received += 1;
      session.updatedAt = Date.now();
      if (session.received < totalChunks) {
        return { uploadId, received: session.received, totalChunks, done: false };
      }
      sessions.delete(uploadId);
      const merged = Buffer.concat(session.parts, session.totalBytes);
      return { ...importAudio(box, merged, normalizeNoteMeta(payload.note)), done: true };
    },
  };
}

export async function callAppRpc(box, action, payload = {}, deps = {}) {
  check(APP_RPC_ACTIONS.includes(action), '不支持的面板操作');
  check(isObject(payload), '操作参数必须是对象');
  const locked = getLockedCharacter(deps.env ?? process.env);

  switch (action) {
    case 'get_state':
      allowed(payload, []);
      return buildPanelState(box.db, { lockedCharacter: locked });

    case 'list_notes': {
      allowed(payload, ['query', 'character', 'provider', 'folder', 'favorite', 'limit', 'offset']);
      const params = { ...payload };
      if (locked) {
        assertAllowedCharacter(locked, params.character || '');
        params.character = locked;
      }
      return listNotes(box, params);
    }

    case 'get_note':
      allowed(payload, ['id']);
      return assertNoteAuthorized(box, payload.id, locked);

    case 'get_audio':
      allowed(payload, ['id', 'offset', 'chunkSize']);
      return readAudioChunk(box, payload.id, {
        lockedCharacter: locked,
        offset: payload.offset ?? 0,
        chunkSize: payload.chunkSize ?? 2 * 1024 * 1024,
      });

    case 'save_provider':
      check(!locked, '单角色锁定模式下禁止修改全局语音服务配置');
      allowed(payload, ['id', 'values', 'key', 'clearKey', 'select', 'allowEnv']);
      updateSettings(box.db, payload);
      return buildPanelState(box.db);

    case 'save_character': {
      check(!locked, '单角色锁定模式下禁止修改全局角色音色配置');
      const saved = saveCharacter(box.db, payload);
      return { character: saved, state: buildPanelState(box.db) };
    }

    case 'delete_character': {
      check(!locked, '单角色锁定模式下禁止删除角色配置');
      allowed(payload, ['id']);
      const deleted = deleteCharacter(box.db, payload.id);
      return { ...deleted, state: buildPanelState(box.db) };
    }

    case 'discover_characters': {
      check(!locked, '单角色锁定模式下禁止扫描其他本机角色');
      allowed(payload, []);
      const existingIds = new Set(listCharacters(box.db).map((c) => c.id));
      const candidates = discoverLocalCharacters({
        configRoot: deps.configRoot,
        existingIds,
      });
      return { candidates };
    }

    case 'import_characters': {
      check(!locked, '单角色锁定模式下禁止批量导入角色');
      allowed(payload, ['items']);
      const added = importCharactersBatch(box.db, payload.items);
      return { added, state: buildPanelState(box.db) };
    }

    case 'speak': {
      const params = { ...payload };
      if (locked) {
        assertAllowedCharacter(locked, params.character || '');
        params.character = locked;
      }
      const result = await speak(box, params, {
        ...deps,
        strictId: Boolean(locked),
        includeLocalPaths: false,
      });
      return {
        id: result.id,
        character: result.character,
        characterName: result.characterName,
        reused: result.reused,
        note: note(box, result.id, locked),
      };
    }

    case 'import_audio': {
      const uploader = deps.uploader || createUploadManager();
      return uploader.handleImport(box, payload, { lockedCharacter: locked });
    }

    case 'edit_note':
      return editAuthorizedNote(box, payload, locked);

    case 'delete_note': {
      allowed(payload, ['id']);
      return deleteNote(box, payload.id, locked);
    }

    case 'translate_note': {
      allowed(payload, ['id']);
      return translate(box, payload.id, { ...deps, lockedCharacter: locked });
    }

    case 'set_theme': {
      allowed(payload, ['theme']);
      check(['pine', 'blue', 'clay', 'lilac', 'dark'].includes(payload.theme), '未知外观主题');
      box.db.prepare("INSERT OR REPLACE INTO preferences VALUES ('theme',?)").run(payload.theme);
      return { ok: true, theme: payload.theme };
    }

    case 'open_browser': {
      check(!locked, '单角色锁定模式下禁止打开全局浏览器信箱');
      allowed(payload, []);
      check(typeof deps.openBrowser === 'function', '当前环境未启用独立浏览器模式');
      return deps.openBrowser();
    }

    default:
      check(false, '未知面板操作');
  }
}

export async function callTool(box, name, args = {}, deps = {}) {
  const spec = ALL_SPECS_WITH_UI.find((t) => t.name === name);
  check(spec, '未知工具');
  validateToolArgs(spec.inputSchema, args);

  if (name === 'voice_app_rpc') {
    // Fail-closed: only explicitly authorized UI sessions may invoke app-only RPC
    check(deps.allowAppRpc === true, '此内部工具仅限留声匣界面调用');
    return callAppRpc(box, args.action, args.payload || {}, deps);
  }

  const locked = getLockedCharacter(deps.env ?? process.env);
  const isUiClient = Boolean(deps.isUiClient);

  switch (name) {
    case 'voice_open_mailbox': {
      const character = assertAllowedCharacter(locked, args.character || '');
      const st = status(box.db, { characterFilter: character, strictId: Boolean(locked) });
      if (!isUiClient) {
        return {
          opened: false,
          uiAvailable: false,
          tab: args.tab || 'inbox',
          character: character || '',
          activeProvider: st.active,
          characterCount: st.characters.length,
          totalNotes: st.notes,
          message: locked
            ? '当前客户端不支持 MCP App 面板，仅返回锁定角色的留声匣状态。'
            : '当前客户端不支持 MCP App 面板。请在插件目录运行 `node src/cli.mjs open`（或 `node src/cli.mjs serve`）在本机浏览器打开留声匣。',
        };
      }
      return {
        opened: true,
        uiAvailable: true,
        tab: args.tab || 'inbox',
        character: character || '',
        activeProvider: st.active,
        characterCount: st.characters.length,
        totalNotes: st.notes,
        message: locked
          ? '已打开当前锁定角色的留声匣面板。'
          : '已打开留声匣面板。可在侧边栏或全局视图中播放语音、配置角色音色与服务密钥。',
      };
    }

    case 'voice_status': {
      const character = assertAllowedCharacter(locked, args.character || '');
      return status(box.db, { characterFilter: character, strictId: Boolean(locked) });
    }

    case 'voice_tags': {
      const id = args.provider || active(box.db);
      const model = config(box.db, id).model;
      return { service: providers[id].name, provider: id, model, ...directions(id, model) };
    }

    case 'voice_speak': {
      const character = assertAllowedCharacter(locked, args.character || '');
      const params = { ...args };
      if (character) params.character = character;
      return speak(box, params, {
        ...deps,
        strictId: Boolean(locked),
        includeLocalPaths: !isUiClient,
      });
    }

    case 'voice_find': {
      const character = assertAllowedCharacter(locked, args.character || '');
      const params = { limit: 8, ...args };
      if (character) params.character = character;
      else delete params.character;
      const { rows, total } = listNotes(box, params);
      const items = rows.map((x) => {
        const entry = {
          id: x.id,
          title: x.title,
          character: x.character,
          characterName: x.characterName,
          folder: x.folder,
          created: new Date(x.created).toISOString(),
          favorite: x.favorite,
          seconds: x.seconds,
          provider: x.provider,
        };
        if (!isUiClient) {
          try {
            entry.fileUrl = playable(box, x.id, true, { includeLocalPaths: true, lockedCharacter: locked }).fileUrl;
          } catch {}
        }
        return entry;
      });
      return { items, total };
    }

    case 'voice_edit': {
      const updated = editAuthorizedNote(box, args, locked);
      return {
        id: updated.id,
        title: updated.title,
        character: updated.character,
        characterName: updated.characterName,
        folder: updated.folder,
        favorite: updated.favorite,
      };
    }

    default:
      check(false, '未知工具');
  }
}
