import { randomUUID } from 'node:crypto';
import {
  closeSync,
  createReadStream,
  existsSync,
  mkdirSync,
  readSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  allowed,
  assertNoSymlinkPath,
  audioTypes,
  baseDir,
  check,
  digest,
  field,
  fileLink,
  idPattern,
  limitBytes,
  Notice,
  normalizeCharacterId,
  openVerifiedRegularFile,
} from './common.mjs';

const SCHEMA_VERSION = 3;
const SAFE_AUDIO_FILENAME_RE = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}\.(?:mp3|wav|ogg|flac|m4a)$/;

function ensureColumn(db, table, column, ddl) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
    return true;
  }
  return false;
}

function sweepPendingDeletes(db, assetsDir) {
  const rows = db.prepare('SELECT filename FROM deleted_files').all();
  for (const { filename } of rows) {
    if (!SAFE_AUDIO_FILENAME_RE.test(filename)) {
      db.prepare('DELETE FROM deleted_files WHERE filename=?').run(filename);
      continue;
    }
    const target = join(assetsDir, filename);
    try {
      assertNoSymlinkPath(target);
      unlinkSync(target);
      db.prepare('DELETE FROM deleted_files WHERE filename=?').run(filename);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        db.prepare('DELETE FROM deleted_files WHERE filename=?').run(filename);
      }
      // If still locked, keep in deleted_files for next open retry
    }
  }
}

export function openMailbox(dir = baseDir()) {
  const safeRoot = assertNoSymlinkPath(dir);
  const assets = join(safeRoot, 'audio');
  mkdirSync(assets, { recursive: true, mode: 0o700 });
  assertNoSymlinkPath(assets);
  const dbPath = join(safeRoot, 'mailbox.sqlite');
  assertNoSymlinkPath(dbPath);
  for (const suffix of ['-wal', '-shm']) {
    if (existsSync(dbPath + suffix)) assertNoSymlinkPath(dbPath + suffix);
  }
  const db = new DatabaseSync(dbPath);
  try {
    // busy_timeout MUST be configured before journal_mode=WAL for concurrent open safety
    db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON;');
    const curVer = Number(db.prepare('PRAGMA user_version').get().user_version || 0);
    check(
      curVer <= SCHEMA_VERSION,
      `数据库版本 (v${curVer}) 高于当前插件支持版本 (v${SCHEMA_VERSION})，已拒绝打开以保护数据，请升级插件。`,
    );

    db.exec(`
      CREATE TABLE IF NOT EXISTS providers(
        id TEXT PRIMARY KEY,
        settings TEXT NOT NULL,
        secret TEXT,
        allow_env INTEGER NOT NULL DEFAULT 1
      );
      CREATE TABLE IF NOT EXISTS characters(
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider TEXT NOT NULL DEFAULT '',
        voice TEXT NOT NULL DEFAULT '',
        voices_json TEXT NOT NULL DEFAULT '{}',
        model TEXT NOT NULL DEFAULT '',
        models_json TEXT NOT NULL DEFAULT '{}',
        note TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 100,
        created INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS preferences(
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS notes(
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        transcript TEXT NOT NULL,
        translation TEXT NOT NULL DEFAULT '',
        character TEXT NOT NULL DEFAULT 'default',
        folder TEXT NOT NULL DEFAULT '',
        favorite INTEGER NOT NULL DEFAULT 0,
        created INTEGER NOT NULL,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        voice TEXT NOT NULL DEFAULT '',
        ext TEXT NOT NULL,
        seconds REAL,
        cache TEXT
      );
      CREATE INDEX IF NOT EXISTS notes_time ON notes(created DESC);
      CREATE INDEX IF NOT EXISTS notes_cache ON notes(cache, created DESC);
      CREATE INDEX IF NOT EXISTS notes_char ON notes(character, created DESC);
      CREATE TABLE IF NOT EXISTS pending(
        cache TEXT PRIMARY KEY,
        ticket TEXT NOT NULL,
        expires INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'processing'
      );
      CREATE TABLE IF NOT EXISTS translations(
        cache TEXT PRIMARY KEY,
        text TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS deleted_files(
        filename TEXT PRIMARY KEY,
        created INTEGER NOT NULL
      );
    `);

    if (curVer < SCHEMA_VERSION) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const addedAllowEnv = ensureColumn(
          db,
          'providers',
          'allow_env',
          'allow_env INTEGER NOT NULL DEFAULT 1',
        );
        if (addedAllowEnv) {
          // Existing custom-endpoint rows migrated from v1 must pause env fallback until explicit user opt-in
          db.exec(
            "UPDATE providers SET allow_env = 0 WHERE id IN ('compatible', 'custom', 'translator')",
          );
        }
        ensureColumn(db, 'characters', 'models_json', "models_json TEXT NOT NULL DEFAULT '{}'");
        ensureColumn(db, 'pending', 'state', "state TEXT NOT NULL DEFAULT 'processing'");
        // Migrate legacy character.model values (including provider='' following active default) into models_json
        const activeProv =
          db.prepare("SELECT value FROM preferences WHERE key='active'").get()?.value || 'elevenlabs';
        const legacyRows = db
          .prepare("SELECT id, provider, model, models_json FROM characters WHERE model != ''")
          .all();
        for (const r of legacyRows) {
          let map = {};
          try {
            map = JSON.parse(r.models_json || '{}') || {};
          } catch {
            map = {};
          }
          const key = r.provider || activeProv;
          if (!map[key]) {
            map[key] = r.model;
            db.prepare('UPDATE characters SET models_json=? WHERE id=?').run(
              JSON.stringify(map),
              r.id,
            );
          }
        }
        db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
        db.exec('COMMIT');
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    }

    db.prepare(
      `INSERT OR IGNORE INTO characters(id,name,provider,voice,voices_json,model,models_json,note,sort_order,created)
       VALUES('default','默认角色','','','{}','','{}','未指定角色时使用的默认音色',0,?)`,
    ).run(Date.now());
    sweepPendingDeletes(db, assets);
    return { dir: safeRoot, assets, db, close: () => db.close() };
  } catch (err) {
    db.close();
    throw err;
  }
}

function wavDuration(bytes) {
  const riff = bytes.readUInt32LE(4);
  const streaming = riff === 0xffffffff || riff === 0;
  const end = streaming ? bytes.length : riff + 8;
  if (end > bytes.length || end < 12) return 0;
  let rate = 0;
  let align = 0;
  let data = 0;
  for (let pos = 12; pos < end; ) {
    if (pos + 8 > end) return 0;
    const name = bytes.toString('latin1', pos, pos + 4);
    const start = pos + 8;
    let n = bytes.readUInt32LE(pos + 4);
    if (name === 'data' && streaming && (n === 0xffffffff || (riff === 0 && n === 0))) {
      n = end - start;
    }
    if (start + n > end) return 0;
    if (name === 'fmt ') {
      if (n < 16 || rate) return 0;
      let format = bytes.readUInt16LE(start);
      const channels = bytes.readUInt16LE(start + 2);
      const hz = bytes.readUInt32LE(start + 4);
      rate = bytes.readUInt32LE(start + 8);
      if (!channels || !hz || !rate) return 0;
      if (format === 0xfffe) {
        if (n < 40) return 0;
        const extra = bytes.readUInt16LE(start + 16);
        if (extra < 22 || 18 + extra > n) return 0;
        format = bytes.readUInt32LE(start + 24);
      }
      if (format === 1 || format === 3) {
        const bits = bytes.readUInt16LE(start + 14);
        align = bytes.readUInt16LE(start + 12);
        if (!bits || align !== channels * Math.ceil(bits / 8) || rate !== hz * align) return 0;
      }
    } else if (name === 'data') {
      if (!rate || !n || (align && n % align)) return 0;
      data += n;
    }
    pos = start + n;
    if (pos < end) pos += n & 1;
  }
  return data ? data / rate : 0;
}

function mp3Duration(bytes) {
  let pos = 0;
  let seconds = 0;
  if (bytes.toString('ascii', 0, 3) === 'ID3') {
    pos =
      10 +
      ((bytes[6] & 127) << 21) +
      ((bytes[7] & 127) << 14) +
      ((bytes[8] & 127) << 7) +
      (bytes[9] & 127);
  }
  const stop = Math.min(bytes.length, pos + 8192);
  while (pos + 4 <= bytes.length) {
    const b = bytes[pos + 1];
    const c = bytes[pos + 2];
    const ver = (b >> 3) & 3;
    const rateIndex = (c >> 2) & 3;
    if (
      bytes[pos] !== 255 ||
      (b & 224) !== 224 ||
      (b & 6) !== 2 ||
      ver === 1 ||
      rateIndex === 3 ||
      !(c >> 4) ||
      (c >> 4) === 15
    ) {
      if (seconds || ++pos > stop) break;
      continue;
    }
    const hz = [44100, 48000, 32000][rateIndex] / (ver === 3 ? 1 : ver === 2 ? 2 : 4);
    const kbps = (
      ver === 3
        ? [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]
        : [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]
    )[c >> 4];
    const len = Math.floor(((ver === 3 ? 144000 : 72000) * kbps) / hz) + ((c >> 1) & 1);
    if (pos + len > bytes.length) return 0;
    seconds += (ver === 3 ? 1152 : 576) / hz;
    pos += len;
  }
  return seconds;
}

function oggPages(bytes) {
  let payload = 0;
  for (let pos = 0; pos < bytes.length; ) {
    if (
      pos + 27 > bytes.length ||
      bytes.toString('latin1', pos, pos + 4) !== 'OggS' ||
      bytes[pos + 4] !== 0
    ) {
      return false;
    }
    const table = pos + 27;
    const start = table + bytes[pos + 26];
    if (start > bytes.length) return false;
    pos = start;
    for (let i = table; i < start; i++) pos += bytes[i];
    if (pos > bytes.length) return false;
    payload += pos - start;
  }
  return payload > 0;
}

function flacStream(bytes) {
  let pos = 4;
  let last = false;
  while (!last) {
    if (pos + 4 > bytes.length) return false;
    const type = bytes[pos] & 127;
    const size = bytes.readUIntBE(pos + 1, 3);
    if (type === 127 || (pos === 4 && (type !== 0 || size !== 34))) return false;
    last = !!(bytes[pos] & 128);
    pos += 4 + size;
  }
  return pos + 8 <= bytes.length && bytes[pos] === 255 && (bytes[pos + 1] & 254) === 248;
}

function m4aBoxes(bytes) {
  let media = false;
  for (let pos = 0; pos < bytes.length; ) {
    if (pos + 8 > bytes.length) return false;
    const type = bytes.toString('latin1', pos + 4, pos + 8);
    let size = bytes.readUInt32BE(pos);
    let header = 8;
    if (size === 1) {
      if (pos + 16 > bytes.length) return false;
      header = 16;
      size = Number(bytes.readBigUInt64BE(pos + 8));
    } else if (!size) {
      size = bytes.length - pos;
    }
    if (size < header || pos + size > bytes.length || (type === 'ftyp' && size < header + 8)) {
      return false;
    }
    if (type === 'mdat' && size > header) media = true;
    pos += size;
  }
  return media;
}

export function audioInfo(bytes) {
  check(
    Buffer.isBuffer(bytes) && bytes.length >= 64 && bytes.length <= limitBytes,
    '音频为空、损坏或大于 32 MiB',
  );
  const head = bytes.toString('latin1', 0, 12);
  let ext;
  let seconds = null;
  if (head.startsWith('RIFF') && head.endsWith('WAVE')) {
    ext = 'wav';
    seconds = wavDuration(bytes);
  } else if (head.startsWith('ID3') || (bytes[0] === 255 && (bytes[1] & 224) === 224)) {
    ext = 'mp3';
    seconds = mp3Duration(bytes);
  } else if (head.startsWith('OggS') && oggPages(bytes)) {
    ext = 'ogg';
  } else if (head.startsWith('fLaC') && flacStream(bytes)) {
    ext = 'flac';
  } else if (head.slice(4, 8) === 'ftyp' && m4aBoxes(bytes)) {
    ext = 'm4a';
  }
  check(
    ext && seconds !== 0,
    '返回内容不是可识别的音频，未保存。请确认输出使用 MP3、WAV、OGG、FLAC 或 M4A。',
  );
  return { ext, seconds: seconds == null ? null : Math.round(seconds * 1000) / 1000 };
}

export function filePath(box, row) {
  check(row && idPattern.test(row.id) && Object.hasOwn(audioTypes, row.ext), '语音不存在');
  return join(box.assets, row.id + '.' + row.ext);
}

function openVerifiedAudioFd(box, row) {
  const target = filePath(box, row);
  try {
    const opened = openVerifiedRegularFile(target, { maxBytes: limitBytes });
    if (opened.size <= 0) {
      closeSync(opened.fd);
      throw new Notice('音频为空或已损坏');
    }
    return opened;
  } catch (err) {
    if (err?.code === 'ENOENT') throw new Notice('原始音频已从本机移走');
    throw err instanceof Notice ? err : new Notice('无法安全读取本地音频文件');
  }
}

export function openSafeAudioStream(box, id, lockedCharacter = '') {
  const row = note(box, id, lockedCharacter);
  const { fd, size } = openVerifiedAudioFd(box, row);
  const stream = createReadStream(null, { fd, autoClose: true, start: 0, end: size - 1 });
  return { row, size, contentType: audioTypes[row.ext], stream };
}

function resolveCharacterName(db, charId) {
  const row = db.prepare('SELECT name FROM characters WHERE id=?').get(charId);
  return row?.name || charId || '默认角色';
}

export function note(box, id, lockedCharacter = '') {
  check(idPattern.test(id), '语音编号无效');
  const item = lockedCharacter
    ? box.db.prepare('SELECT * FROM notes WHERE id=? AND character=?').get(id, lockedCharacter)
    : box.db.prepare('SELECT * FROM notes WHERE id=?').get(id);
  if (lockedCharacter) check(item, `当前会话仅允许访问角色「${lockedCharacter}」的语音记录`);
  check(item, '找不到这封语音');
  const { cache: _cache, ...meta } = item;
  return {
    ...meta,
    characterName: resolveCharacterName(box.db, meta.character),
    favorite: !!meta.favorite,
  };
}

export function playable(box, id, reused = false, { includeLocalPaths = true, lockedCharacter = '' } = {}) {
  const x = note(box, id, lockedCharacter);
  const { fd, path } = openVerifiedAudioFd(box, x);
  closeSync(fd);
  const base = {
    id: x.id,
    title: x.title,
    transcript: x.transcript,
    character: x.character,
    characterName: x.characterName,
    folder: x.folder,
    favorite: x.favorite,
    created: x.created,
    provider: x.provider,
    model: x.model,
    ext: x.ext,
    seconds: x.seconds,
    reused,
  };
  if (includeLocalPaths) {
    base.path = path;
    base.fileUrl = fileLink(path);
  }
  return base;
}

export function readAudioChunk(box, id, { offset = 0, chunkSize = 2 * 1024 * 1024, lockedCharacter = '' } = {}) {
  const x = note(box, id, lockedCharacter);
  check(Number.isSafeInteger(offset) && offset >= 0, '无效的读取偏移');
  check(
    Number.isInteger(chunkSize) && chunkSize >= 1024 && chunkSize <= 4 * 1024 * 1024,
    '无效的分片大小',
  );
  const { fd, size: totalBytes } = openVerifiedAudioFd(box, x);
  try {
    check(offset <= totalBytes, '读取偏移超出音频长度');
    const length = Math.min(chunkSize, totalBytes - offset);
    const buf = Buffer.allocUnsafe(length);
    let filled = 0;
    while (filled < length) {
      const n = readSync(fd, buf, filled, length - filled, offset + filled);
      if (n <= 0) break;
      filled += n;
    }
    check(filled === length, '音频文件在读取期间发生变化，请重新加载');
    const nextOffset = offset + filled;
    return {
      id: x.id,
      mimeType: audioTypes[x.ext],
      ext: x.ext,
      totalBytes,
      offset,
      nextOffset,
      done: nextOffset >= totalBytes,
      base64: buf.toString('base64'),
    };
  } finally {
    closeSync(fd);
  }
}

export function storeNote(
  box,
  bytes,
  {
    title,
    transcript = '',
    character = 'default',
    folder = '',
    favorite = false,
    provider = 'local',
    model = '',
    voice = '',
    cache = null,
    created = Date.now(),
  },
) {
  const { ext, seconds } = audioInfo(bytes);
  const id = randomUUID();
  const file = filePath(box, { id, ext });
  assertNoSymlinkPath(file);
  const text = field(transcript, 12000, '文字稿', false, true);
  const label =
    field(title || '', 96, '标题') ||
    [...text.replace(/\s+/g, ' ')].slice(0, 26).join('') ||
    '未命名语音';
  const charId = character ? normalizeCharacterId(character) : 'default';
  const group = field(folder, 40, '分组');
  const voiceLabel = field(voice, 200, '音色');
  check(typeof favorite === 'boolean', '收藏选项无效');
  writeFileSync(file, bytes, { mode: 0o600, flag: 'wx' });
  try {
    box.db
      .prepare(
        `INSERT INTO notes(id,title,transcript,character,folder,favorite,created,provider,model,voice,ext,seconds,cache)
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        id,
        label,
        text,
        charId,
        group,
        +favorite,
        created,
        provider,
        model,
        voiceLabel,
        ext,
        seconds,
        cache,
      );
  } catch (err) {
    try {
      unlinkSync(file);
    } catch {}
    throw err;
  }
  return note(box, id, charId);
}

export function importAudio(box, bytes, meta = {}) {
  allowed(meta, ['title', 'transcript', 'character', 'folder', 'favorite']);
  const charId = meta.character ? normalizeCharacterId(meta.character) : 'default';
  const cache = 'import:' + charId + ':' + digest(bytes);
  box.db.exec('BEGIN IMMEDIATE');
  try {
    const candidates = box.db
      .prepare('SELECT id,ext,character FROM notes WHERE cache=? AND character=? ORDER BY created DESC,rowid DESC')
      .all(cache, charId);
    for (const found of candidates) {
      try {
        const { fd } = openVerifiedAudioFd(box, found);
        closeSync(fd);
        const existing = note(box, found.id, charId);
        box.db.exec('COMMIT');
        return { ...existing, reused: true };
      } catch {
        // Missing or unreadable file: continue scanning older intact duplicates
      }
    }
    const created = storeNote(box, bytes, { ...meta, character: charId, cache });
    box.db.exec('COMMIT');
    return created;
  } catch (err) {
    box.db.exec('ROLLBACK');
    throw err;
  }
}

export function editNote(box, params) {
  allowed(params, ['id', 'title', 'character', 'folder', 'favorite', 'transcript', 'translation']);
  const { id, ...patch } = params;
  const values = [];
  let normalizedChar = null;
  for (const [key, value] of Object.entries(patch)) {
    if (key === 'favorite') {
      check(typeof value === 'boolean', '收藏选项无效');
      values.push(+value);
    } else if (key === 'character') {
      normalizedChar = normalizeCharacterId(value);
      values.push(normalizedChar);
    } else {
      values.push(
        field(
          value,
          { title: 96, folder: 40, transcript: 12000, translation: 24000 }[key],
          key,
          key === 'title',
          ['transcript', 'translation'].includes(key),
        ),
      );
    }
  }
  check(values.length && idPattern.test(id), '请提供语音编号和要更新的内容');
  const sets = Object.keys(patch).map((k) => k + '=?');
  // Invalidate cache if ownership character changes so old character never hits transferred note
  if (normalizedChar !== null) {
    sets.push('cache=CASE WHEN character=? THEN cache ELSE NULL END');
    values.push(normalizedChar);
  }
  if ('transcript' in patch) {
    sets.push("cache=CASE WHEN provider='local' OR transcript=? THEN cache ELSE NULL END");
    values.push(patch.transcript.trim());
    if (!('translation' in patch)) {
      sets.push("translation=CASE WHEN transcript=? THEN translation ELSE '' END");
      values.push(patch.transcript.trim());
    }
  }
  const res = box.db
    .prepare('UPDATE notes SET ' + sets.join(',') + ' WHERE id=?')
    .run(...values, id);
  check(res.changes > 0, '找不到这封语音');
  return note(box, id);
}

export function deleteNote(box, id, lockedCharacter = '') {
  const existing = note(box, id, lockedCharacter);
  const filename = existing.id + '.' + existing.ext;
  const target = filePath(box, existing);
  assertNoSymlinkPath(target);

  // 1) Commit DB deletion + file cleanup intent atomically first (never leaves an unplayable ghost note)
  box.db.exec('BEGIN IMMEDIATE');
  try {
    const delRes = box.db.prepare('DELETE FROM notes WHERE id=? AND character=?').run(existing.id, existing.character);
    check(delRes.changes > 0, '找不到这封语音');
    box.db
      .prepare('INSERT OR REPLACE INTO deleted_files(filename, created) VALUES(?, ?)')
      .run(filename, Date.now());
    if (existing.transcript && existing.translation) {
      const stillUsed = box.db
        .prepare('SELECT 1 FROM notes WHERE transcript=? OR translation=? LIMIT 1')
        .get(existing.transcript, existing.translation);
      if (!stillUsed) {
        box.db.prepare('DELETE FROM translations WHERE text=?').run(existing.translation);
      }
    }
    box.db.exec('COMMIT');
  } catch (err) {
    box.db.exec('ROLLBACK');
    throw err;
  }

  // 2) Best-effort immediate unlink; if locked by OS, stays in deleted_files for automatic retry on next open
  let audioCleanupPending = false;
  try {
    unlinkSync(target);
    box.db.prepare('DELETE FROM deleted_files WHERE filename=?').run(filename);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      box.db.prepare('DELETE FROM deleted_files WHERE filename=?').run(filename);
    } else {
      audioCleanupPending = true;
    }
  }
  return { deleted: existing.id, audioCleanupPending };
}

export function listNotes(
  box,
  { query = '', character, provider, folder, favorite = false, limit = 100, offset = 0 } = {},
) {
  const term = field(query, 160, '搜索词');
  check(
    Number.isInteger(limit) &&
      limit > 0 &&
      limit <= 500 &&
      Number.isSafeInteger(offset) &&
      offset >= 0,
    '无效的分页范围',
  );
  const sql = [];
  const params = [];
  if (character != null && character !== '') {
    sql.push('character=?');
    params.push(normalizeCharacterId(character));
  }
  if (provider != null && provider !== '') {
    sql.push('provider=?');
    params.push(field(provider, 32, '来源'));
  }
  if (folder != null) {
    sql.push('folder=?');
    params.push(field(folder, 40, '分组'));
  }
  if (favorite) sql.push('favorite=1');
  if (term) {
    sql.push(
      "instr(lower(title||char(10)||transcript||char(10)||translation||char(10)||character||char(10)||folder||char(10)||provider||char(10)||model),lower(?))>0",
    );
    params.push(term);
  }
  const where = sql.length ? ' WHERE ' + sql.join(' AND ') : '';
  const charNames = new Map(
    box.db.prepare('SELECT id,name FROM characters').all().map((r) => [r.id, r.name]),
  );
  const rows = box.db
    .prepare(
      'SELECT id,title,character,folder,favorite,created,provider,model,voice,ext,seconds,transcript,translation FROM notes' +
        where +
        ' ORDER BY created DESC,rowid DESC LIMIT ? OFFSET ?',
    )
    .all(...params, limit, offset)
    .map((x) => ({
      ...x,
      characterName: charNames.get(x.character) || x.character,
      favorite: !!x.favorite,
    }));
  const total = box.db.prepare('SELECT COUNT(*) AS n FROM notes' + where).get(...params).n;
  return { rows, total };
}
