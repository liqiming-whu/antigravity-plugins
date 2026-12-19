import { createHash } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  realpathSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, normalize, parse, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export class Notice extends Error {}

export function check(value, message) {
  if (!value) throw new Notice(message);
}

export const safeMessage = (err) =>
  err instanceof Notice ? err.message : '操作未完成，请检查本机设置、文件权限和网络。';

export const digest = (value) => createHash('sha256').update(value).digest('hex');

export const isObject = (value) =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

export const idPattern = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
export const characterIdPattern = /^[a-z0-9][a-z0-9_-]{0,47}$/;

export function normalizeCharacterId(raw) {
  check(typeof raw === 'string', '角色标识必须是文本');
  const id = raw.trim().toLowerCase();
  check(
    characterIdPattern.test(id),
    '角色标识须为 1-48 位小写字母、数字、下划线或连字符，且以字母或数字开头',
  );
  return id;
}

export function hasDotSegment(rawPath) {
  if (typeof rawPath !== 'string') return true;
  const parts = rawPath.split(/[\\/]+/).filter(Boolean);
  return parts.some((p) => p === '.' || p === '..');
}

export function isUnsafeNamespacePath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath) return true;
  if (/^\\\\/.test(rawPath) || /^\/\//.test(rawPath)) return true; // UNC or \\?\ or \\.\
  return false;
}

function sameLexicalPath(a, b) {
  const na = normalize(a).replace(/[\\/]+$/, '');
  const nb = normalize(b).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? na.toLowerCase() === nb.toLowerCase() : na === nb;
}

/**
 * Reject UNC/device namespaces, relative traversal, symlinks (including broken symlinks),
 * and Windows NTFS directory junctions along every existing prefix component.
 */
export function assertNoSymlinkPath(targetPath) {
  check(
    typeof targetPath === 'string' &&
      isAbsolute(targetPath) &&
      !isUnsafeNamespacePath(targetPath) &&
      !hasDotSegment(targetPath),
    '路径必须是不含相对跳转、UNC 或设备命名空间的本地绝对路径',
  );
  const resolved = resolve(targetPath);
  check(!isUnsafeNamespacePath(resolved), '拒绝访问 UNC 或设备命名空间路径');
  const parsed = parse(resolved);
  const rest = resolved.slice(parsed.root.length);
  const segments = rest.split(/[\\/]+/).filter(Boolean);

  let current = parsed.root;
  let lastExisting = null;
  for (const seg of segments) {
    current = join(current, seg);
    let st;
    try {
      st = lstatSync(current);
    } catch (err) {
      if (err && err.code === 'ENOENT') break;
      throw new Notice('无法校验本地目录安全性，请检查权限');
    }
    check(!st.isSymbolicLink(), '拒绝通过符号链接或重解析点访问留声匣数据目录');
    lastExisting = current;
  }

  // Catch Windows NTFS junctions & substituted reparse paths by comparing native realpath
  if (lastExisting) {
    let real;
    try {
      real = realpathSync.native(lastExisting);
    } catch {
      throw new Notice('无法校验本地路径真实位置，拒绝访问');
    }
    check(
      sameLexicalPath(real, lastExisting),
      '检测到符号链接或目录联接点（Junction），拒绝访问',
    );
  }
  return resolved;
}

const OPEN_READ_NOFOLLOW =
  fsConstants.O_RDONLY | (typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0);

/**
 * Safely open a regular local file while closing pre/post-open symlink and Windows NTFS
 * junction TOCTOU gaps via pre-open path validation + O_NOFOLLOW (where supported) +
 * post-open fstatSync(fd, { bigint: true }) vs lstatSync(path, { bigint: true }) (dev, ino) match.
 */
export function openVerifiedRegularFile(targetPath, { maxBytes = limitBytes } = {}) {
  const safePath = assertNoSymlinkPath(targetPath);
  let preStat;
  try {
    preStat = lstatSync(safePath, { bigint: true });
  } catch (err) {
    const wrapped = new Notice('本地文件不存在或无法访问');
    wrapped.code = err?.code;
    throw wrapped;
  }
  check(preStat.isFile() && !preStat.isSymbolicLink(), '拒绝读取非普通文件或符号链接');
  let fd;
  try {
    fd = openSync(safePath, OPEN_READ_NOFOLLOW);
    const fdStat = fstatSync(fd, { bigint: true });
    check(fdStat.isFile(), '已打开的句柄不是普通文件');
    const size = Number(fdStat.size);
    check(Number.isSafeInteger(size) && size >= 0 && size <= maxBytes, '文件大小超出允许范围');
    // Post-open verification: ensure path was not swapped to a symlink/junction during open
    assertNoSymlinkPath(safePath);
    const postStat = lstatSync(safePath, { bigint: true });
    check(
      postStat.isFile() &&
        !postStat.isSymbolicLink() &&
        preStat.dev === fdStat.dev &&
        preStat.ino === fdStat.ino &&
        postStat.dev === fdStat.dev &&
        postStat.ino === fdStat.ino,
      '检测到文件在打开过程中被替换或重定向，拒绝访问',
    );
    return { fd, size, path: safePath };
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {}
    }
    throw err instanceof Notice ? err : new Notice('无法安全打开本地文件');
  }
}

export function canonicalDesktopDataDir(home = homedir()) {
  return join(home, '.gemini', 'antigravity', 'plugin_data', 'voice-mailbox');
}

export function canonicalCliDataDir(home = homedir()) {
  return join(home, '.gemini', 'antigravity-cli', 'plugin_data', 'voice-mailbox');
}

/**
 * Resolve persistent local mailbox directory:
 * 1) Explicit VOICE_MAILBOX_HOME wins (strict local absolute path, no symlinks/junctions).
 * 2) Antigravity Desktop and `agy` CLI share the canonical Desktop plugin_data home when
 *    VOICE_MAILBOX_DATA_DIR is the default CLI `${PLUGIN_DATA}` path.
 * 3) Falls back to canonical Desktop plugin_data home when env vars are omitted or unexpanded.
 */
export function baseDir(env = process.env, home = homedir()) {
  const explicit = (env.VOICE_MAILBOX_HOME || '').trim();
  if (explicit) {
    return assertNoSymlinkPath(explicit);
  }
  const injected = (env.VOICE_MAILBOX_DATA_DIR || '').trim();
  const desktopDir = canonicalDesktopDataDir(home);
  if (!injected || injected.includes('${')) {
    return assertNoSymlinkPath(desktopDir);
  }
  check(
    isAbsolute(injected) && !isUnsafeNamespacePath(injected) && !hasDotSegment(injected),
    'VOICE_MAILBOX_DATA_DIR 必须是不含相对跳转的本地绝对路径',
  );
  if (sameLexicalPath(injected, canonicalCliDataDir(home))) {
    return assertNoSymlinkPath(desktopDir);
  }
  return assertNoSymlinkPath(injected);
}

export function field(value, max, label, required = false, multiline = false) {
  check(typeof value === 'string', label + '必须是文本');
  const text = value.trim();
  check(!required || text.length, '请填写' + label);
  check([...text].length <= max, label + '最多 ' + max + ' 个字符');
  check(
    !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(text) &&
      (multiline || !/[\t\n\r]/.test(text)),
    label + '含有无效字符',
  );
  return text;
}

export function allowed(obj, names) {
  check(isObject(obj) && Object.keys(obj).every((k) => names.includes(k)), '包含不支持的参数');
}

export const limitBytes = 32 * 1024 * 1024;

export const audioTypes = {
  mp3: 'audio/mpeg',
  wav: 'audio/wav',
  ogg: 'audio/ogg',
  flac: 'audio/flac',
  m4a: 'audio/mp4',
};

export function fileLink(file) {
  return pathToFileURL(resolve(file)).href;
}
