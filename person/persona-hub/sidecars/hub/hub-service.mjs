import {
  createReadStream,
  existsSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { readdir, readFile, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { createInterface } from 'node:readline';
import { resolvePersonaBadges } from './status-badge.mjs';

export const CONTEXT_LOAD_BASELINE_KB = 400;
export const MAX_IMAGE_BYTES = 20 * 1024 * 1024; // 20 MiB
export const DEFAULT_MODEL_LABEL = 'Gemini (默认)';
export const SVG_CSP_HEADER = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

export const ALLOWED_MIME_MAP = Object.freeze(
  Object.assign(Object.create(null), {
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
  }),
);

const PERSONA_ORDER = Object.freeze(
  Object.assign(Object.create(null), {
    'hajimi-persona': 1,
    'xiaoke-persona': 2,
  }),
);

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const MODEL_SELECTION_RE =
  /changed setting `Model Selection` from [^\r\n]+? to ([^\r\n]+?)(?:\.(?=\s|<\/USER_SETTINGS_CHANGE>|$)|<\/USER_SETTINGS_CHANGE>|$)/;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function stripBom(text) {
  if (typeof text !== 'string') return '';
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

export function safeReadJsonObject(filePath) {
  try {
    if (!existsSync(filePath)) return null;
    const raw = stripBom(readFileSync(filePath, 'utf-8'));
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function isSafeSingleSegmentName(value) {
  if (typeof value !== 'string' || value.length === 0) return false;
  if (value === '.' || value === '..') return false;
  if (
    value.includes('/') ||
    value.includes('\\') ||
    value.includes(':') ||
    CONTROL_CHARS_RE.test(value)
  ) {
    return false;
  }
  return basename(value) === value;
}

export function isValidPersonaDirName(value) {
  return (
    isSafeSingleSegmentName(value) &&
    value.endsWith('-persona') &&
    value.length > '-persona'.length
  );
}

export function isValidImageFilename(value) {
  if (!isSafeSingleSegmentName(value)) return false;
  const ext = extname(value).toLowerCase();
  return Object.hasOwn(ALLOWED_MIME_MAP, ext);
}

export function isPathInsideDir(targetPath, parentDir) {
  const rel = relative(parentDir, targetPath);
  return (
    rel !== '' &&
    rel !== '..' &&
    !rel.startsWith(`..${sep}`) &&
    !isAbsolute(rel)
  );
}

function safeStatSync(targetPath) {
  try {
    return statSync(targetPath);
  } catch {
    return null;
  }
}

function safeRealpathSync(targetPath) {
  try {
    return realpathSync(targetPath);
  } catch {
    return null;
  }
}

function normalizeNonEmptyString(value, fallback) {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed) return trimmed;
  }
  return fallback;
}

function normalizeManifestLogoFilename(rawLogo) {
  if (typeof rawLogo !== 'string') return null;
  const trimmed = rawLogo.trim();
  if (!trimmed) return null;
  const stripped = trimmed.replace(/^(?:\.[/\\])?assets[/\\]/i, '');
  return isValidImageFilename(stripped) ? stripped : null;
}

function localDayBoundsMs(now) {
  const start = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const end = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1).getTime();
  return { dayStartMs: start, dayEndMs: end };
}

function formatLocalDayKey(now) {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

export function findAppDataDir({
  env = process.env,
  homeDir = homedir(),
  caseInsensitive = process.platform === 'win32',
} = {}) {
  const rawDataDir = env?.ANTIGRAVITY_EXECUTABLE_DATA_DIR;
  if (typeof rawDataDir === 'string' && rawDataDir.trim()) {
    let cursor = resolve(rawDataDir.trim());
    while (true) {
      const base = basename(cursor);
      const isSidecarData = caseInsensitive
        ? base.toLowerCase() === 'sidecar_data'
        : base === 'sidecar_data';
      if (isSidecarData) {
        const parent = dirname(cursor);
        if (existsSync(join(parent, 'brain'))) {
          return parent;
        }
      }
      const parent = dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
    }
  }
  const fallback = join(homeDir, '.gemini', 'antigravity');
  return existsSync(fallback) ? fallback : null;
}

function countImageCallsInEntry(entry) {
  if (!Array.isArray(entry.tool_calls)) return 0;
  let count = 0;
  for (const call of entry.tool_calls) {
    if (!isPlainObject(call)) continue;
    if (call.name === 'generate_image') {
      count++;
      continue;
    }
    if (call.name === 'invoke_subagent' && isPlainObject(call.args)) {
      const rawType = call.args.TypeName ?? call.args.typeName ?? call.args.type_name;
      if (typeof rawType === 'string') {
        const normalized = rawType.trim().replace(/^"(.*)"$/, '$1');
        if (normalized === 'image-generator') {
          count++;
        }
      }
    }
  }
  return count;
}

export function extractModelFromContent(content) {
  if (typeof content !== 'string') return null;
  const match = content.match(MODEL_SELECTION_RE);
  if (!match || !match[1]) return null;
  const name = match[1].trim();
  return name || null;
}

export async function parseTranscriptStream(
  transcriptPath,
  { dayStartMs, dayEndMs, fileMtimeMs = 0 } = {},
) {
  const result = {
    steps: 0,
    userTurns: 0,
    imageCalls: 0,
    todaySteps: 0,
    todayImages: 0,
    latestModel: null,
    fallbackModel: null,
    bytes: 0,
  };

  let fileStat;
  try {
    fileStat = await stat(transcriptPath);
    if (!fileStat.isFile()) return null;
    result.bytes = fileStat.size;
  } catch {
    return null;
  }

  const effectiveMtimeMs = fileMtimeMs || fileStat.mtimeMs;
  const hasDayWindow = typeof dayStartMs === 'number';
  const isInDayWindow = (ts) =>
    ts >= dayStartMs && (typeof dayEndMs !== 'number' || ts < dayEndMs);
  const fileIsToday = hasDayWindow && isInDayWindow(effectiveMtimeMs);

  const stream = createReadStream(transcriptPath, { encoding: 'utf-8' });
  const rl = createInterface({ input: stream, crlfDelay: Infinity });

  let isFirstLine = true;
  try {
    for await (const rawLine of rl) {
      const cleaned = isFirstLine ? stripBom(rawLine) : rawLine;
      isFirstLine = false;
      const line = cleaned.trim();
      if (!line) continue;

      let entry;
      try {
        entry = JSON.parse(line);
      } catch {
        continue;
      }
      if (!isPlainObject(entry)) continue;

      result.steps++;

      let stepIsToday = false;
      if (hasDayWindow) {
        const createdAtMs =
          typeof entry.created_at === 'string' ? Date.parse(entry.created_at) : NaN;
        if (Number.isFinite(createdAtMs)) {
          stepIsToday = isInDayWindow(createdAtMs);
        } else {
          stepIsToday = fileIsToday;
        }
      }

      if (stepIsToday) {
        result.todaySteps++;
      }

      if (entry.type === 'USER_INPUT') {
        result.userTurns++;
      }

      const imageDelta = countImageCallsInEntry(entry);
      if (imageDelta > 0) {
        result.imageCalls += imageDelta;
        if (stepIsToday) {
          result.todayImages += imageDelta;
        }
      }

      if (typeof entry.content === 'string') {
        const parsedModel = extractModelFromContent(entry.content);
        if (parsedModel) {
          result.latestModel = parsedModel;
        }
      }

      if (
        entry.type === 'PLANNER_RESPONSE' &&
        typeof entry.model === 'string' &&
        entry.model.trim()
      ) {
        result.fallbackModel = entry.model.trim();
      }
    }
  } catch {
    return null;
  } finally {
    rl.close();
    stream.destroy();
  }

  return result;
}

export function createHubService({
  homeDir = homedir(),
  configRoot = join(homeDir, '.gemini', 'config'),
  pluginsRoot = join(configRoot, 'plugins'),
  configJsonPath = join(configRoot, 'config.json'),
  env = process.env,
  appDataDir,
  maxImageBytes = MAX_IMAGE_BYTES,
  contextLoadBaselineKB = CONTEXT_LOAD_BASELINE_KB,
} = {}) {
  let cachedAppDataDir = appDataDir !== undefined ? appDataDir : undefined;
  const transcriptCache = new Map();
  const inFlightStatus = new Map();

  function resolveAppDataDir() {
    if (appDataDir !== undefined) return appDataDir;
    if (cachedAppDataDir && existsSync(join(cachedAppDataDir, 'brain'))) {
      return cachedAppDataDir;
    }
    const discovered = findAppDataDir({ env, homeDir });
    if (discovered) {
      cachedAppDataDir = discovered;
    }
    return discovered;
  }

  function listSafeAssetFiles(realPluginDir, assetsDir) {
    const realAssetsDir = safeRealpathSync(assetsDir);
    if (!realAssetsDir || !isPathInsideDir(realAssetsDir, realPluginDir)) {
      return [];
    }
    const assetsStat = safeStatSync(realAssetsDir);
    if (!assetsStat?.isDirectory()) return [];

    let dirents = [];
    try {
      dirents = readdirSync(realAssetsDir, { withFileTypes: true });
    } catch {
      return [];
    }

    const validFiles = [];
    for (const dirent of dirents) {
      const fileName = dirent.name;
      if (!isValidImageFilename(fileName)) continue;
      const realFile = safeRealpathSync(join(realAssetsDir, fileName));
      if (!realFile || !isPathInsideDir(realFile, realAssetsDir)) continue;
      const realExt = extname(realFile).toLowerCase();
      if (!Object.hasOwn(ALLOWED_MIME_MAP, realExt)) continue;
      const fileStat = safeStatSync(realFile);
      if (!fileStat?.isFile()) continue;
      validFiles.push(fileName);
    }

    validFiles.sort((a, b) => a.localeCompare(b, 'en'));
    return validFiles;
  }

  function getPersonasSnapshot(now = new Date()) {
    const globalConfig = safeReadJsonObject(configJsonPath) || {};
    const pluginStates = isPlainObject(globalConfig.plugins) ? globalConfig.plugins : {};

    let dirents = [];
    try {
      if (existsSync(pluginsRoot)) {
        dirents = readdirSync(pluginsRoot, { withFileTypes: true });
      }
    } catch {
      dirents = [];
    }

    const personas = [];
    for (const dirent of dirents) {
      const dirName = dirent.name;
      if (!isValidPersonaDirName(dirName)) continue;

      try {
        const pluginDir = join(pluginsRoot, dirName);
        if (!dirent.isDirectory()) {
          if (!dirent.isSymbolicLink()) continue;
          const linkStat = safeStatSync(pluginDir);
          if (!linkStat?.isDirectory()) continue;
        }

        const realPluginDir = safeRealpathSync(pluginDir);
        if (!realPluginDir) continue;

        const rulesStat = safeStatSync(join(realPluginDir, 'rules', 'AGENTS.md'));
        if (!rulesStat?.isFile()) continue;

        const manifest = safeReadJsonObject(join(realPluginDir, 'plugin.json'));
        if (!manifest) continue;

        let enabled = !manifest.disabled;
        const stateEntry = pluginStates[dirName];
        if (isPlainObject(stateEntry) && typeof stateEntry.enabled === 'boolean') {
          enabled = stateEntry.enabled;
        }

        const assetsDir = join(realPluginDir, 'assets');
        const assetFiles = listSafeAssetFiles(realPluginDir, assetsDir);
        const assetFileSet = new Set(assetFiles);
        const pickAsset = (candidates) => {
          for (const candidate of candidates) {
            if (candidate && assetFileSet.has(candidate)) {
              return candidate;
            }
          }
          return null;
        };

        const manifestLogo = normalizeManifestLogoFilename(manifest.logo);
        const logoFile =
          pickAsset([manifestLogo, 'logo.jpg', 'logo.png', 'logo.webp', 'logo.svg']) ||
          assetFiles[0] ||
          null;

        const nonLogoImages = assetFiles.filter(
          (f) => f !== logoFile && !/^logo\./i.test(f) && !/original/i.test(f),
        );

        let realisticFile = pickAsset(['realistic.jpg', 'realistic.png', 'realistic.webp']);
        if (!realisticFile) {
          realisticFile =
            nonLogoImages.find((f) => /原图|主图|主参考|单人|自拍/i.test(f)) ||
            nonLogoImages[0] ||
            logoFile;
        }

        let secondaryFile = pickAsset([
          'anime.jpg',
          'anime.png',
          'anime.webp',
          'secondary.jpg',
          'secondary.png',
          'secondary.webp',
        ]);
        if (!secondaryFile) {
          secondaryFile = nonLogoImages.find((f) => f !== realisticFile) || null;
        }

        let secondaryLabel = '二次元形象';
        if (secondaryFile && /^anime\./i.test(secondaryFile)) {
          secondaryLabel = '二次元成年版 (ai-girls)';
        } else if (secondaryFile && /^secondary\./i.test(secondaryFile)) {
          secondaryLabel = '第二参考 (辅助)';
        } else if (secondaryFile) {
          secondaryLabel = secondaryFile.replace(/\.[^.]+$/, '');
        }

        const encodeImg = (file) =>
          file
            ? `/api/image?plugin=${encodeURIComponent(dirName)}&file=${encodeURIComponent(file)}`
            : null;

        const { badge, secondaryBadge } = resolvePersonaBadges(
          dirName,
          manifest,
          Boolean(secondaryFile),
          now,
        );

        const safeName = normalizeNonEmptyString(manifest.name, dirName);
        const safeDisplayName = normalizeNonEmptyString(manifest.displayName, safeName);
        const safeDescription =
          typeof manifest.description === 'string' ? manifest.description : '';
        const safePrompts = Array.isArray(manifest.suggestedPrompts)
          ? manifest.suggestedPrompts
              .filter((item) => typeof item === 'string' && item.trim().length > 0)
              .slice(0, 3)
          : [];

        personas.push({
          id: dirName,
          name: safeName,
          displayName: safeDisplayName,
          description: safeDescription,
          enabled,
          suggestedPrompts: safePrompts,
          logoUrl: encodeImg(logoFile),
          realisticUrl: encodeImg(realisticFile),
          realisticLabel: '写实形象 (默认)',
          secondaryUrl: encodeImg(secondaryFile),
          secondaryLabel,
          badge,
          secondaryBadge,
          customizationLink: `customization://${dirName}`,
        });
      } catch {
        continue;
      }
    }

    personas.sort((a, b) => {
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
      const orderDiff = (PERSONA_ORDER[a.id] ?? 99) - (PERSONA_ORDER[b.id] ?? 99);
      if (orderDiff !== 0) return orderDiff;
      return a.id.localeCompare(b.id, 'en');
    });

    const activePersonas = personas.filter((p) => p.enabled);
    let mode = 'none';
    if (activePersonas.length === 1) mode = 'single';
    else if (activePersonas.length > 1) mode = 'conflict';

    return {
      mode,
      activeCount: activePersonas.length,
      activePersonas,
      allPersonas: personas,
    };
  }

  async function readTranscriptStatsCached(conv, dayKey, dayStartMs, dayEndMs) {
    const cached = transcriptCache.get(conv.logPath);
    if (
      cached &&
      cached.mtimeMs === conv.mtime &&
      cached.size === conv.size &&
      cached.dayKey === dayKey
    ) {
      return cached.stats;
    }

    const parsed = await parseTranscriptStream(conv.logPath, {
      dayStartMs,
      dayEndMs,
      fileMtimeMs: conv.mtime,
    });
    if (parsed) {
      transcriptCache.set(conv.logPath, {
        mtimeMs: conv.mtime,
        size: conv.size,
        dayKey,
        stats: parsed,
      });
    }
    return parsed;
  }

  async function getUsageTelemetry(requestedConvId = '', now = new Date()) {
    const emptyUsage = {
      available: false,
      currentModel: DEFAULT_MODEL_LABEL,
      convId: null,
      convSteps: 0,
      convUserTurns: 0,
      convImages: 0,
      convContextKB: 0,
      contextLoadPct: 0,
      todaySteps: 0,
      todayImages: 0,
      todayConvs: 0,
    };

    const resolvedAppData = resolveAppDataDir();
    if (!resolvedAppData) {
      return emptyUsage;
    }

    const brainDir = join(resolvedAppData, 'brain');
    let dirEntries = [];
    try {
      dirEntries = await readdir(brainDir, { withFileTypes: true });
    } catch {
      return { ...emptyUsage, available: true };
    }

    const convDirs = [];
    await Promise.all(
      dirEntries.map(async (entry) => {
        if (!entry.isDirectory() && !entry.isSymbolicLink()) return;
        const logPath = join(brainDir, entry.name, '.system_generated', 'logs', 'transcript.jsonl');
        try {
          const st = await stat(logPath);
          if (st.isFile() && st.mtimeMs > 0) {
            convDirs.push({
              id: entry.name,
              logPath,
              mtime: st.mtimeMs,
              size: st.size,
            });
          }
        } catch {
          // Skip conversations without a readable transcript log.
        }
      }),
    );

    convDirs.sort((a, b) => b.mtime - a.mtime || a.id.localeCompare(b.id, 'en'));

    // Prune stale cache entries for deleted conversations.
    const liveLogPaths = new Set(convDirs.map((c) => c.logPath));
    for (const cachedPath of transcriptCache.keys()) {
      if (!liveLogPaths.has(cachedPath)) {
        transcriptCache.delete(cachedPath);
      }
    }

    const targetConv =
      (requestedConvId && convDirs.find((c) => c.id === requestedConvId)) ||
      convDirs[0] ||
      null;

    const dayKey = formatLocalDayKey(now);
    const { dayStartMs, dayEndMs } = localDayBoundsMs(now);

    const parsedByPath = new Map();
    const parseOnce = async (conv) => {
      if (parsedByPath.has(conv.logPath)) return parsedByPath.get(conv.logPath);
      const parsed = await readTranscriptStatsCached(conv, dayKey, dayStartMs, dayEndMs);
      parsedByPath.set(conv.logPath, parsed);
      return parsed;
    };

    let currentStats = {
      steps: 0,
      userTurns: 0,
      imageCalls: 0,
      todaySteps: 0,
      todayImages: 0,
      latestModel: null,
      fallbackModel: null,
      bytes: 0,
    };

    if (targetConv) {
      const parsed = await parseOnce(targetConv);
      if (parsed) currentStats = parsed;
    }

    let todaySteps = 0;
    let todayImages = 0;
    let todayConvs = 0;
    let resolvedModel = currentStats.latestModel;
    let resolvedFallbackModel = currentStats.fallbackModel;

    const todayCandidates = convDirs.filter((c) => c.mtime >= dayStartMs);
    for (const conv of todayCandidates) {
      const parsed = await parseOnce(conv);
      if (!parsed) continue;
      if (parsed.todaySteps > 0) {
        todayConvs++;
        todaySteps += parsed.todaySteps;
        todayImages += parsed.todayImages;
      }
      if (!resolvedModel && parsed.latestModel) {
        resolvedModel = parsed.latestModel;
      }
      if (!resolvedFallbackModel && parsed.fallbackModel) {
        resolvedFallbackModel = parsed.fallbackModel;
      }
    }

    const convContextKB = Math.round((currentStats.bytes / 1024) * 10) / 10;
    const contextLoadPct = Math.min(
      100,
      Math.round((convContextKB / contextLoadBaselineKB) * 100),
    );

    return {
      available: true,
      currentModel: resolvedModel || resolvedFallbackModel || DEFAULT_MODEL_LABEL,
      convId: targetConv ? targetConv.id : null,
      convSteps: currentStats.steps,
      convUserTurns: currentStats.userTurns,
      convImages: currentStats.imageCalls,
      convContextKB,
      contextLoadPct,
      todaySteps,
      todayImages,
      todayConvs,
    };
  }

  async function resolveImageAsset(plugin, file) {
    const pluginName = typeof plugin === 'string' ? plugin : '';
    const fileName = typeof file === 'string' ? file : '';

    if (!isValidPersonaDirName(pluginName) || !isValidImageFilename(fileName)) {
      return { ok: false, status: 403, message: 'Forbidden' };
    }

    const pluginDir = join(pluginsRoot, pluginName);
    const realPluginDir = safeRealpathSync(pluginDir);
    if (!realPluginDir) {
      return { ok: false, status: 404, message: 'Not found' };
    }

    const rulesStat = safeStatSync(join(realPluginDir, 'rules', 'AGENTS.md'));
    if (!rulesStat?.isFile()) {
      return { ok: false, status: 404, message: 'Not found' };
    }

    const assetsDir = join(realPluginDir, 'assets');
    if (!existsSync(assetsDir)) {
      return { ok: false, status: 404, message: 'Not found' };
    }
    const realAssetsDir = safeRealpathSync(assetsDir);
    if (!realAssetsDir || !isPathInsideDir(realAssetsDir, realPluginDir)) {
      return { ok: false, status: 403, message: 'Forbidden' };
    }

    const candidateTarget = join(realAssetsDir, fileName);
    if (!isPathInsideDir(candidateTarget, realAssetsDir)) {
      return { ok: false, status: 403, message: 'Forbidden' };
    }

    const realTarget = safeRealpathSync(candidateTarget);
    if (!realTarget) {
      return { ok: false, status: 404, message: 'Not found' };
    }
    if (!isPathInsideDir(realTarget, realAssetsDir)) {
      return { ok: false, status: 403, message: 'Forbidden' };
    }

    const targetStat = safeStatSync(realTarget);
    if (!targetStat?.isFile()) {
      return { ok: false, status: 404, message: 'Not found' };
    }

    if (targetStat.size > maxImageBytes) {
      return { ok: false, status: 413, message: 'Payload too large' };
    }

    const ext = extname(realTarget).toLowerCase();
    if (!Object.hasOwn(ALLOWED_MIME_MAP, ext)) {
      return { ok: false, status: 403, message: 'Forbidden' };
    }

    const headers = {
      'Cache-Control': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
    };
    if (ext === '.svg') {
      headers['Content-Security-Policy'] = SVG_CSP_HEADER;
    }

    try {
      const body = await readFile(realTarget);
      return {
        ok: true,
        status: 200,
        body,
        contentType: ALLOWED_MIME_MAP[ext],
        headers,
      };
    } catch {
      return { ok: false, status: 500, message: 'Read error' };
    }
  }

  function getStatusPayload(requestedConvId = '', now) {
    const key = typeof requestedConvId === 'string' ? requestedConvId : '';
    const existing = inFlightStatus.get(key);
    if (existing) return existing;

    let tracked;
    tracked = (async () => {
      const currentNow = now instanceof Date ? now : new Date();
      const personas = getPersonasSnapshot(currentNow);
      const usage = await getUsageTelemetry(key, currentNow);
      return {
        timestamp: currentNow.toISOString(),
        personas,
        usage,
      };
    })().finally(() => {
      if (inFlightStatus.get(key) === tracked) {
        inFlightStatus.delete(key);
      }
    });

    inFlightStatus.set(key, tracked);
    return tracked;
  }

  return {
    getPersonasSnapshot,
    getUsageTelemetry,
    resolveImageAsset,
    getStatusPayload,
    _transcriptCache: transcriptCache,
  };
}
