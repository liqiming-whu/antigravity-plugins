import { closeSync, lstatSync, readdirSync, readSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, extname, join } from 'node:path';
import {
  assertNoSymlinkPath,
  characterIdPattern,
  openVerifiedRegularFile,
} from './common.mjs';

const MAX_MANIFEST_BYTES = 32 * 1024;
const MAX_FRONTMATTER_BYTES = 4096;
const MAX_SCAN_ENTRIES = 100;
const MAX_TOTAL_READ_BYTES = 512 * 1024;
const SKIP_UTILITY_NAMES = new Set(['memory-archivist', 'private']);

function safeReadPrefix(filePath, maxBytes, budget) {
  if (budget.remaining <= 0) return null;
  let fd;
  try {
    const opened = openVerifiedRegularFile(filePath, { maxBytes: 8 * 1024 * 1024 });
    fd = opened.fd;
    if (opened.size <= 0) return null;
    const len = Math.min(opened.size, maxBytes, budget.remaining);
    const buf = Buffer.allocUnsafe(len);
    let filled = 0;
    while (filled < len) {
      const n = readSync(fd, buf, filled, len - filled, filled);
      if (n <= 0) break;
      filled += n;
    }
    budget.remaining -= filled;
    return buf.subarray(0, filled).toString('utf8');
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {}
    }
  }
}

function safeListEntries(dirPath) {
  try {
    assertNoSymlinkPath(dirPath);
    const st = lstatSync(dirPath);
    if (!st.isDirectory() || st.isSymbolicLink()) return [];
    return readdirSync(dirPath, { withFileTypes: true })
      .filter((entry) => !entry.isSymbolicLink() && !entry.name.startsWith('.'))
      .sort((a, b) => a.name.localeCompare(b.name))
      .slice(0, MAX_SCAN_ENTRIES);
  } catch {
    return [];
  }
}

function cleanDisplayName(raw, fallback) {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  const primary = trimmed.split(/\s*(?:[·—｜|]|[（(]|\s-\s)\s*/)[0].trim();
  const label = primary && [...primary].length <= 24 ? primary : [...trimmed].slice(0, 24).join('');
  return label || fallback;
}

/**
 * Strictly parse ONLY YAML frontmatter keys (`name`, `displayName`, `mainAgent`, `subagent`).
 * Never reads or parses prompt body paragraphs.
 */
function parseFrontmatterOnly(text) {
  if (!text || !text.startsWith('---')) return null;
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(text);
  if (!match) return null;
  const meta = {};
  const allowedKeys = new Set(['name', 'displayName', 'mainAgent', 'subagent']);
  for (const line of match[1].split(/\r?\n/)) {
    const m = /^([a-zA-Z0-9_-]+):\s*(.*)$/.exec(line);
    if (!m || !allowedKeys.has(m[1])) continue;
    let val = m[2].trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    meta[m[1]] = val;
  }
  return meta;
}

/**
 * Safely discover installed Antigravity persona plugins (`plugins/*-persona/plugin.json`)
 * and main Custom Agents (`agents/<name>/agent.md` and `agents/<name>.md`) using strict
 * non-symlink path verification, bounded byte budgets, and frontmatter-only parsing.
 * Never reads prompt bodies, config.json, or any private memory/agent-data databases.
 */
export function discoverLocalCharacters({
  configRoot = join(homedir(), '.gemini', 'config'),
  existingIds = new Set(),
} = {}) {
  const budget = { remaining: MAX_TOTAL_READ_BYTES };
  const candidates = new Map();
  let safeRoot;
  try {
    safeRoot = assertNoSymlinkPath(configRoot);
  } catch {
    return [];
  }

  const pluginsDir = join(safeRoot, 'plugins');
  const agentsDir = join(safeRoot, 'agents');

  // 1. Scan *-persona plugins (reads only plugin.json name/displayName)
  for (const entry of safeListEntries(pluginsDir)) {
    if (!entry.isDirectory() || !entry.name.endsWith('-persona')) continue;
    const rawJson = safeReadPrefix(join(pluginsDir, entry.name, 'plugin.json'), MAX_MANIFEST_BYTES, budget);
    if (!rawJson) continue;
    let manifest;
    try {
      manifest = JSON.parse(rawJson);
    } catch {
      continue;
    }
    const baseId = String(manifest.name || entry.name)
      .replace(/-persona$/i, '')
      .trim()
      .toLowerCase();
    if (!characterIdPattern.test(baseId) || baseId === 'default' || SKIP_UTILITY_NAMES.has(baseId)) {
      continue;
    }
    const displayName = cleanDisplayName(manifest.displayName || manifest.name, baseId);
    candidates.set(baseId, {
      id: baseId,
      name: displayName,
      source: 'persona-plugin',
      alreadyAdded: existingIds.has(baseId),
    });
  }

  // 2. Scan main Custom Agents (supports both agents/<name>/agent.md and agents/<name>.md)
  for (const entry of safeListEntries(agentsDir)) {
    let mdPath = null;
    let fallbackId = '';
    if (entry.isDirectory()) {
      if (SKIP_UTILITY_NAMES.has(entry.name.toLowerCase())) continue;
      mdPath = join(agentsDir, entry.name, 'agent.md');
      fallbackId = entry.name;
    } else if (entry.isFile() && extname(entry.name).toLowerCase() === '.md') {
      const stem = basename(entry.name, '.md');
      if (SKIP_UTILITY_NAMES.has(stem.toLowerCase())) continue;
      mdPath = join(agentsDir, entry.name);
      fallbackId = stem;
    } else {
      continue;
    }

    const rawPrefix = safeReadPrefix(mdPath, MAX_FRONTMATTER_BYTES, budget);
    if (!rawPrefix) continue;
    const meta = parseFrontmatterOnly(rawPrefix);
    if (!meta) continue;

    // Antigravity default: mainAgent defaults to true unless explicitly false,
    // or pure helper subagent (subagent: true without explicit mainAgent: true).
    const explicitMain = meta.mainAgent !== undefined ? meta.mainAgent.toLowerCase() : '';
    const isSubagentOnly =
      String(meta.subagent || '').toLowerCase() === 'true' && explicitMain !== 'true';
    const isMain = explicitMain === 'false' ? false : !isSubagentOnly;
    if (!isMain) continue;

    const id = String(meta.name || fallbackId).trim().toLowerCase();
    if (!characterIdPattern.test(id) || id === 'default' || SKIP_UTILITY_NAMES.has(id)) continue;
    if (candidates.has(id)) {
      candidates.get(id).source = 'persona-plugin+agent';
      continue;
    }
    const displayName = cleanDisplayName(meta.displayName || id, id);
    candidates.set(id, {
      id,
      name: displayName,
      source: 'custom-agent',
      alreadyAdded: existingIds.has(id),
    });
  }

  return [...candidates.values()].sort((a, b) => a.id.localeCompare(b.id));
}
