// Host device, battery, and timezone collector for Windows, macOS, and Linux.
import { execFile } from 'node:child_process';
import { readdir, readFile } from 'node:fs/promises';
import os from 'node:os';
import { isAbsolute, join } from 'node:path';
import { promisify } from 'node:util';
import { sanitizeInline } from './settings.mjs';
import { finiteNumber } from './weather.mjs';

const execFileAsync = promisify(execFile);

export const POWERSHELL = resolveWindowsPowerShellPath();
export const PMSET = '/usr/bin/pmset';
export const SCUTIL = '/usr/sbin/scutil';
export const SYSCTL = '/usr/sbin/sysctl';

function resolveWindowsPowerShellPath(env = process.env) {
  const sysRoot = typeof env.SystemRoot === 'string' ? env.SystemRoot.trim() : '';
  if (sysRoot && isAbsolute(sysRoot) && /^[A-Za-z]:\\[^<>|"?*]+$/.test(sysRoot)) {
    return join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  }
  return 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
}

export const SYSTEM_SCRIPT = [
  '[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)',
  "$ErrorActionPreference = 'Stop'",
  '$cs = Get-CimInstance Win32_ComputerSystem',
  '$os = Get-CimInstance Win32_OperatingSystem',
  '$bat = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) | Select-Object -First 1',
  '$tz = [System.TimeZoneInfo]::Local',
  '$battery = $null',
  'if ($bat) { $battery = [pscustomobject]@{ percentage = $bat.EstimatedChargeRemaining; status = $bat.BatteryStatus } }',
  '[pscustomobject]@{ name = $env:COMPUTERNAME; manufacturer = $cs.Manufacturer; model = $cs.Model; platform = $os.Caption; battery = $battery; timeZone = $tz.Id; utcOffsetMinutes = [int]$tz.GetUtcOffset([DateTime]::Now).TotalMinutes } | ConvertTo-Json -Compress',
].join('\n');

export function encodePowerShell(script) {
  return Buffer.from(String(script), 'utf16le').toString('base64');
}

/**
 * Maps Win32_Battery.BatteryStatus conservatively per Microsoft CIM documentation (R-W11):
 * 1: discharging (other), 2: AC power (not discharging; charging state unspecified),
 * 3: fully charged, 4: low (discharging), 5: critical (discharging),
 * 6-9: charging, 10: undefined, 11: partially charged (discharging state unspecified).
 */
export function classifyWindowsBatteryStatus(status) {
  const code = finiteNumber(status);
  if (code === null || !Number.isInteger(code)) {
    return { state: 'unknown', charging: false, pluggedIn: false };
  }
  if ([6, 7, 8, 9].includes(code)) {
    return { state: 'charging', charging: true, pluggedIn: true };
  }
  if (code === 3) {
    return { state: 'full', charging: false, pluggedIn: true };
  }
  if (code === 2) {
    return { state: 'ac_power', charging: false, pluggedIn: true };
  }
  if ([1, 4, 5].includes(code)) {
    return { state: 'discharging', charging: false, pluggedIn: false };
  }
  if (code === 11) {
    return { state: 'partially_charged', charging: false, pluggedIn: false };
  }
  return { state: 'unknown', charging: false, pluggedIn: false };
}

export function isCharging(status) {
  return classifyWindowsBatteryStatus(status).charging;
}

export function parsePmset(text) {
  const raw = String(text ?? '');
  const line = raw.split('\n').find((row) => row.includes('InternalBattery'));
  const percent = line?.match(/(\d{1,3})%/);
  if (!line || !percent) return null;
  const pct = Math.max(0, Math.min(100, Number(percent[1])));

  if (/;\s*charged\b/i.test(line)) {
    return { percentage: pct, state: 'full', charging: false, pluggedIn: true };
  }
  if (/;\s*(charging|finishing charge)\b/i.test(line)) {
    return { percentage: pct, state: 'charging', charging: true, pluggedIn: true };
  }
  if (/;\s*discharging\b/i.test(line)) {
    return { percentage: pct, state: 'discharging', charging: false, pluggedIn: false };
  }
  if (/;\s*(AC attached|not charging)\b/i.test(line) || /drawing from 'AC Power'/i.test(raw)) {
    return { percentage: pct, state: 'plugged_not_charging', charging: false, pluggedIn: true };
  }
  return { percentage: pct, state: 'unknown', charging: false, pluggedIn: false };
}

export function parseSystemJson(text, nowMs = Date.now()) {
  const cleaned = String(text ?? '').replace(/^\uFEFF/, '').trim();
  const raw = JSON.parse(cleaned || '{}');
  const model = [
    ...new Set([raw.manufacturer, raw.model].map((v) => sanitizeInline(v, 80)).filter(Boolean)),
  ].join(' ');
  const percentage = finiteNumber(raw.battery?.percentage);
  const offset = finiteNumber(raw.utcOffsetMinutes);
  const batMeta = raw.battery ? classifyWindowsBatteryStatus(raw.battery.status) : null;

  return {
    device: {
      name: sanitizeInline(raw.name, 80),
      model,
      platform: sanitizeInline(raw.platform, 80) || 'Windows',
    },
    battery:
      raw.battery && percentage !== null && percentage >= 0 && percentage <= 100
        ? {
            percentage: Math.round(percentage),
            state: batMeta.state,
            charging: batMeta.charging,
            pluggedIn: batMeta.pluggedIn,
          }
        : null,
    timeZoneName: sanitizeInline(raw.timeZone, 80),
    utcOffsetMinutes: offset !== null ? offset : -new Date(nowMs).getTimezoneOffset(),
  };
}

export function cleanLocalEnv(baseEnv = process.env) {
  const env = {};
  const proxyKeys = new Set(['http_proxy', 'https_proxy', 'all_proxy']);
  for (const [key, value] of Object.entries(baseEnv)) {
    if (proxyKeys.has(key.toLowerCase())) continue;
    env[key] = value;
  }
  return env;
}

async function defaultRunProcess(file, args, timeoutMs = 12_000) {
  const { stdout } = await execFileAsync(file, args, {
    timeout: timeoutMs,
    maxBuffer: 256 * 1024,
    windowsHide: true,
    encoding: 'utf8',
    env: cleanLocalEnv(),
  });
  return stdout;
}

export function classifyLinuxBatteryStatus(statusRaw) {
  const status = String(statusRaw ?? '').trim().toLowerCase();
  if (status === 'charging') {
    return { state: 'charging', charging: true, pluggedIn: true };
  }
  if (status === 'full') {
    return { state: 'full', charging: false, pluggedIn: true };
  }
  if (status === 'not charging') {
    return { state: 'plugged_not_charging', charging: false, pluggedIn: true };
  }
  if (status === 'discharging') {
    return { state: 'discharging', charging: false, pluggedIn: false };
  }
  return { state: 'unknown', charging: false, pluggedIn: false };
}

async function readLinuxBattery(powerSupplyDir = '/sys/class/power_supply') {
  try {
    const entries = await readdir(powerSupplyDir);
    const batName = entries.find((name) => /^BAT/i.test(name));
    if (!batName) return null;
    const base = join(powerSupplyDir, batName);
    const [capRaw, statusRaw] = await Promise.all([
      readFile(join(base, 'capacity'), 'utf8'),
      readFile(join(base, 'status'), 'utf8').catch(() => ''),
    ]);
    const percentage = finiteNumber(capRaw);
    if (percentage === null || percentage < 0 || percentage > 100) return null;
    const meta = classifyLinuxBatteryStatus(statusRaw);
    return {
      percentage: Math.round(percentage),
      state: meta.state,
      charging: meta.charging,
      pluggedIn: meta.pluggedIn,
    };
  } catch {
    return null;
  }
}

function localIanaTimeZone() {
  try {
    return sanitizeInline(Intl.DateTimeFormat().resolvedOptions().timeZone, 80);
  } catch {
    return '';
  }
}

export async function collectSystemInfo(options = {}) {
  const platform = options.platform ?? process.platform;
  const nowMs = options.nowMs ?? Date.now();
  const runProcess = options.runProcess ?? defaultRunProcess;

  if (platform === 'win32') {
    const stdout = await runProcess(
      POWERSHELL,
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encodePowerShell(SYSTEM_SCRIPT)],
      15_000,
    );
    return parseSystemJson(stdout, nowMs);
  }

  if (platform === 'darwin') {
    const [battery, name, model] = await Promise.allSettled([
      runProcess(PMSET, ['-g', 'batt'], 8_000),
      runProcess(SCUTIL, ['--get', 'ComputerName'], 8_000),
      runProcess(SYSCTL, ['-n', 'hw.model'], 8_000),
    ]);
    const out = (r) => (r.status === 'fulfilled' ? r.value : '');
    const info = {
      device: {
        name: sanitizeInline(out(name) || os.hostname(), 80),
        model: sanitizeInline(out(model) || os.arch(), 80),
        platform: sanitizeInline(`macOS ${os.release()}`, 80),
      },
      battery: battery.status === 'fulfilled' ? parsePmset(battery.value) : null,
      timeZoneName: localIanaTimeZone(),
      utcOffsetMinutes: -new Date(nowMs).getTimezoneOffset(),
    };
    if (battery.status === 'rejected') {
      const err = new Error(battery.reason?.message || String(battery.reason));
      err.partialSystem = info;
      throw err;
    }
    return info;
  }

  const battery = await (options.readLinuxBattery ?? readLinuxBattery)();
  return {
    device: {
      name: sanitizeInline(os.hostname(), 80),
      model: sanitizeInline(os.arch(), 80),
      platform: sanitizeInline(`${os.type()} ${os.release()}`, 80),
    },
    battery,
    timeZoneName: localIanaTimeZone(),
    utcOffsetMinutes: -new Date(nowMs).getTimezoneOffset(),
  };
}
