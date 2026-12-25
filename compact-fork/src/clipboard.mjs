import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const MAX_CLIPBOARD_CHARS = 64 * 1024;
const TOTAL_CLIPBOARD_TIMEOUT_MS = 4000;

let activeClipboardPromise = null;

function resolveWindowsPowerShell(sysRoot) {
  if (typeof sysRoot !== 'string' || !/^[A-Za-z]:[\\/]/.test(sysRoot)) return null;
  const candidate = path.win32.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  try {
    if (fs.lstatSync(candidate).isFile()) return candidate;
  } catch {
    // Fail closed. Never ask PATH to find PowerShell.
  }
  return null;
}

function runClipboardCommand(cmd, args, text, timeoutMs, spawnChild) {
  return new Promise((resolve) => {
    if (timeoutMs <= 0) return resolve(false);
    let settled = false;
    let timer = null;
    let stdinErrored = false;
    let child;
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(ok);
    };

    try {
      child = spawnChild(cmd, args, {
        windowsHide: true,
        stdio: ['pipe', 'ignore', 'ignore'],
      });
    } catch {
      return finish(false);
    }

    timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        try {
          child.kill();
        } catch {}
      }
      finish(false);
    }, timeoutMs);
    timer.unref?.();

    child.on('error', () => finish(false));
    child.on('close', (code) => finish(!stdinErrored && code === 0));
    child.stdin.on('error', () => {
      stdinErrored = true;
    });
    try {
      child.stdin.end(text, 'utf8');
    } catch {
      finish(false);
    }
  });
}

async function copyInternal(text, { platform = process.platform, systemRoot = process.env.SystemRoot, spawnChild = spawn }) {
  const deadline = Date.now() + TOTAL_CLIPBOARD_TIMEOUT_MS;
  const remaining = () => Math.max(0, deadline - Date.now());

  if (platform === 'win32') {
    const executable = resolveWindowsPowerShell(systemRoot);
    if (!executable) return false;
    return runClipboardCommand(
      executable,
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        '[Console]::InputEncoding = [System.Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())',
      ],
      text,
      remaining(),
      spawnChild,
    );
  }
  if (platform === 'darwin') {
    return runClipboardCommand('/usr/bin/pbcopy', [], text, remaining(), spawnChild);
  }
  for (const [cmd, args] of [
    ['wl-copy', []],
    ['xclip', ['-selection', 'clipboard']],
    ['xsel', ['--clipboard', '--input']],
  ]) {
    const rem = remaining();
    if (rem <= 0) return false;
    if (await runClipboardCommand(cmd, args, text, rem, spawnChild)) return true;
  }
  return false;
}

/**
 * Non-blocking, concurrency-bounded system clipboard fallback with shared timeout.
 */
export async function copyToSystemClipboard(text, options = {}) {
  if (typeof text !== 'string' || !text || text.length > MAX_CLIPBOARD_CHARS) {
    return false;
  }
  if (activeClipboardPromise) {
    return false;
  }
  const job = copyInternal(text, options).finally(() => {
    if (activeClipboardPromise === job) {
      activeClipboardPromise = null;
    }
  });
  activeClipboardPromise = job;
  return job;
}
