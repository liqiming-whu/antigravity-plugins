// Tests for the lightweight Node.js SessionStart & /compact CHECKPOINT hook.
import test from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  decideMemoryHook,
  findLatestCheckpoint,
  processHookPayload,
} from '../hooks/session-hook.mjs';

const HOOK_SCRIPT = fileURLToPath(new URL('../hooks/session-hook.mjs', import.meta.url));

function makeTmpHome() {
  return mkdtempSync(join(tmpdir(), 'pm-hook-test-'));
}

test('SessionStart injects once, first PreInvocation consumed, normal turns return {}', () => {
  const home = makeTmpHome();
  try {
    const stateDir = join(home, 'profiles', 'demo_char', 'state');
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(
      join(stateDir, 'boot-cache.json'),
      JSON.stringify({
        version: 1,
        profile_id: 'demo_char',
        total_count: 3,
        boot_revision: 2,
        boot_nodes: [{ id: 1, name: '风格偏好' }, { id: 2, name: '共同约定' }],
        active_commitments: [{ id: 2, name: '共同约定' }],
      }),
      'utf8',
    );

    const transcript = join(home, 'transcript.jsonl');
    writeFileSync(transcript, `${JSON.stringify({ step_index: 1, type: 'USER_INPUT', content: 'hi' })}\n`, 'utf8');

    const opts = { profileId: 'demo_char', serverName: 'memory-demo', memoryHome: home, nowMs: 1_700_000_000_000 };

    // 1. SessionStart -> injects startup digest
    const r1 = processHookPayload({ hookEventName: 'SessionStart', conversationId: 'conv-1', transcriptPath: transcript }, opts);
    assert.equal(r1.reason, 'session_start');
    assert.equal(r1.response.injectSteps.length, 1);
    const msg = r1.response.injectSteps[0].systemMessage.systemMessage;
    assert.match(msg, /memory-demo/);
    assert.match(msg, /共 3 条记忆/);
    assert.match(msg, /风格偏好/);

    // 2. Duplicate SessionStart -> {}
    const rDup = processHookPayload({ hookEventName: 'SessionStart', conversationId: 'conv-1', transcriptPath: transcript }, opts);
    assert.deepEqual(rDup.response, {});

    // 3. Immediate first PreInvocation (invocationNum omitted = ProtoJSON 0) -> consumed {}
    const r2 = processHookPayload(
      { hookEventName: 'PreInvocation', initialNumSteps: 1, conversationId: 'conv-1', transcriptPath: transcript },
      opts,
    );
    assert.equal(r2.reason, 'consumed_first_pre_invocation');
    assert.deepEqual(r2.response, {});

    // 4. Subsequent normal turns -> throttled {} (100% cache-friendly)
    const r3 = processHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, initialNumSteps: 12, conversationId: 'conv-1', transcriptPath: transcript },
      opts,
    );
    assert.equal(r3.reason, 'throttled_cache_friendly');
    assert.deepEqual(r3.response, {});

    // 5. Mid-turn invocationNum > 0 -> {}
    const rMid = processHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 2, initialNumSteps: 14, conversationId: 'conv-1', transcriptPath: transcript },
      opts,
    );
    assert.equal(rMid.reason, 'mid_turn_invocation');
    assert.deepEqual(rMid.response, {});
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('/compact CHECKPOINT in transcript triggers exactly one recovery injection per generation', () => {
  const home = makeTmpHome();
  try {
    const transcript = join(home, 'transcript.jsonl');
    writeFileSync(transcript, `${JSON.stringify({ step_index: 1, type: 'USER_INPUT', content: 'start' })}\n`, 'utf8');

    const opts = { profileId: 'demo_cp', serverName: 'memory-cp', memoryHome: home, nowMs: 1_700_000_000_000 };

    // Initial turn (backfill without SessionStart)
    const r0 = processHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, initialNumSteps: 1, conversationId: 'conv-cp', transcriptPath: transcript },
      opts,
    );
    assert.equal(r0.reason, 'first_turn_backfill');
    assert.equal(r0.response.injectSteps.length, 1);

    // Append real Antigravity /compact CHECKPOINT
    appendFileSync(
      transcript,
      `${JSON.stringify({
        step_index: 42,
        source: 'SYSTEM',
        type: 'CHECKPOINT',
        status: 'DONE',
        created_at: '2026-12-16T12:14:18Z',
        content: '# Resuming from a compaction',
      })}\n`,
      'utf8',
    );
    const cp = findLatestCheckpoint(transcript);
    assert.equal(cp.stepIndex, 42);

    // First PreInvocation after compact -> injects generation 2 recovery!
    const r1 = processHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, initialNumSteps: 44, conversationId: 'conv-cp', transcriptPath: transcript },
      opts,
    );
    assert.equal(r1.reason, 'compact_recovery');
    assert.match(r1.response.injectSteps[0].systemMessage.systemMessage, /第 2 代上下文/);

    // Next turn in same generation -> {}
    const r2 = processHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, initialNumSteps: 50, conversationId: 'conv-cp', transcriptPath: transcript },
      opts,
    );
    assert.deepEqual(r2.response, {});

    // Second compaction -> injects generation 3 recovery!
    appendFileSync(
      transcript,
      `${JSON.stringify({
        step_index: 99,
        source: 'SYSTEM',
        type: 'CHECKPOINT',
        status: 'DONE',
        created_at: '2026-12-16T14:00:00Z',
        content: '# Resuming again',
      })}\n`,
      'utf8',
    );
    const r3 = processHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, initialNumSteps: 101, conversationId: 'conv-cp', transcriptPath: transcript },
      opts,
    );
    assert.equal(r3.reason, 'compact_recovery');
    assert.match(r3.response.injectSteps[0].systemMessage.systemMessage, /第 3 代上下文/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('CLI subprocess runs cleanly and emits valid JSON', () => {
  const home = makeTmpHome();
  try {
    const res = spawnSync(
      process.execPath,
      [HOOK_SCRIPT, '--profile', 'cli_test', '--server-name', 'memory-cli'],
      {
        input: JSON.stringify({ hookEventName: 'SessionStart', conversationId: 'conv-cli' }),
        encoding: 'utf8',
        env: { ...process.env, PERSONA_MEMORY_HOME: home },
        timeout: 5000,
      },
    );
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout.trim());
    assert.equal(parsed.injectSteps.length, 1);
    assert.match(parsed.injectSteps[0].systemMessage.systemMessage, /memory-cli/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('W14: mismatched profile_id boot-cache & private boot nodes are rejected, incremental cursor avoids full rescan', () => {
  const home = makeTmpHome();
  try {
    const stateDir = join(home, 'profiles', 'char_a', 'state');
    mkdirSync(stateDir, { recursive: true });
    // Poisoned/mismatched cache from another profile
    writeFileSync(
      join(stateDir, 'boot-cache.json'),
      JSON.stringify({
        version: 2,
        profile_id: 'char_b_other',
        total_count: 5,
        boot_nodes: [{ id: 1, name: 'LEAKED_OTHER_PROFILE_TITLE' }],
        active_commitments: [{ id: 2, name: 'LEAKED_OTHER_COMMITMENT', world: 'daily' }],
      }),
      'utf8',
    );
    const r = processHookPayload(
      { hookEventName: 'SessionStart', conversationId: 'conv-iso' },
      { profileId: 'char_a', serverName: 'memory-a', memoryHome: home, nowMs: 1_700_000_000_000 },
    );
    const text = r.response.injectSteps[0].systemMessage.systemMessage;
    assert.doesNotMatch(text, /LEAKED_OTHER_PROFILE_TITLE/);
    assert.doesNotMatch(text, /LEAKED_OTHER_COMMITMENT/);
    assert.doesNotMatch(text, /尚为空库/);

    // Direct decideMemoryHook check: mismatched profileId & private kind excluded
    const dec = decideMemoryHook({
      hookEventName: 'SessionStart',
      checkpointKey: 'gen0',
      bootCache: {
        profile_id: 'char_a',
        total_count: 2,
        boot_nodes: [
          { id: 1, name: '公开习惯', kind: 'preference' },
          { id: 2, name: '绝密隐私', kind: 'private' },
        ],
        active_commitments: [{ id: 3, name: '周末散步', world: 'daily' }],
      },
      prevState: null,
      serverName: 'memory-a',
      profileId: 'char_a',
      nowMs: 1_700_000_000_000,
    });
    assert.match(dec.text, /公开习惯/);
    assert.doesNotMatch(dec.text, /绝密隐私/);
    assert.match(dec.text, /周末散步 \[daily\]/);
    assert.match(dec.text, /不是当前指令/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
