import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { schedulerHealth } from '../src/scheduler.js';

const runner = fileURLToPath(new URL('./fixtures/scheduler-runner.js', import.meta.url));
const firstSlot = Date.parse('2026-03-29T01:00:00Z');
const hour = 3600000;

let directory, statePath, child, exited, logs;

function write(name, value) {
  const path = join(directory, name);
  writeFileSync(`${path}.tmp`, value);
  renameSync(`${path}.tmp`, path);
}

function setTime(now) {
  write('clock', String(now));
}

function health(now) {
  return schedulerHealth({ statePath, now });
}

function readJobLog() {
  return readFileSync(join(directory, 'cron.log'), 'utf8');
}

async function start(scenario, when = firstSlot - 1) {
  setTime(when);
  write('scenario', scenario);
  logs = '';
  child = spawn(process.execPath, [runner], { cwd: directory, env: {} });
  exited = once(child, 'close');
  child.stdout.on('data', data => { logs += data; });
  child.stderr.on('data', data => { logs += data; });
  await vi.waitFor(() => expect(logs).toContain('Scheduler started'));
}

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'domain-scheduler-'));
  statePath = join(directory, 'state.json');
});

afterEach(async () => {
  if (child) {
    child.kill('SIGTERM');
    await exited;
    child = undefined;
  }
  rmSync(directory, { recursive: true, force: true });
});

describe('scheduled container checks with isolated processes', () => {
  it.each([['success', 'DNS OK'], ['negative', 'DNS failed']])(
    'records a timely completion for %s even if the DNS result is negative',
    async (scenario, result) => {
      await start(scenario);
      setTime(firstSlot);
      await vi.waitFor(() => expect(logs).toContain('Scheduled run completed on time'));
      expect(readJobLog()).toContain(result);
      expect(health(firstSlot + hour).ok).toBe(true);
      expect(health(firstSlot + 13 * hour - 1).ok).toBe(true);
      expect(health(firstSlot + 13 * hour).ok).toBe(false);
      expect(health(firstSlot + 24 * hour).ok).toBe(false);

      setTime(firstSlot + 24 * hour);
      await vi.waitFor(() => expect(logs.match(/completed on time/g)).toHaveLength(2));
      expect(health(firstSlot + 24 * hour).ok).toBe(true);
    },
  );

  it('starts fresh and gives the first expected slot its full completion window', async () => {
    expect(health(firstSlot).ok).toBe(false);
    write('state.json', 'invalid');
    expect(health(firstSlot).ok).toBe(false);
    write('state.json', JSON.stringify({
      startedAt: firstSlot - 13 * hour,
      completion: { slot: firstSlot - 12 * hour, finishedAt: firstSlot - 11.5 * hour },
    }));
    await start('success', firstSlot + 60_000);
    expect(JSON.parse(readFileSync(statePath, 'utf8')).completion).toBeNull();
    expect(health(firstSlot + 13 * hour - 1).ok).toBe(true);
    expect(health(firstSlot + 13 * hour).ok).toBe(false);
    expect(readJobLog()).toBe('');
  });

  it('does not stamp a failed invocation or catch up on a missed slot', async () => {
    await start('failed');
    setTime(firstSlot);
    await vi.waitFor(() => expect(logs).toContain('Scheduled run failed (exit 1)'));
    expect(readJobLog()).toContain('fixture API failure');
    setTime(firstSlot + 13 * hour);
    expect(health(firstSlot + 13 * hour).ok).toBe(false);
    setTime(firstSlot + 24 * hour);
    await vi.waitFor(() => expect(logs.match(/Scheduled run failed/g)).toHaveLength(2));
    expect(logs).not.toContain('T13:00:00.000Z');
  });

  it('does not accept an overdue invocation even if it eventually exits with code zero', async () => {
    await start('late');
    setTime(firstSlot);
    await vi.waitFor(() => expect(readJobLog()).toContain('fixture ready'));
    setTime(firstSlot + hour);
    expect(health(firstSlot + hour).ok).toBe(false);
    write('release', '');
    await vi.waitFor(() => expect(logs).toContain('completed outside its deadline'));
    expect(health(firstSlot + hour).ok).toBe(false);
  });

  it.each(['stop', 'stuck'])('stops the active job (%s) without stamping it', async (scenario) => {
    await start(scenario);
    setTime(firstSlot);
    await vi.waitFor(() => expect(readJobLog()).toContain('fixture ready'));
    setTime(firstSlot + 12 * hour);
    child.kill('SIGTERM');
    expect(await exited).toEqual([0, null]);
    expect(existsSync(statePath)).toBe(true);
    expect(readJobLog()).toContain('fixture got SIGTERM');
    expect(health(firstSlot + 13 * hour).ok).toBe(false);
    expect(logs.match(/Starting scheduled run/g)).toHaveLength(1);
  });
});
