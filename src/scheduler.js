import { spawn } from 'node:child_process';
import { closeSync, openSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const HOUR = 60 * 60 * 1000;
const PERIOD = 12 * HOUR;
const OFFSET = HOUR; // 01:00 and 13:00 UTC
const RUN_WINDOW = HOUR;
const STATE_PATH = '/tmp/domain-health-scheduler.json';
const JOB_PATH = fileURLToPath(new URL('./index.js', import.meta.url));

function slotAt(time) {
  return Math.floor((time - OFFSET) / PERIOD) * PERIOD + OFFSET;
}

function firstSlot(startedAt) {
  return slotAt(startedAt) + PERIOD;
}

function inRunWindow(time, slot) {
  return time >= slot && time < slot + RUN_WINDOW;
}

function validSlot(slot, startedAt) {
  return Number.isSafeInteger(slot) && slot === slotAt(slot) && slot >= firstSlot(startedAt);
}

function validFinish(finishedAt, slot, now) {
  return Number.isSafeInteger(finishedAt) && finishedAt <= now && inRunWindow(finishedAt, slot);
}

function validCompletion(completion, startedAt, now) {
  const { slot, finishedAt } = completion ?? {};
  return validSlot(slot, startedAt) && validFinish(finishedAt, slot, now);
}

function overdueSlot(now, startedAt, completion) {
  const expected = slotAt(now - RUN_WINDOW);
  if (expected >= firstSlot(startedAt) && (completion === null || completion.slot < expected)) {
    return expected;
  }
}

export function schedulerHealth({ statePath = STATE_PATH, now = Date.now() } = {}) {
  let state;
  try {
    state = JSON.parse(readFileSync(statePath, 'utf8'));
  } catch (error) {
    return { ok: false, message: `Scheduler state unreadable: ${error.message}` };
  }

  return checkState(state ?? {}, now);
}

function checkState({ startedAt, completion }, now) {
  if (!Number.isSafeInteger(startedAt) || startedAt > now) {
    return { ok: false, message: 'Invalid scheduler startup marker' };
  }

  return checkCompletion(completion, startedAt, now);
}

function checkCompletion(completion, startedAt, now) {
  if (completion !== null && !validCompletion(completion, startedAt, now)) {
    return { ok: false, message: 'Invalid scheduled completion marker' };
  }
  const expected = overdueSlot(now, startedAt, completion);
  if (expected !== undefined) {
    return { ok: false, message: `No timely completion for ${new Date(expected).toISOString()}` };
  }
  return { ok: true, message: 'No scheduled run overdue' };
}

function writeState(statePath, state) {
  const tempPath = `${statePath}.${process.pid}.tmp`;
  writeFileSync(tempPath, JSON.stringify(state), { mode: 0o600 });
  renameSync(tempPath, statePath);
}

function spawnJob(jobPath, logPath) {
  const log = openSync(logPath, 'a');
  try {
    const child = spawn(process.execPath, [jobPath], { stdio: ['ignore', log, log] });
    child.on('error', error => console.error(`Scheduled process error: ${error.message}`));
    return child;
  } finally {
    closeSync(log);
  }
}

function recordCompletion({ code, signal, slot }, now, statePath, state) {
  if (code !== 0) {
    console.error(`Scheduled run failed (${signal ?? `exit ${code}`})`);
    return;
  }
  const finishedAt = now();
  if (!inRunWindow(finishedAt, slot)) {
    console.error('Scheduled run completed outside its deadline');
    return;
  }
  // DNS findings don't change the application's exit code. Only a completed
  // scheduled invocation can advance this marker, never a manual invocation.
  state.completion = { slot, finishedAt };
  writeState(statePath, state);
  console.log('Scheduled run completed on time');
}

function nextSlot(time, startedAt, lastStartedSlot) {
  const slot = slotAt(time);
  if (slot >= firstSlot(startedAt) && slot > lastStartedSlot && time < slot + RUN_WINDOW) {
    return slot;
  }
}

export function startScheduler({
  statePath = STATE_PATH,
  jobPath = JOB_PATH,
  logPath = '/app/reports/cron.log',
  now = Date.now,
  pollMs = 1000,
  stopTimeoutMs = 5000,
} = {}) {
  // Verify the report mount is writable before announcing startup.
  closeSync(openSync(logPath, 'a'));
  const startedAt = now();
  const state = { startedAt, completion: null };
  writeState(statePath, state);
  console.log(`Scheduler started; first run at ${new Date(firstSlot(startedAt)).toISOString()}`);

  let lastStartedSlot = -Infinity;
  let job;
  let stopping = false;
  let forceStop;

  function tick() {
    const slot = nextSlot(now(), startedAt, lastStartedSlot);
    if (job || slot === undefined) {
      return;
    }
    lastStartedSlot = slot;
    console.log(`Starting scheduled run for ${new Date(slot).toISOString()}`);
    job = spawnJob(jobPath, logPath);
    job.once('close', (code, signal) => {
      job = undefined;
      clearTimeout(forceStop);
      if (!stopping) {
        recordCompletion({ code, signal, slot }, now, statePath, state);
      }
    });
  }

  const timer = setInterval(tick, pollMs);
  function stop() {
    if (stopping) {
      return;
    }
    stopping = true;
    clearInterval(timer);
    if (job) {
      job.kill('SIGTERM');
      forceStop = setTimeout(() => job.kill('SIGKILL'), stopTimeoutMs);
    }
  }
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (import.meta.main) {
  if (process.argv[2] === '--healthcheck') {
    const { ok, message } = schedulerHealth();
    console.log(message);
    process.exitCode = ok ? 0 : 1;
  } else {
    startScheduler();
  }
}
