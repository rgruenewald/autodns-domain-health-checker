import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startScheduler } from '../../src/scheduler.js';

startScheduler({
  statePath: resolve('state.json'),
  logPath: resolve('cron.log'),
  jobPath: fileURLToPath(new URL('./scheduler-job.js', import.meta.url)),
  now: () => Number(readFileSync('clock', 'utf8')),
  pollMs: 20,
  stopTimeoutMs: 200,
});
