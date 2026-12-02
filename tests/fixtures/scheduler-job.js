import { existsSync, readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';

const scenario = readFileSync('scenario', 'utf8');
if (scenario === 'stuck' || scenario === 'stop') {
  process.on('SIGTERM', () => {
    console.log('fixture got SIGTERM');
    if (scenario === 'stop') {
      process.exit(0);
    }
  });
  console.log('fixture ready');
  setInterval(() => {}, 1000);
} else if (scenario === 'late') {
  console.log('fixture ready');
  const timer = setInterval(() => {
    if (existsSync('release')) {
      clearInterval(timer);
    }
  }, 20);
} else {
  // Exercise the real CLI completion/exit contract without DNS, network, or mail.
  const failures = scenario === 'negative';
  const stubs = {
    './lib/config.js': `
      export class ConfigurationError extends Error {}
      export const config = { smtp: {}, email: {} };
      export function validateConfig() {}
    `,
    './lib/autodns-client.js': `
      export function queryDomains() {
        if (${scenario === 'failed'}) { throw new Error('fixture API failure'); }
        return [];
      }
      export function shutdownAutoDNSRateLimiter() {}
    `,
    './lib/spf.js': `
      export function buildFlattenedSpfRecord() { return { chunkRecords: [] }; }
      export function updateMainSPFRecord() {}
    `,
    './lib/domain-processor.js': `
      export function processDomains() {
        return { hasFailures: ${failures}, reportContent: '${failures ? 'DNS failed' : 'DNS OK'}' };
      }
    `,
    './lib/reporting.js': `
      export function saveReport(report) { console.log(report); }
      export function sendReportByEmail() { throw new Error('No mail allowed'); }
    `,
    './utils/logger.js': `
      export const logger = { info() {}, debug() {} };
      export function logError() {}
    `,
  };
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (Object.hasOwn(stubs, specifier)) {
        return { shortCircuit: true, url: `data:text/javascript,${encodeURIComponent(stubs[specifier])}` };
      }
      return nextResolve(specifier, context);
    },
  });
  await import('../../src/index.js');
}
