// Entry point. Reads config from the environment and starts the HTTP app.
// Retention runs at startup and hourly. Errors are audited, never crash the process.

import { loadConfig } from './config.js';
import { MemoryStore } from './store.js';
import { createApp, stdoutAudit } from './app.js';

const cfg = loadConfig();
const store = new MemoryStore(); // replace with the Postgres store in deployment
const app = createApp({ cfg, store });

function purge() {
  try {
    const removed = store.purgeExpired(cfg.retentionDays);
    stdoutAudit({ at: new Date().toISOString(), event: 'retention', removed });
  } catch (err) {
    stdoutAudit({ at: new Date().toISOString(), event: 'retention_error', name: err?.name ?? 'Error' });
  }
}
purge();
setInterval(purge, 60 * 60 * 1000).unref();

app.listen(cfg.port, () => {
  process.stdout.write(`listening on ${cfg.port}\n`);
});
