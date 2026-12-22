// Entry point. Reads config from the environment, prepares the store, starts the HTTP app.
// Retention runs at startup and hourly. Errors are audited and never crash the process.

import { loadConfig } from './config.js';
import { MemoryStore } from './store.js';
import { PgStore } from './store-pg.js';
import { createApp, stdoutAudit } from './app.js';
import { createNotifier } from './push.js';
import { prepareOidc } from './web.js';

const cfg = loadConfig();
const store = cfg.store === 'memory' ? new MemoryStore() : new PgStore({ connectionString: cfg.databaseUrl });
if (cfg.store === 'postgres') await store.ensureSchema();

const web = cfg.web ? await prepareOidc(cfg) : null;
const notifier = createNotifier({ store, vapid: cfg.vapid });
const app = createApp({ cfg, store, web, notifier });

async function purge() {
  try {
    const removed = await store.purgeExpired(cfg.retentionDays);
    stdoutAudit({ at: new Date().toISOString(), event: 'retention', removed });
  } catch (err) {
    stdoutAudit({ at: new Date().toISOString(), event: 'retention_error', name: err?.name ?? 'Error' });
  }
}
await purge();
setInterval(purge, 60 * 60 * 1000).unref();

app.listen(cfg.port, () => {
  process.stdout.write(`listening on ${cfg.port} (store: ${cfg.store})\n`);
});
