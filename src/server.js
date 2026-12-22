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

// Tenants are stored so that they can be listed and checked; the configuration is the source.
for (const tenant of cfg.tenants) await store.upsertTenant(tenant);

const web = cfg.web ? await prepareOidc(cfg) : null;
const notifier = createNotifier({ store, vapid: cfg.vapid });
const app = createApp({ cfg, store, web, notifier });

// Retention per tenant, each with its own number of days.
async function purge() {
  for (const tenant of cfg.tenants) {
    try {
      const removed = await store.purgeExpired(tenant.retentionDays, new Date(), tenant.id);
      stdoutAudit({ at: new Date().toISOString(), event: 'retention', tenant: tenant.id, removed });
    } catch (err) {
      stdoutAudit({ at: new Date().toISOString(), event: 'retention_error', tenant: tenant.id, name: err?.name ?? 'Error' });
    }
  }
}
await purge();
setInterval(purge, 60 * 60 * 1000).unref();

app.listen(cfg.port, () => {
  process.stdout.write(`listening on ${cfg.port} (store: ${cfg.store})\n`);
});
