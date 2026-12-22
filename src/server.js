// Entry point. Reads config from the environment and starts the HTTP app.
// Retention purge runs hourly and uses RETENTION_DAYS for every mailbox that has a route.

import { loadConfig } from './config.js';
import { MemoryStore } from './store.js';
import { createApp } from './app.js';

const cfg = loadConfig();
const store = new MemoryStore(); // replace with the Postgres store in deployment
const app = createApp({ cfg, store });

const retention = Object.fromEntries(cfg.routes.map((r) => [r.mailbox, cfg.retentionDays]));
setInterval(() => store.purgeExpired(retention), 60 * 60 * 1000).unref();

app.listen(cfg.port, () => {
  process.stdout.write(`listening on ${cfg.port}\n`);
});
