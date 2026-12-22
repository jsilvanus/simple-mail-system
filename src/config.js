// Configuration from environment variables. Nothing deployment-specific is committed:
// domain, retention and spam threshold are required inputs, not defaults.

/**
 * @param {NodeJS.ProcessEnv} env
 */
export function loadConfig(env = process.env) {
  const domain = required(env, 'MAIL_DOMAIN').toLowerCase();
  const retentionDays = positiveNumber(env, 'RETENTION_DAYS');
  const spamThreshold = positiveNumber(env, 'SPAM_THRESHOLD');
  // STORE=memory is for local runs and tests only; production uses Postgres.
  const store = env.STORE === 'memory' ? 'memory' : 'postgres';
  return {
    store,
    databaseUrl: store === 'postgres' ? required(env, 'DATABASE_URL') : null,
    domain,
    retentionDays,
    spamThreshold,
    brevoWebhookToken: required(env, 'BREVO_WEBHOOK_TOKEN'),
    brevoApiKey: env.BREVO_API_KEY || '',
    routes: withSecrets(parseRoutes(env.MAIL_ROUTES || '[]'), env),
    mcpTokens: parseTokens(env.MCP_TOKENS || '[]'),
    maxAttachmentBytes: Number(env.MAX_ATTACHMENT_BYTES || 10 * 1024 * 1024),
    port: Number(env.PORT || 3000),
  };
}

function required(env, name) {
  const value = env[name];
  if (!value || !value.trim()) throw new Error(`${name} is required`);
  return value.trim();
}

function positiveNumber(env, name) {
  const n = Number(required(env, name));
  if (!Number.isFinite(n) || n <= 0) throw new Error(`${name} must be a positive number`);
  return n;
}

/**
 * MAIL_ROUTES: JSON array of { "local": "example-lists", "mailbox": "example-lists" }.
 * "local" is the part before @ in the recipient address, on the configured domain.
 * @param {string} raw
 */
export function parseRoutes(raw) {
  const list = JSON.parse(raw);
  if (!Array.isArray(list)) throw new Error('MAIL_ROUTES must be a JSON array');
  return list.map((r) => {
    if (!r || typeof r.local !== 'string' || typeof r.mailbox !== 'string') {
      throw new Error('each MAIL_ROUTES entry needs string "local" and "mailbox"');
    }
    const route = { local: r.local.toLowerCase(), mailbox: r.mailbox };
    if (r.forward !== undefined) {
      if (typeof r.forward !== 'string' || typeof r.keyId !== 'string' || !/^[a-z0-9-]+$/.test(r.keyId)) {
        throw new Error('a route with "forward" needs a "keyId" (a-z, 0-9, dash)');
      }
      const url = new URL(r.forward);
      const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
      if (url.protocol !== 'https:' && !(local && url.protocol === 'http:')) {
        throw new Error('forward URL must be https (http only for localhost)');
      }
      route.forward = r.forward;
      route.keyId = r.keyId;
    }
    return route;
  });
}

/**
 * Attaches the signing secret for each forwarding route from FORWARD_SECRET_<KEYID>
 * (key id upper-cased, dashes turned into underscores). Missing secret is a startup error.
 */
export function withSecrets(routes, env) {
  return routes.map((r) => {
    if (!r.forward) return r;
    const name = `FORWARD_SECRET_${r.keyId.toUpperCase().replace(/-/g, '_')}`;
    return { ...r, secret: required(env, name) };
  });
}

/**
 * MCP_TOKENS: JSON array of { "id": "...", "sha256": "<hex of token>", "mailboxes": ["..."] }.
 * Only hashes are configured; the raw token is given to the client once, outside this service.
 * @param {string} raw
 */
export function parseTokens(raw) {
  const list = JSON.parse(raw);
  if (!Array.isArray(list)) throw new Error('MCP_TOKENS must be a JSON array');
  return list.map((t) => {
    if (!t || typeof t.id !== 'string' || typeof t.sha256 !== 'string' || !Array.isArray(t.mailboxes)) {
      throw new Error('each MCP_TOKENS entry needs "id", "sha256" and "mailboxes"');
    }
    return { id: t.id, sha256: t.sha256.toLowerCase(), mailboxes: t.mailboxes.map(String) };
  });
}
