// Configuration from environment variables. Nothing deployment-specific is committed:
// domain, retention and spam threshold are required inputs, not defaults.

/**
 * @param {NodeJS.ProcessEnv} env
 */
export function loadConfig(env = process.env) {
  const domain = required(env, 'MAIL_DOMAIN').toLowerCase();
  const retentionDays = positiveNumber(env, 'RETENTION_DAYS');
  const spamThreshold = positiveNumber(env, 'SPAM_THRESHOLD');
  return {
    domain,
    retentionDays,
    spamThreshold,
    brevoWebhookToken: required(env, 'BREVO_WEBHOOK_TOKEN'),
    routes: parseRoutes(env.MAIL_ROUTES || '[]'),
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
    return { local: r.local.toLowerCase(), mailbox: r.mailbox };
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
