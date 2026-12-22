import { validChannel } from './routing.js';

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
  const web = webConfig(env);
  return {
    ...web,
    store,
    databaseUrl: store === 'postgres' ? required(env, 'DATABASE_URL') : null,
    domain,
    retentionDays,
    spamThreshold,
    brevoWebhookToken: required(env, 'BREVO_WEBHOOK_TOKEN'),
    brevoApiKey: env.BREVO_API_KEY || '',
    routes: withSecrets(parseRoutes(env.MAIL_ROUTES || '[]'), env),
    mcpTokens: parseTokens(env.MCP_TOKENS || '[]'),
    slugMinLength: optionalInt(env, 'SLUG_MIN_LENGTH', 3),
    maxChannelsPerSlug: optionalInt(env, 'MAX_CHANNELS_PER_SLUG', 50),
    reservedNames: (env.RESERVED_NAMES || '').split(',').map((n) => n.trim().toLowerCase()).filter(Boolean),
    slugReserveGroup: (env.SLUG_RESERVE_GROUP || '').trim(),
    maxAttachmentBytes: Number(env.MAX_ATTACHMENT_BYTES || 10 * 1024 * 1024),
    port: Number(env.PORT || 3000),
  };
}

function required(env, name) {
  const value = env[name];
  if (!value || !value.trim()) throw new Error(`${name} is required`);
  return value.trim();
}

function optionalInt(env, name, def) {
  if (env[name] === undefined || env[name] === '') return def;
  const n = Number(env[name]);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${name} must be a positive integer`);
  return n;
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
 * MCP_TOKENS: JSON array of { "id": "...", "sha256": "<hex of token>", "mailboxes": ["..."], "channel": "optional" }.
 * With "channel", the token reads only that channel of its mailboxes.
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
    if (t.channel !== undefined && !validChannel(t.channel)) {
      throw new Error('MCP_TOKENS "channel" must be a channel name (a-z, 0-9, dash)');
    }
    return { id: t.id, sha256: t.sha256.toLowerCase(), mailboxes: t.mailboxes.map(String), channel: t.channel };
  });
}

/**
 * Web sign-in and push are optional. Web is on when OIDC_ISSUER is set; push is on when
 * all three VAPID_* values are set.
 */
export function webConfig(env) {
  const web = {
    web: false,
    publicUrl: '',
    basePath: '',
    oidcIssuer: '',
    oidcClientId: '',
    oidcClientSecret: '',
    oidcGroupsClaim: env.OIDC_GROUPS_CLAIM || 'groups',
    sessionSecret: '',
    webGroupMailboxes: {},
    vapid: null,
    vapidPublicKey: '',
    vapidPrivateKey: '',
  };
  if (env.VAPID_PUBLIC_KEY || env.VAPID_PRIVATE_KEY || env.VAPID_SUBJECT) {
    web.vapidPublicKey = required(env, 'VAPID_PUBLIC_KEY');
    web.vapidPrivateKey = required(env, 'VAPID_PRIVATE_KEY');
    web.vapid = { publicKey: web.vapidPublicKey, privateKey: web.vapidPrivateKey, subject: required(env, 'VAPID_SUBJECT') };
  }
  if (!env.OIDC_ISSUER) return web;
  web.web = true;
  web.publicUrl = required(env, 'PUBLIC_URL').replace(/\/$/, '');
  if (!/^https:\/\//.test(web.publicUrl) && !/^http:\/\/localhost(:\d+)?(\/[^?#]*)?$/.test(web.publicUrl)) {
    throw new Error('PUBLIC_URL must be https (http only for localhost)');
  }
  web.basePath = new URL(web.publicUrl).pathname.replace(/\/$/, '');
  web.oidcIssuer = required(env, 'OIDC_ISSUER');
  web.oidcClientId = required(env, 'OIDC_CLIENT_ID');
  web.oidcClientSecret = env.OIDC_CLIENT_SECRET || '';
  web.sessionSecret = required(env, 'SESSION_SECRET');
  if (web.sessionSecret.length < 32) throw new Error('SESSION_SECRET must be at least 32 characters');
  web.webGroupMailboxes = parseGroupMap(required(env, 'WEB_GROUP_MAILBOXES'));
  return web;
}

/** WEB_GROUP_MAILBOXES: JSON object, group claim value -> array of mailbox names. */
export function parseGroupMap(raw) {
  const obj = JSON.parse(raw);
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('WEB_GROUP_MAILBOXES must be a JSON object');
  for (const [g, list] of Object.entries(obj)) {
    if (!Array.isArray(list) || !list.every((m) => typeof m === 'string')) {
      throw new Error(`WEB_GROUP_MAILBOXES["${g}"] must be an array of mailbox names`);
    }
  }
  return obj;
}
