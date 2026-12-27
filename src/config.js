import { validChannel } from './routing.js';

// Configuration from environment variables. Nothing deployment-specific is committed:
// domain, retention and spam threshold are required inputs, not defaults.

/**
 * @param {NodeJS.ProcessEnv} env
 */
export function loadConfig(env = process.env) {
  const domain = required(env, 'MAIL_DOMAIN').toLowerCase();
  // The id of the MAIL_DOMAIN tenant. Set it to the group's tenant name (e.g. a parish) so that
  // members of that group belong to this tenant; the default 'default' suits a single-domain setup.
  const defaultTenantId = (env.DEFAULT_TENANT_ID || 'default').trim();
  if (!TENANT_ID.test(defaultTenantId)) throw new Error('DEFAULT_TENANT_ID must be a-z, 0-9, dash');
  const retentionDays = positiveNumber(env, 'RETENTION_DAYS');
  const spamThreshold = positiveNumber(env, 'SPAM_THRESHOLD');
  const attachmentQuotaBytes = nonNegativeInt(env, 'TENANT_ATTACHMENT_QUOTA_BYTES', 0);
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
    mcpTokens: parseTokens(env.MCP_TOKENS || '[]').map((t) => ({ ...t, tenant: t.tenant ?? defaultTenantId })),
    slugMinLength: optionalInt(env, 'SLUG_MIN_LENGTH', 3),
    maxChannelsPerSlug: optionalInt(env, 'MAX_CHANNELS_PER_SLUG', 50),
    reservedNames: (env.RESERVED_NAMES || '').split(',').map((n) => n.trim().toLowerCase()).filter(Boolean),
    // Tenants: the single-domain settings are the 'default' tenant; TENANTS adds more.
    defaultTenantId,
    tenants: [
      { id: defaultTenantId, domain, spamThreshold, retentionDays, attachmentQuotaBytes },
      ...parseTenants(env.TENANTS || '[]', { spamThreshold, retentionDays, domain, defaultId: defaultTenantId, attachmentQuotaBytes }),
    ],
    // Groups look like parish/<tenant>[/...]; the first capture is the tenant id.
    tenantGroupPattern: new RegExp(env.TENANT_GROUP_PATTERN || '^parish/([a-z0-9-]+)(?:/|$)'),
    // Optional: members of this group may reserve; '{tenant}' is replaced by the tenant id.
    slugReserveGroup: (env.SLUG_RESERVE_GROUP || '').trim(),
    // Per-file limit for every attachment path (copy, web download, MCP). 0 is not allowed.
    maxAttachmentBytes: Number(env.MAX_ATTACHMENT_BYTES || 10 * 1024 * 1024),
    // Total stored attachment bytes per tenant; 0 = unlimited. TENANTS entries may override it.
    attachmentQuotaBytes,
    // Apps: APP_SECRET_KEY (32 bytes, base64) encrypts forward secrets. APP_ADMIN_GROUP ('{tenant}' is
    // replaced) may manage apps in a tenant.
    appSecretKey: (env.APP_SECRET_KEY || '').trim(),
    appAdminGroup: (env.APP_ADMIN_GROUP || '').trim(),
    // Apps may also call /mcp with an access token from an OpenID provider (off unless APP_TOKEN_AUDIENCE).
    appTokens: appTokensConfig(env),
    // Object storage for attachment copies. Unset = downloads come from Brevo.
    s3: env.S3_BUCKET
      ? {
          bucket: env.S3_BUCKET,
          region: env.S3_REGION || 'us-east-1',
          endpoint: env.S3_ENDPOINT || '',
          accessKeyId: required(env, 'S3_ACCESS_KEY_ID'),
          secretAccessKey: required(env, 'S3_SECRET_ACCESS_KEY'),
          forcePathStyle: env.S3_FORCE_PATH_STYLE === 'true',
        }
      : null,
    port: Number(env.PORT || 3000),
  };
}

/**
 * APP_TOKEN_AUDIENCE: the resource an app's access token is issued for (recommended `<PUBLIC_URL>/mcp`).
 * Unset = off (null). APP_TOKEN_ISSUER defaults to OIDC_ISSUER; APP_TOKEN_SCOPE is one scope, default mail:read.
 * An ID token of the sign-in client must never fit, so the audience may not be OIDC_CLIENT_ID.
 */
export function appTokensConfig(env) {
  const audience = (env.APP_TOKEN_AUDIENCE || '').trim();
  if (!audience) return null;
  const issuerRaw = (env.APP_TOKEN_ISSUER || env.OIDC_ISSUER || '').trim();
  if (!issuerRaw) throw new Error('APP_TOKEN_ISSUER or OIDC_ISSUER is required when APP_TOKEN_AUDIENCE is set');
  let issuerUrl;
  try {
    issuerUrl = new URL(issuerRaw);
  } catch {
    throw new Error('APP_TOKEN_ISSUER must be a URL');
  }
  const local = issuerUrl.hostname === 'localhost' || issuerUrl.hostname === '127.0.0.1';
  if (issuerUrl.protocol !== 'https:' && !(local && issuerUrl.protocol === 'http:')) {
    throw new Error('APP_TOKEN_ISSUER must be https (http only for localhost)');
  }
  const scope = env.APP_TOKEN_SCOPE === undefined || env.APP_TOKEN_SCOPE === '' ? 'mail:read' : env.APP_TOKEN_SCOPE.trim();
  if (!scope || /\s/.test(scope)) throw new Error('APP_TOKEN_SCOPE must be one scope with no whitespace');
  if (env.OIDC_CLIENT_ID && audience === env.OIDC_CLIENT_ID.trim()) {
    throw new Error('APP_TOKEN_AUDIENCE must not be OIDC_CLIENT_ID (an ID token must never be accepted as an app token)');
  }
  return { issuer: issuerRaw.replace(/\/$/, ''), audience, scope };
}

/**
 * Whether people may sign in to /mcp with their own access token: the token settings are on, web
 * sign-in is on with the same issuer (so subjects and groups mean the same), and the audience is
 * the MCP resource URL.
 */
export function mcpUserSignIn(cfg) {
  if (!cfg.web || !cfg.appTokens) return false;
  if (cfg.appTokens.issuer !== cfg.oidcIssuer.replace(/\/$/, '')) return false;
  return /^https?:\/\/[^\s"\\]+$/.test(cfg.appTokens.audience);
}

function required(env, name) {
  const value = env[name];
  if (!value || !value.trim()) throw new Error(`${name} is required`);
  return value.trim();
}

const TENANT_ID = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

/**
 * TENANTS: JSON array of { "id": "...", "domain": "...", "spamThreshold": 5, "retentionDays": 14 }.
 * Every tenant has its own mail domain. Ids are lower-case letters, digits and dashes, and
 * 'default' is reserved for the MAIL_DOMAIN tenant.
 */
export function parseTenants(raw, defaults) {
  const list = JSON.parse(raw);
  if (!Array.isArray(list)) throw new Error('TENANTS must be a JSON array');
  const seen = new Set([defaults.defaultId ?? 'default']);
  const domains = new Set([defaults.domain]);
  return list.map((t) => {
    if (!t || typeof t.id !== 'string' || !TENANT_ID.test(t.id) || t.id === (defaults.defaultId ?? 'default')) {
      throw new Error('each TENANTS entry needs an "id" (a-z, 0-9, dash; not the MAIL_DOMAIN tenant id)');
    }
    if (typeof t.domain !== 'string' || !t.domain) throw new Error(`tenant ${t.id} needs a "domain"`);
    const domain = t.domain.toLowerCase();
    if (seen.has(t.id) || domains.has(domain)) throw new Error(`tenant ${t.id}: id and domain must be unique`);
    seen.add(t.id);
    domains.add(domain);
    return {
      id: t.id,
      domain,
      spamThreshold: t.spamThreshold ?? defaults.spamThreshold,
      retentionDays: t.retentionDays ?? defaults.retentionDays,
      attachmentQuotaBytes: t.attachmentQuotaBytes ?? defaults.attachmentQuotaBytes ?? 0,
    };
  });
}

function nonNegativeInt(env, name, def) {
  if (env[name] === undefined || env[name] === '') return def;
  const n = Number(env[name]);
  if (!Number.isInteger(n) || n < 0) throw new Error(`${name} must be a whole number, 0 or more`);
  return n;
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
 * MCP_TOKENS: JSON array of { "id": "...", "sha256": "<hex of token>", "mailboxes": ["..."], "channel": "optional", "tenant": "optional, default", "view": "optional, full" }.
 * With "channel", the token reads only that channel of its mailboxes.
 * Without "view", or by default, the token gets the reference view (no names, addresses or body; see
 * docs/mcp-personal-data.md). "view": "full" shows names, addresses and message text to whoever holds the token.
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
    if (t.tenant !== undefined && (typeof t.tenant !== 'string' || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(t.tenant))) {
      throw new Error('MCP_TOKENS "tenant" must be a tenant id');
    }
    if (t.view !== undefined && t.view !== 'full') {
      throw new Error('MCP_TOKENS "view" must be "full" or left out');
    }
    return { id: t.id, sha256: t.sha256.toLowerCase(), mailboxes: t.mailboxes.map(String), channel: t.channel, tenant: t.tenant, view: t.view === 'full' ? 'full' : 'refs' };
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
