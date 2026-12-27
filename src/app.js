// HTTP app: Brevo inbound webhook, MCP endpoint, health check.
// Uses node:http only, so there are no runtime dependencies.

import { createServer } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { checkBearer, handleWebhook } from './brevo.js';
import { normalizeItem } from './normalize.js';
import { resolveTargets } from './routing.js';
import { authenticate, handleRpc, isAnonymousRequest } from './mcp.js';
import { forwardMessage } from './forward.js';
import { downloadAttachment, copyAttachment, readAttachment } from './attachments.js';
import { accessForClaims, handleWeb, readableMailboxes } from './web.js';
import { mcpUserSignIn } from './config.js';
import { SCOPE } from './oidc.js';
import { decryptSecret, hashAppKey, secretKeyOf } from './apps.js';
import { AppTokenError, createAppTokenVerifier, isUserToken } from './app-tokens.js';
import { createReferences } from './mcp-privacy.js';

const MAX_BODY = 5 * 1024 * 1024;
const MAX_SMALL_JSON = 16 * 1024;
const NO_PUSH = { enabled: false, async newMail() {} };
// A three-segment compact JWS (the signature may be empty, so alg none is refused by the verifier, not here).
const JWT_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;
const MAX_JWT_LENGTH = 8192;

/** Default audit sink: one JSON line per event. Never bodies or addresses. */
export const stdoutAudit = (e) => process.stdout.write(`${JSON.stringify({ audit: e })}\n`);

/**
 * @param {{ cfg: any, store: any, audit?: (e: object) => void }} deps
 */
export function createApp({ cfg, store, audit = stdoutAudit, forward = forwardMessage, attachmentFetch = downloadAttachment, notifier = NO_PUSH, web = null, objects = null, appTokenVerifier = cfg.appTokens ? createAppTokenVerifier(cfg.appTokens) : null }) {
  const fetchAttachment = cfg.brevoApiKey ? (token) => attachmentFetch({ token, apiKey: cfg.brevoApiKey, maxBytes: cfg.maxAttachmentBytes }) : null;
  const attachmentReader = { read: (att) => readAttachment({ att, objects, fetchAttachment }) };
  const appKey = secretKeyOf(cfg.appSecretKey);
  // Sender references (see mcp-privacy.js): keyed from the server secret, or a random key per process
  // when there is none (then references change on restart).
  const references = createReferences(cfg.sessionSecret || randomBytes(32));
  // An app's mail goes to the app, signed with the app's own secret. The channel is in the message;
  // what a channel means is up to the app. Personal slugs without an app return null here.
  const forwardToApp = async (slug, tenantId, copy) => {
    if (!appKey) return;
    const app = await store.appGet(slug, tenantId);
    if (!app?.forwardUrl || !app.forwardSecretEnc) return;
    const route = { url: app.forwardUrl, keyId: slug, secret: decryptSecret(app.forwardSecretEnc, appKey) };
    await forward(route, { mailbox: slug, message: publicMessage(copy) }, { audit });
  };
  // An app's API key reads only that app's mail over MCP. Looked up by hash; never stored in clear.
  const appKeyToken = async (header) => {
    const m = /^Bearer (pa_[A-Za-z0-9_-]{20,})$/.exec(typeof header === 'string' ? header : '');
    if (!m) return null;
    const k = await store.appKeyFind(hashAppKey(m[1]));
    return k ? { id: `app:${k.slug}`, tenant: k.tenant, mailboxes: [k.slug], channel: undefined, view: 'full' } : null;
  };
  const users = mcpUserSignIn(cfg);
  // A person signed in with their own access token reads what the web pages show them: the same
  // group mapping, plus their own address, per tenant. Groups come from the token, else userinfo.
  const userToken = async (jwt) => {
    const refuse = (reason) => {
      audit({ at: new Date().toISOString(), event: 'user_token', result: 'refused', reason });
      return { refused: reason };
    };
    let access;
    let sub;
    try {
      let claims = await appTokenVerifier.verifyUser(jwt);
      sub = claims.sub;
      if (claims[cfg.oidcGroupsClaim] === undefined) claims = (await appTokenVerifier.userInfo(jwt, sub)) ?? {};
      access = accessForClaims(claims, cfg);
    } catch (err) {
      return refuse(err instanceof AppTokenError && err.reason === 'unavailable' ? 'unavailable' : 'invalid');
    }
    if (access.length === 0) return refuse('no_access');
    // Reference view: the person's own address is listed apart, so 'self' can name it.
    const scopes = [];
    for (const entry of access) {
      const own = await store.slugsOwnedBy(sub, entry.id);
      scopes.push({ tenant: entry.id, mailboxes: await readableMailboxes(entry, sub, entry.id, store), own });
    }
    return { token: { id: `user:${sub}`, view: 'refs', viewer: sub, scopes, channel: undefined } };
  };
  // An app's client (identity provider, client credentials) reads only the app's mail, like an app key.
  // The link is looked up on each request, so an unlink takes effect at once. Only a JWT-shaped bearer is tried.
  const appClientToken = async (header) => {
    if (!appTokenVerifier) return null;
    const m = /^Bearer (\S+)$/.exec(typeof header === 'string' ? header : '');
    if (!m || m[1].length > MAX_JWT_LENGTH || !JWT_SHAPE.test(m[1])) return null;
    if (users && isUserToken(m[1])) return userToken(m[1]);
    let clientId;
    try {
      ({ clientId } = await appTokenVerifier.verify(m[1]));
    } catch (err) {
      const reason = err instanceof AppTokenError && err.reason === 'unavailable' ? 'unavailable' : 'invalid';
      audit({ at: new Date().toISOString(), event: 'app_token', result: 'refused', reason });
      return { refused: reason };
    }
    const link = await store.appClientFind(clientId);
    if (!link) {
      audit({ at: new Date().toISOString(), event: 'app_token', result: 'refused', reason: 'unlinked', clientId });
      return { refused: 'unlinked' };
    }
    return { token: { id: `client:${clientId}`, tenant: link.tenant, mailboxes: [link.slug], channel: undefined, view: 'full' } };
  };
  // With object storage, each attachment of a visible copy is queued for copying (state 'pending').
  // Quarantined copies are never shown, so they are not copied.
  const withCopyState = (attachments, visible) =>
    attachments.map((a) => (visible && objects && fetchAttachment && a.downloadToken ? { ...a, state: 'pending' } : a));
  const scheduleCopies = (id, tenantId, tenant, attachments) => {
    attachments.forEach((a, index) => {
      if (a.state !== 'pending') return;
      copyAttachment({ tenant: tenantId, msgId: id, index, att: a, store, objects, fetchAttachment, maxBytes: cfg.maxAttachmentBytes, quotaBytes: tenant.attachmentQuotaBytes ?? 0 })
        .catch((err) => audit({ at: new Date().toISOString(), event: 'attachment_copy_error', name: err?.name ?? 'Error' }));
    });
  };
  const handleInbound = async (msg) => {
    const byTenant = await resolveTargets(msg.recipients, cfg, store);
    if (byTenant.size === 0) {
      audit({ at: new Date().toISOString(), event: 'inbound', result: 'dropped' });
      return { status: 'dropped' };
    }
    const results = [];
    let copies = 0;
    for (const [tenantId, target] of byTenant) {
      const { tenant } = target;
      const quarantined = msg.spamScore !== null && msg.spamScore > tenant.spamThreshold;
      for (const mailbox of target.shared) {
        copies += 1;
        // Each copy gets its own server id; the dedupe key is (tenant, mailbox, providerId).
        const id = randomUUID();
        const attachments = withCopyState(msg.attachments, !quarantined);
        const result = await store.insert({ ...msg, id, tenant: tenantId, mailbox, quarantined, channel: null, attachments });
        if (result === 'stored') scheduleCopies(id, tenantId, tenant, attachments);
        const route = cfg.routes.find((r) => r.mailbox === mailbox && r.forward);
        if (result === 'stored' && route && !quarantined) {
          // Fire and forget: the message is already stored, so Brevo gets its 200 now.
          Promise.resolve()
            .then(() =>
              forward(
                { url: route.forward, keyId: route.keyId, secret: route.secret },
                { mailbox, message: publicMessage({ ...msg, id, mailbox, channel: null }) },
                { audit },
              ),
            )
            .catch(() => {});
        }
        if (result === 'stored' && !quarantined) {
          notifier.newMail(mailbox, audit, tenantId).catch(() => {});
        }
        results.push(result);
      }
      // Personal addresses: one copy per slug, in the first admitted channel among its recipients.
      for (const [slug, candidates] of target.personal) {
        copies += 1;
        const pick = await pickChannel(slug, candidates, tenantId, tenant);
        if (!pick) {
          audit({ at: new Date().toISOString(), event: 'inbound', result: 'blocked' });
          continue;
        }
        const id = randomUUID();
        const attachments = withCopyState(msg.attachments, !quarantined);
        const result = await store.insert({ ...msg, id, tenant: tenantId, mailbox: slug, quarantined, channel: pick.channel, attachments });
        if (result === 'stored') scheduleCopies(id, tenantId, tenant, attachments);
        if (result === 'stored' && !quarantined) {
          forwardToApp(slug, tenantId, { ...msg, id, mailbox: slug, channel: pick.channel, attachments }).catch(() => {});
        }
        if (result === 'stored' && !quarantined && !pick.muted) {
          notifier.newMail(slug, audit, tenantId).catch(() => {});
        }
        results.push(result);
      }
    }
    audit({ at: new Date().toISOString(), event: 'inbound', copies, result: results.includes('stored') ? 'stored' : results.length ? 'duplicate' : 'dropped' });
    if (results.length === 0) return { status: 'dropped' };
    return { status: results.includes('stored') ? 'stored' : 'duplicate' };
  };

  /**
   * Chooses where a slug's copy goes. A blocked channel drops it (unless the plain address
   * was also a recipient); a full channel list falls back to the inbox.
   * @returns {Promise<{channel: string|null, muted: boolean}|null>} null = drop
   */
  const pickChannel = async (slug, candidates, tenantId, tenant) => {
    const max = cfg.maxChannelsPerSlug ?? 50;
    let inbox = candidates.some((c) => c.channel === null);
    for (const c of candidates) {
      if (c.channel === null) continue;
      const r = await store.admitChannel(slug, c.channel, { max, tenant: tenantId });
      if (r.status === 'ok') return { channel: c.channel, muted: r.muted };
      if (r.status === 'full') inbox = true;
    }
    return inbox ? { channel: null, muted: false } : null;
  };

  const readJson = async (req) => {
    const raw = await readBody(req, MAX_SMALL_JSON);
    if (raw === null) return null;
    try {
      const v = JSON.parse(raw);
      return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
    } catch {
      return null;
    }
  };

  const readForm = async (req) => {
    const raw = await readBody(req, MAX_SMALL_JSON);
    return raw === null ? null : new URLSearchParams(raw);
  };

  const base = cfg.basePath || '';
  // RFC 9728 protected resource metadata, so MCP clients can find the issuer. The standard place is
  // at the host root with the resource's path appended; the copy under the app's own path (the one
  // named in WWW-Authenticate) is reachable when a proxy only passes that path on.
  const metadataPaths = users
    ? new Set([`/.well-known/oauth-protected-resource${base}/mcp`, `${base}/.well-known/oauth-protected-resource/mcp`])
    : new Set();
  const challenge = users ? `Bearer resource_metadata="${cfg.publicUrl}/.well-known/oauth-protected-resource/mcp"` : 'Bearer';
  return createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/healthz') {
        return send(res, 200, { ok: true });
      }
      if (req.method === 'GET' && metadataPaths.has(req.url)) {
        return send(res, 200, {
          resource: cfg.appTokens.audience,
          authorization_servers: [cfg.appTokens.issuer],
          scopes_supported: SCOPE.split(' '),
          bearer_methods_supported: ['header'],
        });
      }
      if (base) {
        // The app lives under PUBLIC_URL's path (e.g. /postify). Anything outside it is 404.
        const raw = req.url;
        if (raw !== base && !raw.startsWith(`${base}/`) && !raw.startsWith(`${base}?`)) {
          return send(res, 404, { error: 'not found' });
        }
        const rest = raw.slice(base.length);
        req.url = rest === '' ? '/' : rest.startsWith('/') ? rest : `/${rest}`;
      }
      if (cfg.web && web) {
        const url = new URL(req.url, 'http://localhost');
        if (await handleWeb(req, res, url, { cfg, store, web, notifier, readJson, readForm, audit, attachments: attachmentReader, appKey, references, showRefs: users })) return;
      }
      if (req.url === '/brevo/inbound') {
        if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' }, { Allow: 'POST' });
        if (!checkBearer(req.headers.authorization, cfg.brevoWebhookToken)) {
          return send(res, 401, { error: 'unauthorized' });
        }
        const raw = await readBody(req);
        if (raw === null) return send(res, 413, { error: 'body too large' }, { Connection: 'close' });
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return send(res, 400, { error: 'invalid JSON' });
        }
        const out = await handleWebhook(body, normalizeItem, handleInbound, audit);
        return send(res, out.status, out.body);
      }
      if (req.url === '/mcp') {
        if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' }, { Allow: 'POST' });
        // A request with no Authorization header at all may use only the anonymous methods (see
        // mcp.js); anything else, and any request that sends a header, needs a valid token as before.
        const anonymous = req.headers.authorization === undefined;
        let token = null;
        if (!anonymous) {
          token = authenticate(req.headers.authorization, cfg.mcpTokens) ?? (await appKeyToken(req.headers.authorization));
          if (!token) {
            const client = await appClientToken(req.headers.authorization);
            if (client?.refused === 'unavailable') return send(res, 503, { error: 'temporarily unavailable' }, { 'Retry-After': '10' });
            if (client?.refused === 'no_access') return send(res, 403, { error: 'forbidden' });
            token = client?.token ?? null;
          }
          if (!token) return send(res, 401, { error: 'unauthorized' }, { 'WWW-Authenticate': challenge });
        }
        const raw = await readBody(req);
        if (raw === null) return send(res, 413, { error: 'body too large' }, { Connection: 'close' });
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          if (anonymous) return send(res, 401, { error: 'unauthorized' }, { 'WWW-Authenticate': challenge });
          return send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
        }
        if (anonymous && !isAnonymousRequest(body)) return send(res, 401, { error: 'unauthorized' }, { 'WWW-Authenticate': challenge });
        // An anonymous request has no token: it never reaches the store or the audit log.
        const out = anonymous
          ? await handleRpc(body, { token: null, store: null, audit: () => {} })
          : await handleRpc(body, { token, store, audit, attachments: attachmentReader, references, webUrl: cfg.web ? cfg.publicUrl : '' });
        if (out === null || (Array.isArray(out) && out.length === 0)) {
          res.writeHead(202);
          return res.end();
        }
        return send(res, 200, out);
      }
      send(res, 404, { error: 'not found' });
    } catch (err) {
      audit({ at: new Date().toISOString(), event: 'error', name: err?.name ?? 'Error' });
      // Brevo gets 429 (retried), never 5xx (discarded). Other callers get 500.
      if (req.url === '/brevo/inbound') return send(res, 429, { error: 'temporarily unavailable' });
      send(res, 500, { error: 'internal' });
    }
  });
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}

/** What an app receives: no internal fields, no download tokens. */
export function publicMessage(m) {
  return {
    id: m.id,
    providerId: m.providerId,
    from: m.from,
    recipients: m.recipients,
    subject: m.subject,
    text: m.text,
    markdown: m.markdown,
    spamScore: m.spamScore,
    receivedAt: m.receivedAt,
    sentAt: m.sentAt,
    attachments: m.attachments.map((a) => ({ name: a.name, contentType: a.contentType, size: a.size })),
    channel: m.channel ?? null,
  };
}

/** Resolves null when the body exceeds the limit. The rest is drained without buffering. */
function readBody(req, limit = MAX_BODY) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooLarge) return;
      size += c.length;
      if (size > limit) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(tooLarge ? null : Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
