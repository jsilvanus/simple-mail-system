import { safeType } from './attachments.js';
import { APP_SLUG, newAppKey, newKeyId, hashAppKey, encryptSecret } from './apps.js';
// Read-only web interface and sign-in. Routes:
//   GET  /login, GET /callback      OIDC sign-in (authorization code, PKCE, nonce)
//   POST /logout
//   GET  /lang/:code                sets the interface language (fi default, en available)
//   GET  /                          mailboxes the signed-in person may read
//   GET  /mailbox/:name             messages (optional ?q= search), scoped to the session
//   GET  /message/:id               one message as plain text
//   GET  /static/*, GET /sw.js      assets (no inline script or style anywhere)
//   POST /push/subscribe, /push/unsubscribe, GET /push/key
// Every page sends the strict CSP from html.js. Sessions are signed cookies (session.js).

import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { cookieHeader, parseCookies, readValue, signValue } from './session.js';
import { authorizationUrl, discover, exchangeCode, pkcePair, randomToken, verifyIdToken, remoteJwks } from './oidc.js';
import { CSP, esc, page } from './html.js';
import { LANGS, langFrom, t } from './i18n.js';
import { slugProblem, tenantsOf, validChannel } from './routing.js';
import { parseSenderRef } from './mcp-privacy.js';

const SESSION_TTL = 8 * 60 * 60;
const ERRORS = {
  invalid: 'slugInvalid',
  reserved: 'slugReserved',
  taken: 'slugTaken',
  'has-slug': 'slugHasOne',
  nope: 'slugNoPermission',
};
const TX_TTL = 10 * 60;
const LANG_TTL = 365 * 24 * 60 * 60;
const STATIC = fileURLToPath(new URL('../static/', import.meta.url));
const TYPES = { '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };
// An identity provider's client id: letters, digits, dot, underscore, hyphen.
const CLIENT_ID_PATTERN = '[A-Za-z0-9][A-Za-z0-9._-]{0,99}';
const CLIENT_ID = new RegExp(`^${CLIENT_ID_PATTERN}$`);

/** Mailboxes for a set of group claims, from WEB_GROUP_MAILBOXES. */
export function mailboxesForClaims(claims, cfg) {
  const raw = claims?.[cfg.oidcGroupsClaim];
  const groups = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
  const set = new Set();
  for (const g of groups) for (const m of cfg.webGroupMailboxes[g] ?? []) set.add(m);
  return [...set];
}

/** Tenant entries of a session. Sessions from before tenants existed hold one 'default' entry. */
export function sessionTenants(session, defaultId = 'default') {
  if (!session) return [];
  if (Array.isArray(session.tenants)) return session.tenants;
  return [{ id: defaultId, mailboxes: session.mailboxes ?? [], canReserve: !!session.canReserve }];
}

/** Group claims as a list. */
export function groupsFromClaims(claims, cfg) {
  const raw = claims?.[cfg.oidcGroupsClaim];
  return Array.isArray(raw) ? raw.map(String) : typeof raw === 'string' ? [raw] : [];
}

/**
 * What a signed-in person may access, one entry per tenant they belong to. Used by web sign-in
 * and by MCP sign-in, so both give the same person the same access. An empty list is no access.
 */
export function accessForClaims(claims, cfg) {
  const defaultId = cfg.defaultTenantId ?? 'default';
  const mailboxes = mailboxesForClaims(claims, cfg);
  const groups = groupsFromClaims(claims, cfg);
  const knownTenants = new Set(tenantsOf(cfg).map((x) => x.id));
  // Tenant membership comes from the groups (TENANT_GROUP_PATTERN). Shared mailboxes from
  // WEB_GROUP_MAILBOXES belong to the 'default' tenant.
  const memberOf = new Set();
  for (const g of groups) {
    const m = cfg.tenantGroupPattern?.exec(g);
    if (m && knownTenants.has(m[1])) memberOf.add(m[1]);
  }
  if (mailboxes.length > 0) memberOf.add(defaultId);
  return [...memberOf].map((id) => ({
    id,
    mailboxes: id === defaultId ? mailboxes : [],
    // Any member may reserve an address; SLUG_RESERVE_GROUP ('{tenant}' is replaced) restricts it.
    canReserve: cfg.slugReserveGroup ? groups.includes(cfg.slugReserveGroup.replaceAll('{tenant}', id)) : true,
    // Apps: the admins of a tenant (APP_ADMIN_GROUP, '{tenant}' is replaced).
    appAdmin: cfg.appAdminGroup ? groups.includes(cfg.appAdminGroup.replaceAll('{tenant}', id)) : false,
  }));
}

/** Mailboxes a person reads in one tenant: the shared ones of the entry plus their own address. */
export async function readableMailboxes(entry, sub, tenant, store) {
  return [...new Set([...(entry?.mailboxes ?? []), ...(await store.slugsOwnedBy(sub, tenant))])];
}

/**
 * @returns {Promise<boolean>} true when the request was handled here
 */
export async function handleWeb(req, res, url, ctx) {
  const { cfg, store, web, notifier, readJson, readForm, audit, attachments, appKey, references, showRefs } = ctx;
  // Internal links and redirects carry PUBLIC_URL's path (e.g. /postify); the app sees paths without it.
  const base = cfg.basePath || '';
  const at = (p) => base + p;
  // Cookies live under the app's own path so other apps on the same host never see them.
  const cookiePath = base || '/';
  const ck = (name, value, opts) => cookieHeader(name, value, { path: cookiePath, secure, ...opts });
  const P = (opts) => page({ base, ...opts });
  const cookies = parseCookies(req.headers.cookie);
  const secure = cfg.publicUrl.startsWith('https://');
  const lang = langFrom(cookies.postify_lang);
  const send = (status, html, headers = {}) => {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': CSP, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store', ...headers });
    res.end(html);
    return true;
  };
  const redirect = (location, headers = {}) => {
    res.writeHead(302, { location, 'cache-control': 'no-store', ...headers });
    res.end();
    return true;
  };
  const json = (status, obj) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(obj));
    return true;
  };
  const notFound = () => send(404, P({ title: t(lang, 'notFound'), lang, body: `<h1>${esc(t(lang, 'notFound'))}</h1>` }));
  const session = readValue(cookies.postify_session, cfg.sessionSecret);
  // Shared mailboxes from groups, plus the personal address (slug) this account reserved.
  // A session holds one entry per tenant the person belongs to. The tenant in use is chosen with
  // the postify_tenant cookie (see GET /tenant), and defaults to the first one.
  const defaultId = cfg.defaultTenantId ?? 'default';
  const tenants = sessionTenants(session, defaultId);
  const current = tenants.find((x) => x.id === cookies.postify_tenant) ?? tenants[0] ?? null;
  const tid = current?.id ?? defaultId;
  const tenantRow = tenantsOf(cfg).find((x) => x.id === tid);
  const allowedMailboxes = () => readableMailboxes(current, session.sub, tid, store);
  // The reference the signed-in person's AI assistant uses for a sender (same tenant and viewer as /mcp).
  // Only when MCP sign-in is on; otherwise there is no reference to show.
  const refOf = (m) => (showRefs && session ? references.sender(tid, session.sub, m.from) : null);

  if (req.method === 'GET' && url.pathname.startsWith('/static/')) {
    const name = url.pathname.slice('/static/'.length);
    if (!/^[a-z0-9-]+\.(css|js)$/.test(name)) return notFound();
    return serveFile(res, name, notFound);
  }
  if (req.method === 'GET' && url.pathname === '/sw.js') {
    return serveFile(res, 'sw.js', notFound, { 'service-worker-allowed': `${base}/` });
  }

  if (req.method === 'GET' && url.pathname.startsWith('/lang/')) {
    const code = url.pathname.slice('/lang/'.length);
    if (!LANGS.includes(code)) return notFound();
    return redirect(at('/'), { 'set-cookie': ck('postify_lang', code, { maxAge: LANG_TTL }) });
  }

  if (req.method === 'GET' && url.pathname === '/login') {
    const tx = { state: randomToken(16), nonce: randomToken(16), ...pkcePair() };
    const location = authorizationUrl(web.meta, { clientId: cfg.oidcClientId, redirectUri: `${cfg.publicUrl}/callback`, state: tx.state, nonce: tx.nonce, challenge: tx.challenge });
    return redirect(location, { 'set-cookie': ck('postify_tx', signValue({ state: tx.state, nonce: tx.nonce, verifier: tx.verifier }, cfg.sessionSecret, TX_TTL), { maxAge: TX_TTL }) });
  }

  if (req.method === 'GET' && url.pathname === '/callback') {
    const clear = ck('postify_tx', '', { maxAge: 0 });
    const tx = readValue(cookies.postify_tx, cfg.sessionSecret);
    const failed = (status, extra = {}) => send(status, P({ title: t(lang, 'signInFailed'), lang, body: `<h1>${esc(t(lang, 'signInFailed'))}</h1><p>${esc(t(lang, 'tryAgain'))}</p><p><a href="${at('/login')}">${esc(t(lang, 'signIn'))}</a></p>` }), { 'set-cookie': clear, ...extra });
    if (url.searchParams.has('error') || !tx || tx.state !== url.searchParams.get('state') || !url.searchParams.get('code')) {
      audit({ at: new Date().toISOString(), event: 'login_failed' });
      return failed(400);
    }
    try {
      const tokens = await exchangeCode(web.meta, { code: url.searchParams.get('code'), verifier: tx.verifier, redirectUri: `${cfg.publicUrl}/callback`, clientId: cfg.oidcClientId, clientSecret: cfg.oidcClientSecret });
      const claims = await verifyIdToken(tokens.id_token, { issuer: cfg.oidcIssuer, clientId: cfg.oidcClientId, nonce: tx.nonce, jwks: web.jwks });
      const list = accessForClaims(claims, cfg);
      if (list.length === 0) {
        audit({ at: new Date().toISOString(), event: 'login_no_access' });
        return send(403, P({ title: t(lang, 'noAccessTitle'), lang, body: `<h1>${esc(t(lang, 'noAccessTitle'))}</h1><p>${esc(t(lang, 'noAccessBody'))}</p>` }), { 'set-cookie': clear });
      }
      const token = signValue({ sub: String(claims.sub), tenants: list }, cfg.sessionSecret, SESSION_TTL);
      audit({ at: new Date().toISOString(), event: 'login', tenants: list.length });
      return redirect(at('/'), { 'set-cookie': [clear, ck('postify_session', token, { maxAge: SESSION_TTL })] });
    } catch (err) {
      audit({ at: new Date().toISOString(), event: 'login_failed', name: err?.name ?? 'Error' });
      return failed(400);
    }
  }

  if (req.method === 'POST' && url.pathname === '/logout') {
    return redirect(at('/'), { 'set-cookie': ck('postify_session', '', { maxAge: 0 }) });
  }

  if (req.method === 'GET' && url.pathname === '/push/key') {
    return json(200, { publicKey: notifier.enabled ? cfg.vapidPublicKey : null });
  }

  if (req.method === 'POST' && (url.pathname === '/push/subscribe' || url.pathname === '/push/unsubscribe')) {
    if (!session) return json(401, { error: 'sign in first' });
    if (!sameOrigin(req, cfg.publicUrl)) return json(403, { error: 'bad origin' });
    if (!notifier.enabled) return json(404, { error: 'push is not configured' });
    const body = await readJson(req);
    if (body === null || typeof body.endpoint !== 'string' || !/^https:\/\//.test(body.endpoint) || body.endpoint.length > 2048) {
      return json(400, { error: 'invalid subscription' });
    }
    if (url.pathname === '/push/unsubscribe') {
      await store.deleteSubscription(body.endpoint, session.sub);
      return json(200, { ok: true });
    }
    if (typeof body.keys?.p256dh !== 'string' || typeof body.keys?.auth !== 'string') return json(400, { error: 'invalid keys' });
    await store.saveSubscription({ endpoint: body.endpoint, p256dh: body.keys.p256dh, auth: body.keys.auth, userSub: session.sub, mailboxes: await allowedMailboxes(), tenant: tid });
    return json(201, { ok: true });
  }

  if (req.method === 'GET' && url.pathname === '/tenant') {
    const id = url.searchParams.get('id') ?? '';
    if (!session) return redirect(at('/login'));
    if (!tenants.some((x) => x.id === id)) return redirect(at('/'));
    return redirect(at('/'), { 'set-cookie': ck('postify_tenant', id, { maxAge: LANG_TTL }) });
  }

  if (req.method === 'POST' && (url.pathname === '/address' || url.pathname === '/address/release' || url.pathname === '/channel')) {
    if (!session) return redirect(at('/login'));
    if (!sameOrigin(req, cfg.publicUrl)) return send(403, page({ title: t(lang, 'notFound'), lang, body: `<h1>${esc(t(lang, 'notFound'))}</h1>` }));
    const form = await readForm(req);
    if (!form) return redirect(at('/'));
    if (url.pathname === '/address/release') {
      const [slug] = await store.slugsOwnedBy(session.sub, tid);
      if (slug) await store.releaseSlug(slug, session.sub, tid);
      return redirect(at('/'));
    }
    if (url.pathname === '/address') {
      if (!current?.canReserve) return redirect(at('/?err=nope'));
      const slug = String(form.get('slug') ?? '').trim().toLowerCase();
      const problem = slugProblem(slug, cfg);
      if (problem) return redirect(at(`/?err=${problem}`));
      const result = await store.reserveSlug(slug, session.sub, tid);
      audit({ at: new Date().toISOString(), event: 'slug_reserve', result });
      return redirect(at(result === 'ok' ? '/' : `/?err=${result}`));
    }
    // /channel: mute, unmute, block, unblock. Only the address owner may change a channel.
    const slug = String(form.get('slug') ?? '');
    const channel = String(form.get('channel') ?? '');
    const action = String(form.get('action') ?? '');
    const flags = { mute: { muted: true }, unmute: { muted: false }, block: { blocked: true }, unblock: { blocked: false } }[action];
    if (flags && validChannel(channel) && (await store.slugOwner(slug, tid)) === session.sub) {
      await store.setChannelFlags(slug, channel, flags, tid);
    }
    return redirect(at(`/mailbox/${encodeURIComponent(slug)}?channel=${encodeURIComponent(channel)}`));
  }

  // Apps: the admins of a tenant manage its apps here. A new API key is shown once; a forward secret is never shown.
  const appNotices = ['appBadSlug', 'appBadUrl', 'appNoSecretKey', 'appTaken', 'appAdded', 'appSaved', 'appKeyRevoked', 'appNotFound', 'appClientBadId', 'appClientTaken', 'appClientLinked', 'appClientUnlinked'];
  if (url.pathname === '/apps' || url.pathname.startsWith('/apps/')) {
    if (!session) return redirect(at('/login'));
    if (!current?.appAdmin) return notFound();
    const isPost = req.method === 'POST';
    if (!isPost && url.pathname !== '/apps') return notFound();
    if (isPost && !sameOrigin(req, cfg.publicUrl)) return notFound();
    // Client IDs are only for apps when APP_TOKEN_AUDIENCE is set.
    if (isPost && url.pathname.startsWith('/apps/client') && !cfg.appTokens) return notFound();
    const form = isPost ? await readForm(req) : null;
    if (isPost && !form) return redirect(at('/apps'));
    let notice = url.searchParams.get('n');
    let newKey = null;
    if (isPost) {
      const slug = String(form.get('slug') ?? '').trim().toLowerCase();
      const secret = String(form.get('forwardSecret') ?? '');
      const forwardUrl = String(form.get('forwardUrl') ?? '').trim();
      const urlOk = forwardUrl === '' || /^https?:\/\/\S+$/.test(forwardUrl);
      if (url.pathname === '/apps/add') {
        const name = String(form.get('name') ?? '').trim().slice(0, 80);
        if (!APP_SLUG.test(slug)) notice = 'appBadSlug';
        else if (!name || !urlOk) notice = 'appBadUrl';
        else if (secret && !appKey) notice = 'appNoSecretKey';
        else notice = (await store.appAdd(tid, slug, { name, forwardUrl, forwardSecretEnc: secret ? encryptSecret(secret, appKey) : '' })) === 'ok' ? 'appAdded' : 'appTaken';
      } else if (url.pathname === '/apps/forward') {
        const app = await store.appGet(slug, tid);
        if (!app) notice = 'appNotFound';
        else if (!urlOk) notice = 'appBadUrl';
        else if (secret && !appKey) notice = 'appNoSecretKey';
        else {
          await store.appSetForward(tid, slug, forwardUrl, secret ? encryptSecret(secret, appKey) : app.forwardSecretEnc);
          notice = 'appSaved';
        }
      } else if (url.pathname === '/apps/key') {
        if (!(await store.appGet(slug, tid))) notice = 'appNotFound';
        else {
          newKey = newAppKey();
          const label = String(form.get('label') ?? '').trim().slice(0, 60) || 'key';
          await store.appKeyAdd(tid, slug, { id: newKeyId(), hash: hashAppKey(newKey), label });
          notice = null;
        }
      } else if (url.pathname === '/apps/key/revoke') {
        notice = (await store.appKeyRevoke(tid, slug, String(form.get('id') ?? ''))) ? 'appKeyRevoked' : 'appNotFound';
      } else if (url.pathname === '/apps/client') {
        const clientId = String(form.get('clientId') ?? '').trim();
        if (!CLIENT_ID.test(clientId)) notice = 'appClientBadId';
        else {
          const result = await store.appClientLink(tid, slug, clientId);
          notice = { ok: 'appClientLinked', taken: 'appClientTaken', 'not-found': 'appNotFound' }[result];
        }
      } else if (url.pathname === '/apps/client/unlink') {
        const clientId = String(form.get('clientId') ?? '').trim();
        notice = (await store.appClientUnlink(tid, slug, clientId)) ? 'appClientUnlinked' : 'appNotFound';
      } else {
        return notFound();
      }
      audit({ at: new Date().toISOString(), event: 'app_admin', action: url.pathname, tenant: tid });
      if (!newKey) return redirect(at('/apps' + (notice ? '?n=' + encodeURIComponent(notice) : '')));
    }
    const apps = await store.appList(tid);
    const items = [];
    for (const a of apps) {
      const keys = await store.appKeysFor(tid, a.slug);
      const slugField = `<input type="hidden" name="slug" value="${esc(a.slug)}">`;
      const clientsBox = cfg.appTokens
        ? `<h3>${esc(t(lang, 'appClientsTitle'))}</h3>
<p class="muted">${esc(t(lang, 'appClientsHelp'))}</p>
<ul>${(await store.appClientsFor(tid, a.slug)).map((c) => `<li><code>${esc(c.clientId)}</code> <span class="muted">${esc(c.createdAt.slice(0, 16).replace('T', ' '))}</span> <form method="post" action="${at('/apps/client/unlink')}" class="inline">${slugField}<input type="hidden" name="clientId" value="${esc(c.clientId)}"><button type="submit">${esc(t(lang, 'appClientUnlink'))}</button></form></li>`).join('') || `<li class="muted">${esc(t(lang, 'appNoClients'))}</li>`}</ul>
<form method="post" action="${at('/apps/client')}" class="inline">${slugField}<label>${esc(t(lang, 'appClientLabel'))} <input name="clientId" maxlength="100" pattern="${CLIENT_ID_PATTERN}" required></label> <button type="submit">${esc(t(lang, 'appClientLink'))}</button></form>`
        : '';
      items.push(`<section>
<h2>${esc(a.name)} <code>${esc(a.slug)}</code></h2>
<p class="muted">${esc(a.forwardUrl || t(lang, 'appNoForward'))}</p>
<form method="post" action="${at('/apps/forward')}">${slugField}<label>${esc(t(lang, 'appForwardUrl'))} <input name="forwardUrl" type="url" value="${esc(a.forwardUrl)}"></label> <label>${esc(t(lang, 'appForwardSecret'))} <input name="forwardSecret" type="password" autocomplete="new-password"></label> <button type="submit">${esc(t(lang, 'appSave'))}</button></form>
<form method="post" action="${at('/apps/key')}" class="inline">${slugField}<label>${esc(t(lang, 'appKeyLabel'))} <input name="label" maxlength="60"></label> <button type="submit">${esc(t(lang, 'appNewKey'))}</button></form>
<ul>${keys.map((k) => `<li>${esc(k.label)} <span class="muted">${esc(k.createdAt.slice(0, 16).replace('T', ' '))}${k.revokedAt ? ` · ${esc(t(lang, 'appRevoked'))}` : ` <form method="post" action="${at('/apps/key/revoke')}" class="inline">${slugField}<input type="hidden" name="id" value="${esc(k.id)}"><button type="submit">${esc(t(lang, 'appRevoke'))}</button></form>`}</span></li>`).join('') || `<li class="muted">${esc(t(lang, 'appNoKeys'))}</li>`}</ul>
${clientsBox}
</section>`);
    }
    const noticeHtml = notice && appNotices.includes(notice) ? `<p class="notice" role="status">${esc(t(lang, notice))}</p>` : '';
    const keyHtml = newKey ? `<div class="notice"><p>${esc(t(lang, 'appKeyOnce'))}</p><p><code>${esc(newKey)}</code></p></div>` : '';
    const body = `<h1>${esc(t(lang, 'appsTitle'))}</h1>
<p>${esc(t(lang, 'appsHelp'))}</p>
${noticeHtml}${keyHtml}${items.join('\n')}
<section>
<h2>${esc(t(lang, 'appAddTitle'))}</h2>
<form method="post" action="${at('/apps/add')}">
<label>${esc(t(lang, 'appSlug'))} <input name="slug" required maxlength="32" pattern="[a-z0-9][a-z0-9-]{0,30}[a-z0-9]"></label>
<label>${esc(t(lang, 'appName'))} <input name="name" required maxlength="80"></label>
<label>${esc(t(lang, 'appForwardUrl'))} <input name="forwardUrl" type="url"></label>
<label>${esc(t(lang, 'appForwardSecret'))} <input name="forwardSecret" type="password" autocomplete="new-password"></label>
<button type="submit">${esc(t(lang, 'appAdd'))}</button>
</form>
</section>`;
    return send(200, P({ title: t(lang, 'appsTitle'), lang, user: true, body }));
  }

  if (req.method !== 'GET') return false;

  if (url.pathname === '/') {
    if (!session) {
      return send(200, P({ title: t(lang, 'signIn'), lang, body: `<h1>${esc(t(lang, 'appName'))}</h1><p>${esc(t(lang, 'loginPrompt'))}</p><p><a class="button" href="${at('/login')}">${esc(t(lang, 'signIn'))}</a></p>` }));
    }
    const owned = await store.slugsOwnedBy(session.sub, tid);
    const rows = [];
    for (const m of [...(current?.mailboxes ?? []), ...owned]) {
      const count = (await store.list({ mailboxes: [m], mailbox: m, limit: 200, tenant: tid })).length;
      rows.push(`<li><a href="${at('/mailbox/' + encodeURIComponent(m))}">${esc(m)}</a> <span class="muted">${esc(t(lang, 'messagesCount', count))}</span></li>`);
    }
    // Several tenants: a switcher. Each link sets the tenant cookie and returns here.
    const appsLink = current?.appAdmin ? `<p><a href="${at('/apps')}">${esc(t(lang, 'appsTitle'))}</a></p>` : '';
    const switcher = tenants.length > 1
      ? `<nav class="tenants" aria-label="${esc(t(lang, 'tenantsTitle'))}"><p>${tenants.map((x) => `<a href="${at('/tenant?id=' + encodeURIComponent(x.id))}" class="chip${x.id === tid ? ' active' : ''}">${esc(x.id)}</a>`).join(' ')}</p></nav>`
      : '';
    const err = url.searchParams.get('err');
    const errorText = err && ERRORS[err] ? `<p class="error">${esc(t(lang, ERRORS[err]))}</p>` : '';
    let addressBox = '';
    if (owned.length) {
      addressBox = `<section class="address"><h2>${esc(t(lang, 'yourAddress'))}</h2><p><code>${esc(owned[0])}@${esc(tenantRow?.domain ?? cfg.domain)}</code></p><p class="muted">${esc(t(lang, 'addressHelp'))}</p><form method="post" action="${at('/address/release')}" class="inline"><button type="submit" class="secondary">${esc(t(lang, 'addressRelease'))}</button></form></section>`;
    } else if (current?.canReserve) {
      addressBox = `<section class="address"><h2>${esc(t(lang, 'reserveTitle'))}</h2><p class="muted">${esc(t(lang, 'reserveHelp', tenantRow?.domain ?? cfg.domain))}</p>${errorText}<form method="post" action="${at('/address')}" class="search"><input type="text" name="slug" required maxlength="32" pattern="[a-z0-9][a-z0-9-]*[a-z0-9]" placeholder="${esc(t(lang, 'slugPlaceholder'))}" aria-label="${esc(t(lang, 'slugLabel'))}"><button type="submit">${esc(t(lang, 'reserve'))}</button></form></section>`;
    }
    const pushBox = notifier.enabled
      ? `<p><button type="button" id="push-enable" hidden data-done="${esc(t(lang, 'notificationsDone'))}" data-denied="${esc(t(lang, 'notificationsDenied'))}" data-unavailable="${esc(t(lang, 'notificationsUnavailable'))}" data-failed="${esc(t(lang, 'notificationsFailed'))}">${esc(t(lang, 'notificationsOn'))}</button> <span id="push-status" class="muted"></span></p>`
      : '';
    return send(200, P({ title: t(lang, 'mailboxes'), lang, user: true, push: notifier.enabled, body: `<h1>${esc(t(lang, 'mailboxes'))}</h1>${switcher}${appsLink}${addressBox}${pushBox}<ul class="mailboxes">${rows.join('')}</ul>` }));
  }

  if (!session) {
    if (url.pathname.startsWith('/mailbox/') || url.pathname.startsWith('/message/')) {
      return redirect(at('/login'));
    }
    return notFound();
  }

  if (url.pathname.startsWith('/mailbox/')) {
    const name = decodeURIComponent(url.pathname.slice('/mailbox/'.length));
    const mailboxes = await allowedMailboxes();
    if (!mailboxes.includes(name)) return notFound();
    const q = (url.searchParams.get('q') ?? '').slice(0, 200);
    // channel: absent = all; "" = inbox only; a name = that channel; an invalid name shows nothing.
    const chParam = url.searchParams.get('channel');
    const channel = chParam === null ? undefined : chParam === '' ? '' : validChannel(chParam) ? chParam : '__none__';
    // A pasted sender reference (sender:XXXXXXXX) lists that sender's messages among the newest 500.
    let items;
    if (showRefs && /^sender:/i.test(q.trim())) {
      const wanted = parseSenderRef(q);
      const recent = wanted === null ? [] : await store.list({ mailboxes: [name], mailbox: name, channel, limit: 500, tenant: tid });
      items = recent.filter((m) => refOf(m) === wanted).slice(0, 100);
    } else {
      items = q
        ? await store.search({ query: q, mailboxes: [name], mailbox: name, channel, limit: 100, tenant: tid })
        : await store.list({ mailboxes: [name], mailbox: name, channel, limit: 100, tenant: tid });
    }
    const isOwner = (await store.slugOwner(name, tid)) === session.sub;
    let channelBox = '';
    if (isOwner) {
      const chans = await store.channelsFor(name, tid);
      const chip = (href, label, active) => `<a href="${at(href)}" class="chip${active ? ' active' : ''}">${esc(label)}</a>`;
      const links = [chip(`/mailbox/${encodeURIComponent(name)}`, t(lang, 'channelAll'), channel === undefined), chip(`/mailbox/${encodeURIComponent(name)}?channel=`, t(lang, 'channelInbox'), channel === '')];
      for (const c of chans) {
        const label = `${c.channel}${c.muted ? ` (${t(lang, 'channelMuted')})` : ''}${c.blocked ? ` (${t(lang, 'channelBlocked')})` : ''}`;
        links.push(chip(`/mailbox/${encodeURIComponent(name)}?channel=${encodeURIComponent(c.channel)}`, label, channel === c.channel));
      }
      let controls = '';
      const current = chans.find((c) => c.channel === channel);
      if (current) {
        const btn = (action, label) => `<button type="submit" name="action" value="${action}" class="secondary">${esc(label)}</button>`;
        controls = `<form method="post" action="${at('/channel')}" class="inline"><input type="hidden" name="slug" value="${esc(name)}"><input type="hidden" name="channel" value="${esc(current.channel)}">${current.muted ? btn('unmute', t(lang, 'channelUnmute')) : btn('mute', t(lang, 'channelMute'))} ${current.blocked ? btn('unblock', t(lang, 'channelUnblock')) : btn('block', t(lang, 'channelBlock'))}</form>`;
      }
      channelBox = `<nav class="channels" aria-label="${esc(t(lang, 'channelsTitle'))}"><h2>${esc(t(lang, 'channelsTitle'))}</h2><p>${links.join(' ')}</p>${controls}</nav>`;
    }
    const refHead = showRefs ? `<th>${esc(t(lang, 'aiReference'))}</th>` : '';
    const rows = items.map((m) => `<tr><td><a href="${at('/message/' + esc(m.id))}">${esc(m.subject || t(lang, 'noSubject'))}</a></td><td>${esc(m.from)}</td><td>${esc(m.receivedAt.slice(0, 16).replace('T', ' '))}</td>${showRefs ? `<td><code class="muted">${esc(refOf(m) ?? '')}</code></td>` : ''}</tr>`).join('');
    const body = `<h1>${esc(name)}${isOwner ? ` <span class="muted">${esc(name)}@${esc(tenantRow?.domain ?? cfg.domain)}</span>` : ''}</h1>
${channelBox}
<form method="get" action="${at('/mailbox/' + encodeURIComponent(name))}" class="search"><input type="search" name="q" value="${esc(q)}" placeholder="${esc(t(lang, 'searchPlaceholder'))}" maxlength="200"><button type="submit">${esc(t(lang, 'search'))}</button></form>
<table><thead><tr><th>${esc(t(lang, 'subject'))}</th><th>${esc(t(lang, 'from'))}</th><th>${esc(t(lang, 'received'))}</th>${refHead}</tr></thead><tbody>${rows || `<tr><td colspan="${showRefs ? 4 : 3}" class="muted">${esc(t(lang, 'noMessages'))}</td></tr>`}</tbody></table>
<p><a href="${at('/')}">${esc(t(lang, 'allMailboxes'))}</a></p>`;
    return send(200, P({ title: name, lang, user: true, body }));
  }

  // Attachment bytes: only after the same access check as the message. Never a presigned URL.
  const attachmentRoute = url.pathname.match(/^\/attachment\/([0-9a-f-]{36})\/(\d{1,3})$/i);
  if (req.method === 'GET' && attachmentRoute) {
    const m = await store.get(attachmentRoute[1], await allowedMailboxes(), tid);
    const att = m?.attachments?.[Number(attachmentRoute[2])];
    if (!att || !attachments) return notFound();
    let bytes;
    try {
      bytes = await attachments.read(att);
    } catch (err) {
      if (err?.name === 'AttachmentPending') return send(409, P({ title: t(lang, 'notFound'), lang, body: `<p>${esc(t(lang, 'attachmentPending'))}</p>` }));
      return notFound();
    }
    res.writeHead(200, {
      'content-type': safeType(att.contentType),
      'content-length': bytes.length,
      'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(att.name || 'file')}`,
      'x-content-type-options': 'nosniff',
      'cache-control': 'private, no-store',
    });
    res.end(bytes);
    return true;
  }

  if (url.pathname.startsWith('/message/')) {
    const id = url.pathname.slice('/message/'.length);
    const m = /^[0-9a-f-]{36}$/i.test(id) ? await store.get(id, await allowedMailboxes(), tid) : null;
    if (!m) return notFound();
    const text = m.text || m.markdown || '';
    const atts = m.attachments.length
      ? `<p class="muted">${esc(t(lang, 'attachments'))}: ${m.attachments.map((a, i) => `<a href="${at('/attachment/' + m.id + '/' + i)}">${esc(a.name || 'file')}</a>`).join(', ')}</p>`
      : '';
    const body = `<article>
<h1>${esc(m.subject || t(lang, 'noSubject'))}</h1>
<dl><dt>${esc(t(lang, 'from'))}</dt><dd>${esc(m.from)}</dd>${refOf(m) ? `<dt>${esc(t(lang, 'aiReference'))}</dt><dd><code class="muted">${esc(refOf(m))}</code></dd>` : ''}<dt>${esc(t(lang, 'to'))}</dt><dd>${esc(m.recipients.join(', '))}</dd><dt>${esc(t(lang, 'received'))}</dt><dd>${esc(m.receivedAt.replace('T', ' ').slice(0, 19))}</dd></dl>
${atts}
<pre class="body">${esc(text)}</pre>
</article>
<p>${esc(t(lang, 'back'))} <a href="${at('/mailbox/' + encodeURIComponent(m.mailbox))}">${esc(m.mailbox)}</a></p>`;
    return send(200, P({ title: m.subject || t(lang, 'noSubject'), lang, user: true, body }));
  }

  return notFound();
}

async function serveFile(res, name, notFound, extra = {}) {
  try {
    const data = await readFile(STATIC + name);
    const type = name.endsWith('.css') ? TYPES['.css'] : TYPES['.js'];
    res.writeHead(200, { 'content-type': type, 'cache-control': 'public, max-age=300', 'x-content-type-options': 'nosniff', ...extra });
    res.end(data);
  } catch {
    notFound();
  }
  return true;
}

/** Origin check for state-changing requests: when an Origin header is sent, it must be ours. */
export function sameOrigin(req, publicUrl) {
  const origin = req.headers.origin;
  if (!origin) return true;
  return origin === new URL(publicUrl).origin;
}

/** Builds the OIDC state the app needs at startup: discovery and JWKS. */
export async function prepareOidc(cfg, fetchImpl = fetch) {
  const meta = await discover(cfg.oidcIssuer, fetchImpl);
  return { meta, jwks: remoteJwks(meta) };
}
