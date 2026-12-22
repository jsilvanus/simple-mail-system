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

const SESSION_TTL = 8 * 60 * 60;
const TX_TTL = 10 * 60;
const LANG_TTL = 365 * 24 * 60 * 60;
const STATIC = fileURLToPath(new URL('../static/', import.meta.url));
const TYPES = { '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };

/** Mailboxes for a set of group claims, from WEB_GROUP_MAILBOXES. */
export function mailboxesForClaims(claims, cfg) {
  const raw = claims?.[cfg.oidcGroupsClaim];
  const groups = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
  const set = new Set();
  for (const g of groups) for (const m of cfg.webGroupMailboxes[g] ?? []) set.add(m);
  return [...set];
}

/**
 * @returns {Promise<boolean>} true when the request was handled here
 */
export async function handleWeb(req, res, url, ctx) {
  const { cfg, store, web, notifier, readJson, audit } = ctx;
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
      const mailboxes = mailboxesForClaims(claims, cfg);
      if (mailboxes.length === 0) {
        audit({ at: new Date().toISOString(), event: 'login_no_mailboxes' });
        return send(403, P({ title: t(lang, 'noAccessTitle'), lang, body: `<h1>${esc(t(lang, 'noAccessTitle'))}</h1><p>${esc(t(lang, 'noAccessBody'))}</p>` }), { 'set-cookie': clear });
      }
      const token = signValue({ sub: String(claims.sub), mailboxes }, cfg.sessionSecret, SESSION_TTL);
      audit({ at: new Date().toISOString(), event: 'login', mailboxes: mailboxes.length });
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
    await store.saveSubscription({ endpoint: body.endpoint, p256dh: body.keys.p256dh, auth: body.keys.auth, userSub: session.sub, mailboxes: session.mailboxes });
    return json(201, { ok: true });
  }

  if (req.method !== 'GET') return false;

  if (url.pathname === '/') {
    if (!session) {
      return send(200, P({ title: t(lang, 'signIn'), lang, body: `<h1>${esc(t(lang, 'appName'))}</h1><p>${esc(t(lang, 'loginPrompt'))}</p><p><a class="button" href="${at('/login')}">${esc(t(lang, 'signIn'))}</a></p>` }));
    }
    const rows = [];
    for (const m of session.mailboxes) {
      const count = (await store.list({ mailboxes: [m], mailbox: m, limit: 200 })).length;
      rows.push(`<li><a href="${at('/mailbox/' + encodeURIComponent(m))}">${esc(m)}</a> <span class="muted">${esc(t(lang, 'messagesCount', count))}</span></li>`);
    }
    const pushBox = notifier.enabled
      ? `<p><button type="button" id="push-enable" hidden data-done="${esc(t(lang, 'notificationsDone'))}" data-denied="${esc(t(lang, 'notificationsDenied'))}" data-unavailable="${esc(t(lang, 'notificationsUnavailable'))}" data-failed="${esc(t(lang, 'notificationsFailed'))}">${esc(t(lang, 'notificationsOn'))}</button> <span id="push-status" class="muted"></span></p>`
      : '';
    return send(200, P({ title: t(lang, 'mailboxes'), lang, user: true, push: notifier.enabled, body: `<h1>${esc(t(lang, 'mailboxes'))}</h1>${pushBox}<ul class="mailboxes">${rows.join('')}</ul>` }));
  }

  if (!session) {
    if (url.pathname.startsWith('/mailbox/') || url.pathname.startsWith('/message/')) {
      return redirect(at('/login'));
    }
    return notFound();
  }

  if (url.pathname.startsWith('/mailbox/')) {
    const name = decodeURIComponent(url.pathname.slice('/mailbox/'.length));
    if (!session.mailboxes.includes(name)) return notFound();
    const q = (url.searchParams.get('q') ?? '').slice(0, 200);
    const items = q
      ? await store.search({ query: q, mailboxes: [name], mailbox: name, limit: 100 })
      : await store.list({ mailboxes: [name], mailbox: name, limit: 100 });
    const rows = items.map((m) => `<tr><td><a href="${at('/message/' + esc(m.id))}">${esc(m.subject || t(lang, 'noSubject'))}</a></td><td>${esc(m.from)}</td><td>${esc(m.receivedAt.slice(0, 16).replace('T', ' '))}</td></tr>`).join('');
    const body = `<h1>${esc(name)}</h1>
<form method="get" action="${at('/mailbox/' + encodeURIComponent(name))}" class="search"><input type="search" name="q" value="${esc(q)}" placeholder="${esc(t(lang, 'searchPlaceholder'))}" maxlength="200"><button type="submit">${esc(t(lang, 'search'))}</button></form>
<table><thead><tr><th>${esc(t(lang, 'subject'))}</th><th>${esc(t(lang, 'from'))}</th><th>${esc(t(lang, 'received'))}</th></tr></thead><tbody>${rows || `<tr><td colspan="3" class="muted">${esc(t(lang, 'noMessages'))}</td></tr>`}</tbody></table>
<p><a href="${at('/')}">${esc(t(lang, 'allMailboxes'))}</a></p>`;
    return send(200, P({ title: name, lang, user: true, body }));
  }

  if (url.pathname.startsWith('/message/')) {
    const id = url.pathname.slice('/message/'.length);
    const m = /^[0-9a-f-]{36}$/i.test(id) ? await store.get(id, session.mailboxes) : null;
    if (!m) return notFound();
    const text = m.text || m.markdown || '';
    const atts = m.attachments.length
      ? `<p class="muted">${esc(t(lang, 'attachments'))}: ${m.attachments.map((a) => esc(a.name || 'file')).join(', ')} ${esc(t(lang, 'attachmentsNotShown'))}</p>`
      : '';
    const body = `<article>
<h1>${esc(m.subject || t(lang, 'noSubject'))}</h1>
<dl><dt>${esc(t(lang, 'from'))}</dt><dd>${esc(m.from)}</dd><dt>${esc(t(lang, 'to'))}</dt><dd>${esc(m.recipients.join(', '))}</dd><dt>${esc(t(lang, 'received'))}</dt><dd>${esc(m.receivedAt.replace('T', ' ').slice(0, 19))}</dd></dl>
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
