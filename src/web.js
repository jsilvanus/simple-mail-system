// Read-only web interface and sign-in. Routes:
//   GET  /login, GET /callback      OIDC sign-in (authorization code, PKCE, nonce)
//   POST /logout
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

const SESSION_TTL = 8 * 60 * 60;
const TX_TTL = 10 * 60;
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
  const secure = cfg.publicUrl.startsWith('https://');
  const session = readValue(parseCookies(req.headers.cookie).pf_session, cfg.sessionSecret);

  if (req.method === 'GET' && url.pathname.startsWith('/static/')) {
    const name = url.pathname.slice('/static/'.length);
    if (!/^[a-z0-9-]+\.(css|js)$/.test(name)) return notFound(send);
    return serveFile(res, name, send);
  }
  if (req.method === 'GET' && url.pathname === '/sw.js') {
    return serveFile(res, 'sw.js', send, { 'service-worker-allowed': '/' });
  }

  if (req.method === 'GET' && url.pathname === '/login') {
    const tx = { state: randomToken(16), nonce: randomToken(16), ...pkcePair() };
    const location = authorizationUrl(web.meta, { clientId: cfg.oidcClientId, redirectUri: `${cfg.publicUrl}/callback`, state: tx.state, nonce: tx.nonce, challenge: tx.challenge });
    return redirect(location, { 'set-cookie': cookieHeader('pf_tx', signValue({ state: tx.state, nonce: tx.nonce, verifier: tx.verifier }, cfg.sessionSecret, TX_TTL), { maxAge: TX_TTL, secure }) });
    return true;
  }

  if (req.method === 'GET' && url.pathname === '/callback') {
    const clear = cookieHeader('pf_tx', '', { maxAge: 0, secure });
    const tx = readValue(parseCookies(req.headers.cookie).pf_tx, cfg.sessionSecret);
    if (url.searchParams.has('error') || !tx || tx.state !== url.searchParams.get('state') || !url.searchParams.get('code')) {
      audit({ at: new Date().toISOString(), event: 'login_failed' });
      send(400, page({ title: 'Sign-in failed', body: '<h1>Sign-in failed</h1><p>Please try again.</p><p><a href="/login">Sign in</a></p>' }), { 'set-cookie': clear });
      return true;
    }
    try {
      const tokens = await exchangeCode(web.meta, { code: url.searchParams.get('code'), verifier: tx.verifier, redirectUri: `${cfg.publicUrl}/callback`, clientId: cfg.oidcClientId, clientSecret: cfg.oidcClientSecret });
      const claims = await verifyIdToken(tokens.id_token, { issuer: cfg.oidcIssuer, clientId: cfg.oidcClientId, nonce: tx.nonce, jwks: web.jwks });
      const mailboxes = mailboxesForClaims(claims, cfg);
      if (mailboxes.length === 0) {
        audit({ at: new Date().toISOString(), event: 'login_no_mailboxes' });
        send(403, page({ title: 'No access', body: '<h1>No mailboxes for this account</h1><p>Ask an administrator to grant access.</p>' }), { 'set-cookie': clear });
        return true;
      }
      const token = signValue({ sub: String(claims.sub), mailboxes }, cfg.sessionSecret, SESSION_TTL);
      audit({ at: new Date().toISOString(), event: 'login', mailboxes: mailboxes.length });
      redirect('/', { 'set-cookie': [clear, cookieHeader('pf_session', token, { maxAge: SESSION_TTL, secure })] });
    } catch (err) {
      audit({ at: new Date().toISOString(), event: 'login_failed', name: err?.name ?? 'Error' });
      send(400, page({ title: 'Sign-in failed', body: '<h1>Sign-in failed</h1><p>Please try again.</p>' }), { 'set-cookie': clear });
    }
    return true;
  }

  if (req.method === 'POST' && url.pathname === '/logout') {
    return redirect('/', { 'set-cookie': cookieHeader('pf_session', '', { maxAge: 0, secure }) });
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
      send(200, page({ title: 'Sign in', body: '<h1>Postify</h1><p>Read mail for your groups.</p><p><a class="button" href="/login">Sign in</a></p>' }));
      return true;
    }
    const rows = [];
    for (const m of session.mailboxes) {
      const count = (await store.list({ mailboxes: [m], mailbox: m, limit: 200 })).length;
      rows.push(`<li><a href="/mailbox/${encodeURIComponent(m)}">${esc(m)}</a> <span class="muted">${count} message${count === 1 ? '' : 's'}</span></li>`);
    }
    const pushBox = notifier.enabled ? '<p><button type="button" id="push-enable" hidden>Turn on notifications</button> <span id="push-status" class="muted"></span></p>' : '';
    send(200, page({ title: 'Mailboxes', user: true, push: notifier.enabled, body: `<h1>Mailboxes</h1>${pushBox}<ul class="mailboxes">${rows.join('')}</ul>` }));
    return true;
  }

  if (!session) {
    if (url.pathname.startsWith('/mailbox/') || url.pathname.startsWith('/message/')) {
      redirect('/login');
      return true;
    }
    return notFound(send);
  }

  if (url.pathname.startsWith('/mailbox/')) {
    const name = decodeURIComponent(url.pathname.slice('/mailbox/'.length));
    if (!session.mailboxes.includes(name)) return notFound(send);
    const q = (url.searchParams.get('q') ?? '').slice(0, 200);
    const items = q
      ? await store.search({ query: q, mailboxes: [name], mailbox: name, limit: 100 })
      : await store.list({ mailboxes: [name], mailbox: name, limit: 100 });
    const rows = items.map((m) => `<tr><td><a href="/message/${esc(m.id)}">${esc(m.subject || '(no subject)')}</a></td><td>${esc(m.from)}</td><td>${esc(m.receivedAt.slice(0, 16).replace('T', ' '))}</td></tr>`).join('');
    const body = `<h1>${esc(name)}</h1>
<form method="get" action="/mailbox/${encodeURIComponent(name)}" class="search"><input type="search" name="q" value="${esc(q)}" placeholder="Search subject and text" maxlength="200"><button type="submit">Search</button></form>
<table><thead><tr><th>Subject</th><th>From</th><th>Received (UTC)</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="muted">No messages.</td></tr>'}</tbody></table>
<p><a href="/">All mailboxes</a></p>`;
    send(200, page({ title: name, user: true, body }));
    return true;
  }

  if (url.pathname.startsWith('/message/')) {
    const id = url.pathname.slice('/message/'.length);
    const m = /^[0-9a-f-]{36}$/i.test(id) ? await store.get(id, session.mailboxes) : null;
    if (!m) return notFound(send);
    const text = m.text || m.markdown || '';
    const atts = m.attachments.length ? `<p class="muted">Attachments: ${m.attachments.map((a) => esc(a.name || 'file')).join(', ')} (not shown here)</p>` : '';
    const body = `<article>
<h1>${esc(m.subject || '(no subject)')}</h1>
<dl><dt>From</dt><dd>${esc(m.from)}</dd><dt>To</dt><dd>${esc(m.recipients.join(', '))}</dd><dt>Received (UTC)</dt><dd>${esc(m.receivedAt.replace('T', ' ').slice(0, 19))}</dd></dl>
${atts}
<pre class="body">${esc(text)}</pre>
</article>
<p><a href="/mailbox/${encodeURIComponent(m.mailbox)}">Back to ${esc(m.mailbox)}</a></p>`;
    send(200, page({ title: m.subject || 'Message', user: true, body }));
    return true;
  }

  return notFound(send);
}

function notFound(send) {
  send(404, page({ title: 'Not found', body: '<h1>Not found</h1>' }));
  return true;
}

async function serveFile(res, name, send, extra = {}) {
  try {
    const data = await readFile(STATIC + name);
    const type = name.endsWith('.css') ? TYPES['.css'] : name.endsWith('.js') ? TYPES['.js'] : 'text/javascript; charset=utf-8';
    res.writeHead(200, { 'content-type': type, 'cache-control': 'public, max-age=300', 'x-content-type-options': 'nosniff', ...extra });
    res.end(data);
  } catch {
    notFound(send);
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
