import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { signValue } from '../src/session.js';
import { mailboxesForClaims, prepareOidc } from '../src/web.js';
import { createNotifier } from '../src/push.js';
import { esc, CSP } from '../src/html.js';
import { parseGroupMap, webConfig } from '../src/config.js';
import { startFakeOidc } from './helpers/fake-oidc.js';

const SECRET = 'x'.repeat(40);
const sha = (s) => createHash('sha256').update(s).digest('hex');
const NOW = () => new Date().toISOString();

async function setup({ sender } = {}) {
  const oidc = await startFakeOidc();
  const cfg = {
    domain: 'posti.example.org',
    routes: [{ local: 'example-lists', mailbox: 'example-lists' }],
    spamThreshold: 5,
    brevoWebhookToken: 'tok',
    mcpTokens: [],
    web: true,
    publicUrl: 'http://localhost',
    oidcIssuer: oidc.issuer,
    oidcClientId: oidc.clientId,
    oidcClientSecret: oidc.clientSecret,
    oidcGroupsClaim: 'groups',
    sessionSecret: SECRET,
    webGroupMailboxes: { 'parish-a': ['example-lists'], 'parish-b': ['other-list'] },
    vapid: sender ? { publicKey: 'pub', privateKey: 'priv', subject: 'mailto:ops@example.org' } : null,
    vapidPublicKey: sender ? 'pub' : '',
    vapidPrivateKey: sender ? 'priv' : '',
  };
  const store = new MemoryStore();
  const web = await prepareOidc(cfg);
  const notifier = createNotifier({ store, vapid: cfg.vapid, sender: sender ?? undefined });
  const app = createApp({ cfg, store, web, audit() {}, notifier });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  cfg.publicUrl = `http://localhost:${app.address().port}`;
  const base = `http://127.0.0.1:${app.address().port}`;
  const close = async () => { app.close(); await oidc.close(); };
  return { base, store, oidc, cfg, notifier, close };
}

const cookieOf = (res, name) => {
  const all = res.headers.getSetCookie();
  const hit = all.find((c) => c.startsWith(`${name}=`));
  return hit ? hit.split(';')[0] : null;
};

async function signIn(env, groups = ['parish-a']) {
  const login = await fetch(`${env.base}/login`, { redirect: 'manual' });
  const loc = new URL(login.headers.get('location'));
  const tx = cookieOf(login, 'postify_tx');
  const code = env.oidc.issue({ nonce: loc.searchParams.get('nonce'), challenge: loc.searchParams.get('code_challenge'), groups });
  const cb = await fetch(`${env.base}/callback?code=${code}&state=${loc.searchParams.get('state')}`, { redirect: 'manual', headers: { cookie: tx } });
  return { status: cb.status, session: cookieOf(cb, 'postify_session'), location: cb.headers.get('location') };
}

const msg = (over = {}) => ({
  id: crypto.randomUUID(), providerId: crypto.randomUUID(), mailbox: 'example-lists', from: 'a@x.org',
  recipients: ['example-lists@posti.example.org'], subject: 'Tervehdys', text: 'Moi lista', markdown: '',
  spamScore: 1, quarantined: false, receivedAt: NOW(), sentAt: null, attachments: [], ...over,
});

test('login: PKCE S256, state and nonce are sent; callback signs a session cookie', async () => {
  const env = await setup();
  try {
    const login = await fetch(`${env.base}/login`, { redirect: 'manual' });
    const loc = new URL(login.headers.get('location'));
    assert.equal(loc.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(loc.searchParams.get('scope'), 'openid email profile groups');
    assert.ok(loc.searchParams.get('nonce'));
    const r = await signIn(env);
    assert.equal(r.status, 302);
    assert.equal(r.location, '/');
    assert.match(r.session, /^postify_session=/);
  } finally {
    await env.close();
  }
});

test('callback: wrong state is rejected', async () => {
  const env = await setup();
  try {
    const login = await fetch(`${env.base}/login`, { redirect: 'manual' });
    const tx = cookieOf(login, 'postify_tx');
    const loc = new URL(login.headers.get('location'));
    const code = env.oidc.issue({ nonce: loc.searchParams.get('nonce'), challenge: loc.searchParams.get('code_challenge'), groups: ['parish-a'] });
    const cb = await fetch(`${env.base}/callback?code=${code}&state=forged`, { redirect: 'manual', headers: { cookie: tx } });
    assert.equal(cb.status, 400);
    assert.equal(cookieOf(cb, 'postify_session'), null);
  } finally {
    await env.close();
  }
});

test('callback: a person with no mapped group gets 403, no session', async () => {
  const env = await setup();
  try {
    const r = await signIn(env, ['some-other-group']);
    assert.equal(r.status, 403);
    assert.equal(r.session, null);
  } finally {
    await env.close();
  }
});

test('pages: mailbox list, scoped mailbox, message view, escaped subject and text, strict CSP', async () => {
  const env = await setup();
  try {
    env.store.insert(msg({ subject: '<img src=x onerror=alert(1)>', text: '<script>alert(2)</script> rivi' }));
    env.store.insert(msg({ mailbox: 'other-list', subject: 'Ei sinun' }));
    const session = `postify_session=${signValue({ sub: 'user-1', mailboxes: ['example-lists'] }, SECRET, 3600)}`;

    const home = await fetch(`${env.base}/`, { headers: { cookie: session } });
    const homeHtml = await home.text();
    assert.match(homeHtml, /example-lists/);
    const enHome = await fetch(`${env.base}/`, { headers: { cookie: `${session}; postify_lang=en` } });
    assert.match(await enHome.text(), /Mailboxes/);
    assert.equal(homeHtml.includes('other-list'), false);
    assert.equal(home.headers.get('content-security-policy'), CSP);
    assert.match(homeHtml, /<html lang="fi">/);
    assert.match(homeHtml, /Postilaatikot/);
    assert.match(CSP, /script-src 'self'/);
    assert.equal(CSP.includes('unsafe-inline'), false);

    const box = await fetch(`${env.base}/mailbox/example-lists`, { headers: { cookie: session } });
    const boxHtml = await box.text();
    assert.equal(boxHtml.includes('<img src=x'), false);
    assert.match(boxHtml, /&lt;img src=x onerror=alert\(1\)&gt;/);

    const other = await fetch(`${env.base}/mailbox/other-list`, { headers: { cookie: session } });
    assert.equal(other.status, 404);

    const id = [...env.store.messages.values()].find((m) => m.mailbox === 'example-lists').id;
    const one = await fetch(`${env.base}/message/${id}`, { headers: { cookie: session } });
    const oneHtml = await one.text();
    assert.equal(oneHtml.includes('<script>'), false);
    assert.match(oneHtml, /&lt;script&gt;alert\(2\)/);
    assert.equal(oneHtml.includes('<img'), false);
  } finally {
    await env.close();
  }
});

test('pages: no session means sign-in page, protected pages redirect to login, tampered cookie is ignored', async () => {
  const env = await setup();
  try {
    const home = await fetch(`${env.base}/`);
    assert.match(await home.text(), /Kirjaudu sisään/);
    const box = await fetch(`${env.base}/mailbox/example-lists`, { redirect: 'manual' });
    assert.equal(box.status, 302);
    assert.equal(box.headers.get('location'), '/login');
    const forged = `postify_session=${signValue({ sub: 'x', mailboxes: ['example-lists'] }, 'y'.repeat(40), 3600)}`;
    const home2 = await fetch(`${env.base}/`, { headers: { cookie: forged } });
    assert.match(await home2.text(), /Kirjaudu sisään/);
  } finally {
    await env.close();
  }
});

test('search is scoped to the session mailboxes', async () => {
  const env = await setup();
  try {
    env.store.insert(msg({ subject: 'Lista ilmoittautuu', text: 'kevät' }));
    const session = `postify_session=${signValue({ sub: 'u', mailboxes: ['example-lists'] }, SECRET, 3600)}`;
    const hit = await (await fetch(`${env.base}/mailbox/example-lists?q=ilmoittautuu`, { headers: { cookie: session } })).text();
    assert.match(hit, /Lista ilmoittautuu/);
    const miss = await (await fetch(`${env.base}/mailbox/example-lists?q=nothing-here`, { headers: { cookie: session } })).text();
    assert.equal(miss.includes('Lista ilmoittautuu'), false);
  } finally {
    await env.close();
  }
});

test('push: subscribe needs a session and a same-origin request; new mail sends only the minimal notice', async () => {
  const sent = [];
  const sender = {
    setVapidDetails() {},
    async sendNotification(sub, payload) {
      sent.push({ endpoint: sub.endpoint, payload: JSON.parse(payload) });
      if (sub.endpoint.endsWith('/gone')) { const e = new Error('gone'); e.statusCode = 410; throw e; }
    },
  };
  const env = await setup({ sender });
  try {
    const session = `postify_session=${signValue({ sub: 'user-1', mailboxes: ['example-lists'] }, SECRET, 3600)}`;
    const origin = new URL(env.cfg.publicUrl).origin;
    const body = JSON.stringify({ endpoint: 'https://push.example.org/ok', keys: { p256dh: 'p', auth: 'a' } });
    const post = (headers, b = body) => fetch(`${env.base}/push/subscribe`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: b });
    assert.equal((await post({})).status, 401);
    assert.equal((await post({ origin: 'https://evil.example', cookie: session })).status, 403);
    assert.equal((await post({ origin, cookie: session })).status, 201);
    await post({ origin, cookie: session }, JSON.stringify({ endpoint: 'https://push.example.org/gone', keys: { p256dh: 'p', auth: 'a' } }));

    await env.notifier.newMail('example-lists', () => {});
    // Only title and body go out, and the 410 subscription is removed.
    assert.equal(sent.length, 2);
    for (const s of sent) assert.deepEqual(Object.keys(s.payload).sort(), ['body', 'title']);
    assert.equal(sent[0].payload.body, 'Uutta postia: example-lists');
    assert.equal(JSON.stringify(sent).includes('Tervehdys'), false);
    assert.equal((await env.store.subscriptionsFor('example-lists')).length, 1);
  } finally {
    await env.close();
  }
});

test('helpers: escaping, group mapping, config validation', async () => {
  assert.equal(esc(`<a href="x">'&'</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');
  assert.deepEqual(mailboxesForClaims({ groups: ['parish-a', 'parish-b', 'nope'] }, { oidcGroupsClaim: 'groups', webGroupMailboxes: { 'parish-a': ['m1'], 'parish-b': ['m2', 'm1'] } }).sort(), ['m1', 'm2']);
  assert.deepEqual(mailboxesForClaims({ groups: 'parish-a' }, { oidcGroupsClaim: 'groups', webGroupMailboxes: { 'parish-a': ['m1'] } }), ['m1']);
  assert.throws(() => parseGroupMap('[]'), /JSON object/);
  assert.throws(() => parseGroupMap('{"g": "m"}'), /array/);
  const base = { STORE: 'memory', MAIL_DOMAIN: 'x.org', RETENTION_DAYS: '30', SPAM_THRESHOLD: '5', BREVO_WEBHOOK_TOKEN: 'b' };
  assert.equal(webConfig({}).web, false);
  assert.throws(() => webConfig({ OIDC_ISSUER: 'https://id.example', PUBLIC_URL: 'http://evil.example', OIDC_CLIENT_ID: 'c', SESSION_SECRET: SECRET, WEB_GROUP_MAILBOXES: '{}' }), /https/);
  assert.throws(() => webConfig({ OIDC_ISSUER: 'https://id.example', PUBLIC_URL: 'https://mail.example', OIDC_CLIENT_ID: 'c', SESSION_SECRET: 'short', WEB_GROUP_MAILBOXES: '{}' }), /32/);
  assert.throws(() => webConfig({ VAPID_PUBLIC_KEY: 'p' }), /VAPID_PRIVATE_KEY/);
  assert.ok(base);
});
