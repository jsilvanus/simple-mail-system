import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { prepareOidc } from '../src/web.js';
import { createNotifier } from '../src/push.js';
import { webConfig } from '../src/config.js';
import { startFakeOidc } from './helpers/fake-oidc.js';

const SECRET = 'x'.repeat(40);

// The app served under /postify: PUBLIC_URL carries the path, the proxy forwards it unchanged.
async function setupUnderPrefix() {
  const oidc = await startFakeOidc();
  const cfg = {
    domain: 'posti.example.org',
    routes: [],
    spamThreshold: 5,
    brevoWebhookToken: 'tok',
    mcpTokens: [],
    web: true,
    publicUrl: 'http://localhost/postify',
    basePath: '/postify',
    oidcIssuer: oidc.issuer,
    oidcClientId: oidc.clientId,
    oidcClientSecret: oidc.clientSecret,
    oidcGroupsClaim: 'groups',
    sessionSecret: SECRET,
    webGroupMailboxes: { 'parish-a': ['example-lists'] },
    vapid: null,
    vapidPublicKey: '',
    vapidPrivateKey: '',
  };
  const store = new MemoryStore();
  const web = await prepareOidc(cfg);
  const notifier = createNotifier({ store, vapid: null });
  const app = createApp({ cfg, store, web, audit() {}, notifier });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  return { base, oidc, close: async () => { app.close(); await oidc.close(); } };
}

const cookieOf = (res, name) => {
  const hit = res.headers.getSetCookie().find((c) => c.startsWith(`${name}=`));
  return hit ? hit.split(';')[0] : null;
};

test('health check stays at the root, the app answers only under the prefix', async () => {
  const env = await setupUnderPrefix();
  try {
    assert.equal((await fetch(`${env.base}/healthz`)).status, 200);
    assert.equal((await fetch(`${env.base}/`, { redirect: 'manual' })).status, 404);
    assert.equal((await fetch(`${env.base}/login`, { redirect: 'manual' })).status, 404);
    assert.equal((await fetch(`${env.base}/postifyx`, { redirect: 'manual' })).status, 404);
    const home = await fetch(`${env.base}/postify/`);
    assert.equal(home.status, 200);
    const html = await home.text();
    assert.match(html, /href="\/postify\/login"/);
    assert.match(html, /<meta name="postify-base" content="\/postify">/);
    assert.match(html, /href="\/postify\/static\/app\.css"/);
    assert.doesNotMatch(html, /href="\/login"/);
  } finally {
    await env.close();
  }
});

test('login redirects to the provider and the cookies stay on /', async () => {
  const env = await setupUnderPrefix();
  try {
    const res = await fetch(`${env.base}/postify/login`, { redirect: 'manual' });
    assert.equal(res.status, 302);
    assert.ok(res.headers.get('location').startsWith(env.oidc.issuer));
    const tx = res.headers.getSetCookie().find((c) => c.startsWith('postify_tx='));
    assert.ok(tx, 'transaction cookie is named for this app');
    assert.match(tx, /Path=\/postify(;|$)/);
    assert.match(tx, /HttpOnly/);
    assert.match(tx, /SameSite=Lax/);
  } finally {
    await env.close();
  }
});

test('protected pages send anonymous visitors to the prefixed login', async () => {
  const env = await setupUnderPrefix();
  try {
    const res = await fetch(`${env.base}/postify/mailbox/example-lists`, { redirect: 'manual' });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), '/postify/login');
  } finally {
    await env.close();
  }
});

test('language switch and assets work under the prefix', async () => {
  const env = await setupUnderPrefix();
  try {
    const lang = await fetch(`${env.base}/postify/lang/en`, { redirect: 'manual' });
    assert.equal(lang.status, 302);
    assert.equal(lang.headers.get('location'), '/postify/');
    const css = await fetch(`${env.base}/postify/static/app.css`);
    assert.equal(css.status, 200);
    const sw = await fetch(`${env.base}/postify/sw.js`);
    assert.equal(sw.status, 200);
    assert.equal(sw.headers.get('service-worker-allowed'), '/postify/');
  } finally {
    await env.close();
  }
});

test('webConfig accepts a path on PUBLIC_URL and derives basePath', () => {
  const cfg = webConfig({
    STORE: 'memory',
    PUBLIC_URL: 'https://kehitys.example.org/postify/',
    OIDC_ISSUER: 'https://id.example.org',
    OIDC_CLIENT_ID: 'postify',
    SESSION_SECRET: SECRET,
    WEB_GROUP_MAILBOXES: '{"parish-a":["example-lists"]}',
  });
  assert.equal(cfg.basePath, '/postify');
  const root = webConfig({
    STORE: 'memory',
    PUBLIC_URL: 'https://mail.example.org',
    OIDC_ISSUER: 'https://id.example.org',
    OIDC_CLIENT_ID: 'postify',
    SESSION_SECRET: SECRET,
    WEB_GROUP_MAILBOXES: '{"parish-a":["example-lists"]}',
  });
  assert.equal(root.basePath, '');
});
