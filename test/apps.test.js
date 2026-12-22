import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { encryptSecret, decryptSecret, secretKeyOf, newAppKey, hashAppKey, APP_SLUG } from '../src/apps.js';
import { startFakeOidc } from './helpers/fake-oidc.js';
import { prepareOidc } from '../src/web.js';
import { signValue } from '../src/session.js';

const KEY_B64 = randomBytes(32).toString('base64');
const SECRET = 'x'.repeat(40);
const TENANTS = [{ id: 'default', domain: 'posti.example.org', spamThreshold: 5, retentionDays: 14, attachmentQuotaBytes: 0 }];
const cfg = (over = {}) => ({
  domain: 'posti.example.org', routes: [], webGroupMailboxes: {}, spamThreshold: 5, brevoWebhookToken: 'tok', brevoApiKey: '',
  mcpTokens: [], slugMinLength: 3, maxChannelsPerSlug: 50, reservedNames: [], tenants: TENANTS, maxAttachmentBytes: 100,
  attachmentQuotaBytes: 0, appSecretKey: KEY_B64, appAdminGroup: 'parish/default/postify-apps', ...over,
});
const inboundBody = (to, id, extra = {}) => JSON.stringify({ items: [{ MessageId: id, From: 'a@example.org', To: [to], Subject: 'Ilmoitus', RawTextBody: 'Teksti', SpamScore: 0, ...extra }] });

test('forward secrets are encrypted, not stored in clear; the key must be 32 bytes', () => {
  const key = secretKeyOf(KEY_B64);
  const enc = encryptSecret('super-secret', key);
  assert.equal(enc.includes('super-secret'), false);
  assert.equal(decryptSecret(enc, key), 'super-secret');
  assert.throws(() => decryptSecret(enc, secretKeyOf(randomBytes(32).toString('base64'))));
  assert.equal(secretKeyOf(''), null);
  assert.equal(secretKeyOf(randomBytes(16).toString('base64')), null);
});

test('app keys are shown once and stored only as a hash; app slugs are shaped like personal slugs', () => {
  const k = newAppKey();
  assert.match(k, /^pa_[A-Za-z0-9_-]{40,}$/);
  assert.notEqual(hashAppKey(k), k);
  assert.equal(APP_SLUG.test('sigma-mail'), true);
  assert.equal(APP_SLUG.test('-bad'), false);
});

test('an app takes a slug that no person has or had; a person cannot reserve an app slug', async () => {
  const store = new MemoryStore();
  assert.equal(await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: '', forwardSecretEnc: '' }), 'ok');
  assert.equal(await store.appAdd('default', 'mailer', { name: 'Again', forwardUrl: '', forwardSecretEnc: '' }), 'taken');
  assert.equal(await store.reserveSlug('mailer', 'u1', 'default'), 'taken', 'people may not take an app slug');
  assert.equal(await store.reserveSlug('kalle', 'u1', 'default'), 'ok');
  assert.equal(await store.appAdd('default', 'kalle', { name: 'K', forwardUrl: '', forwardSecretEnc: '' }), 'taken', 'and an app may not take a person slug');
});

test('mail to an app goes to the app, signed with its secret, with the channel; the app decides', async () => {
  const store = new MemoryStore();
  const key = secretKeyOf(KEY_B64);
  await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: 'https://app.example/in', forwardSecretEnc: encryptSecret('app-secret', key) });
  const sent = [];
  const forward = async (route, payload) => { sent.push({ route, payload }); };
  const app = createApp({ cfg: cfg(), store, forward, audit() {}, notifier: { enabled: false, async newMail() {} } });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  try {
    const r = await fetch(`${base}/brevo/inbound`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer tok' }, body: inboundBody('mailer+kuulutukset@posti.example.org', 'app-1') }).then((x) => x.json());
    assert.equal(r.stored, 1);
    await new Promise((res) => setTimeout(res, 20));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].route.url, 'https://app.example/in');
    assert.equal(sent[0].route.secret, 'app-secret');
    assert.equal(sent[0].route.keyId, 'mailer');
    assert.equal(sent[0].payload.mailbox, 'mailer');
    assert.equal(sent[0].payload.message.channel, 'kuulutukset');
  } finally {
    app.close();
  }
});

test('an app key reads only its own app over MCP; a revoked or unknown key is refused', async () => {
  const store = new MemoryStore();
  const key = secretKeyOf(KEY_B64);
  await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: '', forwardSecretEnc: '' });
  await store.appAdd('default', 'other', { name: 'Other', forwardUrl: '', forwardSecretEnc: '' });
  await store.insert({ id: '66666666-6666-4666-8666-666666666666', providerId: 'k1', tenant: 'default', mailbox: 'mailer', from: 'a', recipients: [], subject: 'Mine', text: 't', markdown: '', attachments: [], receivedAt: new Date().toISOString(), quarantined: false, channel: null });
  await store.insert({ id: '77777777-7777-4777-8777-777777777777', providerId: 'k2', tenant: 'default', mailbox: 'other', from: 'a', recipients: [], subject: 'Theirs', text: 't', markdown: '', attachments: [], receivedAt: new Date().toISOString(), quarantined: false, channel: null });
  const k = newAppKey();
  assert.equal(await store.appKeyAdd('default', 'mailer', { id: 'kid1', hash: hashAppKey(k), label: 'test' }), true);
  assert.equal(JSON.stringify([...store.appKeys.values()]).includes(k), false, 'the key itself is not stored');
  const app = createApp({ cfg: cfg(), store, audit() {}, notifier: { enabled: false, async newMail() {} } });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  const rpc = (bearer) => fetch(`${base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${bearer}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: {} } }) });
  try {
    const ok = await rpc(k);
    assert.equal(ok.status, 200);
    const items = JSON.parse((await ok.json()).result.content[0].text).items;
    assert.deepEqual(items.map((m) => m.id), ['66666666-6666-4666-8666-666666666666']);
    assert.equal(await store.appKeyRevoke('default', 'mailer', 'kid1'), true);
    assert.equal((await rpc(k)).status, 401, 'a revoked key is refused');
    assert.equal((await rpc(newAppKey())).status, 401, 'an unknown key is refused');
  } finally {
    app.close();
  }
  void key;
});

test('admin page: only app admins; a new key is shown once; a cross-site POST is refused', async () => {
  const oidc = await startFakeOidc();
  const store = new MemoryStore();
  await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: '', forwardSecretEnc: '' });
  const webCfg = {
    domain: 'posti.example.org', routes: [], spamThreshold: 5, brevoWebhookToken: 'tok', mcpTokens: [], web: true, publicUrl: 'http://localhost',
    oidcIssuer: oidc.issuer, oidcClientId: oidc.clientId, oidcClientSecret: oidc.clientSecret, oidcGroupsClaim: 'groups', sessionSecret: SECRET,
    webGroupMailboxes: {}, tenants: TENANTS, maxAttachmentBytes: 100, attachmentQuotaBytes: 0, appSecretKey: KEY_B64, appAdminGroup: 'parish/default/postify-apps',
    vapid: null, vapidPublicKey: '', vapidPrivateKey: '',
  };
  const web = await prepareOidc(webCfg);
  const app = createApp({ cfg: webCfg, store, web, audit() {}, notifier: { enabled: false, async newMail() {} } });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  const admin = `postify_session=${signValue({ sub: 'a1', tenants: [{ id: 'default', mailboxes: [], canReserve: true, appAdmin: true }] }, SECRET, 3600)}`;
  const member = `postify_session=${signValue({ sub: 'm1', tenants: [{ id: 'default', mailboxes: ['x'], canReserve: true, appAdmin: false }] }, SECRET, 3600)}`;
  try {
    assert.equal((await fetch(`${base}/apps`, { headers: { cookie: member } })).status, 404, 'members do not see the app page');
    const page = await fetch(`${base}/apps`, { headers: { cookie: admin } });
    assert.equal(page.status, 200);
    assert.match(await page.text(), /mailer/);
    const cross = await fetch(`${base}/apps/key`, { method: 'POST', headers: { cookie: admin, origin: 'https://evil.example', 'content-type': 'application/x-www-form-urlencoded' }, body: 'slug=mailer' });
    assert.equal(cross.status, 404, 'a POST from another origin is refused');
    const made = await fetch(`${base}/apps/key`, { method: 'POST', headers: { cookie: admin, 'content-type': 'application/x-www-form-urlencoded' }, body: 'slug=mailer&label=ci', redirect: 'manual' });
    assert.equal(made.status, 200);
    const shown = (await made.text()).match(/pa_[A-Za-z0-9_-]{40,}/);
    assert.ok(shown, 'the new key is shown on the response');
    const again = await fetch(`${base}/apps`, { headers: { cookie: admin } });
    assert.equal((await again.text()).includes(shown[0]), false, 'and not on later pages');
    const bad = await fetch(`${base}/apps/add`, { method: 'POST', headers: { cookie: admin, 'content-type': 'application/x-www-form-urlencoded' }, body: 'slug=Bad_Slug&name=x', redirect: 'manual' });
    assert.equal(bad.status, 302);
    assert.match(bad.headers.get('location'), /n=appBadSlug/);
  } finally {
    app.close();
    await oidc.close();
  }
});
