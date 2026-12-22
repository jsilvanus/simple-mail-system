// Access tokens from an OpenID provider for apps (client credentials, RFC 9068), accepted by /mcp
// when the client is linked to an app on the /apps page. Covers the HTTP path end to end and the
// admin page for linking client IDs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as jose from 'jose';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { createAppTokenVerifier } from '../src/app-tokens.js';
import { appTokensConfig } from '../src/config.js';
import { hashAppKey, newAppKey } from '../src/apps.js';
import { signValue } from '../src/session.js';
import { prepareOidc } from '../src/web.js';
import { startFakeOidc } from './helpers/fake-oidc.js';

const AUD = 'https://postify.test/mcp';
const SECRET = 'x'.repeat(40);
const TENANTS = [{ id: 'default', domain: 'posti.example.org', spamThreshold: 5, retentionDays: 14, attachmentQuotaBytes: 0 }];
const NOTIFIER = { enabled: false, async newMail() {} };
const sha = (s) => createHash('sha256').update(s).digest('hex');
const nowS = () => Math.floor(Date.now() / 1000);
const M1 = '11111111-1111-4111-8111-111111111111';
const M2 = '22222222-2222-4222-8222-222222222222';
const M3 = '33333333-3333-4333-8333-333333333333';

const baseCfg = (over = {}) => ({
  domain: 'posti.example.org', routes: [], spamThreshold: 5, brevoWebhookToken: 'tok', brevoApiKey: '', mcpTokens: [],
  slugMinLength: 3, maxChannelsPerSlug: 50, reservedNames: [], tenants: TENANTS, maxAttachmentBytes: 100, attachmentQuotaBytes: 0,
  appSecretKey: '', appAdminGroup: '', ...over,
});
const message = (id, tenant, mailbox, providerId) => ({
  id, providerId, tenant, mailbox, from: 'a@example.org', recipients: [], subject: 'Ilmoitus', text: 'Teksti', markdown: '',
  attachments: [], receivedAt: new Date().toISOString(), quarantined: false, channel: null,
});

/** An app server with the verifier pointed at the fake provider. `net.down` makes discovery fail. */
async function setup({ mcpTokens = [] } = {}) {
  const oidc = await startFakeOidc();
  const store = new MemoryStore();
  await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: '', forwardSecretEnc: '' });
  assert.equal(await store.appClientLink('default', 'mailer', 'svc-mail'), 'ok');
  const net = { down: false, calls: 0 };
  const fetchImpl = (url, init) => {
    net.calls += 1;
    return net.down ? Promise.reject(new TypeError('fetch failed')) : fetch(url, init);
  };
  const clock = { t: Date.now() };
  const verifier = createAppTokenVerifier({ issuer: oidc.issuer, audience: AUD, scope: 'mail:read', fetchImpl, now: () => clock.t });
  const audits = [];
  const app = createApp({ cfg: baseCfg({ mcpTokens }), store, audit: (e) => audits.push(e), appTokenVerifier: verifier, notifier: NOTIFIER });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  const rpc = (bearer, args = {}) =>
    fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: args } }),
    });
  const listed = async (res) => JSON.parse((await res.json()).result.content[0].text).items.map((m) => m.id);
  const close = async () => {
    app.close();
    await oidc.close();
  };
  return { oidc, store, net, clock, audits, rpc, listed, close };
}

test('a linked client reads only its own app, in its own tenant', async () => {
  const t = await setup();
  try {
    await t.store.insert(message(M1, 'default', 'mailer', 'p1'));
    await t.store.insert(message(M2, 'riihimaki', 'mailer', 'p2'));
    await t.store.insert(message(M3, 'default', 'other', 'p3'));
    const res = await t.rpc(await t.oidc.signAccessToken());
    assert.equal(res.status, 200);
    assert.deepEqual(await t.listed(res), [M1]);
  } finally {
    await t.close();
  }
});

test('an unlinked client is refused, and an unlink takes effect at once', async () => {
  const t = await setup();
  try {
    const stranger = await t.oidc.signAccessToken({ claims: { sub: 'svc-other', client_id: 'svc-other' } });
    assert.equal((await t.rpc(stranger)).status, 401);
    assert.ok(t.audits.some((e) => e.event === 'app_token' && e.result === 'refused' && e.reason === 'unlinked' && e.clientId === 'svc-other'));
    const linked = await t.oidc.signAccessToken();
    assert.equal((await t.rpc(linked)).status, 200);
    assert.equal(await t.store.appClientUnlink('default', 'mailer', 'svc-mail'), true);
    assert.equal((await t.rpc(linked)).status, 401, 'refused after the unlink, with the same token');
  } finally {
    await t.close();
  }
});

test('refused tokens: each check is enforced and each refusal is audited as invalid', async () => {
  const t = await setup();
  try {
    const sign = (o) => t.oidc.signAccessToken(o);
    const other = await jose.generateKeyPair('RS256');
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const unsigned = `${b64({ alg: 'none', typ: 'at+jwt' })}.${b64({ iss: t.oidc.issuer, aud: AUD, sub: 'svc-mail', client_id: 'svc-mail', scope: 'mail:read', iat: nowS(), exp: nowS() + 300 })}.`;
    const cases = {
      'wrong audience': () => sign({ audience: 'https://other.test/mcp' }),
      'wrong issuer': () => sign({ claims: { iss: 'https://evil.example' } }),
      expired: () => sign({ claims: { iat: nowS() - 400, exp: nowS() - 120 } }),
      'iat older than 1 hour': () => sign({ claims: { iat: nowS() - 7200, exp: nowS() + 300 } }),
      'missing scope': () => sign({ claims: { scope: undefined } }),
      'scope prefix (mail:readx)': () => sign({ claims: { scope: 'mail:readx' } }),
      'sub is not client_id (a person token with the scope)': () => sign({ claims: { sub: 'person-1' } }),
      'typ JWT (an ID token)': () => sign({ header: { typ: 'JWT' } }),
      'missing exp': () => sign({ claims: { exp: undefined } }),
      'signature by another key': () => sign({ key: other.privateKey }),
      'alg none': () => unsigned,
      'HS256 keyed with the public key': () => sign({ header: { alg: 'HS256' }, key: new TextEncoder().encode(t.oidc.publicPem) }),
    };
    const before = t.audits.length;
    for (const [name, make] of Object.entries(cases)) {
      const res = await t.rpc(await make());
      assert.equal(res.status, 401, name);
    }
    const refused = t.audits.slice(before).filter((e) => e.event === 'app_token');
    assert.equal(refused.length, Object.keys(cases).length);
    assert.ok(refused.every((e) => e.reason === 'invalid' && e.clientId === undefined), 'no client id in invalid refusals');
  } finally {
    await t.close();
  }
});

test('an unreachable issuer answers 503 with Retry-After, waits 10 s before the next try, then recovers', async () => {
  const t = await setup();
  try {
    const tok = await t.oidc.signAccessToken();
    t.net.down = true;
    const first = await t.rpc(tok);
    assert.equal(first.status, 503);
    assert.equal(first.headers.get('retry-after'), '10');
    const calls = t.net.calls;
    assert.equal((await t.rpc(tok)).status, 503);
    assert.equal(t.net.calls, calls, 'no request during the 10 s wait');
    assert.ok(t.audits.some((e) => e.event === 'app_token' && e.reason === 'unavailable'));
    t.net.down = false;
    t.clock.t += 11_000;
    assert.equal((await t.rpc(tok)).status, 200);
  } finally {
    await t.close();
  }
});

test('junk never causes a request to the issuer', async () => {
  const t = await setup();
  try {
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const junk = [
      'a.b.c',
      `${b64({ alg: 'RS256' })}.${b64({})}.x`,
      await t.oidc.signAccessToken({ claims: { iss: 'https://evil.example' } }),
      await t.oidc.signAccessToken({ audience: 'https://other.test/mcp' }),
      await t.oidc.signAccessToken({ header: { alg: 'HS256' }, key: new TextEncoder().encode('secret') }),
    ];
    const calls = t.net.calls;
    for (const j of junk) assert.equal((await t.rpc(j)).status, 401);
    assert.equal(t.net.calls, calls);
  } finally {
    await t.close();
  }
});

test('app keys and MCP_TOKENS keep working with the feature on', async () => {
  const key = newAppKey();
  const t = await setup({ mcpTokens: [{ id: 'static', sha256: sha('mcp-token-1'), mailboxes: ['mailer'] }] });
  try {
    await t.store.insert(message(M1, 'default', 'mailer', 'p1'));
    assert.deepEqual(await t.listed(await t.rpc('mcp-token-1')), [M1]);
    await t.store.appKeyAdd('default', 'mailer', { id: 'kid-1', hash: hashAppKey(key), label: 'ci' });
    assert.deepEqual(await t.listed(await t.rpc(key)), [M1]);
  } finally {
    await t.close();
  }
});

test('with the feature off, a valid access token is refused like any unknown bearer', async () => {
  const oidc = await startFakeOidc();
  const store = new MemoryStore();
  await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: '', forwardSecretEnc: '' });
  await store.appClientLink('default', 'mailer', 'svc-mail');
  const app = createApp({ cfg: baseCfg(), store, audit() {}, notifier: NOTIFIER });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  try {
    const res = await fetch(`http://127.0.0.1:${app.address().port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${await oidc.signAccessToken()}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(res.status, 401);
  } finally {
    app.close();
    await oidc.close();
  }
});

test('an access token used as the session cookie does not open the web pages', async () => {
  const oidc = await startFakeOidc();
  const store = new MemoryStore();
  await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: '', forwardSecretEnc: '' });
  await store.appClientLink('default', 'mailer', 'svc-mail');
  const webCfg = baseCfg({
    web: true, publicUrl: 'http://localhost', oidcIssuer: oidc.issuer, oidcClientId: oidc.clientId, oidcClientSecret: oidc.clientSecret,
    oidcGroupsClaim: 'groups', sessionSecret: SECRET, webGroupMailboxes: {}, vapid: null, vapidPublicKey: '', vapidPrivateKey: '',
    appTokens: { issuer: oidc.issuer, audience: AUD, scope: 'mail:read' },
  });
  const web = await prepareOidc(webCfg);
  const app = createApp({ cfg: webCfg, store, web, audit() {}, notifier: NOTIFIER });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  const cookie = `postify_session=${await oidc.signAccessToken()}`;
  try {
    for (const path of ['/mailbox/mailer', '/apps']) {
      const res = await fetch(`${base}${path}`, { headers: { cookie }, redirect: 'manual' });
      assert.equal(res.status, 302, path);
      assert.equal(res.headers.get('location'), '/login', path);
    }
  } finally {
    app.close();
    await oidc.close();
  }
});

test('configuration is off unless the audience is set, and is checked at startup', () => {
  assert.equal(appTokensConfig({}), null);
  assert.equal(appTokensConfig({ APP_TOKEN_AUDIENCE: '  ', OIDC_ISSUER: 'https://id.example' }), null);
  assert.deepEqual(appTokensConfig({ APP_TOKEN_AUDIENCE: AUD, OIDC_ISSUER: 'https://id.example/' }), { issuer: 'https://id.example', audience: AUD, scope: 'mail:read' });
  assert.equal(appTokensConfig({ APP_TOKEN_AUDIENCE: AUD, OIDC_ISSUER: 'https://old.example', APP_TOKEN_ISSUER: 'https://id.example' }).issuer, 'https://id.example');
  assert.equal(appTokensConfig({ APP_TOKEN_AUDIENCE: AUD, APP_TOKEN_ISSUER: 'http://127.0.0.1:9000' }).issuer, 'http://127.0.0.1:9000');
  assert.throws(() => appTokensConfig({ APP_TOKEN_AUDIENCE: AUD }), /required/, 'no issuer');
  assert.throws(() => appTokensConfig({ APP_TOKEN_AUDIENCE: AUD, APP_TOKEN_ISSUER: 'http://id.example' }), /https/, 'plain http');
  assert.throws(() => appTokensConfig({ APP_TOKEN_AUDIENCE: AUD, APP_TOKEN_ISSUER: 'not a url' }), /URL/);
  assert.throws(() => appTokensConfig({ APP_TOKEN_AUDIENCE: AUD, OIDC_ISSUER: 'https://id.example', APP_TOKEN_SCOPE: 'mail:read mail:write' }), /whitespace/);
  assert.throws(() => appTokensConfig({ APP_TOKEN_AUDIENCE: AUD, OIDC_ISSUER: 'https://id.example', APP_TOKEN_SCOPE: ' ' }), /whitespace/);
  assert.throws(
    () => appTokensConfig({ APP_TOKEN_AUDIENCE: 'postify-web', OIDC_ISSUER: 'https://id.example', OIDC_CLIENT_ID: 'postify-web' }),
    /OIDC_CLIENT_ID/,
    'an ID token audience is refused',
  );
});

test('memory store: a client links once, unlinks only in its own tenant and app, and needs its app', async () => {
  const store = new MemoryStore();
  await store.appAdd('default', 'mailer', { name: 'M', forwardUrl: '', forwardSecretEnc: '' });
  assert.equal(await store.appClientLink('default', 'missing', 'c1'), 'not-found');
  assert.equal(await store.appClientLink('default', 'mailer', 'c1'), 'ok');
  assert.equal(await store.appClientLink('default', 'mailer', 'c1'), 'taken');
  assert.equal(await store.appClientLink('riihimaki', 'mailer', 'c1'), 'not-found', 'the app must exist in that tenant');
  assert.deepEqual((await store.appClientsFor('default', 'mailer')).map((c) => c.clientId), ['c1']);
  assert.deepEqual(await store.appClientFind('c1'), { tenant: 'default', slug: 'mailer' });
  assert.equal(await store.appClientUnlink('riihimaki', 'mailer', 'c1'), false);
  assert.equal(await store.appClientUnlink('default', 'other', 'c1'), false);
  assert.equal(await store.appClientUnlink('default', 'mailer', 'c1'), true);
  assert.equal(await store.appClientFind('c1'), null);
});

// --- admin page -------------------------------------------------------------------------

async function webSetup({ appTokens = true } = {}) {
  const oidc = await startFakeOidc();
  const store = new MemoryStore();
  await store.appAdd('default', 'mailer', { name: 'Mailer', forwardUrl: '', forwardSecretEnc: '' });
  await store.appAdd('other', 'mailer', { name: 'Other mailer', forwardUrl: '', forwardSecretEnc: '' });
  await store.appClientLink('other', 'mailer', 'svc-in-other');
  const webCfg = baseCfg({
    web: true, publicUrl: 'http://localhost', oidcIssuer: oidc.issuer, oidcClientId: oidc.clientId, oidcClientSecret: oidc.clientSecret,
    oidcGroupsClaim: 'groups', sessionSecret: SECRET, webGroupMailboxes: {}, vapid: null, vapidPublicKey: '', vapidPrivateKey: '',
    appAdminGroup: 'postify-apps-admin', appSecretKey: '',
    ...(appTokens ? { appTokens: { issuer: oidc.issuer, audience: AUD, scope: 'mail:read' } } : {}),
  });
  const web = await prepareOidc(webCfg);
  const app = createApp({ cfg: webCfg, store, web, audit() {}, notifier: NOTIFIER });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  const admin = `postify_session=${signValue({ sub: 'a1', tenants: [{ id: 'default', mailboxes: [], canReserve: true, appAdmin: true }] }, SECRET, 3600)}`;
  const member = `postify_session=${signValue({ sub: 'm1', tenants: [{ id: 'default', mailboxes: ['x'], canReserve: true, appAdmin: false }] }, SECRET, 3600)}`;
  const form = (cookie, path, body, origin) =>
    fetch(`${base}${path}`, {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/x-www-form-urlencoded', ...(origin ? { origin } : {}) },
      body,
      redirect: 'manual',
    });
  const notice = async (res) => new URL(res.headers.get('location'), base).searchParams.get('n');
  const page = async (cookie, n) => (await fetch(`${base}/apps${n ? `?n=${n}` : ''}`, { headers: { cookie } })).text();
  return { store, app, admin, member, form, notice, page, close: async () => { app.close(); await oidc.close(); } };
}

test('admin page: link a client, see it, unlink it; the notices say nothing about other apps', async () => {
  const w = await webSetup();
  try {
    const before = await w.page(w.admin);
    const keyListAt = before.indexOf('<ul>', before.indexOf('action="/apps/key"'));
    assert.ok(keyListAt !== -1 && keyListAt < before.indexOf('Kirjautumispalvelun asiakastunnukset'), 'the key list comes before the client ID heading');
    assert.match(before, /Kirjautumispalvelun asiakastunnukset/);
    const linked = await w.form(w.admin, '/apps/client', 'slug=mailer&clientId=svc-new');
    assert.equal(linked.status, 302);
    assert.equal(await w.notice(linked), 'appClientLinked');
    assert.match(await w.page(w.admin), /svc-new/);
    const again = await w.form(w.admin, '/apps/client', 'slug=mailer&clientId=svc-new');
    assert.equal(await w.notice(again), 'appClientTaken');
    const elsewhere = await w.form(w.admin, '/apps/client', 'slug=mailer&clientId=svc-in-other');
    assert.equal(await w.notice(elsewhere), 'appClientTaken');
    const shown = await w.page(w.admin, 'appClientTaken');
    const text = shown.match(/<p class="notice"[^>]*>([^<]*)<\/p>/)[1];
    assert.equal(text, 'Tunnus on jo liitetty sovellukseen.');
    assert.equal(shown.includes('svc-in-other'), false, 'a taken client is not shown for this app');
    const off = await w.form(w.admin, '/apps/client/unlink', 'slug=mailer&clientId=svc-new');
    assert.equal(await w.notice(off), 'appClientUnlinked');
    assert.deepEqual(await w.store.appClientsFor('default', 'mailer'), []);
  } finally {
    await w.close();
  }
});

test('admin page: a bad client id (with script characters) is refused and never shown raw', async () => {
  const w = await webSetup();
  try {
    const bad = await w.form(w.admin, '/apps/client', 'slug=mailer&clientId=' + encodeURIComponent('<script>alert(1)</script>'));
    assert.equal(await w.notice(bad), 'appClientBadId');
    assert.deepEqual(await w.store.appClientsFor('default', 'mailer'), []);
    const longId = await w.form(w.admin, '/apps/client', 'slug=mailer&clientId=' + 'a'.repeat(101));
    assert.equal(await w.notice(longId), 'appClientBadId');
    assert.equal((await w.page(w.admin, 'appClientBadId')).includes('<script>alert'), false);
  } finally {
    await w.close();
  }
});

test('admin page: members are refused, a client of another tenant cannot be unlinked, a cross-site POST is refused', async () => {
  const w = await webSetup();
  try {
    assert.equal((await w.form(w.member, '/apps/client', 'slug=mailer&clientId=svc-x')).status, 404);
    assert.equal((await w.form(w.admin, '/apps/client', 'slug=mailer&clientId=svc-x', 'https://evil.example')).status, 404);
    assert.deepEqual(await w.store.appClientsFor('default', 'mailer'), []);
    const cross = await w.form(w.admin, '/apps/client/unlink', 'slug=mailer&clientId=svc-in-other');
    assert.equal(await w.notice(cross), 'appNotFound');
    assert.deepEqual((await w.store.appClientsFor('other', 'mailer')).map((c) => c.clientId), ['svc-in-other']);
  } finally {
    await w.close();
  }
});

test('admin page: with the feature off the client paths answer not found and the section is absent', async () => {
  const w = await webSetup({ appTokens: false });
  try {
    assert.equal(await w.page(w.admin).then((h) => h.includes('Kirjautumispalvelun asiakastunnukset')), false);
    assert.equal((await w.form(w.admin, '/apps/client', 'slug=mailer&clientId=svc-x')).status, 404);
    assert.equal((await w.form(w.admin, '/apps/client/unlink', 'slug=mailer&clientId=svc-x')).status, 404);
  } finally {
    await w.close();
  }
});
