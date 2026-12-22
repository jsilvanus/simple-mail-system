import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { handleRpc } from '../src/mcp.js';
import { signValue } from '../src/session.js';
import { loadConfig, parseTenants } from '../src/config.js';
import { sessionTenants } from '../src/web.js';

const SECRET = 'x'.repeat(40);
const sha = (s) => import('node:crypto').then(({ createHash }) => createHash('sha256').update(s).digest('hex'));
const TENANTS = [
  { id: 'default', domain: 'posti.example.org', spamThreshold: 5, retentionDays: 14 },
  { id: 'riihimaki', domain: 'posti.riihimaki.example', spamThreshold: 1, retentionDays: 30 },
];
const baseCfg = (over = {}) => ({
  domain: 'posti.example.org',
  routes: [],
  webGroupMailboxes: {},
  spamThreshold: 5,
  brevoWebhookToken: 'tok',
  mcpTokens: [],
  slugMinLength: 3,
  maxChannelsPerSlug: 50,
  reservedNames: [],
  tenants: TENANTS,
  ...over,
});

async function start(over = {}, web = null) {
  const cfg = baseCfg(over);
  const store = new MemoryStore();
  const app = createApp({ cfg, store, audit() {}, notifier: { enabled: false, async newMail() {} }, web });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  return { cfg, store, base, close: () => app.close() };
}

const inbound = (base, to, id, spamScore = 0) =>
  fetch(`${base}/brevo/inbound`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer tok' },
    body: JSON.stringify({ items: [{ MessageId: id, From: 'a@example.org', To: [to], Subject: 'Tiedote', RawTextBody: 'Teksti', SpamScore: spamScore }] }),
  }).then((r) => r.json());

test('the recipient domain decides the tenant; slugs are unique per tenant only', async () => {
  const env = await start();
  try {
    await env.store.reserveSlug('ilmoitukset', 'u1', 'riihimaki');
    assert.equal(await env.store.reserveSlug('ilmoitukset', 'u2', 'default'), 'ok', 'same name is free in another tenant');
    assert.equal((await inbound(env.base, 'ilmoitukset@posti.riihimaki.example', 'r1')).stored, 1);
    assert.equal((await inbound(env.base, 'ilmoitukset@posti.example.org', 'd1')).stored, 1);

    const riihimaki = await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10, tenant: 'riihimaki' });
    const def = await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10, tenant: 'default' });
    assert.deepEqual(riihimaki.map((m) => m.tenant), ['riihimaki']);
    assert.deepEqual(def.map((m) => m.tenant), ['default']);
    assert.equal(riihimaki[0].id === def[0].id, false);
    // Reads with the wrong tenant see nothing, even with the right mailbox name.
    assert.equal(await env.store.get(riihimaki[0].id, ['ilmoitukset'], 'default'), null);
  } finally {
    env.close();
  }
});

test('an account may reserve one address in each tenant, but not two in one', async () => {
  const store = new MemoryStore();
  assert.equal(await store.reserveSlug('kotiyhteys', 'u1', 'default'), 'ok');
  assert.equal(await store.reserveSlug('toinen', 'u1', 'default'), 'has-slug');
  assert.equal(await store.reserveSlug('kotiyhteys', 'u1', 'riihimaki'), 'ok');
  assert.deepEqual(await store.slugsOwnedBy('u1', 'default'), ['kotiyhteys']);
  assert.deepEqual(await store.slugsOwnedBy('u1', 'riihimaki'), ['kotiyhteys']);
});

test('spam threshold and retention are per tenant', async () => {
  const env = await start();
  try {
    await env.store.reserveSlug('ilmoitukset', 'u1', 'riihimaki');
    await env.store.reserveSlug('ilmoitukset', 'u2', 'default');
    // Score 2: over the riihimaki threshold (1), under the default one (5).
    await inbound(env.base, 'ilmoitukset@posti.riihimaki.example', 's1', 2);
    await inbound(env.base, 'ilmoitukset@posti.example.org', 's2', 2);
    const riihimaki = await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10, tenant: 'riihimaki' });
    const def = await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10, tenant: 'default' });
    assert.equal(riihimaki.length, 0, 'quarantined for riihimaki');
    assert.equal(def.length, 1, 'stored for default');

    // Retention for one tenant leaves the other alone.
    const later = new Date(Date.now() + 20 * 24 * 60 * 60 * 1000);
    // The server passes each tenant's own number of days.
    assert.equal(env.store.purgeExpired(30, later, 'riihimaki'), 0, 'riihimaki keeps 30 days');
    assert.equal(env.store.purgeExpired(14, later, 'default'), 1, 'default keeps 14 days');
  } finally {
    env.close();
  }
});

test('an MCP token reads only its own tenant', async () => {
  const env = await start();
  try {
    await env.store.reserveSlug('ilmoitukset', 'u1', 'riihimaki');
    await env.store.reserveSlug('ilmoitukset', 'u2', 'default');
    await inbound(env.base, 'ilmoitukset@posti.riihimaki.example', 'm1');
    await inbound(env.base, 'ilmoitukset@posti.example.org', 'm2');
    const audit = () => {};
    const tokenRiihimaki = { id: 't-r', sha256: await sha('tok-r'), mailboxes: ['ilmoitukset'], tenant: 'riihimaki' };
    const list = await handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: {} } }, { token: tokenRiihimaki, store: env.store, audit });
    const items = JSON.parse(list.result.content[0].text).items;
    assert.equal(items.length, 1);
    const defId = (await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10, tenant: 'default' }))[0].id;
    const got = await handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'get_message', arguments: { id: defId } } }, { token: tokenRiihimaki, store: env.store, audit });
    assert.equal(JSON.parse(got.result.content[0].text).found, false, 'the default tenant message is invisible to the riihimaki token');
  } finally {
    env.close();
  }
});

test('web: a session sees only the tenants it belongs to, and the tenant cookie switches', async () => {
  const env = await start({ web: true, sessionSecret: SECRET, publicUrl: 'http://127.0.0.1', oidcGroupsClaim: 'groups' }, {});
  env.cfg.publicUrl = env.base;
  try {
    await env.store.reserveSlug('ilmoitukset', 'u1', 'riihimaki');
    await inbound(env.base, 'ilmoitukset@posti.riihimaki.example', 'w1');
    const session = signValue({ sub: 'u1', tenants: [{ id: 'riihimaki', mailboxes: [], canReserve: true }] }, SECRET, 3600);
    const riihimakiMailbox = await fetch(`${env.base}/mailbox/ilmoitukset`, { headers: { cookie: `postify_session=${session}` } });
    assert.equal(riihimakiMailbox.status, 200);
    // A tenant the session does not belong to is refused.
    const switchTo = await fetch(`${env.base}/tenant?id=default`, { headers: { cookie: `postify_session=${session}` }, redirect: 'manual' });
    assert.equal(switchTo.headers.get('location'), '/', 'no change of tenant');
    assert.equal(switchTo.headers.getSetCookie().some((c) => c.startsWith('postify_tenant=default')), false);
    // The default-tenant mailbox of the same name is not visible to a riihimaki-only session.
    await env.store.reserveSlug('ilmoitukset', 'u2', 'default');
    const defMailbox = await fetch(`${env.base}/mailbox/ilmoitukset`, { headers: { cookie: `postify_session=${session}; postify_tenant=default` } });
    assert.equal(defMailbox.status, 200, 'the session tenant is riihimaki, the cookie cannot select another one');
  } finally {
    env.close();
  }
});

test('sessions from before tenants existed read as one default tenant', () => {
  assert.deepEqual(sessionTenants({ mailboxes: ['a'], canReserve: true }), [{ id: 'default', mailboxes: ['a'], canReserve: true }]);
  assert.deepEqual(sessionTenants(null), []);
});

test('config: TENANTS adds tenants with unique ids and domains; the group pattern picks the tenant', () => {
  const cfg = loadConfig({
    STORE: 'memory',
    MAIL_DOMAIN: 'posti.example.org',
    RETENTION_DAYS: '14',
    SPAM_THRESHOLD: '5',
    BREVO_WEBHOOK_TOKEN: 'tok',
    TENANTS: JSON.stringify([{ id: 'riihimaki', domain: 'posti.riihimaki.example', spamThreshold: 2 }]),
  });
  assert.deepEqual(cfg.tenants.map((t) => t.id), ['default', 'riihimaki']);
  assert.equal(cfg.tenants[1].spamThreshold, 2);
  assert.equal(cfg.tenants[1].retentionDays, 14, 'defaults to the global retention');
  assert.equal(cfg.tenantGroupPattern.exec('parish/riihimaki/staff')[1], 'riihimaki');
  assert.equal(cfg.tenantGroupPattern.exec('parish/riihimaki')[1], 'riihimaki');
  assert.equal(cfg.tenantGroupPattern.exec('app/tavaranpaikka'), null);
  assert.throws(() => parseTenants(JSON.stringify([{ id: 'default', domain: 'x.example' }]), { domain: 'a.example' }), /MAIL_DOMAIN|unique/);
  assert.throws(() => parseTenants(JSON.stringify([{ id: 'a', domain: 'posti.example.org' }]), { domain: 'posti.example.org' }), /unique/);
});

test('config: DEFAULT_TENANT_ID names the MAIL_DOMAIN tenant, so a parish group maps to it', () => {
  const cfg = loadConfig({
    STORE: 'memory',
    MAIL_DOMAIN: 'posti.example.org',
    RETENTION_DAYS: '14',
    SPAM_THRESHOLD: '5',
    BREVO_WEBHOOK_TOKEN: 'tok',
    DEFAULT_TENANT_ID: 'riihimaki',
    MCP_TOKENS: JSON.stringify([{ id: 'a', sha256: 'ab'.repeat(32), mailboxes: ['x'] }]),
  });
  assert.equal(cfg.defaultTenantId, 'riihimaki');
  assert.deepEqual(cfg.tenants.map((t) => [t.id, t.domain]), [['riihimaki', 'posti.example.org']]);
  assert.equal(cfg.mcpTokens[0].tenant, 'riihimaki', 'tokens without a tenant read the MAIL_DOMAIN tenant');
  assert.throws(() => loadConfig({ STORE: 'memory', MAIL_DOMAIN: 'a.example', RETENTION_DAYS: '1', SPAM_THRESHOLD: '1', BREVO_WEBHOOK_TOKEN: 't', DEFAULT_TENANT_ID: 'Bad Id' }), /DEFAULT_TENANT_ID/);
});
