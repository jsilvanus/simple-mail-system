// Postgres store tests. Run when DATABASE_URL is set (CI service container, or a local
// Postgres); skipped otherwise. Each run truncates the table, so use a throwaway database.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { PgStore } from '../src/store-pg.js';
import { TransientError } from '../src/errors.js';

const url = process.env.DATABASE_URL;
const skip = url ? false : 'DATABASE_URL not set';
let store;

const msg = (over = {}) => ({
  id: randomUUID(), providerId: randomUUID(), mailbox: 'example-lists', from: 'a@x.org',
  recipients: ['example-lists@posti.example.org'], subject: 'Hei', text: 'Moi lista', markdown: '',
  spamScore: 1, quarantined: false, receivedAt: new Date().toISOString(), sentAt: null,
  attachments: [{ name: 'a.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'tok' }],
  ...over,
});

before(async () => {
  if (skip) return;
  store = new PgStore({ connectionString: url, max: 2 });
  await store.ensureSchema();
  await store.pool.query('TRUNCATE mail_messages');
});
after(async () => {
  if (store) await store.close();
});

test('pg: insert is idempotent per (mailbox, providerId), and the same id in another mailbox is a new copy', { skip }, async () => {
  const m = msg();
  assert.equal(await store.insert(m), 'stored');
  assert.equal(await store.insert({ ...m, id: randomUUID() }), 'duplicate');
  assert.equal(await store.insert({ ...m, id: randomUUID(), mailbox: 'other' }), 'stored');
});

test('pg: reads are scoped to mailboxes, hide quarantined, and search case-insensitively', { skip }, async () => {
  const q = msg({ subject: 'Salainen', quarantined: true });
  await store.insert(q);
  const visible = msg({ subject: 'Tervehdys', text: 'Lista ilmoittautuu' });
  await store.insert(visible);
  const listed = await store.list({ mailboxes: ['example-lists'], limit: 50 });
  assert.ok(listed.some((x) => x.id === visible.id));
  assert.ok(!listed.some((x) => x.id === q.id));
  assert.equal((await store.get(visible.id, ['other'])), null);
  assert.equal((await store.get(q.id, ['example-lists'])), null);
  const found = await store.search({ query: 'ILMOITTAUTUU', mailboxes: ['example-lists'], limit: 10 });
  assert.ok(found.some((x) => x.id === visible.id));
  assert.equal(found[0].attachments[0].name, 'a.pdf');
});

test('pg: retention deletes messages past the window', { skip }, async () => {
  const old = msg({ receivedAt: new Date(Date.now() - 40 * 86400000).toISOString() });
  await store.insert(old);
  const removed = await store.purgeExpired(30);
  assert.ok(removed >= 1);
  assert.equal((await store.get(old.id, ['example-lists'])), null);
});

test('pg: a database failure is a TransientError, so the webhook answers 429', { skip }, async () => {
  const broken = new PgStore({ connectionString: 'postgres://nobody:nope@127.0.0.1:1/none', max: 1 });
  try {
    await assert.rejects(() => broken.insert(msg()), TransientError);
  } finally {
    await broken.close();
  }
});

test('pg: first start on an empty database creates the schema, and a second start is harmless', { skip }, async () => {
  const fresh = new PgStore({ connectionString: url, max: 1 });
  try {
    await fresh.pool.query('DROP TABLE IF EXISTS mail_messages, push_subscriptions');
    await fresh.ensureSchema();
    await fresh.ensureSchema();
    assert.deepEqual(await fresh.list({ mailboxes: ['example-lists'], mailbox: 'example-lists', limit: 10 }), []);
    assert.equal(await fresh.subscriptionsFor('example-lists').then((r) => r.length), 0);
  } finally {
    await fresh.close();
    await store.ensureSchema();
  }
});

test('pg: slugs are first come, released slugs are never reused, channels filter and admit', { skip }, async () => {
  const s = new PgStore({ connectionString: url, max: 2 });
  try {
    await s.pool.query('DELETE FROM channels; DELETE FROM slugs;');
    assert.equal(await s.reserveSlug('kotiyhteys', 'u1'), 'ok');
    assert.equal(await s.reserveSlug('kotiyhteys', 'u2'), 'taken');
    assert.equal(await s.reserveSlug('toinen', 'u1'), 'has-slug');
    assert.equal(await s.slugOwner('kotiyhteys'), 'u1');
    assert.equal(await s.admitChannel('kotiyhteys', 'a', { max: 1 }).then((r) => r.status), 'ok');
    assert.equal((await s.admitChannel('kotiyhteys', 'b', { max: 1 })).status, 'full');
    assert.equal(await s.setChannelFlags('kotiyhteys', 'a', { blocked: true }), true);
    assert.equal((await s.admitChannel('kotiyhteys', 'a', { max: 1 })).status, 'blocked');
    assert.equal(await s.releaseSlug('kotiyhteys', 'u1'), true);
    assert.equal(await s.slugOwner('kotiyhteys'), null);
    assert.equal(await s.reserveSlug('kotiyhteys', 'u2'), 'taken');

    await s.pool.query('DELETE FROM mail_messages');
    const base = msg({ mailbox: 'kotiyhteys' });
    await s.insert({ ...base, channel: 'a' });
    await s.insert({ ...base, id: randomUUID(), providerId: randomUUID(), channel: null });
    assert.equal((await s.list({ mailboxes: ['kotiyhteys'], mailbox: 'kotiyhteys', channel: 'a', limit: 10 })).length, 1);
    assert.equal((await s.list({ mailboxes: ['kotiyhteys'], mailbox: 'kotiyhteys', channel: '', limit: 10 })).length, 1);
    assert.equal((await s.list({ mailboxes: ['kotiyhteys'], mailbox: 'kotiyhteys', limit: 10 })).length, 2);
    assert.equal((await s.search({ query: 'moi', mailboxes: ['kotiyhteys'], mailbox: 'kotiyhteys', channel: 'a', limit: 10 })).length, 1);
  } finally {
    await s.pool.query('DELETE FROM channels; DELETE FROM slugs;').catch(() => {});
    await s.close();
  }
});

test('pg: tenants never see each other, dedupe is per tenant, slugs are per tenant', { skip }, async () => {
  const s = new PgStore({ connectionString: url, max: 2 });
  try {
    await s.pool.query('DELETE FROM channels; DELETE FROM slugs; DELETE FROM mail_messages;');
    const shared = { providerId: 'same-mail', mailbox: 'ilmoitukset' };
    assert.equal(await s.insert({ ...msg(shared), tenant: 'default' }), 'stored');
    assert.equal(await s.insert({ ...msg(shared), tenant: 'riihimaki' }), 'stored', 'same provider id in another tenant is a new copy');
    assert.equal(await s.insert({ ...msg(shared), tenant: 'riihimaki' }), 'duplicate');
    const def = await s.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10, tenant: 'default' });
    const rih = await s.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10, tenant: 'riihimaki' });
    assert.equal(def.length, 1);
    assert.equal(rih.length, 1);
    assert.equal(def[0].tenant, 'default');
    assert.equal(await s.get(rih[0].id, ['ilmoitukset'], 'default'), null);
    assert.equal(await s.reserveSlug('ilmoitukset', 'u1', 'default'), 'ok');
    assert.equal(await s.reserveSlug('ilmoitukset', 'u2', 'riihimaki'), 'ok');
    assert.equal(await s.slugOwner('ilmoitukset', 'riihimaki'), 'u2');
    await s.upsertTenant({ id: 'riihimaki', domain: 'posti.riihimaki.example', spamThreshold: 1, retentionDays: 30 });
    assert.ok((await s.tenantList()).some((t) => t.id === 'riihimaki'));
  } finally {
    await s.pool.query('DELETE FROM channels; DELETE FROM slugs; DELETE FROM mail_messages;').catch(() => {});
    await s.close();
  }
});

test('pg: attachment copy state, stored bytes per tenant and retention keys', { skip }, async () => {
  const id = randomUUID();
  const old = new Date(Date.now() - 40 * 24 * 60 * 60 * 1000).toISOString();
  const attachments = [
    { name: 'a.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'tok', state: 'pending' },
    { name: 'b.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'tok2', state: 'pending' },
  ];
  await store.insert(msg({ id, tenant: 'default', mailbox: 'pgcopy', providerId: 'pc1', attachments, receivedAt: old }));
  await store.setAttachment(id, 'default', 0, { state: 'stored', key: `default/${id}/0`, storedBytes: 3, error: null });
  await store.setAttachment(id, 'default', 1, { state: 'failed', error: 'quota' });
  await store.setAttachment(id, 'other', 1, { state: 'stored', key: 'x', storedBytes: 99 });
  const row = await store.get(id, ['pgcopy'], 'default');
  assert.equal(row.attachments[0].state, 'stored');
  assert.equal(row.attachments[0].key, `default/${id}/0`);
  assert.equal(row.attachments[1].state, 'failed');
  assert.equal(row.attachments[1].error, 'quota');
  assert.equal(row.attachments[0].downloadToken, 'tok', 'the other fields are kept');
  assert.ok((await store.storedBytes('default')) >= 3);
  assert.equal(await store.storedBytes('other'), 0, 'a write for another tenant does not land');
  assert.ok((await store.expiredAttachmentKeys(30, new Date(), 'default')).includes(`default/${id}/0`));
});

test('pg: app clients link once across tenants, unlink only in their own tenant and app, and need a live app', { skip }, async () => {
  const s = new PgStore({ connectionString: url, max: 2 });
  const clean = () => s.pool.query('DELETE FROM app_clients; DELETE FROM app_keys; DELETE FROM apps;').catch(() => {});
  try {
    await clean();
    assert.equal(await s.appAdd('default', 'pgapp', { name: 'P', forwardUrl: '', forwardSecretEnc: '' }), 'ok');
    assert.equal(await s.appAdd('riihimaki', 'pgapp', { name: 'P', forwardUrl: '', forwardSecretEnc: '' }), 'ok');
    assert.equal(await s.appClientLink('default', 'missing', 'pg-client'), 'not-found');
    assert.equal(await s.appClientLink('default', 'pgapp', 'pg-client'), 'ok');
    assert.equal(await s.appClientLink('default', 'pgapp', 'pg-client'), 'taken');
    assert.equal(await s.appClientLink('riihimaki', 'pgapp', 'pg-client'), 'taken');
    const listed = await s.appClientsFor('default', 'pgapp');
    assert.deepEqual(listed.map((c) => c.clientId), ['pg-client']);
    assert.match(listed[0].createdAt, /^\d{4}-\d{2}-\d{2}T/);
    assert.deepEqual(await s.appClientFind('pg-client'), { tenant: 'default', slug: 'pgapp' });
    assert.equal(await s.appClientUnlink('riihimaki', 'pgapp', 'pg-client'), false);
    assert.equal(await s.appClientUnlink('default', 'other', 'pg-client'), false);
    assert.equal(await s.appClientUnlink('default', 'pgapp', 'pg-client'), true);
    assert.equal(await s.appClientFind('pg-client'), null);
    assert.equal(await s.appClientLink('default', 'pgapp', 'pg-orphan'), 'ok');
    await s.pool.query(`DELETE FROM apps WHERE tenant_id = 'default' AND slug = 'pgapp'`);
    assert.equal(await s.appClientFind('pg-orphan'), null, 'a client of a missing app is not found');
  } finally {
    await clean();
    await s.close();
  }
});
