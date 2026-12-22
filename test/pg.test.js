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
