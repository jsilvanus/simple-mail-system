import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { copyAttachment, readAttachment, AttachmentPending, AttachmentUnavailable, safeType } from '../src/attachments.js';
import { TransientError } from '../src/errors.js';

// An in-memory stand-in for the S3 store: same put/get/del surface.
function fakeObjects() {
  const data = new Map();
  return {
    data,
    async put(key, bytes, contentType) { data.set(key, { bytes: Buffer.from(bytes), contentType }); },
    async get(key) { const o = data.get(key); if (!o) throw new Error('NoSuchKey'); return o.bytes; },
    async del(key) { data.delete(key); },
  };
}

const TENANTS = [
  { id: 'default', domain: 'posti.example.org', spamThreshold: 5, retentionDays: 14, attachmentQuotaBytes: 0 },
  { id: 'riihimaki', domain: 'posti.riihimaki.example', spamThreshold: 5, retentionDays: 30, attachmentQuotaBytes: 40 },
];
const cfg = (over = {}) => ({
  domain: 'posti.example.org', routes: [], webGroupMailboxes: {}, spamThreshold: 5, brevoWebhookToken: 'tok',
  brevoApiKey: 'k', mcpTokens: [], slugMinLength: 3, maxChannelsPerSlug: 50, reservedNames: [], tenants: TENANTS,
  maxAttachmentBytes: 100, attachmentQuotaBytes: 0, ...over,
});
const sleepNone = async () => {};
async function start(over = {}, objects = null, fetchAttachment = async () => Buffer.from('X')) {
  const store = new MemoryStore();
  await store.reserveSlug('lists', 'u-default', 'default');
  await store.reserveSlug('lists', 'u-riihimaki', 'riihimaki');
  const app = createApp({ cfg: cfg(over), store, objects, audit() {}, attachmentFetch: fetchAttachment, notifier: { enabled: false, async newMail() {} } });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  return { store, base, close: () => app.close() };
}
const inbound = (base, to, id, { spamScore = 0, attachments = [] } = {}) =>
  fetch(`${base}/brevo/inbound`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer tok' },
    body: JSON.stringify({ items: [{ MessageId: id, From: 'a@example.org', To: [to], Subject: 'Liite', RawTextBody: 'Teksti', SpamScore: spamScore, Attachments: attachments }] }),
  }).then((r) => r.json());
const ATT = (token, name = 'a.pdf') => ({ Name: name, ContentType: 'application/pdf', ContentLength: 7, DownloadToken: token });
const wait = () => new Promise((r) => setTimeout(r, 20));

function msgWith(attachments, over = {}) {
  return {
    id: '00000000-0000-4000-8000-000000000000', providerId: 'p1', from: 'a@x', recipients: ['lists@posti.example.org'],
    subject: 's', text: 't', markdown: '', spamScore: 0, receivedAt: new Date().toISOString(), sentAt: null,
    attachments, ...over,
  };
}

test('an attachment is copied after the message is stored, then served from object storage', async () => {
  const objects = fakeObjects();
  const env = await start({}, objects, async () => Buffer.from('PDFDATA'));
  try {
  assert.equal((await inbound(env.base, 'lists@posti.example.org', 'm1', { attachments: [ATT('TOK')] })).stored, 1);
  await wait();
  const store = env.store;
  const [m] = [...store.messages.values()];
  assert.equal(m.attachments[0].state, 'stored');
  assert.equal(m.attachments[0].key, `default/${m.id}/0`);
  assert.equal(m.attachments[0].storedBytes, 7);
  assert.equal(objects.data.get(m.attachments[0].key).contentType, 'application/pdf');
  assert.equal(await store.storedBytes('default'), 7);
  const bytes = await readAttachment({ att: m.attachments[0], objects, fetchAttachment: null });
  assert.equal(bytes.toString(), 'PDFDATA');
  } finally { env.close(); }
});

test('quarantined mail is not copied', async () => {
  const objects = fakeObjects();
  const env = await start({ spamThreshold: 1 }, objects);
  try {
    await inbound(env.base, 'lists@posti.example.org', 'q1', { spamScore: 9, attachments: [ATT('TOK')] });
    await wait();
    const [m] = [...env.store.messages.values()];
    assert.equal(m.quarantined, true);
    assert.equal(objects.data.size, 0);
    assert.equal(m.attachments[0].state, undefined);
  } finally { env.close(); }
});

test('per-file limit: a larger file fails the copy and is never stored', async () => {
  const store = new MemoryStore();
  const objects = fakeObjects();
  const fetchAttachment = async () => Buffer.alloc(101);
  await copyAttachment({ tenant: 'default', msgId: 'm', index: 0, att: { downloadToken: 'T', size: 10 }, store, objects, fetchAttachment, maxBytes: 100, quotaBytes: 0 });
  await store.insert(msgWith([{ downloadToken: 'T', size: 10, state: 'pending' }], { id: 'm', providerId: 'x' }));
  await copyAttachment({ tenant: 'default', msgId: 'm', index: 0, att: { downloadToken: 'T', size: 10 }, store, objects, fetchAttachment, maxBytes: 100, quotaBytes: 0 });
  const m = store.messages.get('m');
  assert.equal(m.attachments[0].state, 'failed');
  assert.equal(m.attachments[0].error, 'too_large');
  assert.equal(objects.data.size, 0);
});

test('per-tenant quota: a copy over the tenant quota fails, others in the tenant are kept', async () => {
  const objects = fakeObjects();
  const env = await start({}, objects, async () => Buffer.alloc(30, 1));
  try {
    const att = (t) => ({ Name: 'a.pdf', ContentType: 'application/pdf', ContentLength: 30, DownloadToken: t });
    await inbound(env.base, 'lists@posti.riihimaki.example', 'q1', { attachments: [att('T1')] });
    await wait();
    await inbound(env.base, 'lists@posti.riihimaki.example', 'q2', { attachments: [att('T2')] });
    await wait();
    const states = [...env.store.messages.values()].filter((m) => m.tenant === 'riihimaki').map((m) => m.attachments[0].state).sort();
    assert.deepEqual(states, ['failed', 'stored']);
    assert.equal(await env.store.storedBytes('riihimaki'), 30);
    assert.equal(await env.store.storedBytes('default'), 0, 'the quota of one tenant does not touch another');
  } finally { env.close(); }
});

test('transient errors retry; a permanent error fails at once', async () => {
  const store = new MemoryStore();
  const objects = fakeObjects();
  await store.insert(msgWith([{ downloadToken: 'T', size: 1, state: 'pending' }], { id: 'r1', providerId: 'r1' }));
  let calls = 0;
  const flaky = async () => { calls += 1; if (calls < 3) throw new TransientError('down'); return Buffer.from('Z'); };
  await copyAttachment({ tenant: 'default', msgId: 'r1', index: 0, att: { downloadToken: 'T', size: 1 }, store, objects, fetchAttachment: flaky, maxBytes: 100, quotaBytes: 0, retryMs: [0, 0, 0], sleep: sleepNone });
  assert.equal(calls, 3);
  assert.equal(store.messages.get('r1').attachments[0].state, 'stored');
  await store.insert(msgWith([{ downloadToken: 'T', size: 1, state: 'pending' }], { id: 'r2', providerId: 'r2' }));
  let perm = 0;
  const gone = async () => { perm += 1; throw Object.assign(new Error('nope'), { name: 'PermanentError' }); };
  const { PermanentError } = await import('../src/errors.js');
  const gone2 = async () => { perm += 1; throw new PermanentError('attachment not found'); };
  await copyAttachment({ tenant: 'default', msgId: 'r2', index: 0, att: { downloadToken: 'T', size: 1 }, store, objects, fetchAttachment: gone2, maxBytes: 100, quotaBytes: 0, retryMs: [0], sleep: sleepNone });
  assert.equal(perm, 1);
  assert.equal(store.messages.get('r2').attachments[0].state, 'failed');
});

test('reads: pending and failed attachments are refused; without object storage, Brevo serves', async () => {
  const objects = fakeObjects();
  const fetchAttachment = async (t) => Buffer.from(`brevo:${t}`);
  await assert.rejects(readAttachment({ att: { state: 'pending', downloadToken: 'T' }, objects, fetchAttachment }), AttachmentPending);
  await assert.rejects(readAttachment({ att: { state: 'failed', downloadToken: 'T' }, objects, fetchAttachment }), AttachmentUnavailable);
  assert.equal((await readAttachment({ att: { downloadToken: 'T' }, objects: null, fetchAttachment })).toString(), 'brevo:T');
  assert.equal((await readAttachment({ att: { state: 'stored', key: 'k', downloadToken: 'T' }, objects: null, fetchAttachment })).toString(), 'brevo:T', 'a copy that exists while S3 is unset is not used');
  await assert.rejects(readAttachment({ att: { downloadToken: 'T' }, objects: null, fetchAttachment: null }), AttachmentUnavailable);
});

test('retention lists the object keys of messages it removes', async () => {
  const store = new MemoryStore();
  const old = new Date(Date.now() - 40 * 24 * 60 * 60 * 1000).toISOString();
  await store.insert(msgWith([{ name: 'a', state: 'stored', key: 'default/old/0', storedBytes: 1 }], { id: 'old-id', providerId: 'o', receivedAt: old }));
  await store.insert(msgWith([{ name: 'b', state: 'stored', key: 'default/new/0', storedBytes: 1 }], { id: 'new-id', providerId: 'n' }));
  assert.deepEqual(await store.expiredAttachmentKeys(30, new Date(), 'default'), ['default/old/0']);
  assert.deepEqual(await store.expiredAttachmentKeys(30, new Date(), 'riihimaki'), []);
});

test('safeType keeps plain types and replaces anything else', () => {
  assert.equal(safeType('application/pdf'), 'application/pdf');
  assert.equal(safeType('text/html; charset=x'), 'application/octet-stream');
  assert.equal(safeType(undefined), 'application/octet-stream');
});

test('web download: bytes after the access check, nosniff, no-store; pending is 409; other mailboxes 404', async () => {
  const { prepareOidc } = await import('../src/web.js');
  const { startFakeOidc } = await import('./helpers/fake-oidc.js');
  const { signValue } = await import('../src/session.js');
  const SECRET = 'x'.repeat(40);
  const oidc = await startFakeOidc();
  const objects = fakeObjects();
  objects.data.set('default/m-stored/0', { bytes: Buffer.from('PDF!'), contentType: 'application/pdf' });
  const store = new MemoryStore();
  await store.insert(msgWith([{ name: 'ok.pdf', contentType: 'application/pdf', size: 4, state: 'stored', key: 'default/m-stored/0', storedBytes: 4 }],
    { id: '33333333-3333-4333-8333-333333333333', providerId: 'w1', mailbox: 'example-lists', recipients: ['example-lists@posti.example.org'] }));
  await store.insert(msgWith([{ name: 'wait.pdf', contentType: 'application/pdf', size: 4, state: 'pending', downloadToken: 'T' }],
    { id: '44444444-4444-4444-8444-444444444444', providerId: 'w2', mailbox: 'example-lists', recipients: ['example-lists@posti.example.org'] }));
  await store.insert(msgWith([{ name: 'secret.pdf', contentType: 'application/pdf', size: 4, state: 'stored', key: 'default/m-stored/0', storedBytes: 4 }],
    { id: '55555555-5555-4555-8555-555555555555', providerId: 'w3', mailbox: 'payroll', recipients: ['payroll@posti.example.org'] }));
  const cfg = {
    domain: 'posti.example.org', routes: [{ local: 'example-lists', mailbox: 'example-lists' }], spamThreshold: 5, brevoWebhookToken: 'tok',
    mcpTokens: [], web: true, publicUrl: 'http://localhost', oidcIssuer: oidc.issuer, oidcClientId: oidc.clientId, oidcClientSecret: oidc.clientSecret,
    oidcGroupsClaim: 'groups', sessionSecret: SECRET, webGroupMailboxes: { 'parish-a': ['example-lists'] }, tenants: TENANTS,
    maxAttachmentBytes: 100, attachmentQuotaBytes: 0, vapid: null, vapidPublicKey: '', vapidPrivateKey: '',
  };
  const web = await prepareOidc(cfg);
  const app = createApp({ cfg, store, web, objects, audit() {}, notifier: { enabled: false, async newMail() {} } });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  try {
    const cookie = `postify_session=${signValue({ sub: 'user-1', mailboxes: ['example-lists'] }, SECRET, 3600)}`;
    const ok = await fetch(`${base}/attachment/33333333-3333-4333-8333-333333333333/0`, { headers: { cookie } });
    assert.equal(ok.status, 200);
    assert.equal(Buffer.from(await ok.arrayBuffer()).toString(), 'PDF!');
    assert.equal(ok.headers.get('content-type'), 'application/pdf');
    assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(ok.headers.get('cache-control'), 'private, no-store');
    assert.match(ok.headers.get('content-disposition'), /^attachment; filename\*=UTF-8''ok\.pdf$/);
    const pending = await fetch(`${base}/attachment/44444444-4444-4444-8444-444444444444/0`, { headers: { cookie } });
    assert.equal(pending.status, 409);
    const other = await fetch(`${base}/attachment/55555555-5555-4555-8555-555555555555/0`, { headers: { cookie } });
    assert.equal(other.status, 404, 'a mailbox the session may not read is not found');
    const anon = await fetch(`${base}/attachment/33333333-3333-4333-8333-333333333333/0`, { redirect: 'manual' });
    assert.notEqual(anon.status, 200, 'no session, no bytes');
  } finally {
    app.close();
    await oidc.close();
  }
});
