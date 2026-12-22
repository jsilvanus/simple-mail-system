import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { loadConfig, parseRoutes, parseTokens } from '../src/config.js';
import { normalizeItem, addressOf, spamScoreOf } from '../src/normalize.js';
import { checkBearer, handleWebhook } from '../src/brevo.js';
import { resolveMailbox, resolveMailboxes } from '../src/routing.js';
import { MemoryStore } from '../src/store.js';
import { authenticate, handleRpc } from '../src/mcp.js';
import { PermanentError, TransientError } from '../src/errors.js';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const cfg = {
  domain: 'posti.example.org',
  routes: [{ local: 'example-lists', mailbox: 'example-lists' }],
  spamThreshold: 5,
  brevoWebhookToken: 'secret-brevo',
  mcpTokens: [{ id: 't1', sha256: sha('mcp-token-1'), mailboxes: ['example-lists'] }],
};
const now = () => new Date().toISOString();

test('config requires domain, retention, spam threshold and the Brevo token', async () => {
  assert.throws(() => loadConfig({ STORE: 'memory' }), /MAIL_DOMAIN/);
  assert.throws(() => loadConfig({ STORE: 'memory', MAIL_DOMAIN: 'x.org' }), /RETENTION_DAYS/);
  assert.throws(() => loadConfig({ STORE: 'memory', MAIL_DOMAIN: 'x.org', RETENTION_DAYS: '30' }), /SPAM_THRESHOLD/);
  assert.throws(() => loadConfig({ STORE: 'memory', MAIL_DOMAIN: 'x.org', RETENTION_DAYS: '30', SPAM_THRESHOLD: '4' }), /BREVO_WEBHOOK_TOKEN/);
  const c = loadConfig({ STORE: 'memory', MAIL_DOMAIN: 'X.org', RETENTION_DAYS: '30', SPAM_THRESHOLD: '4', BREVO_WEBHOOK_TOKEN: 'b' });
  assert.equal(c.store, 'memory');
  assert.equal(c.domain, 'x.org');
  assert.equal(c.retentionDays, 30);
});

test('config: production store is Postgres and needs DATABASE_URL', async () => {
  const base = { MAIL_DOMAIN: 'x.org', RETENTION_DAYS: '30', SPAM_THRESHOLD: '4', BREVO_WEBHOOK_TOKEN: 'b' };
  assert.throws(() => loadConfig(base), /DATABASE_URL/);
  assert.equal(loadConfig({ ...base, DATABASE_URL: 'postgres://u:p@h/db' }).store, 'postgres');
});

test('parseRoutes and parseTokens validate shape', async () => {
  assert.throws(() => parseRoutes('{}'), /array/);
  assert.throws(() => parseTokens('[{"id":"a"}]'), /sha256/);
});

test('normalizeItem keeps Brevo id as providerId and generates a server id', async () => {
  const m = normalizeItem({ MessageId: 'm1', From: { Address: 'A@X.org' }, To: ['b@posti.example.org'], Cc: [{ Address: 'C@posti.example.org' }], Subject: 's', RawTextBody: 'hi', SpamScore: 2, Attachments: [{ Name: 'f.pdf', ContentType: 'application/pdf', ContentLength: 10, DownloadToken: 'tok' }] });
  assert.equal(m.providerId, 'm1');
  assert.notEqual(m.id, 'm1');
  assert.equal(m.from, 'a@x.org');
  assert.deepEqual(m.recipients, ['b@posti.example.org', 'c@posti.example.org']);
  assert.equal(m.attachments[0].size, 10);
});

test('normalizeItem: missing id gets a stable hash, not a random one', async () => {
  const item = { Subject: 'same', To: ['b@posti.example.org'] };
  assert.equal(normalizeItem(item).providerId, normalizeItem({ ...item }).providerId);
});

test('normalizeItem rejects non-objects with PermanentError', async () => {
  assert.throws(() => normalizeItem(null), PermanentError);
  assert.throws(() => normalizeItem('x'), PermanentError);
});

test('spamScoreOf accepts both shapes and numeric strings', async () => {
  assert.equal(spamScoreOf({ SpamScore: 7 }), 7);
  assert.equal(spamScoreOf({ Spam: { Score: '6.5' } }), 6.5);
  assert.equal(spamScoreOf({ SpamScore: 'high' }), null);
  assert.equal(addressOf(undefined), '');
});

test('checkBearer is strict', async () => {
  assert.equal(checkBearer('Bearer secret-brevo', 'secret-brevo'), true);
  assert.equal(checkBearer('Bearer nope', 'secret-brevo'), false);
  assert.equal(checkBearer(undefined, 'secret-brevo'), false);
  assert.equal(checkBearer('Bearer x', ''), false);
});

test('routing: one mailbox per distinct route, only on the configured domain', async () => {
  assert.equal(resolveMailbox('example-lists@posti.example.org', cfg), 'example-lists');
  assert.equal(resolveMailbox('example-lists@other.org', cfg), null);
  assert.deepEqual(resolveMailboxes(['example-lists@posti.example.org', 'example-lists@posti.example.org', 'x@posti.example.org'], cfg), ['example-lists']);
});

test('webhook policy: bad item is rejected, rest of batch still stored', async () => {
  const stored = [];
  const handle = (m) => { stored.push(m); return { status: 'stored' }; };
  const r = await handleWebhook({ items: [null, { MessageId: 'a' }] }, normalizeItem, handle);
  assert.equal(r.status, 200);
  assert.equal(r.body.rejected, 1);
  assert.equal(r.body.stored, 1);
});

test('webhook policy: any transient failure answers 429 (Brevo retries, never 5xx)', async () => {
  const handle = (m) => { if (m.providerId === 'b') throw new TransientError('db down'); return { status: 'stored' }; };
  const r = await handleWebhook({ items: [{ MessageId: 'a' }, { MessageId: 'b' }] }, normalizeItem, handle);
  assert.equal(r.status, 429);
  // A plain Error from storage is also transient, not a silent 200.
  const r2 = await handleWebhook({ items: [{ MessageId: 'a' }] }, normalizeItem, () => { throw new Error('ECONNREFUSED'); });
  assert.equal(r2.status, 429);
});

test('webhook policy: bad body is 400', async () => {
  assert.equal((await handleWebhook({}, normalizeItem, () => ({ status: 'stored' }))).status, 400);
});

test('store: dedupe per (mailbox, providerId); quarantine stored with the message', async () => {
  const s = new MemoryStore();
  const base = { from: 'a@x', recipients: [], subject: 'Hello', text: 'Lista', attachments: [], receivedAt: now() };
  assert.equal(s.insert({ ...base, id: 'i1', providerId: 'p1', mailbox: 'example-lists', quarantined: false }), 'stored');
  assert.equal(s.insert({ ...base, id: 'i2', providerId: 'p1', mailbox: 'example-lists', quarantined: false }), 'duplicate');
  // Same provider id in another mailbox is a separate copy.
  assert.equal(s.insert({ ...base, id: 'i3', providerId: 'p1', mailbox: 'other', quarantined: false }), 'stored');
  s.insert({ ...base, id: 'i4', providerId: 'p4', mailbox: 'example-lists', quarantined: true });
  assert.deepEqual(s.list({ mailboxes: ['example-lists'], limit: 10 }).map((m) => m.id), ['i1']);
  assert.equal(s.get('i3', ['example-lists']), null);
  assert.equal(s.search({ query: 'lista', mailboxes: ['example-lists'], limit: 5 }).length, 1);
});

test('store: retention purges every message past the window, unrouted or not', async () => {
  const s = new MemoryStore();
  const old = new Date(Date.now() - 40 * 86400000).toISOString();
  s.insert({ id: 'o', providerId: 'o', mailbox: 'gone-route', recipients: [], subject: '', text: '', attachments: [], receivedAt: old, quarantined: false });
  s.insert({ id: 'n', providerId: 'n', mailbox: 'example-lists', recipients: [], subject: '', text: '', attachments: [], receivedAt: now(), quarantined: false });
  assert.equal(s.purgeExpired(30), 1);
  assert.equal(s.messages.has('o'), false);
  assert.equal(s.messages.has('n'), true);
});

test('MCP: unauthenticated requests get nothing, tokens are hashed', async () => {
  assert.equal(authenticate('Bearer wrong', cfg.mcpTokens), null);
  assert.equal(authenticate('Bearer mcp-token-1', cfg.mcpTokens).id, 't1');
});

test('MCP: out-of-scope mailbox returns empty list, not an error', async () => {
  const store = new MemoryStore();
  store.insert({ id: 'k', providerId: 'k', mailbox: 'example-lists', from: 'a', recipients: [], subject: 's', text: 'Lista', attachments: [], receivedAt: now(), quarantined: false });
  const events = [];
  const ctx = { token: cfg.mcpTokens[0], store, audit: (e) => events.push(e) };
  const out = await handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: { mailbox: 'payroll' } } }, ctx);
  assert.deepEqual(JSON.parse(out.result.content[0].text).items, []);
  assert.equal(JSON.stringify(events).includes('Lista'), false);
});

test('MCP: bad since and non-string mailbox are errors, not silent widening', async () => {
  const ctx = { token: cfg.mcpTokens[0], store: new MemoryStore(), audit() {} };
  const a = await handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: { since: 'yesterday' } } }, ctx);
  assert.equal(a.result.isError, true);
  const b = await handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_messages', arguments: { mailbox: ['example-lists'] } } }, ctx);
  assert.equal(b.result.isError, true);
});

test('MCP: store failure becomes a JSON-RPC internal error, no details', async () => {
  const broken = { list() { throw new Error('secret db detail'); } };
  const out = await handleRpc({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'list_messages', arguments: {} } }, { token: cfg.mcpTokens[0], store: broken, audit() {} });
  assert.equal(out.error.code, -32603);
  assert.equal(JSON.stringify(out).includes('secret db detail'), false);
});

test('MCP: requests without id get no response; tools/list is read-only', async () => {
  const ctx = { token: cfg.mcpTokens[0], store: new MemoryStore(), audit() {} };
  assert.equal(await handleRpc({ jsonrpc: '2.0', method: 'tools/list' }, ctx), null);
  const out = await handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, ctx);
  assert.deepEqual(out.result.tools.map((t) => t.name), ['list_messages', 'search_messages', 'get_message', 'get_attachment', 'get_attachment_info']);
});
