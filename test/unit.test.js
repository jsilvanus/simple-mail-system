import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { loadConfig, parseRoutes, parseTokens } from '../src/config.js';
import { normalizeItem, addressOf } from '../src/normalize.js';
import { checkBearer, handleWebhook } from '../src/brevo.js';
import { resolveMailbox } from '../src/routing.js';
import { MemoryStore } from '../src/store.js';
import { authenticate, handleRpc } from '../src/mcp.js';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const cfg = {
  domain: 'posti.example.org',
  routes: [{ local: 'example-lists', mailbox: 'example-lists' }],
  spamThreshold: 5,
  brevoWebhookToken: 'secret-brevo',
  mcpTokens: [{ id: 't1', sha256: sha('mcp-token-1'), mailboxes: ['example-lists'] }],
};

test('config requires domain, retention and spam threshold', () => {
  assert.throws(() => loadConfig({}), /MAIL_DOMAIN/);
  assert.throws(() => loadConfig({ MAIL_DOMAIN: 'x.org' }), /RETENTION_DAYS/);
  assert.throws(() => loadConfig({ MAIL_DOMAIN: 'x.org', RETENTION_DAYS: '30' }), /SPAM_THRESHOLD/);
  const c = loadConfig({ MAIL_DOMAIN: 'X.org', RETENTION_DAYS: '30', SPAM_THRESHOLD: '4' });
  assert.equal(c.domain, 'x.org');
  assert.equal(c.retentionDays, 30);
});

test('parseRoutes and parseTokens validate shape', () => {
  assert.throws(() => parseRoutes('{}'), /array/);
  assert.throws(() => parseTokens('[{"id":"a"}]'), /sha256/);
});

test('normalizeItem accepts string and object addresses', () => {
  const m = normalizeItem({ MessageId: 'm1', From: { Address: 'A@X.org' }, To: ['b@posti.example.org'], Subject: 's', RawTextBody: 'hi', SpamScore: 2, Attachments: [{ Name: 'f.pdf', ContentType: 'application/pdf', ContentLength: 10, DownloadToken: 'tok' }] });
  assert.equal(m.id, 'm1');
  assert.equal(m.from, 'a@x.org');
  assert.deepEqual(m.to, ['b@posti.example.org']);
  assert.equal(m.attachments[0].size, 10);
  assert.equal(addressOf(undefined), '');
});

test('checkBearer is strict', () => {
  assert.equal(checkBearer('Bearer secret-brevo', 'secret-brevo'), true);
  assert.equal(checkBearer('Bearer nope', 'secret-brevo'), false);
  assert.equal(checkBearer(undefined, 'secret-brevo'), false);
  assert.equal(checkBearer('Bearer x', ''), false);
});

test('resolveMailbox routes only on the configured domain', () => {
  assert.equal(resolveMailbox('example-lists@posti.example.org', cfg), 'example-lists');
  assert.equal(resolveMailbox('example-lists@other.org', cfg), null);
  assert.equal(resolveMailbox('nobody@posti.example.org', cfg), null);
});

test('webhook response policy: 400 on bad body, 429 on transient, 200 otherwise', () => {
  const norm = (i) => normalizeItem(i);
  assert.equal(handleWebhook({}, norm, () => ({ status: 'stored' })).status, 400);
  const transient = () => { const e = new Error('db down'); e.transient = true; throw e; };
  assert.equal(handleWebhook({ items: [{ MessageId: 'x' }] }, norm, transient).status, 429);
  const bad = () => { throw new TypeError('boom'); };
  assert.equal(handleWebhook({ items: [{}] }, norm, bad).status, 200);
  const r = handleWebhook({ items: [{ MessageId: 'a' }, { MessageId: 'a' }] }, norm, () => ({ status: 'stored' }));
  assert.deepEqual(r.body, { stored: 2, duplicate: 0, dropped: 0 });
});

test('store: idempotent insert, mailbox scope, quarantine, retention', () => {
  const s = new MemoryStore();
  const base = { from: 'a@x', to: [], subject: 'Hello', text: 'Lista', attachments: [] };
  assert.equal(s.insert({ ...base, id: '1', mailbox: 'example-lists', receivedAt: new Date().toISOString() }), 'stored');
  assert.equal(s.insert({ ...base, id: '1', mailbox: 'example-lists', receivedAt: new Date().toISOString() }), 'duplicate');
  s.insert({ ...base, id: '2', mailbox: 'other', receivedAt: new Date().toISOString() });
  s.insert({ ...base, id: '3', mailbox: 'example-lists', receivedAt: new Date().toISOString() });
  s.setQuarantined('3', true);
  assert.deepEqual(s.list({ mailboxes: ['example-lists'], limit: 10 }).map((m) => m.id), ['1']);
  assert.equal(s.get('2', ['example-lists']), null);
  assert.equal(s.search({ query: 'lista', mailboxes: ['example-lists'], limit: 5 }).length, 1);
  const old = new Date(Date.now() - 40 * 86400000).toISOString();
  s.insert({ ...base, id: '4', mailbox: 'example-lists', receivedAt: old });
  assert.equal(s.purgeExpired({ 'example-lists': 30 }), 1);
  assert.equal(s.messages.has('4'), false);
});

test('MCP: unauthenticated requests get nothing, tokens are hashed', () => {
  assert.equal(authenticate('Bearer wrong', cfg.mcpTokens), null);
  assert.equal(authenticate('Bearer mcp-token-1', cfg.mcpTokens).id, 't1');
});

test('MCP: out-of-scope mailbox returns empty list, not an error', () => {
  const store = new MemoryStore();
  store.insert({ id: 'k', mailbox: 'example-lists', from: 'a', to: [], subject: 's', text: 't', attachments: [], receivedAt: new Date().toISOString() });
  const events = [];
  const ctx = { token: cfg.mcpTokens[0], store, audit: (e) => events.push(e) };
  const out = handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: { mailbox: 'payroll' } } }, ctx);
  const payload = JSON.parse(out.result.content[0].text);
  assert.deepEqual(payload.items, []);
  assert.equal(events[0].tool, 'list_messages');
  assert.equal(JSON.stringify(events).includes('Lista'), false);
});

test('MCP: tools/list is read-only and notifications get no response', () => {
  const out = handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, { token: cfg.mcpTokens[0], store: new MemoryStore(), audit() {} });
  const names = out.result.tools.map((t) => t.name);
  assert.deepEqual(names, ['list_messages', 'search_messages', 'get_message', 'get_attachment_info']);
  assert.equal(handleRpc({ jsonrpc: '2.0', method: 'notifications/initialized' }, { token: cfg.mcpTokens[0], store: new MemoryStore(), audit() {} }), null);
});
