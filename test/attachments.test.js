import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { downloadAttachment, AttachmentTooLarge } from '../src/attachments.js';
import { handleRpc } from '../src/mcp.js';
import { MemoryStore } from '../src/store.js';
import { PermanentError, TransientError } from '../src/errors.js';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const okFetch = (bytes, headers = {}) => async () => {
  const h = { 'content-length': String(bytes.length), ...headers };
  return { ok: true, status: 200, headers: { get: (k) => h[k.toLowerCase()] ?? null }, arrayBuffer: async () => bytes };
};

test('downloadAttachment: GET with api-key header, token encoded, bytes returned', async () => {
  let seen;
  const bytes = Buffer.from('PDF');
  const fetchImpl = async (url, init) => { seen = { url, init }; return okFetch(bytes)(); };
  const out = await downloadAttachment({ token: 'abc.DEF_1', apiKey: 'k', fetchImpl });
  assert.equal(out.toString(), 'PDF');
  assert.equal(seen.url, 'https://api.brevo.com/v3/inbound/attachments/abc.DEF_1');
  assert.equal(seen.init.headers['api-key'], 'k');
});

test('downloadAttachment: rejects bad tokens, missing key, 404 and oversize', async () => {
  await assert.rejects(() => downloadAttachment({ token: '../x', apiKey: 'k', fetchImpl: okFetch(Buffer.from('')) }), PermanentError);
  await assert.rejects(() => downloadAttachment({ token: 'ok', apiKey: '', fetchImpl: okFetch(Buffer.from('')) }), PermanentError);
  const notFound = async () => ({ ok: false, status: 404, headers: { get: () => null } });
  await assert.rejects(() => downloadAttachment({ token: 'ok', apiKey: 'k', fetchImpl: notFound }), PermanentError);
  await assert.rejects(() => downloadAttachment({ token: 'ok', apiKey: 'k', fetchImpl: okFetch(Buffer.alloc(10), {}), maxBytes: 5 }), AttachmentTooLarge);
  const boom = async () => { throw new Error('ECONNRESET'); };
  await assert.rejects(() => downloadAttachment({ token: 'ok', apiKey: 'k', fetchImpl: boom }), TransientError);
});

test('MCP get_attachment: a full-view token gets base64 for a message in scope, hides the token', async () => {
  const store = new MemoryStore();
  store.insert({ id: '11111111-1111-4111-8111-111111111111', providerId: 'p', mailbox: 'example-lists', from: 'a', recipients: [], subject: 's', text: 't', markdown: '', attachments: [{ name: 'a.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'SECRET-TOKEN' }], receivedAt: new Date().toISOString(), quarantined: false });
  const token = { id: 't', sha256: sha('x'), mailboxes: ['example-lists'], view: 'full' };
  const ctx = { token, store, audit() {}, attachments: { read: async (att) => { assert.equal(att.downloadToken, 'SECRET-TOKEN'); return Buffer.from('PDF'); } } };
  const out = await handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_attachment', arguments: { id: '11111111-1111-4111-8111-111111111111', index: 0 } } }, ctx);
  const payload = JSON.parse(out.result.content[0].text);
  assert.equal(Buffer.from(payload.contentBase64, 'base64').toString(), 'PDF');
  assert.equal(JSON.stringify(out).includes('SECRET-TOKEN'), false);
  const other = await handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'get_attachment', arguments: { id: '11111111-1111-4111-8111-111111111111', index: 0 } } }, { ...ctx, token: { ...token, mailboxes: ['payroll'] } });
  assert.deepEqual(JSON.parse(other.result.content[0].text), { found: false });
});

test('MCP get_attachment: a reference-view token is refused and no bytes are read', async () => {
  const store = new MemoryStore();
  store.insert({ id: '33333333-3333-4333-8333-333333333333', providerId: 'r', mailbox: 'example-lists', from: 'a', recipients: [], subject: 's', text: 't', markdown: '', attachments: [{ name: 'a.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'SECRET-TOKEN' }], receivedAt: new Date().toISOString(), quarantined: false });
  const audits = [];
  let reads = 0;
  const token = { id: 'r', sha256: sha('x'), mailboxes: ['example-lists'] };
  const ctx = { token, store, audit: (e) => audits.push(e), attachments: { read: async () => { reads += 1; return Buffer.from('PDF'); } } };
  const out = await handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_attachment', arguments: { id: '33333333-3333-4333-8333-333333333333', index: 0 } } }, ctx);
  assert.equal(out.result.isError, true);
  assert.match(out.result.content[0].text, /not given to an AI/);
  assert.equal(reads, 0, 'no bytes are read');
  assert.equal(JSON.stringify(out).includes('PDF'), false);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].tool, 'get_attachment');
  assert.equal(audits[0].refused, true);
});

test('MCP get_attachment: not configured is an error, not a crash', async () => {
  const store = new MemoryStore();
  store.insert({ id: '22222222-2222-4222-8222-222222222222', providerId: 'q', mailbox: 'example-lists', from: 'a', recipients: [], subject: 's', text: 't', markdown: '', attachments: [{ name: 'a.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'T' }], receivedAt: new Date().toISOString(), quarantined: false });
  const token = { id: 't', sha256: sha('x'), mailboxes: ['example-lists'] };
  const out = await handleRpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_attachment', arguments: { id: '22222222-2222-4222-8222-222222222222', index: 0 } } }, { token, store, audit() {} });
  assert.equal(out.result.isError, true);
});
