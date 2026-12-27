import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const cfg = {
  domain: 'posti.example.org',
  routes: [{ local: 'example-lists', mailbox: 'example-lists' }],
  spamThreshold: 5,
  brevoWebhookToken: 'secret-brevo',
  mcpTokens: [{ id: 'scoped', sha256: sha('tok-scoped'), mailboxes: ['example-lists'] }],
};

async function start() {
  const store = new MemoryStore();
  const audit = [];
  const server = createApp({ cfg, store, audit: (e) => audit.push(e) });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { server, store, audit, base };
}

const post = (base, path, body, headers = {}) =>
  fetch(`${base}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });

test('e2e: inbound mail is stored, quarantined when spammy, and readable only with a scoped token', async () => {
  const { server, store, base } = await start();
  try {
    const payload = {
      items: [
        { MessageId: 'ok-1', From: 'Pekka@Example.org', To: ['example-lists@posti.example.org'], Subject: 'Lista', RawTextBody: 'Tervetuloa', SpamScore: 1 },
        { MessageId: 'spam-1', From: 'x@example.org', To: ['example-lists@posti.example.org'], Subject: 'Spam', RawTextBody: 'Osta', SpamScore: 9 },
        { MessageId: 'nobody-1', From: 'y@example.org', To: ['nobody@posti.example.org'], Subject: 'x', RawTextBody: 'x', SpamScore: 0 },
      ],
    };
    assert.equal((await post(base, '/brevo/inbound', payload)).status, 401);

    const res = await post(base, '/brevo/inbound', payload, { authorization: 'Bearer secret-brevo' });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { stored: 2, duplicate: 0, dropped: 1, rejected: 0 });

    // Brevo resends the same item: idempotent.
    const again = await post(base, '/brevo/inbound', { items: [payload.items[0]] }, { authorization: 'Bearer secret-brevo' });
    assert.deepEqual(await again.json(), { stored: 0, duplicate: 1, dropped: 0, rejected: 0 });

    const mcp = (body, token) =>
      post(base, '/mcp', body, { authorization: token ? `Bearer ${token}` : '' });

    assert.equal((await mcp({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, null)).status, 401);

    const list = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_messages', arguments: {} } }, 'tok-scoped');
    const listRaw = await list.text();
    const items = JSON.parse(listRaw).result.content[0].text;
    const listed = JSON.parse(items).items;
    assert.equal(listed.length, 1);
    const id = listed[0].id;

    const get = await mcp({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_message', arguments: { id } } }, 'tok-scoped');
    const body = JSON.parse((await get.json()).result.content[0].text);
    // A reference-view token gets no body: its size and a link to the web app instead.
    assert.equal(body.body, undefined);
    assert.equal(body.bodyHidden, true);
    assert.equal(body.bodyBytes, Buffer.byteLength('Tervetuloa'));
    assert.match(body.notice, /UNTRUSTED/);
    assert.equal(listRaw.includes('pekka@example.org'), false, 'no sender address in the list');

    const spam = [...store.messages.values()].find((m) => m.providerId === 'spam-1');
    const hidden = await mcp({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'get_message', arguments: { id: spam.id } } }, 'tok-scoped');
    assert.deepEqual(JSON.parse((await hidden.json()).result.content[0].text), { found: false });

    assert.equal(store.messages.size, 2);
  } finally {
    server.close();
  }
});

test('e2e: GET /mcp is 405, notification gets 202, health check works, oversized body is 413', async () => {
  const { server, base } = await start();
  try {
    assert.equal((await fetch(`${base}/mcp`, { headers: { authorization: 'Bearer tok-scoped' } })).status, 405);
    const n = await post(base, '/mcp', { jsonrpc: '2.0', method: 'notifications/initialized' }, { authorization: 'Bearer tok-scoped' });
    assert.equal(n.status, 202);
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
    const big = await post(base, '/brevo/inbound', { items: [{ Subject: 'x'.repeat(6 * 1024 * 1024) }] }, { authorization: 'Bearer secret-brevo' });
    assert.equal(big.status, 413);
  } finally {
    server.close();
  }
});
