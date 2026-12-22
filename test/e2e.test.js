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
  mcpTokens: [
    { id: 'scoped', sha256: sha('tok-scoped'), mailboxes: ['example-lists'] },
  ],
};

async function start() {
  const store = new MemoryStore();
  const audit = [];
  const server = createApp({ cfg, store, audit: (e) => audit.push(e) });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { server, store, audit, base };
}

test('e2e: inbound mail is stored, quarantined when spammy, and readable only with a scoped token', async () => {
  const { server, store, base } = await start();
  try {
    const payload = {
      items: [
        { MessageId: 'ok-1', From: 'Pekka@Example.org', To: ['example-lists@posti.example.org'], Subject: 'Vuoro', RawTextBody: 'Tervetuloa', SpamScore: 1 },
        { MessageId: 'spam-1', From: 'x@example.org', To: ['example-lists@posti.example.org'], Subject: 'Spam', RawTextBody: 'Osta', SpamScore: 9 },
        { MessageId: 'nobody-1', From: 'y@example.org', To: ['nobody@posti.example.org'], Subject: 'x', RawTextBody: 'x', SpamScore: 0 },
      ],
    };
    const bad = await fetch(`${base}/brevo/inbound`, { method: 'POST', body: JSON.stringify(payload) });
    assert.equal(bad.status, 401);

    const res = await fetch(`${base}/brevo/inbound`, {
      method: 'POST',
      headers: { authorization: 'Bearer secret-brevo', 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { stored: 2, duplicate: 0, dropped: 1 });

    // Brevo resends the same item: idempotent.
    const again = await fetch(`${base}/brevo/inbound`, {
      method: 'POST',
      headers: { authorization: 'Bearer secret-brevo' },
      body: JSON.stringify({ items: [payload.items[0]] }),
    });
    assert.deepEqual(await again.json(), { stored: 0, duplicate: 1, dropped: 0 });

    const mcp = (body, token) =>
      fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { authorization: token ? `Bearer ${token}` : '', 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });

    assert.equal((await mcp({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, null)).status, 401);

    const list = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_messages', arguments: {} } }, 'tok-scoped');
    const items = JSON.parse((await list.json()).result.content[0].text).items;
    assert.deepEqual(items.map((i) => i.id), ['ok-1']);

    const get = await mcp({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_message', arguments: { id: 'ok-1' } } }, 'tok-scoped');
    const body = JSON.parse((await get.json()).result.content[0].text);
    assert.equal(body.body, 'Tervetuloa');
    assert.match(body.notice, /UNTRUSTED/);

    const hidden = await mcp({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'get_message', arguments: { id: 'spam-1' } } }, 'tok-scoped');
    assert.deepEqual(JSON.parse((await hidden.json()).result.content[0].text), { found: false });

    assert.equal(store.messages.size, 2);
  } finally {
    server.close();
  }
});

test('e2e: notification gets 202 with no body, health check works', async () => {
  const { server, base } = await start();
  try {
    const n = await fetch(`${base}/mcp`, { method: 'POST', headers: { authorization: 'Bearer tok-scoped', 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
    assert.equal(n.status, 202);
    const h = await fetch(`${base}/healthz`);
    assert.equal(h.status, 200);
  } finally {
    server.close();
  }
});
