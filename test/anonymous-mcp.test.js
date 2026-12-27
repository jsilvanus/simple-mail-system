// Anonymous discovery on /mcp: a request with no Authorization header may list tools, and nothing else.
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
  publicUrl: 'http://localhost',
};
const CHALLENGE = 'Bearer';

async function start() {
  const store = new MemoryStore();
  const audit = [];
  const server = createApp({ cfg, store, audit: (e) => audit.push(e) });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, store, audit, base: `http://127.0.0.1:${server.address().port}` };
}

const rpc = (base, body, headers = {}) =>
  fetch(`${base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });

test('anonymous tools/list works and reveals only tool names, descriptions and schemas', async () => {
  const { server, store, audit, base } = await start();
  try {
    const res = await rpc(base, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
    assert.equal(res.status, 200);
    const { result } = await res.json();
    const names = result.tools.map((t) => t.name);
    assert.ok(names.includes('list_messages') && names.includes('get_message'));
    for (const t of result.tools) assert.deepEqual(Object.keys(t).sort(), ['description', 'inputSchema', 'name']);
    const text = JSON.stringify(result);
    assert.ok(!text.includes('example-lists') && !text.includes('posti.example.org'), 'no mailbox or tenant names');
    assert.equal(store.messages.size, 0);
    assert.equal(audit.length, 0, 'anonymous requests are not audited as token use');
  } finally {
    server.close();
  }
});

test('anonymous initialize, ping, notification and server/discover get non-401 answers', async () => {
  const { server, base } = await start();
  try {
    const init = await (await rpc(base, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } })).json();
    assert.equal(init.result.serverInfo.name, 'simple-mail-system');
    assert.deepEqual(init.result.capabilities, { tools: {} });
    assert.deepEqual(await (await rpc(base, { jsonrpc: '2.0', id: 2, method: 'ping' })).json(), { jsonrpc: '2.0', id: 2, result: {} });
    assert.equal((await rpc(base, { jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
    const disc = await rpc(base, { jsonrpc: '2.0', id: 3, method: 'server/discover' });
    assert.notEqual(disc.status, 401);
    assert.equal((await disc.json()).error.code, -32601);
  } finally {
    server.close();
  }
});

test('anonymous tools/call is 401 with the same challenge as before', async () => {
  const { server, store, base } = await start();
  try {
    const res = await rpc(base, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: {} } });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('www-authenticate'), CHALLENGE);
    assert.equal(store.messages.size, 0);
  } finally {
    server.close();
  }
});

test('a mixed batch is 401 unless every message is anonymous', async () => {
  const { server, base } = await start();
  try {
    const mixed = await rpc(base, [
      { jsonrpc: '2.0', id: 1, method: 'tools/list' },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_messages', arguments: {} } },
    ]);
    assert.equal(mixed.status, 401);
    assert.equal(mixed.headers.get('www-authenticate'), CHALLENGE);
    const ok = await rpc(base, [{ jsonrpc: '2.0', id: 1, method: 'ping' }, { jsonrpc: '2.0', id: 2, method: 'tools/list' }]);
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).length, 2);
    assert.equal((await rpc(base, [])).status, 401);
    assert.equal((await rpc(base, '{not json')).status, 401);
    assert.equal((await rpc(base, { id: 1, method: 'tools/list' })).status, 401, 'missing jsonrpc is not anonymous');
  } finally {
    server.close();
  }
});

test('a bad or unknown bearer token is still 401, even for a list request', async () => {
  const { server, base } = await start();
  try {
    const list = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
    for (const auth of ['Bearer wrong-token', 'Bearer ', 'Basic abc', '']) {
      const res = await rpc(base, list, { authorization: auth });
      assert.equal(res.status, 401, `authorization ${JSON.stringify(auth)}`);
      assert.equal(res.headers.get('www-authenticate'), CHALLENGE);
    }
    const good = await rpc(base, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_messages', arguments: {} } }, { authorization: 'Bearer tok-scoped' });
    assert.equal(good.status, 200);
  } finally {
    server.close();
  }
});

test('an anonymous request over the body limit is refused with 413', async () => {
  const { server, base } = await start();
  try {
    const big = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', pad: 'x'.repeat(6 * 1024 * 1024) });
    assert.equal((await rpc(base, big)).status, 413);
  } finally {
    server.close();
  }
});

test('isAnonymousRequest accepts only the allowlist, one message or all of a batch', async () => {
  const { isAnonymousRequest } = await import('../src/mcp.js');
  assert.equal(isAnonymousRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), true);
  assert.equal(isAnonymousRequest({ jsonrpc: '2.0', id: 1, method: 'tools/call' }), false);
  assert.equal(isAnonymousRequest([]), false);
  assert.equal(isAnonymousRequest([{ method: 'ping' }, { method: 'resources/list' }]), false);
  assert.equal(isAnonymousRequest(null), false);
  assert.equal(isAnonymousRequest('tools/list'), false);
});
