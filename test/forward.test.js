import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { signRequest, verifyRequest, forwardMessage } from '../src/forward.js';
import { loadConfig, parseRoutes } from '../src/config.js';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { createHash } from 'node:crypto';

const SECRET = 'app-secret';
const NOW = 1_800_000_000;

test('signature round-trips and rejects tampering, wrong secret and stale timestamps', () => {
  const raw = '{"a":1}';
  const h = signRequest(raw, 'vuorot', SECRET, NOW);
  assert.equal(verifyRequest(raw, h, SECRET, NOW), true);
  assert.equal(verifyRequest('{"a":2}', h, SECRET, NOW), false);
  assert.equal(verifyRequest(raw, h, 'other', NOW), false);
  assert.equal(verifyRequest(raw, h, SECRET, NOW + 301), false);
  assert.equal(verifyRequest(raw, {}, SECRET, NOW), false);
});

test('forwardMessage retries on 5xx, then succeeds, and sends signed headers', async () => {
  const seen = [];
  let calls = 0;
  const fetchImpl = async (url, init) => {
    calls += 1;
    seen.push(init.headers);
    return { status: calls < 2 ? 503 : 200 };
  };
  const ok = await forwardMessage({ url: 'https://app.example.org/in', keyId: 'app', secret: SECRET }, { mailbox: 'm', message: {} }, { fetchImpl, backoffMs: 0, sleep: async () => {} });
  assert.equal(ok, true);
  assert.equal(calls, 2);
  assert.equal(seen[1]['x-mail-key-id'], 'app');
  assert.match(seen[1]['x-mail-signature'], /^sha256=[0-9a-f]{64}$/);
});

test('forwardMessage gives up after retries and reports false', async () => {
  const audit = [];
  const ok = await forwardMessage({ url: 'https://x.example.org', keyId: 'a', secret: SECRET }, { mailbox: 'm', message: {} }, { fetchImpl: async () => { throw new Error('ECONNRESET'); }, retries: 2, backoffMs: 0, sleep: async () => {}, audit: (e) => audit.push(e) });
  assert.equal(ok, false);
  assert.equal(audit.length, 3);
  assert.equal(JSON.stringify(audit).includes('ECONNRESET'), false);
});

test('config: forward routes need keyId, a secret from env, and https (or localhost)', () => {
  assert.throws(() => parseRoutes('[{"local":"a","mailbox":"a","forward":"https://x.org/in"}]'), /keyId/);
  assert.throws(() => parseRoutes('[{"local":"a","mailbox":"a","forward":"http://x.org/in","keyId":"k"}]'), /https/);
  const base = { STORE: 'memory', MAIL_DOMAIN: 'x.org', RETENTION_DAYS: '30', SPAM_THRESHOLD: '5', BREVO_WEBHOOK_TOKEN: 'b' };
  const routes = '[{"local":"a","mailbox":"a","forward":"https://app.example.org/in","keyId":"my-app"}]';
  assert.throws(() => loadConfig({ ...base, MAIL_ROUTES: routes }), /FORWARD_SECRET_MY_APP/);
  const c = loadConfig({ ...base, MAIL_ROUTES: routes, FORWARD_SECRET_MY_APP: 's' });
  assert.equal(c.routes[0].secret, 's');
});

test('e2e: stored mail is forwarded to the app with a verifiable signature and no download tokens', async () => {
  const received = [];
  const app = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      received.push({ raw, headers: req.headers });
      res.writeHead(200).end();
    });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${app.address().port}/internal/mail`;
  const cfg = {
    domain: 'x.org',
    routes: [{ local: 'lists', mailbox: 'lists', forward: url, keyId: 'my-app', secret: SECRET }],
    spamThreshold: 5,
    brevoWebhookToken: 'tok',
    mcpTokens: [],
  };
  const store = new MemoryStore();
  const server = createApp({ cfg, store, audit() {} });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/brevo/inbound`, {
      method: 'POST',
      headers: { authorization: 'Bearer tok', 'content-type': 'application/json' },
      body: JSON.stringify({ items: [{ MessageId: 'f1', From: 'a@b.org', To: ['lists@x.org'], Subject: 'Hei', RawTextBody: 'Moi', SpamScore: 1, Attachments: [{ Name: 'a.pdf', ContentLength: 3, DownloadToken: 'SECRET-TOKEN' }] }] }),
    });
    assert.equal(res.status, 200);
    for (let i = 0; i < 50 && received.length === 0; i += 1) await new Promise((r) => setTimeout(r, 20));
    assert.equal(received.length, 1);
    const { raw, headers } = received[0];
    assert.equal(verifyRequest(raw, headers, SECRET), true);
    const body = JSON.parse(raw);
    assert.equal(body.mailbox, 'lists');
    assert.equal(body.message.subject, 'Hei');
    assert.equal(raw.includes('SECRET-TOKEN'), false);
  } finally {
    server.close();
    app.close();
  }
});
