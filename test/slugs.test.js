import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { splitRecipient, slugProblem } from '../src/routing.js';
import { handleRpc } from '../src/mcp.js';
import { signValue } from '../src/session.js';

const DOMAIN = 'posti.example.org';
const SECRET = 'x'.repeat(40);
const sha = (s) => createHash('sha256').update(s).digest('hex');
const baseCfg = () => ({
  domain: DOMAIN,
  routes: [{ local: 'example-lists', mailbox: 'example-lists' }],
  webGroupMailboxes: { 'parish-a': ['example-lists'] },
  spamThreshold: 5,
  brevoWebhookToken: 'tok',
  mcpTokens: [],
  slugMinLength: 3,
  maxChannelsPerSlug: 50,
  reservedNames: [],
});

async function start(over = {}, web = null) {
  const cfg = { ...baseCfg(), ...over };
  const store = new MemoryStore();
  const pushes = [];
  const notifier = { enabled: true, async newMail(mailbox) { pushes.push(mailbox); } };
  const app = createApp({ cfg, store, audit() {}, notifier, web });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.address().port}`;
  return { app, cfg, store, pushes, base, close: () => app.close() };
}

// Brevo's webhook answers with per-item counts: stored, duplicate, dropped, rejected.
const inbound = (base, to, id, subject = 'Ilmoitus') =>
  fetch(`${base}/brevo/inbound`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer tok' },
    body: JSON.stringify({ items: [{ MessageId: id, From: 'a@example.org', To: [to], Subject: subject, RawTextBody: 'Teksti', SpamScore: 0 }] }),
  }).then((r) => r.json());
const stored = (r) => r.stored === 1;
const dropped = (r) => r.dropped === 1;

test('recipients: slug, optional channel, shared routes and reserved names', () => {
  assert.deepEqual(splitRecipient('ilmoitukset+kuulutukset@posti.example.org', DOMAIN), { local: 'ilmoitukset+kuulutukset', slug: 'ilmoitukset', channel: 'kuulutukset' });
  assert.deepEqual(splitRecipient('ilmoitukset@posti.example.org', DOMAIN), { local: 'ilmoitukset', slug: 'ilmoitukset', channel: null });
  assert.equal(splitRecipient('ilmoitukset@other.org', DOMAIN), null);
  assert.equal(splitRecipient('ilmoitukset+Iso@posti.example.org', DOMAIN), null);
  assert.equal(splitRecipient('ilmoitukset+@posti.example.org', DOMAIN), null);

  const cfg = { ...baseCfg(), reservedNames: ['ylläpito'] };
  assert.equal(slugProblem('ab', cfg), 'invalid');
  assert.equal(slugProblem('Iso', cfg), 'invalid');
  assert.equal(slugProblem('admin', cfg), 'reserved');
  assert.equal(slugProblem('example-lists', cfg), 'reserved');
  assert.equal(slugProblem('parish-a', cfg), null);
  assert.equal(slugProblem('kotiyhteys', cfg), null);
});

test('inbound: personal addresses store channel mail; unreserved, released and blocked mail is not stored', async () => {
  const env = await start();
  try {
    await env.store.reserveSlug('ilmoitukset', 'u1');
    assert.ok(stored(await inbound(env.base, 'ilmoitukset+kuulutukset@posti.example.org', 'm1')));
    assert.ok(stored(await inbound(env.base, 'ilmoitukset@posti.example.org', 'm2')));
    assert.ok(dropped(await inbound(env.base, 'nobody@posti.example.org', 'm3')));

    const inChannel = await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', channel: 'kuulutukset', limit: 10 });
    assert.equal(inChannel.length, 1);
    const inbox = await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', channel: '', limit: 10 });
    assert.equal(inbox.length, 1);
    assert.equal(inbox[0].channel, null);

    // Muted: stored, but no push notice.
    await env.store.setChannelFlags('ilmoitukset', 'kuulutukset', { muted: true });
    await inbound(env.base, 'ilmoitukset+kuulutukset@posti.example.org', 'm4');
    assert.equal(env.pushes.filter((m) => m === 'ilmoitukset').length, 2, 'inbox mail notifies, muted channel does not');

    // Blocked: dropped.
    await env.store.setChannelFlags('ilmoitukset', 'kuulutukset', { blocked: true });
    assert.ok(dropped(await inbound(env.base, 'ilmoitukset+kuulutukset@posti.example.org', 'm5')));
    assert.equal((await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', limit: 10 })).length, 3);

    // Released: the slug is not stored any more and cannot be taken by someone else.
    assert.equal(await env.store.releaseSlug('ilmoitukset', 'u1'), true);
    assert.ok(dropped(await inbound(env.base, 'ilmoitukset@posti.example.org', 'm6')));
    assert.equal(await env.store.reserveSlug('ilmoitukset', 'u2'), 'taken');
  } finally {
    env.close();
  }
});

test('channels: a full channel list falls back to the inbox', async () => {
  const env = await start({ maxChannelsPerSlug: 2 });
  try {
    await env.store.reserveSlug('ilmoitukset', 'u1');
    await inbound(env.base, 'ilmoitukset+a@posti.example.org', 'c1');
    await inbound(env.base, 'ilmoitukset+b@posti.example.org', 'c2');
    assert.ok(stored(await inbound(env.base, 'ilmoitukset+c@posti.example.org', 'c3')));
    assert.equal((await env.store.channelsFor('ilmoitukset')).length, 2);
    const inbox = await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', channel: '', limit: 10 });
    assert.equal(inbox.length, 1);
  } finally {
    env.close();
  }
});

test('one active slug per account, first come first served', async () => {
  const store = new MemoryStore();
  assert.equal(await store.reserveSlug('kotiyhteys', 'u1'), 'ok');
  assert.equal(await store.reserveSlug('kotiyhteys', 'u2'), 'taken');
  assert.equal(await store.reserveSlug('toinen', 'u1'), 'has-slug');
  assert.deepEqual(await store.slugsOwnedBy('u1'), ['kotiyhteys']);
});

test('MCP: a channel-scoped token reads only its channel', async () => {
  const env = await start();
  try {
    await env.store.reserveSlug('ilmoitukset', 'u1');
    await inbound(env.base, 'ilmoitukset+kuulutukset@posti.example.org', 'k1', 'Kuulutus');
    await inbound(env.base, 'ilmoitukset+muu@posti.example.org', 'k2', 'Muu');
    const token = { id: 't1', sha256: sha('tok-chan'), mailboxes: ['ilmoitukset'], channel: 'kuulutukset' };
    const audit = () => {};
    const list = await handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_messages', arguments: {} } }, { token, store: env.store, audit });
    const items = JSON.parse(list.result.content[0].text).items;
    assert.deepEqual(items.map((i) => i.channel), ['kuulutukset']);
    const other = await handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_messages', arguments: { channel: 'muu' } } }, { token, store: env.store, audit });
    assert.deepEqual(JSON.parse(other.result.content[0].text).items, []);
    const muuId = (await env.store.list({ mailboxes: ['ilmoitukset'], mailbox: 'ilmoitukset', channel: 'muu', limit: 1 }))[0].id;
    const hidden = await handleRpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_message', arguments: { id: muuId } } }, { token, store: env.store, audit });
    assert.equal(JSON.parse(hidden.result.content[0].text).found, false);
  } finally {
    env.close();
  }
});

test('web: reserve an address, see it, filter channels, mute, release', async () => {
  const env = await start({ web: true, sessionSecret: SECRET, publicUrl: 'http://127.0.0.1', oidcGroupsClaim: 'groups', webGroupMailboxes: {} }, {});
  env.cfg.publicUrl = env.base; // same-origin checks compare with the real port
  try {
    const session = `postify_session=${signValue({ sub: 'u1', mailboxes: [], canReserve: true }, SECRET, 3600)}`;
    const cookieHeaders = { cookie: session };
    const form = (fields) => ({
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: env.base, ...cookieHeaders },
      body: new URLSearchParams(fields).toString(),
    });
    const home = await fetch(`${env.base}/`, { headers: cookieHeaders });
    assert.match(await home.text(), /name="slug"/, 'reserve form is shown');

    const reservedTry = await fetch(`${env.base}/address`, form({ slug: 'admin' }));
    assert.match(reservedTry.headers.get('location'), /err=reserved/);

    const ok = await fetch(`${env.base}/address`, form({ slug: 'kotiyhteys' }));
    assert.equal(ok.headers.get('location'), '/');
    assert.equal(await env.store.slugOwner('kotiyhteys'), 'u1');

    const again = await fetch(`${env.base}/address`, form({ slug: 'toinen' }));
    assert.match(again.headers.get('location'), /err=has-slug/);

    await env.store.admitChannel('kotiyhteys', 'x', { max: 50 }); // what the first message to a channel does
    await env.store.insert({ id: '11111111-1111-4111-8111-111111111111', providerId: 'p1', mailbox: 'kotiyhteys', channel: 'x', from: 'a', recipients: [], subject: 'Kanavaviesti', text: 't', markdown: '', attachments: [], receivedAt: new Date().toISOString(), quarantined: false });
    await env.store.insert({ id: '22222222-2222-4222-8222-222222222222', providerId: 'p2', mailbox: 'kotiyhteys', channel: null, from: 'a', recipients: [], subject: 'Pääviesti', text: 't', markdown: '', attachments: [], receivedAt: new Date().toISOString(), quarantined: false });

    const channelPage = await fetch(`${env.base}/mailbox/kotiyhteys?channel=x`, { headers: cookieHeaders });
    const channelHtml = await channelPage.text();
    assert.match(channelHtml, /Kanavaviesti/);
    assert.doesNotMatch(channelHtml, /Pääviesti/);

    const mute = await fetch(`${env.base}/channel`, form({ slug: 'kotiyhteys', channel: 'x', action: 'mute' }));
    assert.equal(mute.status, 302);
    assert.equal((await env.store.channelsFor('kotiyhteys'))[0].muted, true);

    // Someone else cannot change the channel.
    const intruder = { ...form({ slug: 'kotiyhteys', channel: 'x', action: 'unmute' }), headers: { 'content-type': 'application/x-www-form-urlencoded', origin: env.base, cookie: `postify_session=${signValue({ sub: 'u9', mailboxes: [], canReserve: true }, SECRET, 3600)}` } };
    await fetch(`${env.base}/channel`, intruder);
    assert.equal((await env.store.channelsFor('kotiyhteys'))[0].muted, true);

    const release = await fetch(`${env.base}/address/release`, form({}));
    assert.equal(release.status, 302);
    assert.equal(await env.store.slugOwner('kotiyhteys'), null);
  } finally {
    env.close();
  }
});
