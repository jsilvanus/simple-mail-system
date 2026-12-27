// End to end: distinctive people are seeded in every personal column, every MCP tool is called as
// every reference-view role, and no seeded string may occur in any raw response. The full-view
// token is the positive control: it must show the seeded data, so the seeding is really tested.
// The web pages must show the same sender reference as /mcp does for the same person.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { mcpUserSignIn } from '../src/config.js';
import { prepareOidc } from '../src/web.js';
import { startFakeOidc } from './helpers/fake-oidc.js';

const SECRET = 'x'.repeat(40);
const sha = (s) => createHash('sha256').update(s).digest('hex');
const NOTIFIER = { enabled: false, async newMail() {} };
const id = (n) => `${String(n).repeat(8)}-${String(n).repeat(4)}-4${String(n).repeat(3)}-8${String(n).repeat(3)}-${String(n).repeat(12)}`;
const TENANTS = [{ id: 'default', domain: 'posti.example.org', spamThreshold: 5, retentionDays: 14, attachmentQuotaBytes: 0 }];

const SHARED_1 = id(1); // office mailbox: from a sender with a name in the subject, and an email in the body
const SHARED_2 = id(2); // office mailbox: an email address in the subject
const OWN = id(3); // the person's own address (maija)
const PEKKA = id(4); // another person's address

// Every string here is personal data that must not reach an AI through the reference view.
const SEEDED = [
  'Zelenko', 'Kaarina', 'kaarina.zelenko', 'quorvik', 'Haapala', 'Pilvi', 'pilvi', 'Juuso', 'Ahtiainen', 'juuso.ahtiainen',
  'Kaarina-Zelenko-palkkalaskelma', 'Juuso-Ahtiainen-cv', '040 123 4567', '+358 40 765 4321', '010190-123A',
  'maija', 'pekka', 'Pekka', 'Mäkinen',
];

const messages = [
  {
    id: SHARED_1, providerId: 'p1', tenant: 'default', mailbox: 'office', channel: null, from: 'kaarina.zelenko@quorvik.example', recipients: ['office@posti.example.org', 'pilvi.haapala@example.test'],
    subject: 'Kaarina Zelenko: palkkalaskelma kokous', text: 'Soita 040 123 4567 tai kirjoita juuso.ahtiainen@example.test. Henkilötunnus 010190-123A. Juuso Ahtiainen', markdown: 'Juuso Ahtiainen **pilvi**',
    attachments: [{ name: 'Kaarina-Zelenko-palkkalaskelma.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'tok-secret' }], receivedAt: '2026-03-01T10:00:00.000Z',
  },
  {
    id: SHARED_2, providerId: 'p2', tenant: 'default', mailbox: 'office', channel: null, from: 'pilvi.haapala@example.test', recipients: ['office@posti.example.org'],
    subject: 'Ota yhteys kaarina.zelenko@quorvik.example nopeasti', text: 'Viesti', markdown: '', attachments: [], receivedAt: '2026-03-02T10:00:00.000Z',
  },
  {
    id: OWN, providerId: 'p3', tenant: 'default', mailbox: 'maija', channel: null, from: 'juuso.ahtiainen@example.test', recipients: ['maija@posti.example.org'],
    subject: 'Juuso Ahtiainen: tervehdys', text: 'Juuso Ahtiainen soittaa numeroon +358 40 765 4321', markdown: '',
    attachments: [{ name: 'Juuso-Ahtiainen-cv.pdf', contentType: 'application/pdf', size: 3, downloadToken: 'tok-cv' }], receivedAt: '2026-03-03T10:00:00.000Z',
  },
  {
    id: PEKKA, providerId: 'p4', tenant: 'default', mailbox: 'pekka', channel: null, from: 'matti.mäkinen@example.test', recipients: ['pekka@posti.example.org'],
    subject: 'Matti Mäkinen: kokous', text: 'Pekan viesti', markdown: '', attachments: [], receivedAt: '2026-03-04T10:00:00.000Z',
  },
];

async function setup({ personSignIn = true } = {}) {
  const oidc = await startFakeOidc();
  const audience = 'http://localhost/mcp';
  const cfg = {
    domain: 'posti.example.org', routes: [], spamThreshold: 5, brevoWebhookToken: 'tok', brevoApiKey: 'k',
    mcpTokens: [
      { id: 'tok-refs', sha256: sha('tok-refs'), mailboxes: ['office'], tenant: 'default' },
      { id: 'tok-full', sha256: sha('tok-full'), mailboxes: ['office'], tenant: 'default', view: 'full' },
    ],
    slugMinLength: 3, maxChannelsPerSlug: 50, reservedNames: [], tenants: TENANTS, maxAttachmentBytes: 100, attachmentQuotaBytes: 0,
    appSecretKey: '', appAdminGroup: '', tenantGroupPattern: /^org\/([a-z0-9-]+)(?:\/|$)/,
    web: true, publicUrl: 'http://localhost', basePath: '', oidcIssuer: oidc.issuer, oidcClientId: oidc.clientId, oidcClientSecret: oidc.clientSecret,
    oidcGroupsClaim: 'groups', sessionSecret: SECRET, webGroupMailboxes: { staff: ['office'] }, vapid: null, vapidPublicKey: '', vapidPrivateKey: '',
    appTokens: personSignIn ? { issuer: oidc.issuer, audience, scope: 'mail:read' } : null,
  };
  const store = new MemoryStore();
  await store.reserveSlug('maija', 'person-1', 'default');
  await store.reserveSlug('pekka', 'person-2', 'default');
  for (const m of messages) store.insert({ ...m, quarantined: false, spamScore: 0, sentAt: null, text: m.text, markdown: m.markdown });
  const audits = [];
  const web = await prepareOidc(cfg);
  const app = createApp({ cfg, store, audit: (e) => audits.push(e), notifier: NOTIFIER, web, attachmentFetch: async () => Buffer.from('hi') });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${app.address().port}`;
  cfg.publicUrl = url;
  const rpc = async (bearer, method, params) => {
    const res = await fetch(`${url}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    const raw = await res.text();
    return { status: res.status, raw, body: JSON.parse(raw) };
  };
  const personToken = (sub) => oidc.signAccessToken({ audience, claims: { sub, client_id: 'mcp-client', scope: 'openid groups', groups: ['staff'] } });
  const close = async () => {
    app.close();
    await oidc.close();
  };
  return { oidc, store, audits, cfg, url, rpc, personToken, close, web };
}

/** Calls one tool and returns its raw response text and its parsed result. */
async function call(t, bearer, name, args = {}) {
  const r = await t.rpc(bearer, 'tools/call', { name, arguments: args });
  assert.equal(r.status, 200, name);
  return { raw: r.raw, result: r.body.result };
}
const itemsOf = (res) => JSON.parse(res.result.content[0].text).items;

test('mcp mistakes: a reference-view role never sees a seeded personal string, for every tool', async () => {
  const t = await setup();
  try {
    assert.equal(mcpUserSignIn(t.cfg), true, 'person sign-in is on in this setup');
    const called = new Set();
    const roles = { 'person-1': await t.personToken('person-1'), 'person-2': await t.personToken('person-2'), 'refs token': 'tok-refs' };
    const transcript = {};
    for (const [role, bearer] of Object.entries(roles)) {
      const raws = [];
      const use = async (name, args) => {
        called.add(name);
        const res = await call(t, bearer, name, args);
        raws.push(res.raw);
        return res;
      };
      const listed = await use('list_messages', {});
      const items = itemsOf(listed);
      assert.ok(items.length >= 1, `${role} sees mail`);
      await use('list_messages', { mailbox: 'self' });
      await use('list_messages', { mailbox: 'office', limit: 5 });
      await use('list_messages', { channel: '' });
      const ref = items.find((i) => i.sender)?.sender;
      if (ref) assert.equal((await use('list_messages', { sender: ref })).result.isError, undefined, role);
      await use('list_messages', { sender: 'sender:ZZZZZZZZ' });
      await use('search_messages', { query: 'palkkalaskelma' });
      await use('search_messages', { query: 'Zelenko' });
      await use('search_messages', { query: 'quorvik' });
      for (const item of items) {
        await use('get_message', { id: item.id });
        await use('get_attachment_info', { id: item.id });
        await use('get_attachment', { id: item.id, index: 0 });
      }
      transcript[role] = raws.join('\n');
    }
    // Every tool the server lists must have been called above.
    const listed = (await t.rpc(null, 'tools/list', {})).body.result.tools.map((x) => x.name);
    assert.deepEqual([...called].sort(), listed.slice().sort(), 'every listed tool was called');

    for (const [role, text] of Object.entries(transcript)) {
      for (const seed of SEEDED) {
        assert.equal(text.toLowerCase().includes(seed.toLowerCase()), false, `${role} must not see "${seed}"`);
      }
    }
    assert.match(transcript['person-1'], /\[name hidden\]/, 'names are masked, not dropped');
    assert.match(transcript['person-1'], /\[email hidden\]/);
    assert.match(transcript['person-1'], /sender:[0-9A-HJKMNP-TV-Z]{8}/);
  } finally {
    await t.close();
  }
});

test('positive control: the full-view token shows the seeded data, so the test above proves something', async () => {
  const t = await setup();
  try {
    const listed = itemsOf(await call(t, 'tok-full', 'list_messages', {}));
    const raw = JSON.stringify(listed);
    assert.ok(raw.includes('kaarina.zelenko@quorvik.example'));
    assert.ok(raw.includes('Zelenko'));
    const body = JSON.parse((await call(t, 'tok-full', 'get_message', { id: SHARED_1 })).result.content[0].text);
    assert.ok(body.body.includes('Juuso Ahtiainen'), 'full view returns the body');
    assert.equal((await call(t, 'tok-full', 'list_messages', { sender: 'sender:ABCD1234' })).result.isError, true, 'sender is not supported in full view');
  } finally {
    await t.close();
  }
});

test('references and masking behave as the spec says, through the tools', async () => {
  const t = await setup();
  try {
    const tok = await t.personToken('person-1');
    const items = itemsOf(await call(t, tok, 'list_messages', { mailbox: 'office' }));
    const first = items.find((i) => i.id === SHARED_1);
    assert.equal(first.mailbox, 'office');
    assert.match(first.sender, /^sender:[0-9A-HJKMNP-TV-Z]{8}$/);
    assert.equal(first.subject, '[name hidden] [name hidden]: palkkalaskelma kokous');
    assert.equal(first.attachments, 1);
    assert.equal(first.url, `${t.url}/message/${SHARED_1}`);
    // The same sender gives the same reference again, and a filter by it finds that sender's messages.
    const again = itemsOf(await call(t, tok, 'list_messages', { sender: first.sender }));
    assert.deepEqual(again.map((i) => i.id), [SHARED_2, SHARED_1].filter((x) => x === SHARED_1), 'only the messages of that sender');
    // Own address: mailbox "self", and the old name keeps working but says self.
    const own = itemsOf(await call(t, tok, 'list_messages', { mailbox: 'self' }));
    assert.deepEqual(own.map((i) => i.id), [OWN]);
    assert.equal(own[0].mailbox, 'self');
    assert.equal((await call(t, tok, 'list_messages', { mailbox: 'maija' })).result.content[0].text.includes('"mailbox":"self"'), true);
    // Another person's address and the other person's sender reference differ.
    const pekkaTok = await t.personToken('person-2');
    const pekkaView = itemsOf(await call(t, pekkaTok, 'list_messages', { mailbox: 'office' }));
    assert.notEqual(pekkaView.find((i) => i.id === SHARED_1).sender, first.sender, 'another viewer, another reference');
    assert.deepEqual(itemsOf(await call(t, pekkaTok, 'list_messages', { mailbox: 'self' })).map((i) => i.id), [PEKKA]);
    // Search matches the masked subject only.
    assert.deepEqual(itemsOf(await call(t, tok, 'search_messages', { query: 'Zelenko' })), []);
    assert.deepEqual(itemsOf(await call(t, tok, 'search_messages', { query: 'palkkalaskelma' })).map((i) => i.id), [SHARED_1]);
    // The body is not returned, its size is.
    const got = JSON.parse((await call(t, tok, 'get_message', { id: SHARED_1 })).result.content[0].text);
    assert.equal(got.bodyHidden, true);
    assert.equal(got.body, undefined);
    assert.equal(got.bodyBytes, Buffer.byteLength(messages[0].markdown));
    // Attachment info has no names; the bytes are refused.
    const info = JSON.parse((await call(t, tok, 'get_attachment_info', { id: SHARED_1 })).result.content[0].text);
    assert.deepEqual(info.attachments, [{ index: 0, contentType: 'application/pdf', size: 3 }]);
    const refused = await call(t, tok, 'get_attachment', { id: SHARED_1, index: 0 });
    assert.equal(refused.result.isError, true);
    assert.match(refused.result.content[0].text, /not given to an AI/);
    assert.match(refused.result.content[0].text, new RegExp(`${t.url.replace(/[.]/g, '\\.')}/message/${SHARED_1}`));
    // A malformed or unknown sender reference matches nothing.
    assert.deepEqual(itemsOf(await call(t, tok, 'list_messages', { sender: 'nope' })), []);
    assert.deepEqual(itemsOf(await call(t, tok, 'list_messages', { sender: ['sender:ABCD1234'] })), []);
    // A token without a person has no "self".
    assert.deepEqual(itemsOf(await call(t, 'tok-refs', 'list_messages', { mailbox: 'self' })), []);
    // The audit trail names the tool and ids only.
    const audit = JSON.stringify(t.audits);
    assert.equal(audit.includes('Zelenko'), false);
    assert.equal(audit.includes('kaarina'), false);
  } finally {
    await t.close();
  }
});

/** Signs in to the web as a subject and returns the session cookie. */
async function webSession(t, sub) {
  const login = await fetch(`${t.url}/login`, { redirect: 'manual' });
  const loc = new URL(login.headers.get('location'));
  const txCookie = login.headers.getSetCookie().find((c) => c.startsWith('postify_tx=')).split(';')[0];
  const code = t.oidc.issue({ nonce: loc.searchParams.get('nonce'), challenge: loc.searchParams.get('code_challenge'), sub, groups: ['staff'] });
  const cb = await fetch(`${t.url}/callback?code=${code}&state=${loc.searchParams.get('state')}`, { redirect: 'manual', headers: { cookie: txCookie } });
  assert.equal(cb.status, 302);
  return cb.headers.getSetCookie().find((c) => c.startsWith('postify_session=')).split(';')[0];
}

test('the web page shows the same sender reference as /mcp for the same person, and finds it by pasted reference', async () => {
  const t = await setup();
  try {
    const tok = await t.personToken('person-1');
    const mcpRef = itemsOf(await call(t, tok, 'list_messages', { mailbox: 'office' })).find((i) => i.id === SHARED_1).sender;
    const session = await webSession(t, 'person-1');

    const page = await (await fetch(`${t.url}/mailbox/office`, { headers: { cookie: session } })).text();
    assert.ok(page.includes(mcpRef), 'the web shows the reference the AI uses');
    assert.ok(page.includes('Tunniste tekoälyavustajassa'), 'the label, in the default Finnish');

    const message = await (await fetch(`${t.url}/message/${SHARED_1}`, { headers: { cookie: session } })).text();
    assert.ok(message.includes(mcpRef), 'the message page shows it too');

    // Pasted reference: lists that sender's messages, not the rest.
    const found = await (await fetch(`${t.url}/mailbox/office?q=${encodeURIComponent(mcpRef)}`, { headers: { cookie: session } })).text();
    assert.ok(found.includes(`/message/${SHARED_1}`));
    assert.equal(found.includes(`/message/${SHARED_2}`), false, 'the other sender is not listed');
  } finally {
    await t.close();
  }
});

test('without MCP person sign-in the web shows no reference and no reference search', async () => {
  const t = await setup({ personSignIn: false });
  try {
    assert.equal(mcpUserSignIn(t.cfg), false);
    const session = await webSession(t, 'person-1');
    const page = await (await fetch(`${t.url}/mailbox/office`, { headers: { cookie: session } })).text();
    assert.equal(page.includes('Tunniste tekoälyavustajassa'), false);
    assert.equal(/sender:[0-9A-HJKMNP-TV-Z]{8}/.test(page), false);
    const found = await (await fetch(`${t.url}/mailbox/office?q=${encodeURIComponent('sender:SEP0GE91')}`, { headers: { cookie: session } })).text();
    assert.equal(found.includes(`/message/${SHARED_1}`), false, 'a reference is only text here');
  } finally {
    await t.close();
  }
});
