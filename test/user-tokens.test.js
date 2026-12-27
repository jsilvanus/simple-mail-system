// A person signing in to /mcp with their own access token: the same access as in the web pages,
// for every tool, and nothing else accepted.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { mcpUserSignIn } from '../src/config.js';
import { prepareOidc } from '../src/web.js';
import { startFakeOidc } from './helpers/fake-oidc.js';

const SECRET = 'x'.repeat(40);
const TENANTS = [
  { id: 'default', domain: 'posti.example.org', spamThreshold: 5, retentionDays: 14, attachmentQuotaBytes: 0 },
  { id: 'north', domain: 'north.example.org', spamThreshold: 5, retentionDays: 14, attachmentQuotaBytes: 0 },
];
const NOTIFIER = { enabled: false, async newMail() {} };
const id = (n) => `${String(n).repeat(8)}-${String(n).repeat(4)}-4${String(n).repeat(3)}-8${String(n).repeat(3)}-${String(n).repeat(12)}`;
const SHARED = id(1); // default tenant, the group's shared mailbox
const OWN = id(2); // default tenant, the person's own address
const OTHER_GROUP = id(3); // default tenant, another group's shared mailbox
const OTHER_PERSON = id(4); // default tenant, another person's address
const NORTH_OWN = id(5); // north tenant, the person's address there
const NORTH_SAME = id(6); // north tenant, same name as the shared mailbox
const QUARANTINED = id(7);

const message = (mid, tenant, mailbox, at) => ({
  id: mid, providerId: mid, tenant, mailbox, from: 'a@example.org', recipients: [], subject: 'Notice', text: 'Body', markdown: '',
  attachments: [{ name: 'a.txt', contentType: 'text/plain', size: 2, downloadToken: `t${mid}` }],
  receivedAt: new Date(Date.UTC(2026, 0, at)).toISOString(), quarantined: mid === QUARANTINED, channel: null,
});

async function setup({ base = '', cfgOver = {}, mcpTokens = [] } = {}) {
  const oidc = await startFakeOidc();
  const publicUrl = `http://localhost${base}`;
  const audience = `${publicUrl}/mcp`;
  const cfg = {
    domain: 'posti.example.org', routes: [], spamThreshold: 5, brevoWebhookToken: 'tok', brevoApiKey: 'k', mcpTokens,
    slugMinLength: 3, maxChannelsPerSlug: 50, reservedNames: [], tenants: TENANTS, maxAttachmentBytes: 100, attachmentQuotaBytes: 0,
    appSecretKey: '', appAdminGroup: 'apps-admin', tenantGroupPattern: /^parish\/([a-z0-9-]+)(?:\/|$)/,
    web: true, publicUrl, basePath: base, oidcIssuer: oidc.issuer, oidcClientId: oidc.clientId, oidcClientSecret: oidc.clientSecret,
    oidcGroupsClaim: 'groups', sessionSecret: SECRET, webGroupMailboxes: { staff: ['office'], finance: ['bills'] },
    vapid: null, vapidPublicKey: '', vapidPrivateKey: '',
    appTokens: { issuer: oidc.issuer, audience, scope: 'mail:read' }, ...cfgOver,
  };
  const store = new MemoryStore();
  await store.reserveSlug('maija', 'person-1', 'default');
  await store.reserveSlug('maija', 'person-1', 'north');
  await store.reserveSlug('pekka', 'person-2', 'default');
  for (const [i, [mid, tenant, mailbox]] of [
    [SHARED, 'default', 'office'], [OWN, 'default', 'maija'], [OTHER_GROUP, 'default', 'bills'], [OTHER_PERSON, 'default', 'pekka'],
    [NORTH_OWN, 'north', 'maija'], [NORTH_SAME, 'north', 'office'], [QUARANTINED, 'default', 'office'],
  ].entries()) await store.insert(message(mid, tenant, mailbox, i + 1));
  const audits = [];
  const app = createApp({
    cfg, store, audit: (e) => audits.push(e), notifier: NOTIFIER, web: await prepareOidc(cfg),
    attachmentFetch: async () => Buffer.from('hi'),
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${app.address().port}`;
  const post = (bearer, method, params) =>
    fetch(`${url}${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
  const call = async (bearer, name, args = {}) => {
    const res = await post(bearer, 'tools/call', { name, arguments: args });
    assert.equal(res.status, 200);
    return JSON.parse((await res.json()).result.content[0].text);
  };
  const ids = async (bearer, name, args) => (await call(bearer, name, args)).items.map((m) => m.id);
  const person = (claims = {}, over = {}) =>
    oidc.signAccessToken({ audience, ...over, claims: { sub: 'person-1', client_id: 'mcp-client', scope: 'openid groups', groups: ['staff', 'parish/north'], ...claims } });
  const close = async () => {
    app.close();
    await oidc.close();
  };
  return { oidc, store, audits, cfg, url, audience, post, call, ids, person, close };
}

test('list and search return only the person\'s own mailboxes, in each of their tenants', async () => {
  const t = await setup();
  try {
    const tok = await t.person();
    const mine = [NORTH_OWN, OWN, SHARED];
    assert.deepEqual(await t.ids(tok, 'list_messages'), mine);
    assert.deepEqual(await t.ids(tok, 'search_messages', { query: 'notice' }), mine);
    assert.deepEqual(await t.ids(tok, 'list_messages', { limit: 2 }), [NORTH_OWN, OWN]);
    assert.deepEqual(await t.ids(tok, 'list_messages', { mailbox: 'maija' }), [NORTH_OWN, OWN]);
    assert.deepEqual(await t.ids(tok, 'list_messages', { mailbox: 'office' }), [SHARED], 'north "office" is not theirs');
    for (const mailbox of ['bills', 'pekka']) {
      assert.deepEqual(await t.ids(tok, 'list_messages', { mailbox }), [], mailbox);
      assert.deepEqual(await t.ids(tok, 'search_messages', { query: 'notice', mailbox }), [], mailbox);
    }
    const items = (await t.call(tok, 'list_messages')).items;
    assert.deepEqual(items.map((m) => m.tenant), ['north', 'default', 'default']);
    assert.ok(t.audits.some((e) => e.tokenId === 'user:person-1' && e.tool === 'list_messages'));
  } finally {
    await t.close();
  }
});

test('get and attachments are limited to the person\'s own mailboxes', async () => {
  const t = await setup();
  try {
    const tok = await t.person();
    for (const mid of [SHARED, OWN, NORTH_OWN]) {
      assert.equal((await t.call(tok, 'get_message', { id: mid })).id, mid);
      assert.equal((await t.call(tok, 'get_attachment_info', { id: mid })).attachments.length, 1);
      // Attachment bytes are never given to a person's reference view: refused, nothing read.
      const got = (await t.post(tok, 'tools/call', { name: 'get_attachment', arguments: { id: mid, index: 0 } }).then((r) => r.json())).result;
      assert.equal(got.isError, true);
      assert.equal(JSON.stringify(got).includes(Buffer.from('hi').toString('base64')), false);
    }
    for (const mid of [OTHER_GROUP, OTHER_PERSON, NORTH_SAME, QUARANTINED]) {
      assert.deepEqual(await t.call(tok, 'get_message', { id: mid }), { found: false }, mid);
      assert.deepEqual(await t.call(tok, 'get_attachment_info', { id: mid }), { found: false }, mid);
      assert.equal((await t.post(tok, 'tools/call', { name: 'get_attachment', arguments: { id: mid, index: 0 } }).then((r) => r.json())).result.isError, true, mid);
    }
  } finally {
    await t.close();
  }
});

test('MCP gives a person the same mailboxes as the web pages do', async () => {
  const t = await setup();
  try {
    const login = await fetch(`${t.url}/login`, { redirect: 'manual' });
    const q = new URL(login.headers.get('location')).searchParams;
    const code = t.oidc.issue({ nonce: q.get('nonce'), challenge: q.get('code_challenge'), sub: 'person-1', groups: ['staff', 'parish/north', 'apps-admin'] });
    const back = await fetch(`${t.url}/callback?code=${code}&state=${q.get('state')}`, {
      headers: { cookie: login.headers.get('set-cookie').split(';')[0] }, redirect: 'manual',
    });
    const session = back.headers.getSetCookie().find((c) => c.startsWith('postify_session=')).split(';')[0];
    const tok = await t.person({ groups: ['staff', 'parish/north', 'apps-admin'] });
    const mcp = (await t.ids(tok, 'list_messages')).sort();
    const web = [];
    for (const tenant of ['default', 'north']) {
      for (const mid of [SHARED, OWN, OTHER_GROUP, OTHER_PERSON, NORTH_OWN, NORTH_SAME, QUARANTINED]) {
        const res = await fetch(`${t.url}/message/${mid}`, { headers: { cookie: `${session}; postify_tenant=${tenant}` } });
        if (res.status === 200) web.push(mid);
      }
    }
    assert.deepEqual(mcp, web.sort());
  } finally {
    await t.close();
  }
});

test('a person with no access gets 403, also when they once reserved an address', async () => {
  const t = await setup();
  try {
    for (const groups of [[], ['unrelated'], ['parish/unknown'], ['apps-admin']]) {
      for (const method of ['initialize', 'tools/list', 'tools/call']) {
        assert.equal((await t.post(await t.person({ groups }), method)).status, 403, `${groups} ${method}`);
      }
    }
    assert.equal((await t.post(await t.person({ groups: undefined }), 'tools/list')).status, 403, 'no claim and no userinfo');
    assert.ok(t.audits.some((e) => e.event === 'user_token' && e.reason === 'no_access'));
  } finally {
    await t.close();
  }
});

test('other audiences and other kinds of token are rejected', async () => {
  const t = await setup();
  try {
    const nowS = Math.floor(Date.now() / 1000);
    const cases = {
      'other audience': await t.person({}, { audience: 'https://other.test/mcp' }),
      'sign-in client as audience': await t.person({}, { audience: t.oidc.clientId }),
      'other issuer': await t.person({ iss: 'https://evil.example' }),
      expired: await t.person({ iat: nowS - 600, exp: nowS - 120 }),
      'no exp': await t.person({ exp: undefined }),
      'older than a web session': await t.person({ iat: nowS - 9 * 3600, exp: nowS + 300 }),
      'ID token type': await t.person({}, { header: { typ: 'JWT' } }),
      'other key': await t.person({}, { key: new TextEncoder().encode('s'.repeat(32)), header: { alg: 'HS256' } }),
      delegated: await t.person({ act: { sub: 'agent' } }),
      'no client_id': await t.person({ client_id: undefined }),
      'client token with groups, not linked to an app': await t.person({ sub: 'mcp-client' }),
    };
    for (const [name, tok] of Object.entries(cases)) {
      const res = await t.post(tok, 'tools/list');
      assert.equal(res.status, 401, name);
      assert.match(res.headers.get('www-authenticate'), /^Bearer resource_metadata="/, name);
    }
    const list = await t.post(await t.person({ aud: ['https://other.test', t.audience] }), 'tools/list');
    assert.equal(list.status, 200, 'aud only has to contain the MCP URL');
    assert.equal((await list.json()).result.tools.length, 5);
  } finally {
    await t.close();
  }
});

test('without a groups claim the userinfo answer for the same subject is used', async () => {
  const t = await setup();
  try {
    const tok = await t.person({ groups: undefined });
    t.oidc.userinfo.claims = { sub: 'person-1', groups: ['staff'] };
    assert.deepEqual(await t.ids(tok, 'list_messages'), [OWN, SHARED]);
    t.oidc.userinfo.claims = { sub: 'person-2', groups: ['staff'] };
    assert.equal((await t.post(tok, 'tools/list')).status, 403, 'another subject');
    t.oidc.userinfo.status = 503;
    assert.equal((await t.post(tok, 'tools/list')).status, 503, 'outage');
    const calls = t.oidc.userinfo.calls;
    assert.equal((await t.post(await t.person(), 'tools/list')).status, 200);
    assert.equal(t.oidc.userinfo.calls, calls, 'not asked when the token has the claim');
  } finally {
    await t.close();
  }
});

test('protected resource metadata and the 401 header, under a base path', async () => {
  const t = await setup({ base: '/post' });
  try {
    // Anonymous tools/list is allowed (names and schemas only); anything that reads mail still gets the challenge.
    assert.equal((await t.post(null, 'tools/list')).status, 200);
    const res = await t.post(null, 'tools/call');
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('www-authenticate'), 'Bearer resource_metadata="http://localhost/post/.well-known/oauth-protected-resource/mcp"');
    for (const path of ['/post/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource/post/mcp']) {
      const meta = await fetch(`${t.url}${path}`);
      assert.equal(meta.status, 200, path);
      assert.deepEqual(await meta.json(), {
        resource: 'http://localhost/post/mcp', authorization_servers: [t.oidc.issuer],
        scopes_supported: ['openid', 'email', 'profile', 'groups'], bearer_methods_supported: ['header'],
      });
    }
    assert.equal((await fetch(`${t.url}/.well-known/oauth-protected-resource/mcp`)).status, 404);
    assert.equal((await t.post(await t.person(), 'tools/list')).status, 200);
  } finally {
    await t.close();
  }
});

test('off unless the audience is a URL and the token issuer is the sign-in issuer', async () => {
  const on = { web: true, oidcIssuer: 'https://id.example/', appTokens: { issuer: 'https://id.example', audience: 'https://m.example/mcp' } };
  assert.equal(mcpUserSignIn(on), true);
  assert.equal(mcpUserSignIn({ ...on, appTokens: null }), false);
  assert.equal(mcpUserSignIn({ ...on, web: false }), false);
  assert.equal(mcpUserSignIn({ ...on, oidcIssuer: 'https://other.example' }), false);
  assert.equal(mcpUserSignIn({ ...on, appTokens: { ...on.appTokens, audience: 'mail-api' } }), false);
  const otherIssuer = { issuer: 'https://other.example', audience: 'http://localhost/mcp', scope: 'mail:read' };
  for (const appTokens of [null, otherIssuer]) {
    const t = await setup({ cfgOver: { appTokens } });
    try {
      const res = await t.post(await t.person(), 'tools/list');
      assert.equal(res.status, 401);
      assert.equal(res.headers.get('www-authenticate'), 'Bearer');
      assert.equal((await fetch(`${t.url}/.well-known/oauth-protected-resource/mcp`)).status, 404);
    } finally {
      await t.close();
    }
  }
});
