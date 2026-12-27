// Unit tests for the reference view: references, contact masking, subject masking, the field
// allowlist, and the MCP_TOKENS view setting.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { cleanSubject, createReferences, maskContacts, parseSenderRef, refsMessage, safeContentType } from '../src/mcp-privacy.js';
import { parseTokens } from '../src/config.js';

const SECRET = 'a'.repeat(40);
const REF = /^sender:[0-9A-HJKMNP-TV-Z]{8}$/;

test('references: stable for the same viewer, tenant and sender, in the normal form', () => {
  const r = createReferences(SECRET);
  const a = r.sender('default', 'user-1', 'matti.virtanen@example.org');
  assert.match(a, REF);
  assert.equal(r.sender('default', 'user-1', 'matti.virtanen@example.org'), a);
  assert.equal(createReferences(SECRET).sender('default', 'user-1', 'matti.virtanen@example.org'), a, 'same secret, same reference');
});

test('references: differ per viewer and per tenant, and per sender', () => {
  const r = createReferences(SECRET);
  const a = r.sender('default', 'user-1', 'a@example.org');
  assert.notEqual(r.sender('default', 'user-2', 'a@example.org'), a, 'another viewer');
  assert.notEqual(r.sender('north', 'user-1', 'a@example.org'), a, 'another tenant');
  assert.notEqual(r.sender('default', 'user-1', 'b@example.org'), a, 'another sender');
  assert.notEqual(createReferences('b'.repeat(40)).sender('default', 'user-1', 'a@example.org'), a, 'another secret');
  assert.notEqual(createReferences(randomBytes(32)).sender('default', 'user-1', 'a@example.org'), a, 'a random key');
});

test('references: the person is normalised (case, spaces, Unicode form)', () => {
  const r = createReferences(SECRET);
  const a = r.sender('default', 'u', 'Matti.Virtanen@Example.org');
  assert.equal(r.sender('default', 'u', '  matti.virtanen@example.org '), a);
  assert.equal(r.sender('default', 'u', 'matti.virtanen@example.org'), a);
  assert.equal(r.sender('default', 'u', 'mäki@x.fi'), r.sender('default', 'u', 'ma\u0308ki@x.fi'.normalize('NFD')), 'composed and decomposed');
});

test('references: no sender gives no reference', () => {
  const r = createReferences(SECRET);
  assert.equal(r.sender('default', 'u', ''), null);
  assert.equal(r.sender('default', 'u', '   '), null);
  assert.equal(r.sender('default', 'u', undefined), null);
});

test('parseSenderRef: the normal form, prefix and case optional; malformed text is nothing', () => {
  assert.equal(parseSenderRef('sender:ABCD1234'), 'sender:ABCD1234');
  assert.equal(parseSenderRef('abcd1234'), 'sender:ABCD1234');
  assert.equal(parseSenderRef(' Sender:abcd1234 '), 'sender:ABCD1234');
  assert.equal(parseSenderRef('sender:ABCI1234'), null, 'I is not in the alphabet');
  assert.equal(parseSenderRef('sender:ABC'), null);
  assert.equal(parseSenderRef('matti@example.org'), null);
  assert.equal(parseSenderRef(undefined), null);
});

test('maskContacts: emails, phone numbers and identity codes are hidden', () => {
  assert.equal(maskContacts('Mail a.b@example.org now'), 'Mail [email hidden] now');
  assert.equal(maskContacts('Soita 040 123 4567'), 'Soita [phone hidden]');
  assert.equal(maskContacts('Call +358 40 765 4321 or 040-7654321'), 'Call [phone hidden] or [phone hidden]');
  assert.equal(maskContacts('Hetu 010190-123A'), 'Hetu [id hidden]');
  assert.equal(maskContacts('Hetu 010190+123B and 010190A123C'), 'Hetu [id hidden] and [id hidden]');
});

test('maskContacts: UUIDs, ISO dates, d.m.yyyy dates and opening hours are kept', () => {
  const kept = '00000000-0000-4000-8000-000000000000 2026-12-27 1.2.2026 klo 08.00-16.00 08.00–16.00';
  assert.equal(maskContacts(kept), kept);
  assert.equal(maskContacts('id 00000000-0000-4000-8000-000000000000 mail x@example.org'), 'id 00000000-0000-4000-8000-000000000000 mail [email hidden]');
});

test('cleanSubject: a word equal to a name part of the sender or a recipient is masked', () => {
  const m = { from: 'matti.virtanen@example.org', recipients: ['office@posti.example.org'] };
  assert.equal(cleanSubject('Matti loma', m), '[name hidden] loma');
  assert.equal(cleanSubject('Virtanen loma', m), '[name hidden] loma');
  assert.equal(cleanSubject('Matti Virtasen loma', m), '[name hidden] Virtasen loma', 'a changed stem is NOT caught');
});

test('cleanSubject: a recipient name counts, generic parts do not', () => {
  const m = { from: 'x@example.org', recipients: ['pilvi.haapala@example.test', 'info@example.test'] };
  assert.equal(cleanSubject('Haapala and Pilvi', m), '[name hidden] and [name hidden]');
  assert.equal(cleanSubject('Info loma', { from: 'x@example.org', recipients: ['info@example.test'] }), 'Info loma');
});

test('cleanSubject: Finnish letters fold to their plain form in both directions', () => {
  const m = { from: 'mäkinen@example.org', recipients: [] };
  assert.equal(cleanSubject('Mäkinen kokous', m), '[name hidden] kokous');
  assert.equal(cleanSubject('Makinen kokous', m), '[name hidden] kokous');
  assert.equal(cleanSubject('Mäkisen kokous', m), 'Mäkisen kokous', 'a different stem is not caught');
});

test('cleanSubject: Finnish endings count only for parts of 4+ letters, up to 4 letters', () => {
  assert.equal(cleanSubject('Matti kokous', { from: 'matti@x.fi' }), '[name hidden] kokous');
  assert.equal(cleanSubject('Mattiin kokous', { from: 'matti@x.fi' }), '[name hidden] kokous', 'ending of 2 letters');
  assert.equal(cleanSubject('Ada kokous', { from: 'ada@x.fi' }), '[name hidden] kokous', '3 letters, no ending');
  assert.equal(cleanSubject('Adaan kokous', { from: 'ada@x.fi' }), 'Adaan kokous', 'no endings for 3 letters');
  assert.equal(cleanSubject('Annankatu kokous', { from: 'anna@x.fi' }), 'Annankatu kokous', 'ending longer than 4 letters is not a name');
});

test('cleanSubject: shared mailbox names and existing placeholders are left alone', () => {
  assert.equal(cleanSubject('Kirjasto avoinna', { from: 'kirjasto@x.fi' }, ['kirjasto']), 'Kirjasto avoinna');
  assert.equal(cleanSubject('Hei [email hidden] kirjoitti', { from: 'email@x.fi' }), 'Hei [email hidden] kirjoitti');
  assert.equal(cleanSubject('Ota yhteys a.b@example.org', { from: 'a.b@example.org' }), 'Ota yhteys [email hidden]');
  assert.equal(cleanSubject(null, {}), '');
});

test('refsMessage: only the allowed fields, with the own address as self', () => {
  const refs = createReferences(SECRET);
  const m = {
    id: '11111111-1111-4111-8111-111111111111', mailbox: 'maija', channel: null, from: 'juuso@example.test', to: 'x', recipients: ['maija@example.org'],
    subject: 'Juuso tervehdys', text: 'secret body', markdown: 'secret', attachments: [{ name: 'cv.pdf', contentType: 'application/pdf', size: 3 }], receivedAt: '2026-01-01T00:00:00.000Z',
  };
  const out = refsMessage(m, { tenant: 'default', viewer: 'u', own: ['maija'], sharedNames: [], references: refs, webUrl: 'https://mail.example.org', multiTenant: false });
  assert.deepEqual(Object.keys(out).sort(), ['attachments', 'channel', 'id', 'mailbox', 'receivedAt', 'sender', 'subject', 'url']);
  assert.equal(out.mailbox, 'self');
  assert.equal(out.attachments, 1);
  assert.equal(out.url, 'https://mail.example.org/message/11111111-1111-4111-8111-111111111111');
  assert.equal(out.subject, '[name hidden] tervehdys');
  assert.equal(JSON.stringify(out).includes('juuso'), false);
});

test('safeContentType: a plain type/subtype only', () => {
  assert.equal(safeContentType('application/pdf'), 'application/pdf');
  assert.equal(safeContentType('text/plain; name="Matti.txt"'), 'application/octet-stream');
  assert.equal(safeContentType(undefined), 'application/octet-stream');
});

test('MCP_TOKENS: references by default, "full" only when asked, anything else is a config error', () => {
  const base = { id: 't', sha256: 'ab'.repeat(32), mailboxes: ['x'] };
  assert.equal(parseTokens(JSON.stringify([base]))[0].view, 'refs');
  assert.equal(parseTokens(JSON.stringify([{ ...base, view: 'full' }]))[0].view, 'full');
  assert.throws(() => parseTokens(JSON.stringify([{ ...base, view: 'refs' }])), /view/);
  assert.throws(() => parseTokens(JSON.stringify([{ ...base, view: 'all' }])), /view/);
});
