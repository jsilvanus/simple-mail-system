// Personal data in the MCP tools (docs/mcp-personal-data.md). A reference-view client sees a sender
// reference (sender:XXXXXXXX) instead of an address, and names and contact details are masked in
// subjects. Every result that can name a person is built in this module field by field, so a new
// field stays hidden until it is added here. The web UI does not use the masking, but shows the
// same references (see web.js).

import { createHmac } from 'node:crypto';

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const REFERENCE_LABEL = 'postify mcp person reference v1';
const SELF = 'self';

/** The first 40 bits of a digest as 8 Crockford base32 characters. */
function crockford40(bytes) {
  let value = 0;
  for (const byte of bytes.subarray(0, 5)) value = value * 256 + byte; // 40 bits: exact in a double
  let out = '';
  for (let i = 7; i >= 0; i -= 1) out += CROCKFORD[Math.floor(value / 32 ** i) % 32];
  return out;
}

/** Trim, NFC, lower case and collapsed whitespace: one person, one string. */
export function normalisePerson(text) {
  return String(text ?? '').normalize('NFC').trim().toLowerCase().replace(/\s+/g, ' ');
}

/**
 * References for the people who send mail. Derived from the server secret and stored nowhere:
 * the same sender has a different reference for each viewer and tenant, and the same one each time.
 * @param {string|Buffer} secret the server's existing secret (SESSION_SECRET), or a random key
 */
export function createReferences(secret) {
  const key = createHmac('sha256', secret).update(REFERENCE_LABEL).digest();
  const reference = (tuple) => crockford40(createHmac('sha256', key).update(JSON.stringify(tuple)).digest());
  return {
    /** `sender:XXXXXXXX` for the sender address, or null when there is no sender. */
    sender(tenant, viewer, from) {
      const person = normalisePerson(from);
      if (person === '') return null;
      return `sender:${reference([tenant, viewer, person])}`;
    },
  };
}

/**
 * A reference as typed by a client: `sender:` is optional, case does not matter. Returns the normal
 * form or null when the text is not a well-formed reference (then nothing matches).
 */
export function parseSenderRef(input) {
  const m = /^(?:sender:)?([0-9A-HJKMNP-TV-Z]{8})$/i.exec(String(input ?? '').trim());
  return m ? `sender:${m[1].toUpperCase()}` : null;
}

// Contact details in free text. UUIDs, ISO and d.m.yyyy dates and opening-hour ranges are kept.
// Finnish personal identity codes are masked before phone numbers, which they could otherwise match.
const UUID = '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}';
const ISO_DATE = '\\d{4}-\\d{2}-\\d{2}';
const FI_DATE = '\\d{1,2}\\.\\d{1,2}\\.\\d{4}';
/** Opening hours such as 08.00-16.00, klo 09.00 - 15.00 or 08.00–16.00; no digit may follow. */
const TIME_RANGE = '\\d{1,2}\\.\\d{2}\\s*[-\\u2013]\\s*\\d{1,2}\\.\\d{2}(?!\\d)';
/** Letters, digits and underscore, for words in the Unicode sense (so "mäkinen" counts). */
const WORD = '\\p{L}\\p{N}_';
const EMAIL = `[${WORD}._%+-]+@[${WORD}-]+(?:\\.[${WORD}-]+)*\\.\\p{L}{2,}`;
/** One digit, with any run of separators before it (`/` is not one). */
const DIGIT = '(?:[ ()\\-.]*\\d)';
const PHONE = `(?<![${WORD}-])(?:\\+${DIGIT}{7,15}|00${DIGIT}{5,13}|\\(0${DIGIT}{6,14}|0${DIGIT}{6,14})(?![${WORD}-])`;
/** Finnish personal identity code: ddmmyy, a century sign, three digits and a check character. */
const ID_CODE = `(?<![${WORD}])\\d{6}[-+A-FU-Y]\\d{3}[0-9A-Z](?![${WORD}])`;
const CONTACT = new RegExp(
  `(?<keep>${UUID}|${ISO_DATE}|${FI_DATE}|${TIME_RANGE})|(?<id>${ID_CODE})|(?<email>${EMAIL})|(?<phone>${PHONE})`,
  'gu',
);

/** Masks email addresses, phone numbers and identity codes in free text. */
export function maskContacts(text) {
  return String(text ?? '').replace(CONTACT, (match, ...args) => {
    const groups = args[args.length - 1];
    if (groups.keep !== undefined) return match;
    if (groups.id !== undefined) return '[id hidden]';
    if (groups.email !== undefined) return '[email hidden]';
    return '[phone hidden]';
  });
}

// Names in subjects. A word of the subject that is a part of a sender's or recipient's address
// (the local part, split on separators and digits) is masked. Generic parts are never names.
const GENERIC_PARTS = new Set(['info', 'office', 'noreply', 'reply', 'mail', 'posti', 'toimisto', 'support', 'admin', 'contact', 'news', 'newsletter', 'asiakaspalvelu']);
const PLACEHOLDER = /(\[(?:email|phone|id|name) hidden\])/;
const MIN_PART = 3;
const MIN_PART_FOR_ENDINGS = 4;
const MAX_ENDING = 4;

/** Lower case, accents removed (ä and å to a, ö to o): so Finnish names compare with their plain form. */
export function foldWord(text) {
  return String(text).toLowerCase().normalize('NFD').replace(/\p{M}/gu, '');
}

/** The name parts of one address: letters only, 3 or more, not a generic part, folded. */
function nameParts(address) {
  const local = String(address ?? '').split('@')[0];
  return local
    .split(/[._+\-\d]+/)
    .filter((p) => p.length >= MIN_PART && /^\p{L}+$/u.test(p))
    .map(foldWord)
    .filter((p) => !GENERIC_PARTS.has(p));
}

/** A subject word is a name part when it equals the part, or (for parts of 4+ letters) is the part with a Finnish ending of up to 4 letters. */
function isNamePart(word, part) {
  if (word === part) return true;
  return part.length >= MIN_PART_FOR_ENDINGS && word.startsWith(part) && word.length - part.length <= MAX_ENDING;
}

/**
 * The subject as an AI may see it: contacts masked, then every word that is a name part of the
 * sender or a recipient replaced by [name hidden]. Names not in the addresses are NOT masked.
 * @param {string} subject
 * @param {{ from?: string, recipients?: string[] }} message
 * @param {string[]} sharedNames shared mailbox names of the scope, which are never names
 */
export function cleanSubject(subject, message, sharedNames = []) {
  const skip = new Set(sharedNames.map(foldWord));
  const parts = [...new Set([message?.from, ...(message?.recipients ?? [])].flatMap(nameParts))].filter((p) => !skip.has(p));
  const isName = (word) => {
    const w = foldWord(word);
    return parts.some((p) => isNamePart(w, p));
  };
  return maskContacts(String(subject ?? ''))
    .split(PLACEHOLDER)
    .map((seg, i) => (i % 2 === 1 ? seg : seg.replace(/\p{L}+/gu, (w) => (isName(w) ? '[name hidden]' : w))))
    .join('');
}

const CONTENT_TYPE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,62}\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,62}$/;

/** The content type when it is a plain type/subtype token, else the generic type. */
export function safeContentType(value) {
  return typeof value === 'string' && CONTENT_TYPE.test(value) ? value : 'application/octet-stream';
}

/**
 * One message's metadata for a reference-view client. Built field by field: no addresses, no
 * recipients, no attachment names, no body.
 * @param {any} m stored message
 * @param {{ tenant: string, viewer: string, own: string[], sharedNames: string[], references: any, webUrl: string, multiTenant: boolean }} ctx
 */
export function refsMessage(m, ctx) {
  const mailbox = ctx.own.includes(m.mailbox) ? SELF : m.mailbox;
  const sender = ctx.references.sender(ctx.tenant, ctx.viewer, m.from);
  return {
    id: m.id,
    mailbox,
    channel: m.channel ?? null,
    sender,
    subject: cleanSubject(m.subject, m, ctx.sharedNames),
    receivedAt: m.receivedAt,
    attachments: m.attachments.length,
    ...(ctx.webUrl ? { url: `${ctx.webUrl}/message/${m.id}` } : {}),
    ...(ctx.multiTenant ? { tenant: ctx.tenant } : {}),
  };
}

/** Attachment index, content type and size: no names and no bytes. */
export function refsAttachment(a, index) {
  return { index, contentType: safeContentType(a.contentType), size: a.size };
}
