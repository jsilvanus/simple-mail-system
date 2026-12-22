// Turns one Brevo inbound parse item into the service's own message shape.
// Field names follow Brevo's inbound parse docs (MessageId, Uuid, From, To, Cc, Recipients,
// Subject, RawTextBody, ExtractedMarkdownMessage, SpamScore or Spam.Score, Attachments).
// Verify against a real payload before go-live; the optional shapes are handled here.

import { createHash, randomUUID } from 'node:crypto';
import { PermanentError } from './errors.js';

/**
 * @param {unknown} item
 * @returns {object} normalized message; `id` is server-generated, `providerId` is Brevo's id
 */
export function normalizeItem(item) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    throw new PermanentError('item must be an object');
  }
  const o = /** @type {Record<string, any>} */ (item);
  const providerId =
    str(o.MessageId) || str(o.Uuid) || createHash('sha256').update(JSON.stringify(item)).digest('hex');
  return {
    id: randomUUID(),
    providerId,
    from: addressOf(o.From),
    recipients: uniq([...listOf(o.To), ...listOf(o.Cc), ...listOf(o.Recipients)].map(addressOf).filter(Boolean)),
    subject: str(o.Subject),
    text: str(o.RawTextBody),
    markdown: str(o.ExtractedMarkdownMessage),
    spamScore: spamScoreOf(o),
    receivedAt: new Date().toISOString(),
    sentAt: str(o.SentAtDate) || null,
    attachments: listOf(o.Attachments).map((a) => ({
      name: str(a?.Name),
      contentType: str(a?.ContentType) || 'application/octet-stream',
      size: Number(a?.ContentLength ?? 0) || 0,
      downloadToken: str(a?.DownloadToken) || null,
    })),
  };
}

/** SpamScore (sample shape) or Spam.Score (field-table shape); numbers or numeric strings. */
export function spamScoreOf(o) {
  const raw = o.SpamScore ?? o.Spam?.Score;
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  if (typeof raw === 'string' && raw.trim() !== '' && Number.isFinite(Number(raw))) return Number(raw);
  return null;
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

function listOf(v) {
  return Array.isArray(v) ? v : v == null ? [] : [v];
}

function uniq(a) {
  return [...new Set(a)];
}

/** Accepts "a@b", { Address: "a@b" }, { address } or { email }. Lower-cases the address. */
export function addressOf(v) {
  let s = '';
  if (typeof v === 'string') s = v;
  else if (v && typeof v === 'object') s = String(v.Address ?? v.address ?? v.email ?? '');
  return s.trim().toLowerCase();
}
