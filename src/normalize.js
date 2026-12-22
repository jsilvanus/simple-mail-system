// Turns one Brevo inbound parse item into the service's own message shape.
// Field names follow Brevo's inbound parse payload (MessageId, From, To, Subject,
// ExtractedMarkdownMessage, RawTextBody, Attachments, SpamScore). Verify against a real
// payload before relying on the optional shapes handled here.

import { randomUUID } from 'node:crypto';

/**
 * @param {unknown} item
 * @returns {{ id: string, from: string, to: string[], subject: string, text: string,
 *   markdown: string, spamScore: number|null, receivedAt: string, sentAt: string|null,
 *   attachments: { name: string, contentType: string, size: number, downloadToken: string|null }[] }}
 */
export function normalizeItem(item) {
  if (!item || typeof item !== 'object') throw new Error('item must be an object');
  const o = /** @type {Record<string, any>} */ (item);
  const id = typeof o.MessageId === 'string' && o.MessageId ? o.MessageId : randomUUID();
  return {
    id,
    from: addressOf(o.From),
    to: listOf(o.To).map(addressOf).filter(Boolean),
    subject: typeof o.Subject === 'string' ? o.Subject : '',
    text: typeof o.RawTextBody === 'string' ? o.RawTextBody : '',
    markdown: typeof o.ExtractedMarkdownMessage === 'string' ? o.ExtractedMarkdownMessage : '',
    spamScore: typeof o.SpamScore === 'number' ? o.SpamScore : null,
    receivedAt: new Date().toISOString(),
    sentAt: typeof o.SentAtDate === 'string' ? o.SentAtDate : null,
    attachments: listOf(o.Attachments).map((a) => ({
      name: String(a?.Name ?? ''),
      contentType: String(a?.ContentType ?? 'application/octet-stream'),
      size: Number(a?.ContentLength ?? 0),
      downloadToken: typeof a?.DownloadToken === 'string' ? a.DownloadToken : null,
    })),
  };
}

function listOf(v) {
  return Array.isArray(v) ? v : v == null ? [] : [v];
}

/** Accepts "a@b", { Address: "a@b" } or { email: "a@b" }. Lower-cases the address. */
export function addressOf(v) {
  let s = '';
  if (typeof v === 'string') s = v;
  else if (v && typeof v === 'object') s = String(v.Address ?? v.address ?? v.email ?? '');
  return s.trim().toLowerCase();
}
