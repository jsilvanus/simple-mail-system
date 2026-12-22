// Brevo inbound webhook handling: bearer check and the per-item response policy.
//
// Brevo retries only on timeouts and HTTP 429. Any 5xx and any other 4xx discards the
// webhook for good. So: a bad item is counted as rejected and the rest of the batch is
// still handled; a transient failure on any item answers 429 (idempotent storage makes
// the resend safe); a bad body answers 400; the service never answers 5xx.

import { createHash, timingSafeEqual } from 'node:crypto';
import { PermanentError } from './errors.js';

/** Constant-time check of "Authorization: Bearer <token>" against the configured token. */
export function checkBearer(header, expected) {
  if (!expected || typeof header !== 'string') return false;
  const m = /^Bearer (.+)$/.exec(header);
  if (!m) return false;
  const a = createHash('sha256').update(m[1]).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

/**
 * @param {{ items: any[] }} body
 * @param {(item: any) => any} normalize  throws PermanentError for a bad item
 * @param {(msg: any) => { status: 'stored'|'duplicate'|'dropped' }} handle  throws for transient failures
 * @param {(e: object) => void} audit
 * @returns {{ status: number, body: object }}
 */
export async function handleWebhook(body, normalize, handle, audit = () => {}) {
  if (!body || !Array.isArray(body.items)) {
    return { status: 400, body: { error: 'expected { items: [...] }' } };
  }
  const counts = { stored: 0, duplicate: 0, dropped: 0, rejected: 0 };
  let transient = 0;
  for (const [index, item] of body.items.entries()) {
    let msg;
    try {
      msg = normalize(item);
    } catch (err) {
      counts.rejected += 1;
      audit({ at: new Date().toISOString(), event: 'reject', index, reason: err instanceof PermanentError ? 'invalid item' : 'normalize error' });
      continue;
    }
    try {
      counts[(await handle(msg)).status] += 1;
    } catch (err) {
      transient += 1;
      audit({ at: new Date().toISOString(), event: 'transient', index, name: err?.name ?? 'Error' });
    }
  }
  if (transient > 0) {
    return { status: 429, body: { error: 'temporarily unavailable', ...counts } };
  }
  return { status: 200, body: counts };
}
