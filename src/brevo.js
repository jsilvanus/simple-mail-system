// Brevo inbound webhook handling: auth check and the response policy.
//
// Brevo retries only on timeouts and HTTP 429. Any 5xx and any other 4xx discards the
// webhook for good. So: persist before answering 2xx, answer 429 on transient storage
// failure, and never answer 5xx.

import { createHash, timingSafeEqual } from 'node:crypto';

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
 * Decide what to do with a parsed webhook body.
 * @param {{ items: any[] }} body
 * @param {(item: any) => any} normalize
 * @param {(msg: any) => { status: 'stored'|'duplicate'|'dropped' }} handle
 * @returns {{ status: number, body: object }}
 */
export function handleWebhook(body, normalize, handle) {
  if (!body || !Array.isArray(body.items)) {
    return { status: 400, body: { error: 'expected { items: [...] }' } };
  }
  const counts = { stored: 0, duplicate: 0, dropped: 0 };
  try {
    for (const item of body.items) {
      const msg = normalize(item);
      const r = handle(msg);
      counts[r.status] += 1;
    }
  } catch (err) {
    if (err && err.transient) {
      // 429 is retried by Brevo. Items already handled are idempotent on MessageId.
      return { status: 429, body: { error: 'temporarily unavailable' } };
    }
    // A bad item: answer 2xx so Brevo does not retry a payload that can never succeed.
    return { status: 200, body: { ...counts, rejected: 1 } };
  }
  return { status: 200, body: counts };
}
