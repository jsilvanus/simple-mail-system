// Signed forwarding of stored mail to an app's internal endpoint.
//
// Body: { mailbox, message } (JSON). Headers:
//   x-mail-key-id:   the route's keyId, so the app picks the right secret
//   x-mail-timestamp: unix seconds
//   x-mail-signature: "sha256=" + HMAC-SHA256(secret, timestamp + "." + rawBody), hex
// The app rejects calls with a bad signature or a timestamp older than 5 minutes.
//
// Best effort: retries a few times with backoff, then gives up and audits. The message
// stays in the store either way. A durable retry queue belongs with the Postgres store.

import { createHmac, timingSafeEqual } from 'node:crypto';

export const MAX_SKEW_SECONDS = 300;

/** @returns {{ 'x-mail-key-id': string, 'x-mail-timestamp': string, 'x-mail-signature': string }} */
export function signRequest(rawBody, keyId, secret, nowSeconds = Math.floor(Date.now() / 1000)) {
  const timestamp = String(nowSeconds);
  const sig = createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
  return { 'x-mail-key-id': keyId, 'x-mail-timestamp': timestamp, 'x-mail-signature': `sha256=${sig}` };
}

/** Verifies a signed request. Used by the receiving app; exported so apps can copy it. */
export function verifyRequest(rawBody, headers, secret, nowSeconds = Math.floor(Date.now() / 1000)) {
  const timestamp = headers['x-mail-timestamp'];
  const signature = headers['x-mail-signature'];
  if (typeof timestamp !== 'string' || typeof signature !== 'string') return false;
  if (!/^\d+$/.test(timestamp) || Math.abs(nowSeconds - Number(timestamp)) > MAX_SKEW_SECONDS) return false;
  const expected = signRequest(rawBody, headers['x-mail-key-id'] ?? '', secret, Number(timestamp))['x-mail-signature'];
  return timingSafeEqualStr(expected, signature);
}

function timingSafeEqualStr(a, b) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/**
 * @param {{ url: string, keyId: string, secret: string }} target
 * @param {object} payload  { mailbox, message }
 * @param {{ fetchImpl?: typeof fetch, retries?: number, backoffMs?: number, timeoutMs?: number, audit?: (e: object) => void, sleep?: (ms: number) => Promise<void> }} opts
 * @returns {Promise<boolean>} delivered
 */
export async function forwardMessage(target, payload, opts = {}) {
  const {
    fetchImpl = fetch,
    retries = 3,
    backoffMs = 1000,
    timeoutMs = 10_000,
    audit = () => {},
    sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  } = opts;
  const raw = JSON.stringify(payload);
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const res = await fetchImpl(target.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...signRequest(raw, target.keyId, target.secret) },
        body: raw,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.status >= 200 && res.status < 300) return true;
      audit({ at: new Date().toISOString(), event: 'forward_failed', mailbox: payload.mailbox, status: res.status, attempt });
    } catch (err) {
      audit({ at: new Date().toISOString(), event: 'forward_failed', mailbox: payload.mailbox, name: err?.name ?? 'Error', attempt });
    }
    if (attempt < retries) await sleep(backoffMs * 2 ** attempt);
  }
  return false;
}
