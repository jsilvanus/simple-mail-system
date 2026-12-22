// App slugs and per-app keys. An app owns a slug in its tenant. Mail to <app>[+channel]@domain is
// stored under the app and forwarded to it, signed with the app's own secret. The app decides what a
// channel means. The app's API key (shown once, stored only as a hash) reads that app's mail over MCP.
//
// Forward secrets are stored encrypted (AES-256-GCM, key from APP_SECRET_KEY), not hashed: Postify
// has to sign each forward with the secret itself.

import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

export const APP_SLUG = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])$/;

export const newAppKey = () => `pa_${randomBytes(32).toString('base64url')}`;
export const newKeyId = () => randomBytes(8).toString('hex');
export const hashAppKey = (key) => createHash('sha256').update(key).digest('hex');

/** @returns {Buffer|null} the 32-byte key from APP_SECRET_KEY (base64), or null when unset or wrong length */
export function secretKeyOf(b64) {
  if (!b64) return null;
  const key = Buffer.from(b64, 'base64');
  return key.length === 32 ? key : null;
}

export function encryptSecret(plain, key) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), data.toString('base64')].join('.');
}

export function decryptSecret(value, key) {
  const [v, iv, tag, data] = String(value).split('.');
  if (v !== 'v1' || !iv || !tag || !data) throw new Error('unknown secret format');
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString('utf8');
}
