// Signed, expiring cookie values: base64url(JSON) "." base64url(HMAC-SHA256).
// The secret comes from SESSION_SECRET (32+ characters). Nothing is stored server-side,
// so a logout clears the cookie and a stolen cookie ends at its expiry.

import { createHmac, timingSafeEqual } from 'node:crypto';

const b64u = (buf) => Buffer.from(buf).toString('base64url');

function mac(body, secret) {
  return b64u(createHmac('sha256', secret).update(body).digest());
}

/**
 * @param {object} payload
 * @param {string} secret
 * @param {number} ttlSeconds
 * @param {number} [nowMs]
 */
export function signValue(payload, secret, ttlSeconds, nowMs = Date.now()) {
  const body = b64u(JSON.stringify({ ...payload, exp: nowMs + ttlSeconds * 1000 }));
  return `${body}.${mac(body, secret)}`;
}

/** @returns {object|null} payload, or null when missing, tampered or expired */
export function readValue(value, secret, nowMs = Date.now()) {
  if (typeof value !== 'string') return null;
  const dot = value.lastIndexOf('.');
  if (dot < 1) return null;
  const body = value.slice(0, dot);
  const given = Buffer.from(value.slice(dot + 1));
  const expected = Buffer.from(mac(body, secret));
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (typeof payload?.exp !== 'number' || payload.exp < nowMs) return null;
  return payload;
}

/** Parses a Cookie header into a plain object. */
export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

/** Set-Cookie value. Scoped to `path` (the app's own path on a shared host); Secure when the public URL is https. */
export function cookieHeader(name, value, { maxAge, secure, path = '/' }) {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}
