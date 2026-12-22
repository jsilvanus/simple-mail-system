// Standard OpenID Connect relying party: authorization code flow with PKCE (S256),
// state and nonce, ID token checked against the issuer's JWKS. Nothing Tunnus-specific.

import { createHash, randomBytes } from 'node:crypto';
import * as jose from 'jose';

export const SCOPE = 'openid email profile groups';

export function randomToken(bytes = 32) {
  return randomBytes(bytes).toString('base64url');
}

export function pkcePair() {
  const verifier = randomToken(32);
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

/** Reads the provider metadata and checks that its issuer matches the configured one. */
export async function discover(issuer, fetchImpl = fetch) {
  const res = await fetchImpl(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
  if (!res.ok) throw new Error(`discovery failed: ${res.status}`);
  const meta = await res.json();
  if (meta.issuer !== issuer.replace(/\/$/, '') && meta.issuer !== issuer) {
    throw new Error('discovery issuer does not match OIDC_ISSUER');
  }
  for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
    if (typeof meta[k] !== 'string') throw new Error(`discovery is missing ${k}`);
  }
  return meta;
}

export function authorizationUrl(meta, { clientId, redirectUri, state, nonce, challenge }) {
  const u = new URL(meta.authorization_endpoint);
  u.search = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: SCOPE,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString();
  return u.toString();
}

/** @returns {Promise<{ id_token: string }>} */
export async function exchangeCode(meta, { code, verifier, redirectUri, clientId, clientSecret }, fetchImpl = fetch) {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: clientId,
    code_verifier: verifier,
  });
  const headers = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
  if (clientSecret) headers.authorization = `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString('base64')}`;
  const res = await fetchImpl(meta.token_endpoint, { method: 'POST', headers, body, signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`token exchange failed: ${res.status}`);
  const json = await res.json();
  if (typeof json.id_token !== 'string') throw new Error('token response has no id_token');
  return json;
}

/**
 * Verifies signature, issuer, audience, expiry and nonce. Returns the claims.
 * @param {string} idToken
 * @param {{ issuer: string, clientId: string, nonce: string, jwks: any }} opts  jwks: a jose key getter
 */
export async function verifyIdToken(idToken, { issuer, clientId, nonce, jwks }) {
  const { payload } = await jose.jwtVerify(idToken, jwks, {
    issuer: issuer.replace(/\/$/, ''),
    audience: clientId,
    algorithms: ['RS256', 'ES256'],
  });
  if (payload.nonce !== nonce) throw new Error('nonce mismatch');
  return payload;
}

export function remoteJwks(meta) {
  return jose.createRemoteJWKSet(new URL(meta.jwks_uri));
}
