// Access tokens from an OpenID provider for apps (client credentials grant, RFC 9068 JWT).
// An app whose client is linked in the /apps page may call /mcp with such a token instead of an app
// key. Off unless APP_TOKEN_AUDIENCE is set (see config.js). Nothing here runs at startup: the
// issuer's metadata is read on first use, and a failure waits 10 s before the next attempt.

import * as jose from 'jose';
import { discover, remoteJwks } from './oidc.js';

const ALGS = ['RS256', 'ES256'];
const DISCOVERY_TIMEOUT_MS = 5000;
const RETRY_MS = 10_000;
const CLOCK_TOLERANCE_S = 30;
const MAX_TOKEN_AGE = '1h';

/** Network failures of the JWKS fetch (jose uses node:http, so these are plain errors with a system code). */
const NETWORK_CODES = new Set(['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'EAI_AGAIN', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EPIPE']);

export class AppTokenError extends Error {
  /** @param {'invalid' | 'unavailable'} reason */
  constructor(reason) {
    super(`app token ${reason}`);
    this.name = 'AppTokenError';
    this.reason = reason;
  }
}

/**
 * @param {{ issuer: string, audience: string, scope: string, fetchImpl?: typeof fetch, now?: () => number }} opts
 * @returns {{ verify: (jwt: string) => Promise<{ clientId: string }> }}
 */
export function createAppTokenVerifier({ issuer, audience, scope, fetchImpl = fetch, now = Date.now }) {
  const iss = issuer.replace(/\/$/, '');
  const timedFetch = (url, init = {}) => fetchImpl(url, { ...init, signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS) });
  /** @type {{ getKey: Function } | null} */
  let ready = null;
  /** @type {Promise<{ getKey: Function }> | null} one discovery request shared by all callers */
  let inflight = null;
  let retryAt = 0;

  const fail = () => {
    retryAt = now() + RETRY_MS;
    return new AppTokenError('unavailable');
  };

  // Discovery, then the key set. Both failures wait RETRY_MS before the next attempt.
  const keys = async () => {
    if (now() < retryAt) throw new AppTokenError('unavailable');
    if (ready) return ready;
    if (!inflight) {
      inflight = discover(iss, timedFetch)
        .then((meta) => {
          ready = { getKey: wrapKeys(remoteJwks(meta)) };
          return ready;
        })
        .catch(() => {
          throw fail();
        })
        .finally(() => {
          inflight = null;
        });
    }
    return inflight;
  };

  // A failure to fetch the key set is "unavailable"; a key that is not in it is an ordinary refusal.
  const wrapKeys = (getKey) => async (protectedHeader, token) => {
    try {
      return await getKey(protectedHeader, token);
    } catch (err) {
      if (err instanceof jose.errors.JWKSNoMatchingKey || err instanceof jose.errors.JWKSMultipleMatchingKeys) throw err;
      if (err?.code === 'ERR_JWKS_TIMEOUT' || err?.code === 'ERR_JOSE_GENERIC' || err instanceof TypeError || NETWORK_CODES.has(err?.code)) {
        throw fail();
      }
      throw err;
    }
  };

  // Cheap checks on the unverified token, so junk never causes a request to the issuer.
  const peek = (jwt) => {
    let header;
    let payload;
    try {
      header = jose.decodeProtectedHeader(jwt);
      payload = jose.decodeJwt(jwt);
    } catch {
      throw new AppTokenError('invalid');
    }
    if (!ALGS.includes(header.alg)) throw new AppTokenError('invalid');
    if (payload.iss !== iss) throw new AppTokenError('invalid');
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!aud.includes(audience)) throw new AppTokenError('invalid');
  };

  return {
    /** @returns {Promise<{ clientId: string }>} throws AppTokenError */
    async verify(jwt) {
      peek(jwt);
      const { getKey } = await keys();
      let payload;
      try {
        ({ payload } = await jose.jwtVerify(jwt, getKey, {
          issuer: iss,
          audience,
          algorithms: ALGS,
          typ: 'at+jwt',
          requiredClaims: ['exp', 'iat', 'sub', 'client_id'],
          maxTokenAge: MAX_TOKEN_AGE,
          clockTolerance: CLOCK_TOLERANCE_S,
          currentDate: new Date(now()),
        }));
      } catch (err) {
        if (err instanceof AppTokenError) throw err;
        throw new AppTokenError('invalid');
      }
      const clientId = payload.client_id;
      if (typeof clientId !== 'string' || clientId === '') throw new AppTokenError('invalid');
      // A person's or an agent's token has the account id as sub; a client's token has the client id.
      if (payload.sub !== clientId) throw new AppTokenError('invalid');
      const scopes = typeof payload.scope === 'string' ? payload.scope.split(/\s+/) : [];
      if (!scopes.includes(scope)) throw new AppTokenError('invalid');
      return { clientId };
    },
  };
}
