// A small OpenID Connect provider for tests: discovery, JWKS, token endpoint with PKCE check.
// The browser step (/authorize) is replaced by issue(), which returns a code for the
// nonce and challenge the app sent.

import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import * as jose from 'jose';

export async function startFakeOidc({ clientId = 'postify-test', clientSecret = 'test-secret' } = {}) {
  const { publicKey, privateKey } = await jose.generateKeyPair('RS256');
  const publicPem = await jose.exportSPKI(publicKey);
  const jwk = { ...(await jose.exportJWK(publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
  const codes = new Map();
  const userinfo = { calls: 0, status: 200, claims: null };
  let base = '';

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, base);
    const send = (status, obj) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(obj));
    };
    if (url.pathname === '/.well-known/openid-configuration') {
      return send(200, { issuer: base, authorization_endpoint: `${base}/authorize`, token_endpoint: `${base}/token`, jwks_uri: `${base}/jwks`, userinfo_endpoint: `${base}/userinfo` });
    }
    if (url.pathname === '/jwks') return send(200, { keys: [jwk] });
    if (url.pathname === '/userinfo') {
      userinfo.calls += 1;
      if (userinfo.status !== 200 || !userinfo.claims) return send(userinfo.status === 200 ? 401 : userinfo.status, { error: 'invalid_token' });
      return send(200, userinfo.claims);
    }
    if (url.pathname === '/token' && req.method === 'POST') {
      let raw = '';
      for await (const c of req) raw += c;
      const form = new URLSearchParams(raw);
      const entry = codes.get(form.get('code'));
      codes.delete(form.get('code'));
      if (!entry || form.get('client_id') !== clientId) return send(400, { error: 'invalid_grant' });
      const challenge = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url');
      if (challenge !== entry.challenge) return send(400, { error: 'invalid_grant', detail: 'pkce' });
      const idToken = await new jose.SignJWT({ nonce: entry.nonce, groups: entry.groups, email_verified: true })
        .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
        .setIssuer(base)
        .setAudience(clientId)
        .setSubject(entry.sub)
        .setIssuedAt()
        .setExpirationTime('5m')
        .sign(privateKey);
      return send(200, { id_token: idToken, token_type: 'Bearer' });
    }
    send(404, { error: 'not_found' });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;

  return {
    issuer: base,
    clientId,
    clientSecret,
    /** What /userinfo answers: set `claims` (null = 401) or `status`. */
    userinfo,
    /** Returns an authorization code bound to the nonce and PKCE challenge from /login. */
    issue({ nonce, challenge, sub = 'user-1', groups = [] }) {
      const code = randomBytes(16).toString('base64url');
      codes.set(code, { nonce, challenge, sub, groups });
      return code;
    },
    /** The public key in PEM, for attack tests (an HS256 token keyed with it). */
    publicPem,
    /**
     * An RFC 9068 access token from this provider. Defaults: a client credentials token for the
     * client `svc-mail` with scope mail:read, valid for five minutes. Override any claim or header;
     * a claim set to undefined is left out. `key` defaults to this provider's signing key.
     */
    async signAccessToken({ claims = {}, header = {}, key = privateKey, audience = 'https://postify.test/mcp' } = {}) {
      const nowS = Math.floor(Date.now() / 1000);
      const payload = { iss: base, aud: audience, sub: 'svc-mail', client_id: 'svc-mail', scope: 'mail:read', iat: nowS, exp: nowS + 300, ...claims };
      for (const k of Object.keys(payload)) if (payload[k] === undefined) delete payload[k];
      const prot = { alg: 'RS256', kid: 'k1', typ: 'at+jwt', ...header };
      return new jose.CompactSign(new TextEncoder().encode(JSON.stringify(payload))).setProtectedHeader(prot).sign(key);
    },
    close: () => new Promise((r) => server.close(r)),
  };
}
