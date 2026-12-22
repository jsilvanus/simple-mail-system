// HTTP app: Brevo inbound webhook, MCP endpoint, health check.
// Uses node:http only, so there are no runtime dependencies.

import { createServer } from 'node:http';
import { checkBearer, handleWebhook } from './brevo.js';
import { normalizeItem } from './normalize.js';
import { resolveMailbox } from './routing.js';
import { authenticate, handleRpc } from './mcp.js';

const MAX_BODY = 5 * 1024 * 1024;

/** Default audit sink: one JSON line per event, never bodies or addresses. */
export const stdoutAudit = (e) => process.stdout.write(`${JSON.stringify({ audit: e })}\n`);

/**
 * @param {{ cfg: any, store: any, audit?: (e: object) => void, now?: () => Date }} deps
 */
export function createApp({ cfg, store, audit = stdoutAudit }) {
  const handleInbound = (msg) => {
    const mailbox = msg.to.map((a) => resolveMailbox(a, cfg)).find(Boolean);
    if (!mailbox) return { status: 'dropped' };
    const quarantined = msg.spamScore !== null && msg.spamScore > cfg.spamThreshold;
    const result = store.insert({ ...msg, mailbox });
    if (result === 'stored' && quarantined) store.setQuarantined(msg.id, true);
    audit({ at: new Date().toISOString(), event: 'inbound', mailbox, messageId: msg.id, result, quarantined });
    return { status: result };
  };

  return createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/healthz') {
        return send(res, 200, { ok: true });
      }
      if (req.method === 'POST' && req.url === '/brevo/inbound') {
        if (!checkBearer(req.headers.authorization, cfg.brevoWebhookToken)) {
          return send(res, 401, { error: 'unauthorized' });
        }
        const raw = await readBody(req);
        if (raw === null) return send(res, 413, { error: 'body too large' });
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return send(res, 400, { error: 'invalid JSON' });
        }
        const out = handleWebhook(body, normalizeItem, handleInbound);
        return send(res, out.status, out.body);
      }
      if (req.method === 'POST' && req.url === '/mcp') {
        const token = authenticate(req.headers.authorization, cfg.mcpTokens);
        if (!token) {
          res.setHeader('WWW-Authenticate', 'Bearer');
          return send(res, 401, { error: 'unauthorized' });
        }
        const raw = await readBody(req);
        if (raw === null) return send(res, 413, { error: 'body too large' });
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
        }
        const out = handleRpc(body, { token, store, audit });
        if (out === null || (Array.isArray(out) && out.length === 0)) {
          res.writeHead(202);
          return res.end();
        }
        return send(res, 200, out);
      }
      send(res, 404, { error: 'not found' });
    } catch (err) {
      // Never 5xx to Brevo; log the error type only, not the payload.
      audit({ at: new Date().toISOString(), event: 'error', name: err?.name ?? 'Error' });
      send(res, 500, { error: 'internal' });
    }
  });
}

function send(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        req.destroy();
        resolve(null);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
