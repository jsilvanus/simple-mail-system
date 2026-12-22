// Attachment download from Brevo: GET https://api.brevo.com/v3/inbound/attachments/{downloadToken}
// with the "api-key" header. The 200 body is the file itself. Errors: 400/404 return JSON.
// The size cap applies before and after reading the body.

import { PermanentError, TransientError } from './errors.js';

export const ATTACHMENT_LIMIT_BYTES = 5 * 1024 * 1024;
const TOKEN = /^[A-Za-z0-9._~-]{1,512}$/;

export class AttachmentTooLarge extends Error {
  constructor() {
    super('attachment exceeds the size limit');
    this.name = 'AttachmentTooLarge';
  }
}

/**
 * @param {{ token: string, apiKey: string, fetchImpl?: typeof fetch, timeoutMs?: number, maxBytes?: number }} opts
 * @returns {Promise<Buffer>}
 */
export async function downloadAttachment({ token, apiKey, fetchImpl = fetch, timeoutMs = 15_000, maxBytes = ATTACHMENT_LIMIT_BYTES }) {
  if (typeof token !== 'string' || !TOKEN.test(token)) throw new PermanentError('invalid download token');
  if (!apiKey) throw new PermanentError('BREVO_API_KEY is not set');
  let res;
  try {
    res = await fetchImpl(`https://api.brevo.com/v3/inbound/attachments/${encodeURIComponent(token)}`, {
      headers: { 'api-key': apiKey, accept: '*/*' },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw new TransientError('attachment fetch failed');
  }
  if (res.status === 404) throw new PermanentError('attachment not found');
  if (!res.ok) throw new TransientError(`attachment fetch status ${res.status}`);
  const declared = Number(res.headers.get('content-length') ?? 0);
  if (declared > maxBytes) throw new AttachmentTooLarge();
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > maxBytes) throw new AttachmentTooLarge();
  return buf;
}
