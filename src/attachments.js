// Attachments. Brevo holds the bytes for a while behind a download token. With object storage
// (S3 or compatible), Postify copies each attachment in the background after the message is saved.
// Downloads always pass through Postify after the access check. Without object storage, downloads
// fall back to Brevo. The per-file size limit applies on every path, including MCP.
//
// States on an attachment: 'pending' (copy queued), 'stored' (copy in object storage),
// 'failed' (copy gave up; `error` says why). An attachment without a state is served from Brevo.

import { PermanentError, TransientError } from './errors.js';

export const ATTACHMENT_LIMIT_BYTES = 5 * 1024 * 1024;
const TOKEN = /^[A-Za-z0-9._~-]{1,512}$/;
const RETRY_MS = [2000, 8000, 30000];

export class AttachmentTooLarge extends Error {
  constructor() {
    super('attachment exceeds the size limit');
    this.name = 'AttachmentTooLarge';
  }
}

export class AttachmentPending extends Error {
  constructor() {
    super('attachment is still being copied');
    this.name = 'AttachmentPending';
  }
}

export class AttachmentUnavailable extends Error {
  constructor() {
    super('attachment unavailable');
    this.name = 'AttachmentUnavailable';
  }
}

/** Only plain type/subtype values are sent back; anything else becomes octet-stream. */
export function safeType(t) {
  return typeof t === 'string' && /^[a-z]+\/[a-z0-9.+-]+$/i.test(t) ? t : 'application/octet-stream';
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

const sleepFor = (ms) =>
  new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });

/**
 * Copies one pending attachment to object storage. Transient errors retry with backoff; size,
 * quota and permanent errors end the copy as 'failed'. Never throws for a copy outcome.
 * @param {{ tenant: string, msgId: string, index: number, att: any, store: any, objects: any, fetchAttachment: (token: string) => Promise<Buffer>, maxBytes: number, quotaBytes: number, retryMs?: number[], sleep?: (ms: number) => Promise<void> }} o
 */
export async function copyAttachment({ tenant, msgId, index, att, store, objects, fetchAttachment, maxBytes, quotaBytes, retryMs = RETRY_MS, sleep = sleepFor }) {
  const key = `${tenant}/${msgId}/${index}`;
  const fail = (error) => store.setAttachment(msgId, tenant, index, { state: 'failed', error });
  const overQuota = async (extra) => quotaBytes > 0 && (await store.storedBytes(tenant)) + extra > quotaBytes;
  if ((att.size || 0) > maxBytes) return fail('too_large');
  if (await overQuota(att.size || 0)) return fail('quota');
  for (let attempt = 0; ; attempt += 1) {
    try {
      const bytes = await fetchAttachment(att.downloadToken);
      if (bytes.length > maxBytes) return fail('too_large');
      if (await overQuota(bytes.length)) return fail('quota');
      await objects.put(key, bytes, safeType(att.contentType));
      return store.setAttachment(msgId, tenant, index, { state: 'stored', key, storedBytes: bytes.length, error: null });
    } catch (err) {
      if (err?.name === 'AttachmentTooLarge') return fail('too_large');
      if (err instanceof PermanentError || attempt >= retryMs.length) return fail('unavailable');
      await sleep(retryMs[attempt]);
    }
  }
}

/**
 * Bytes of one attachment for a download or an MCP call. The caller has already checked access.
 * @param {{ att: any, objects: any, fetchAttachment: ((token: string) => Promise<Buffer>) | null }} o
 * @returns {Promise<Buffer>}
 */
export async function readAttachment({ att, objects, fetchAttachment }) {
  if (att.state === 'stored' && objects) return objects.get(att.key);
  if (att.state === 'pending') throw new AttachmentPending();
  if (att.state === 'failed') throw new AttachmentUnavailable();
  if (!att.downloadToken || !fetchAttachment) throw new AttachmentUnavailable();
  return fetchAttachment(att.downloadToken);
}
