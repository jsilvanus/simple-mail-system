// Object storage for attachment copies: S3, or any S3-compatible store (MinIO, VersityGW, Hetzner).
// Keys carry no file names or addresses: `<tenant>/<message id>/<attachment index>`.
// Postify reads and writes the bytes itself; it never hands out presigned URLs.

import { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } from '@aws-sdk/client-s3';

/**
 * @param {null | { bucket: string, region: string, endpoint: string, accessKeyId: string, secretAccessKey: string, forcePathStyle: boolean }} s3
 * @returns {null | { put(key: string, bytes: Buffer, contentType: string): Promise<void>, get(key: string): Promise<Buffer>, del(key: string): Promise<void> }}
 */
export function createObjectStore(s3) {
  if (!s3) return null;
  const client = new S3Client({
    region: s3.region,
    endpoint: s3.endpoint || undefined,
    forcePathStyle: !!s3.forcePathStyle,
    credentials: { accessKeyId: s3.accessKeyId, secretAccessKey: s3.secretAccessKey },
  });
  return {
    async put(key, bytes, contentType) {
      await client.send(new PutObjectCommand({ Bucket: s3.bucket, Key: key, Body: bytes, ContentType: contentType }));
    },
    async get(key) {
      const r = await client.send(new GetObjectCommand({ Bucket: s3.bucket, Key: key }));
      return Buffer.from(await r.Body.transformToByteArray());
    },
    async del(key) {
      await client.send(new DeleteObjectCommand({ Bucket: s3.bucket, Key: key }));
    },
  };
}
