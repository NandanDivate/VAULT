import { createHash, randomBytes } from 'node:crypto';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand
} from '@aws-sdk/client-s3';
import { describe, expect, it } from 'vitest';
import { S3StorageNodeClient, type S3CommandSender } from './s3-node.js';

function sha256(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

function createFakeS3(): { sender: S3CommandSender; store: Map<string, Buffer> } {
  const store = new Map<string, Buffer>();
  const sender: S3CommandSender = {
    async send(command: unknown) {
      if (command instanceof HeadBucketCommand) {
        return {};
      }
      if (command instanceof PutObjectCommand) {
        const key = command.input.Key!;
        store.set(key, Buffer.from(command.input.Body as Buffer));
        return {};
      }
      if (command instanceof GetObjectCommand) {
        const key = command.input.Key!;
        const data = store.get(key);
        if (!data) {
          const err = new Error('NoSuchKey');
          err.name = 'NoSuchKey';
          throw err;
        }
        return {
          Body: {
            async transformToByteArray() {
              return new Uint8Array(data);
            }
          }
        };
      }
      if (command instanceof DeleteObjectCommand) {
        store.delete(command.input.Key!);
        return {};
      }
      throw new Error(`Unexpected command: ${String(command)}`);
    }
  };
  return { sender, store };
}

describe('S3/R2 storage backend adapter', () => {
  it('stores, verifies, detects corruption, and deletes blobs using only 32-hex chunk IDs', async () => {
    const { sender, store } = createFakeS3();
    const client = new S3StorageNodeClient(
      {
        bucket: 'vault-test',
        region: 'auto',
        endpoint: 'https://example.r2.cloudflarestorage.com',
        accessKeyId: 'test-key',
        secretAccessKey: 'test-secret'
      },
      sender
    );

    const chunkId = randomBytes(16).toString('hex');
    const payload = randomBytes(1024);
    const digest = sha256(payload);

    // Health check
    const health = await client.checkHealth('s3');
    expect(health.status).toBe('ok');

    // Rejects invalid chunk IDs
    await expect(client.putBlob('s3', '../evil', payload, digest)).rejects.toThrow(/Invalid chunk ID/);

    // Rejects SHA-256 mismatch before upload
    await expect(client.putBlob('s3', chunkId, payload, '0'.repeat(64))).rejects.toThrow(/mismatch/);

    // PUT & GET
    await client.putBlob('s3', chunkId, payload, digest);
    expect(store.has(`chunks/${chunkId}`)).toBe(true);

    const fetched = await client.getVerifiedBlob('s3', chunkId, digest, payload.byteLength);
    expect(fetched.ok).toBe(true);
    if (fetched.ok) {
      expect(Buffer.compare(fetched.data, payload)).toBe(0);
    }

    // VERIFY
    const verified = await client.verifyBlob('s3', chunkId);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.result).toEqual({ chunkId, size: payload.byteLength, sha256: digest });
    }

    // Corruption detection
    const corrupted = Buffer.from(store.get(`chunks/${chunkId}`)!);
    corrupted[10]! ^= 0xff;
    store.set(`chunks/${chunkId}`, corrupted);
    const badRead = await client.getVerifiedBlob('s3', chunkId, digest, payload.byteLength);
    expect(badRead).toEqual({ ok: false, reason: 'corrupt' });

    // DELETE & missing
    expect(await client.deleteBlob('s3', chunkId)).toBe(true);
    const missing = await client.getVerifiedBlob('s3', chunkId, digest, payload.byteLength);
    expect(missing).toEqual({ ok: false, reason: 'missing' });
  });
});
