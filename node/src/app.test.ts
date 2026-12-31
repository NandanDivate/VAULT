import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CHUNK_SHA256_HEADER } from '@vault/shared';
import { createStorageNodeApp } from './app.js';

function sha256(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

describe('storage node service', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  async function setupNode() {
    const dir = await mkdtemp(join(tmpdir(), 'vault-node-test-'));
    const secret = randomBytes(32).toString('hex');
    const app = await createStorageNodeApp({
      nodeId: 'test-node',
      dataDir: dir,
      secret
    });
    cleanups.push(async () => {
      await app.close();
      await rm(dir, { recursive: true, force: true });
    });
    return { app, dir, secret };
  }

  it('stores, reads, verifies, and deletes blobs atomically', async () => {
    const { app, dir, secret } = await setupNode();
    const chunkId = randomBytes(16).toString('hex');
    const payload = randomBytes(4096);
    const digest = sha256(payload);

    // Health works without auth
    const healthBefore = await app.inject({ method: 'GET', url: '/health' });
    expect(healthBefore.statusCode).toBe(200);
    expect(healthBefore.json().blobCount).toBe(0);

    // PUT
    const putRes = await app.inject({
      method: 'PUT',
      url: `/blobs/${chunkId}`,
      headers: {
        authorization: `Bearer ${secret}`,
        'content-type': 'application/octet-stream',
        [CHUNK_SHA256_HEADER]: digest
      },
      payload
    });
    expect(putRes.statusCode).toBe(201);
    expect(putRes.json().sha256).toBe(digest);

    // No temp files left behind
    const tmpFiles = await readdir(join(dir, '.tmp'));
    expect(tmpFiles).toHaveLength(0);

    // GET
    const getRes = await app.inject({
      method: 'GET',
      url: `/blobs/${chunkId}`,
      headers: { authorization: `Bearer ${secret}` }
    });
    expect(getRes.statusCode).toBe(200);
    expect(Buffer.compare(getRes.rawPayload, payload)).toBe(0);
    expect(getRes.headers[CHUNK_SHA256_HEADER]).toBe(digest);

    // VERIFY
    const verifyRes = await app.inject({
      method: 'GET',
      url: `/blobs/${chunkId}/verify`,
      headers: { authorization: `Bearer ${secret}` }
    });
    expect(verifyRes.statusCode).toBe(200);
    expect(verifyRes.json()).toEqual({ chunkId, size: payload.byteLength, sha256: digest });

    // DELETE (idempotent)
    const del1 = await app.inject({
      method: 'DELETE',
      url: `/blobs/${chunkId}`,
      headers: { authorization: `Bearer ${secret}` }
    });
    expect(del1.statusCode).toBe(204);

    const del2 = await app.inject({
      method: 'DELETE',
      url: `/blobs/${chunkId}`,
      headers: { authorization: `Bearer ${secret}` }
    });
    expect(del2.statusCode).toBe(204);

    const getMissing = await app.inject({
      method: 'GET',
      url: `/blobs/${chunkId}`,
      headers: { authorization: `Bearer ${secret}` }
    });
    expect(getMissing.statusCode).toBe(404);
  });

  it('rejects unauthorized requests, bad chunk IDs, and SHA-256 mismatches', async () => {
    const { app, secret } = await setupNode();
    const chunkId = randomBytes(16).toString('hex');
    const payload = Buffer.from('hello world');

    // Missing or wrong bearer secret
    const unauth = await app.inject({
      method: 'GET',
      url: `/blobs/${chunkId}`
    });
    expect(unauth.statusCode).toBe(401);

    const wrongAuth = await app.inject({
      method: 'GET',
      url: `/blobs/${chunkId}`,
      headers: { authorization: `Bearer ${'a'.repeat(64)}` }
    });
    expect(wrongAuth.statusCode).toBe(401);

    // Path traversal / invalid IDs
    for (const badId of ['..', '..%2fetc%2fpasswd', 'ABCD'.repeat(8), 'xyz', 'a'.repeat(31)]) {
      const res = await app.inject({
        method: 'GET',
        url: `/blobs/${badId}`,
        headers: { authorization: `Bearer ${secret}` }
      });
      expect([400, 404]).toContain(res.statusCode);
    }

    // Wrong SHA-256
    const badHash = await app.inject({
      method: 'PUT',
      url: `/blobs/${chunkId}`,
      headers: {
        authorization: `Bearer ${secret}`,
        'content-type': 'application/octet-stream',
        [CHUNK_SHA256_HEADER]: '0'.repeat(64)
      },
      payload
    });
    expect(badHash.statusCode).toBe(422);
  });
});
