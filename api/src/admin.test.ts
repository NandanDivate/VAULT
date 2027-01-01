import { describe, expect, it } from 'vitest';
import {
  CHUNK_SHA256_HEADER,
  DEFAULT_KDF_PARAMS_TYPED,
  bytesToBase64,
  deriveAccountKeys,
  deriveRecoveryKeys,
  encryptChunk,
  encryptMetadata,
  importAesGcmKey,
  randomBytes,
  randomUuid,
  recoveryAad,
  sha256Hex,
  utf8Encode,
  vaultAad,
  wrapFileKey,
  wrapKey
} from '@vault/shared';
import { createTestCluster, extractCookie } from './test-helpers.js';

async function registerUser(
  cluster: Awaited<ReturnType<typeof createTestCluster>>,
  email: string
) {
  const userId = randomUuid();
  const master = randomBytes(32);
  const vaultKeyRaw = randomBytes(32);
  const recKey = randomBytes(32);
  const { authKey, kek } = await deriveAccountKeys(master);
  const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recKey);
  const res = await cluster.app.inject({
    method: 'POST',
    url: '/auth/register',
    headers: { origin: cluster.origin },
    payload: {
      userId,
      email,
      salt: bytesToBase64(randomBytes(16)),
      kdfParams: DEFAULT_KDF_PARAMS_TYPED,
      authKey: bytesToBase64(authKey),
      wrappedVaultKey: bytesToBase64(await wrapKey(kek, vaultKeyRaw, vaultAad(userId))),
      recoveryWrappedKey: bytesToBase64(await wrapKey(recoveryKek, vaultKeyRaw, recoveryAad(userId))),
      recoveryAuth: bytesToBase64(recoveryAuth)
    }
  });
  expect(res.statusCode).toBe(201);
  return {
    userId,
    email,
    cookie: extractCookie(res),
    vaultKey: await importAesGcmKey(vaultKeyRaw, false)
  };
}

describe('hidden admin / owner status panel', () => {
  it('returns 404 to unauthenticated and normal users, exposes metadata-only status to owner, and supports deleting another account', async () => {
    const cluster = await createTestCluster(3, {
      adminEmails: ['owner@example.com']
    });
    try {
      const owner = await registerUser(cluster, 'owner@example.com');
      const user = await registerUser(cluster, 'normal@example.com');

      // Upload a file as the normal user containing a secret marker
      const secretFilename = 'ultra-private-name.pdf';
      const fileId = randomUuid();
      const rawFk = randomBytes(32);
      const fk = await importAesGcmKey(rawFk, false);
      const encChunk = await encryptChunk(fk, fileId, 0, 1, utf8Encode('private data'));
      const digest = await sha256Hex(encChunk);
      await cluster.app.inject({
        method: 'POST',
        url: '/files',
        headers: { origin: cluster.origin, cookie: user.cookie },
        payload: {
          id: fileId,
          chunkCount: 1,
          wrappedFileKey: await wrapFileKey(user.vaultKey, user.userId, fileId, rawFk),
          encryptedMetadata: await encryptMetadata(fk, fileId, {
            filename: secretFilename,
            mimeType: 'application/pdf',
            size: 12,
            chunkCount: 1
          })
        }
      });
      await cluster.app.inject({
        method: 'PUT',
        url: `/files/${fileId}/chunks/0`,
        headers: {
          origin: cluster.origin,
          cookie: user.cookie,
          'content-type': 'application/octet-stream',
          [CHUNK_SHA256_HEADER]: digest
        },
        payload: Buffer.from(encChunk)
      });
      await cluster.app.inject({
        method: 'POST',
        url: `/files/${fileId}/complete`,
        headers: { origin: cluster.origin, cookie: user.cookie }
      });

      // Unauthenticated -> 404 (not 401/403)
      expect((await cluster.app.inject({ method: 'GET', url: '/admin/status' })).statusCode).toBe(404);
      expect(
        (
          await cluster.app.inject({
            method: 'DELETE',
            url: `/admin/users/${user.userId}`,
            headers: { origin: cluster.origin }
          })
        ).statusCode
      ).toBe(404);

      // Normal user -> isAdmin: false, /admin/* returns 404
      const userMe = await cluster.app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: user.cookie }
      });
      expect(userMe.json().isAdmin).toBe(false);
      expect(
        (
          await cluster.app.inject({
            method: 'GET',
            url: '/admin/status',
            headers: { cookie: user.cookie }
          })
        ).statusCode
      ).toBe(404);
      expect(
        (
          await cluster.app.inject({
            method: 'DELETE',
            url: `/admin/users/${owner.userId}`,
            headers: { origin: cluster.origin, cookie: user.cookie }
          })
        ).statusCode
      ).toBe(404);

      // Owner -> isAdmin: true, receives exact metadata with ZERO secrets or plaintext filenames
      const ownerMe = await cluster.app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: owner.cookie }
      });
      expect(ownerMe.json().isAdmin).toBe(true);

      const statusRes = await cluster.app.inject({
        method: 'GET',
        url: '/admin/status',
        headers: { cookie: owner.cookie }
      });
      expect(statusRes.statusCode).toBe(200);
      const rawJson = statusRes.body;
      expect(rawJson).not.toContain(secretFilename);
      expect(rawJson).not.toContain('auth_hash');
      expect(rawJson).not.toContain('wrapped_vault_key');

      const body = statusRes.json();
      expect(body.overview.totalAccounts).toBe(2);
      expect(body.overview.files.ready).toBe(1);
      expect(body.overview.totalChunks).toBe(1);
      expect(body.nodes).toHaveLength(3);

      // Owner cannot delete themselves -> 400
      const selfDel = await cluster.app.inject({
        method: 'DELETE',
        url: `/admin/users/${owner.userId}`,
        headers: { origin: cluster.origin, cookie: owner.cookie }
      });
      expect(selfDel.statusCode).toBe(400);

      // Owner deletes normal user -> revokes sessions, deletes blobs, removes user row
      const delRes = await cluster.app.inject({
        method: 'DELETE',
        url: `/admin/users/${user.userId}`,
        headers: { origin: cluster.origin, cookie: owner.cookie }
      });
      expect(delRes.statusCode).toBe(200);
      expect(delRes.json().status).toBe('deleted');

      expect(
        (
          await cluster.app.inject({
            method: 'GET',
            url: '/auth/me',
            headers: { cookie: user.cookie }
          })
        ).statusCode
      ).toBe(401);

      const afterStatus = await cluster.app.inject({
        method: 'GET',
        url: '/admin/status',
        headers: { cookie: owner.cookie }
      });
      expect(afterStatus.json().overview.totalAccounts).toBe(1);
      expect(afterStatus.json().overview.files.ready).toBe(0);
    } finally {
      await cluster.destroy();
    }
  });
});
