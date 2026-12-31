import type { webcrypto } from 'node:crypto';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import {
  CHUNK_SHA256_HEADER,
  CHUNK_SIZE_BYTES,
  DEFAULT_KDF_PARAMS_TYPED,
  bytesToBase64,
  calculateChunkCount,
  decryptChunk,
  decryptMetadata,
  deriveAccountKeys,
  deriveRecoveryKeys,
  encryptChunk,
  encryptMetadata,
  importAesGcmKey,
  randomBytes,
  randomUuid,
  recoveryAad,
  sha256Hex,
  unpadLastChunk,
  unwrapFileKey,
  unwrapKeyBytes,
  utf8Encode,
  vaultAad,
  wrapFileKey,
  wrapKey
} from '@vault/shared';
import { createTestCluster, extractCookie } from './test-helpers.js';

interface TestUser {
  userId: string;
  email: string;
  password: string;
  cookie: string;
  vaultKeyRaw: Uint8Array;
  vaultKey: webcrypto.CryptoKey;
  authKey: Uint8Array;
  recoveryKeyRaw: Uint8Array;
  recoveryAuth: Uint8Array;
  recoveryKek: webcrypto.CryptoKey;
}

async function registerUser(
  cluster: Awaited<ReturnType<typeof createTestCluster>>,
  email: string,
  password: string
): Promise<TestUser> {
  const userId = randomUuid();
  const salt = randomBytes(16);
  const master = await sha256Hex(utf8Encode(`${password}:${bytesToBase64(salt)}`));
  const masterBytes = Buffer.from(master, 'hex');
  const vaultKeyRaw = randomBytes(32);
  const recoveryKeyRaw = randomBytes(32);
  const { authKey, kek } = await deriveAccountKeys(masterBytes);
  const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recoveryKeyRaw);

  const res = await cluster.app.inject({
    method: 'POST',
    url: '/auth/register',
    headers: { origin: cluster.origin },
    payload: {
      userId,
      email,
      salt: bytesToBase64(salt),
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
    password,
    cookie: extractCookie(res),
    vaultKeyRaw,
    vaultKey: await importAesGcmKey(vaultKeyRaw, false),
    authKey,
    recoveryKeyRaw,
    recoveryAuth,
    recoveryKek
  };
}

async function uploadBuffer(
  cluster: Awaited<ReturnType<typeof createTestCluster>>,
  user: TestUser,
  data: Uint8Array,
  filename: string,
  mimeType = 'application/octet-stream'
) {
  const fileId = randomUuid();
  const rawFileKey = randomBytes(32);
  const fileKey = await importAesGcmKey(rawFileKey, false);
  const chunkCount = calculateChunkCount(data.byteLength);
  const encryptedMetadata = await encryptMetadata(fileKey, fileId, {
    filename,
    mimeType,
    size: data.byteLength,
    chunkCount
  });
  const wrappedFileKey = await wrapFileKey(user.vaultKey, user.userId, fileId, rawFileKey);

  const createRes = await cluster.app.inject({
    method: 'POST',
    url: '/files',
    headers: { origin: cluster.origin, cookie: user.cookie },
    payload: { id: fileId, chunkCount, wrappedFileKey, encryptedMetadata }
  });
  expect(createRes.statusCode).toBe(201);

  for (let i = 0; i < chunkCount; i++) {
    const start = i * CHUNK_SIZE_BYTES;
    const end = Math.min(start + CHUNK_SIZE_BYTES, data.byteLength);
    const encChunk = await encryptChunk(fileKey, fileId, i, chunkCount, data.subarray(start, end));
    const digest = await sha256Hex(encChunk);

    const putRes = await cluster.app.inject({
      method: 'PUT',
      url: `/files/${fileId}/chunks/${i}`,
      headers: {
        origin: cluster.origin,
        cookie: user.cookie,
        'content-type': 'application/octet-stream',
        [CHUNK_SHA256_HEADER]: digest
      },
      payload: Buffer.from(encChunk)
    });
    expect(putRes.statusCode).toBe(201);

    // Retry with identical bytes is idempotent
    if (i === 0) {
      const retryRes = await cluster.app.inject({
        method: 'PUT',
        url: `/files/${fileId}/chunks/${i}`,
        headers: {
          origin: cluster.origin,
          cookie: user.cookie,
          'content-type': 'application/octet-stream',
          [CHUNK_SHA256_HEADER]: digest
        },
        payload: Buffer.from(encChunk)
      });
      expect(retryRes.statusCode).toBe(200);
    }
  }

  const completeRes = await cluster.app.inject({
    method: 'POST',
    url: `/files/${fileId}/complete`,
    headers: { origin: cluster.origin, cookie: user.cookie }
  });
  expect(completeRes.statusCode).toBe(200);
  expect(completeRes.json().status).toBe('ready');

  return { fileId, chunkCount };
}

async function downloadBuffer(
  cluster: Awaited<ReturnType<typeof createTestCluster>>,
  user: TestUser,
  fileId: string
): Promise<{ data: Uint8Array; filename: string }> {
  const metaRes = await cluster.app.inject({
    method: 'GET',
    url: `/files/${fileId}`,
    headers: { cookie: user.cookie }
  });
  expect(metaRes.statusCode).toBe(200);
  const summary = metaRes.json();

  const fileKey = await unwrapFileKey(user.vaultKey, user.userId, fileId, summary.wrappedFileKey);
  const meta = await decryptMetadata(fileKey, fileId, summary.encryptedMetadata);
  expect(meta.chunkCount).toBe(summary.chunkCount);

  const out = new Uint8Array(meta.size);
  let cursor = 0;
  for (let i = 0; i < meta.chunkCount; i++) {
    const chunkRes = await cluster.app.inject({
      method: 'GET',
      url: `/files/${fileId}/chunks/${i}`,
      headers: { cookie: user.cookie }
    });
    if (chunkRes.statusCode !== 200) {
      throw new Error(`Chunk ${i} download failed with ${chunkRes.statusCode}`);
    }
    const decPadded = await decryptChunk(
      fileKey,
      fileId,
      i,
      meta.chunkCount,
      new Uint8Array(chunkRes.rawPayload)
    );
    const chunkPlain =
      i === meta.chunkCount - 1
        ? unpadLastChunk(decPadded, meta.size - i * CHUNK_SIZE_BYTES)
        : decPadded;
    out.set(chunkPlain, cursor);
    cursor += chunkPlain.byteLength;
  }
  expect(cursor).toBe(meta.size);
  return { data: out, filename: meta.filename };
}

describe('full distributed cluster integration tests (section 11)', () => {
  it('round-trips 0B, 1B, 4MiB-1, 4MiB, 4MiB+1, and 100MiB files with identical SHA-256', async () => {
    const cluster = await createTestCluster(6);
    try {
      const user = await registerUser(cluster, 'sizes@example.com', 'correct-horse-battery-staple');
      const sizes = [
        0,
        1,
        CHUNK_SIZE_BYTES - 1,
        CHUNK_SIZE_BYTES,
        CHUNK_SIZE_BYTES + 1,
        100 * 1024 * 1024
      ];

      for (const size of sizes) {
        const data = new Uint8Array(size);
        // Deterministic pseudo-pattern so 100 MiB allocation & verification is fast
        for (let i = 0; i < size; i += 4099) {
          data[i] = (i * 31 + size) & 0xff;
        }
        if (size > 0) data[size - 1] = 0xab;
        const expectedHash = await sha256Hex(data);

        const { fileId } = await uploadBuffer(cluster, user, data, `file-${size}.bin`);
        const downloaded = await downloadBuffer(cluster, user, fileId);
        expect(downloaded.filename).toBe(`file-${size}.bin`);
        expect(downloaded.data.byteLength).toBe(size);
        expect(await sha256Hex(downloaded.data)).toBe(expectedHash);
      }
    } finally {
      await cluster.destroy();
    }
  });

  it('survives any 2 stopped nodes, detects/bypasses/repairs corruption, and fails when all replicas corrupt', async () => {
    const cluster = await createTestCluster(6);
    try {
      const user = await registerUser(cluster, 'fault@example.com', 'super-secret-passphrase-1');
      const payload = randomBytes(200_000);
      const expectedHash = await sha256Hex(payload);
      const { fileId } = await uploadBuffer(cluster, user, payload, 'resilient.dat');

      // Find which 3 nodes hold chunk 0
      const chunkRes = await cluster.db.query<{ id: string }>(
        'SELECT id FROM chunks WHERE file_id = $1 AND chunk_index = 0',
        [fileId]
      );
      const chunkId = chunkRes.rows[0]!.id;
      const repRes = await cluster.db.query<{ node_id: string }>(
        'SELECT node_id FROM replicas WHERE chunk_id = $1',
        [chunkId]
      );
      expect(repRes.rows).toHaveLength(3);
      const holderIds = repRes.rows.map((r) => r.node_id);

      // Test 2: Stop 2 of the 3 holding nodes (worst-case 2-node outage!)
      const nodeA = cluster.nodes.find((n) => n.id === holderIds[0])!;
      const nodeB = cluster.nodes.find((n) => n.id === holderIds[1])!;
      await nodeA.stop();
      await nodeB.stop();
      await cluster.maintenance.runHeartbeatCycle();

      const afterOutage = await downloadBuffer(cluster, user, fileId);
      expect(await sha256Hex(afterOutage.data)).toBe(expectedHash);

      // Restart nodes -> repair brings back extras/missing -> back to exactly 3 healthy replicas
      await nodeA.start();
      await nodeB.start();
      await cluster.maintenance.runHeartbeatCycle();
      await cluster.maintenance.runRepairCycle();

      const repAfterRestore = await cluster.db.query<{ node_id: string; status: string }>(
        "SELECT node_id, status FROM replicas WHERE chunk_id = $1 AND status = 'healthy'",
        [chunkId]
      );
      expect(repAfterRestore.rows).toHaveLength(3);

      // Test 3: Corrupt ONE replica directly on disk; download detects, bypasses, and repair fixes it
      const victimId = repAfterRestore.rows[0]!.node_id;
      const victimNode = cluster.nodes.find((n) => n.id === victimId)!;
      const victimPath = join(victimNode.dataDir, chunkId);
      const goodBytes = await readFile(victimPath);
      const flipped = Buffer.from(goodBytes);
      flipped[20]! ^= 0xff;
      await writeFile(victimPath, flipped);

      // Scrub detects corruption
      const scrubStats = await cluster.maintenance.runScrubCycle();
      expect(scrubStats.scrubCorrupt).toBe(1);

      // Download succeeds by bypassing corrupt replica
      const afterCorrupt = await downloadBuffer(cluster, user, fileId);
      expect(await sha256Hex(afterCorrupt.data)).toBe(expectedHash);

      // Repair replaces corrupt replica
      const repairStats = await cluster.maintenance.runRepairCycle();
      expect(repairStats.repairedReplicas).toBeGreaterThanOrEqual(1);

      const repAfterRepair = await cluster.db.query<{ node_id: string; status: string }>(
        "SELECT node_id, status FROM replicas WHERE chunk_id = $1 AND status = 'healthy'",
        [chunkId]
      );
      expect(repAfterRepair.rows).toHaveLength(3);

      // Test 4: Corrupt ALL replicas of chunk 0 -> download fails with 502 and saves nothing
      for (const r of repAfterRepair.rows) {
        const n = cluster.nodes.find((x) => x.id === r.node_id)!;
        const p = join(n.dataDir, chunkId);
        const raw = await readFile(p);
        raw[15]! ^= 0xaa;
        await writeFile(p, raw);
      }

      await expect(downloadBuffer(cluster, user, fileId)).rejects.toThrow(/502/);
    } finally {
      await cluster.destroy();
    }
  });

  it('enforces tenant isolation, zero plaintext leakage, interrupted uploads, offline deletes, and password/recovery access', async () => {
    let capturedLogs = '';
    const logStream = new Writable({
      write(chunk, _enc, cb) {
        capturedLogs += chunk.toString('utf8');
        cb();
      }
    });
    const cluster = await createTestCluster(6, undefined, {
      logger: { stream: logStream, level: 'info' }
    });
    try {
      const markerText = 'TOP_SECRET_MARKER_987654321';
      const secretFilename = 'confidential-tax-return-XYZ.pdf';
      const secretPassword = 'ultra-unique-password-ALPHA-2026';

      const alice = await registerUser(cluster, 'alice@example.com', secretPassword);
      const bob = await registerUser(cluster, 'bob@example.com', 'bobs-separate-password-123');

      const { fileId } = await uploadBuffer(
        cluster,
        alice,
        utf8Encode(`payload with ${markerText} inside`),
        secretFilename,
        'application/pdf'
      );

      // Test 6: User B cannot list, read, overwrite, or delete user A's files
      const bobList = await cluster.app.inject({
        method: 'GET',
        url: '/files',
        headers: { cookie: bob.cookie }
      });
      expect(bobList.json().files).toHaveLength(0);

      expect(
        (
          await cluster.app.inject({
            method: 'GET',
            url: `/files/${fileId}`,
            headers: { cookie: bob.cookie }
          })
        ).statusCode
      ).toBe(404);

      expect(
        (
          await cluster.app.inject({
            method: 'GET',
            url: `/files/${fileId}/chunks/0`,
            headers: { cookie: bob.cookie }
          })
        ).statusCode
      ).toBe(404);

      expect(
        (
          await cluster.app.inject({
            method: 'PUT',
            url: `/files/${fileId}/chunks/0`,
            headers: {
              origin: cluster.origin,
              cookie: bob.cookie,
              'content-type': 'application/octet-stream',
              [CHUNK_SHA256_HEADER]: '0'.repeat(64)
            },
            payload: Buffer.alloc(65564)
          })
        ).statusCode
      ).toBe(404);

      expect(
        (
          await cluster.app.inject({
            method: 'DELETE',
            url: `/files/${fileId}`,
            headers: { origin: cluster.origin, cookie: bob.cookie }
          })
        ).statusCode
      ).toBe(404);

      // Test 7: Marker, filename, and password NEVER appear in DB, node volumes, or logs
      const usersDump = JSON.stringify((await cluster.db.query('SELECT * FROM users')).rows);
      const filesDump = JSON.stringify((await cluster.db.query('SELECT * FROM files')).rows);
      const chunksDump = JSON.stringify((await cluster.db.query('SELECT * FROM chunks')).rows);
      const dbDump = usersDump + filesDump + chunksDump;
      expect(dbDump).not.toContain(markerText);
      expect(dbDump).not.toContain(secretFilename);
      expect(dbDump).not.toContain(secretPassword);
      expect(capturedLogs.length).toBeGreaterThan(0);
      expect(capturedLogs).not.toContain(markerText);
      expect(capturedLogs).not.toContain(secretFilename);
      expect(capturedLogs).not.toContain(secretPassword);

      for (const node of cluster.nodes) {
        const entries = await readdir(node.dataDir);
        for (const entry of entries) {
          if (entry === '.tmp') continue;
          const bytes = await readFile(join(node.dataDir, entry));
          const asText = bytes.toString('latin1');
          expect(asText).not.toContain(markerText);
          expect(asText).not.toContain(secretFilename);
          expect(asText).not.toContain(secretPassword);
        }
      }

      // Test 8: After password change & recovery, old files remain readable!
      const newMaster = randomBytes(32);
      const { authKey: newAuth, kek: newKek } = await deriveAccountKeys(newMaster);
      const pwRes = await cluster.app.inject({
        method: 'POST',
        url: '/auth/password',
        headers: { origin: cluster.origin, cookie: alice.cookie },
        payload: {
          currentAuthKey: bytesToBase64(alice.authKey),
          newSalt: bytesToBase64(randomBytes(16)),
          newKdfParams: DEFAULT_KDF_PARAMS_TYPED,
          newAuthKey: bytesToBase64(newAuth),
          newWrappedVaultKey: bytesToBase64(await wrapKey(newKek, alice.vaultKeyRaw, vaultAad(alice.userId)))
        }
      });
      expect(pwRes.statusCode).toBe(200);
      const aliceNewCookie = extractCookie(pwRes);

      const readAfterPw = await downloadBuffer(
        cluster,
        { ...alice, cookie: aliceNewCookie },
        fileId
      );
      expect(Buffer.from(readAfterPw.data).toString('utf8')).toContain(markerText);

      // Recovery flow keeps file readable
      const recStart = await cluster.app.inject({
        method: 'POST',
        url: '/auth/recovery/start',
        headers: { origin: cluster.origin },
        payload: { email: alice.email, recoveryAuth: bytesToBase64(alice.recoveryAuth) }
      });
      expect(recStart.statusCode).toBe(200);
      const { recoveryToken, recoveryWrappedKey } = recStart.json();
      const recoveredVkRaw = await unwrapKeyBytes(
        alice.recoveryKek,
        Buffer.from(recoveryWrappedKey, 'base64'),
        recoveryAad(alice.userId)
      );
      const finalMaster = randomBytes(32);
      const finalRecKey = randomBytes(32);
      const { authKey: fAuth, kek: fKek } = await deriveAccountKeys(finalMaster);
      const { recoveryAuth: fRecAuth, recoveryKek: fRecKek } = await deriveRecoveryKeys(finalRecKey);
      const recFinish = await cluster.app.inject({
        method: 'POST',
        url: '/auth/recovery/finish',
        headers: { origin: cluster.origin },
        payload: {
          recoveryToken,
          newSalt: bytesToBase64(randomBytes(16)),
          newKdfParams: DEFAULT_KDF_PARAMS_TYPED,
          newAuthKey: bytesToBase64(fAuth),
          newWrappedVaultKey: bytesToBase64(await wrapKey(fKek, recoveredVkRaw, vaultAad(alice.userId))),
          newRecoveryWrappedKey: bytesToBase64(await wrapKey(fRecKek, recoveredVkRaw, recoveryAad(alice.userId))),
          newRecoveryAuth: bytesToBase64(fRecAuth)
        }
      });
      expect(recFinish.statusCode).toBe(200);

      // Login with post-recovery authKey & decrypt file
      const relogin = await cluster.app.inject({
        method: 'POST',
        url: '/auth/login',
        headers: { origin: cluster.origin },
        payload: { email: alice.email, authKey: bytesToBase64(fAuth) }
      });
      expect(relogin.statusCode).toBe(200);
      const aliceRecCookie = extractCookie(relogin);
      const readAfterRec = await downloadBuffer(
        cluster,
        {
          ...alice,
          cookie: aliceRecCookie,
          vaultKeyRaw: recoveredVkRaw,
          vaultKey: await importAesGcmKey(recoveredVkRaw, false)
        },
        fileId
      );
      expect(Buffer.from(readAfterRec.data).toString('utf8')).toContain(markerText);

      // Test 10: Interrupted upload never appears as ready
      const pendingId = randomUuid();
      const pendingFkRaw = randomBytes(32);
      const pendingFk = await importAesGcmKey(pendingFkRaw, false);
      await cluster.app.inject({
        method: 'POST',
        url: '/files',
        headers: { origin: cluster.origin, cookie: aliceRecCookie },
        payload: {
          id: pendingId,
          chunkCount: 2,
          wrappedFileKey: await wrapFileKey(alice.vaultKey, alice.userId, pendingId, pendingFkRaw),
          encryptedMetadata: await encryptMetadata(pendingFk, pendingId, {
            filename: 'interrupted.bin',
            mimeType: 'application/octet-stream',
            size: CHUNK_SIZE_BYTES + 10,
            chunkCount: 2
          })
        }
      });
      const listBefore = await cluster.app.inject({
        method: 'GET',
        url: '/files',
        headers: { cookie: aliceRecCookie }
      });
      expect(listBefore.json().files.map((f: { id: string }) => f.id)).not.toContain(pendingId);

      // Attempting to complete with 0 of 2 chunks returns 409
      const badComplete = await cluster.app.inject({
        method: 'POST',
        url: `/files/${pendingId}/complete`,
        headers: { origin: cluster.origin, cookie: aliceRecCookie }
      });
      expect(badComplete.statusCode).toBe(409);

      // Backdate pending file >24h -> repair loop expires & cleans it up
      await cluster.db.query(
        "UPDATE files SET created_at = NOW() - INTERVAL '25 hours' WHERE id = $1",
        [pendingId]
      );
      await cluster.maintenance.runRepairCycle();
      const gone = await cluster.db.query('SELECT id FROM files WHERE id = $1', [pendingId]);
      expect(gone.rowCount).toBe(0);

      // Offline delete retry: stop 1 holding node, delete file, restart node, repair finishes delete
      const chunkRow = await cluster.db.query<{ id: string }>(
        'SELECT id FROM chunks WHERE file_id = $1',
        [fileId]
      );
      const cid = chunkRow.rows[0]!.id;
      const holders = await cluster.db.query<{ node_id: string }>(
        'SELECT node_id FROM replicas WHERE chunk_id = $1',
        [cid]
      );
      const offlineNode = cluster.nodes.find((n) => n.id === holders.rows[0]!.node_id)!;
      await offlineNode.stop();

      const delRes = await cluster.app.inject({
        method: 'DELETE',
        url: `/files/${fileId}`,
        headers: { origin: cluster.origin, cookie: aliceRecCookie }
      });
      expect(delRes.statusCode).toBe(200);
      expect(delRes.json().status).toBe('deleting');

      await offlineNode.start();
      await cluster.maintenance.runHeartbeatCycle();
      await cluster.maintenance.runRepairCycle();

      const finalCheck = await cluster.db.query('SELECT id FROM files WHERE id = $1', [fileId]);
      expect(finalCheck.rowCount).toBe(0);
    } finally {
      await cluster.destroy();
    }
  });

  it('supports encrypted rename and readiness checks', async () => {
    const cluster = await createTestCluster(3);
    try {
      const alice = await registerUser(cluster, 'rename-a@example.com', 'rename-strong-pass-1');
      const bob = await registerUser(cluster, 'rename-b@example.com', 'rename-strong-pass-2');

      // /ready returns 200 when DB and enough nodes are healthy
      const readyOk = await cluster.app.inject({ method: 'GET', url: '/ready' });
      expect(readyOk.statusCode).toBe(200);
      expect(readyOk.json().status).toBe('ready');

      const { fileId } = await uploadBuffer(cluster, alice, utf8Encode('hello rename'), 'old-name.txt');

      // Bob cannot rename Alice's file (404)
      const bobRename = await cluster.app.inject({
        method: 'PATCH',
        url: `/files/${fileId}/metadata`,
        headers: { origin: cluster.origin, cookie: bob.cookie },
        payload: { encryptedMetadata: bytesToBase64(randomBytes(64)) }
      });
      expect(bobRename.statusCode).toBe(404);

      // Alice re-encrypts metadata with new filename; chunks untouched
      const infoRes = await cluster.app.inject({
        method: 'GET',
        url: `/files/${fileId}`,
        headers: { cookie: alice.cookie }
      });
      const fileKey = await unwrapFileKey(
        alice.vaultKey,
        alice.userId,
        fileId,
        infoRes.json().wrappedFileKey
      );
      const newName = 'secret-renamed-document.txt';
      const newEncMeta = await encryptMetadata(fileKey, fileId, {
        filename: newName,
        mimeType: 'text/plain',
        size: 12,
        chunkCount: 1
      });
      const renameRes = await cluster.app.inject({
        method: 'PATCH',
        url: `/files/${fileId}/metadata`,
        headers: { origin: cluster.origin, cookie: alice.cookie },
        payload: { encryptedMetadata: newEncMeta }
      });
      expect(renameRes.statusCode).toBe(200);

      // Plaintext new name never appears in DB
      const filesDump = JSON.stringify((await cluster.db.query('SELECT * FROM files')).rows);
      expect(filesDump).not.toContain(newName);

      // Download verifies renamed metadata and original plaintext bytes
      const downloaded = await downloadBuffer(cluster, alice, fileId);
      expect(downloaded.filename).toBe(newName);
      expect(Buffer.from(downloaded.data).toString('utf8')).toBe('hello rename');

      // /ready returns 503 when fewer than minWriteReplicas nodes are healthy
      await cluster.db.query("UPDATE nodes SET status = 'dead' WHERE id IN ('node1', 'node2')");
      const readyFail = await cluster.app.inject({ method: 'GET', url: '/ready' });
      expect(readyFail.statusCode).toBe(503);
      expect(readyFail.json().status).toBe('not_ready');
    } finally {
      await cluster.destroy();
    }
  });

  it('rounds global pool usage and blocks uploads with 507 when pool cap is reached', async () => {
    const cluster = await createTestCluster(3, {
      totalStorageBytes: 100_000 // ~97 KiB cap (smaller than two 64 KiB padded chunks)
    });
    try {
      const alice = await registerUser(cluster, 'pool-a@example.com', 'pool-strong-pass-1');
      const bob = await registerUser(cluster, 'pool-b@example.com', 'pool-strong-pass-2');

      // First upload (~65,564 bytes encrypted) fits inside 100,000 byte pool
      await uploadBuffer(cluster, alice, utf8Encode('small file'), 'fits.txt');

      // /auth/me rounds global pool usage to nearest 100 MiB (so 65 KB shows as 0, never exact)
      const meRes = await cluster.app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: bob.cookie }
      });
      expect(meRes.statusCode).toBe(200);
      expect(meRes.json().poolUsedBytesRounded).toBe(0);
      expect(meRes.json().poolQuotaBytes).toBe(100_000);

      // Second upload from Bob exceeds global pool -> chunk PUT rejected with 507
      const fileId = randomUuid();
      const rawFk = randomBytes(32);
      const fk = await importAesGcmKey(rawFk, false);
      const createRes = await cluster.app.inject({
        method: 'POST',
        url: '/files',
        headers: { origin: cluster.origin, cookie: bob.cookie },
        payload: {
          id: fileId,
          chunkCount: 1,
          wrappedFileKey: await wrapFileKey(bob.vaultKey, bob.userId, fileId, rawFk),
          encryptedMetadata: await encryptMetadata(fk, fileId, {
            filename: 'blocked.txt',
            mimeType: 'text/plain',
            size: 5,
            chunkCount: 1
          })
        }
      });
      expect(createRes.statusCode).toBe(201);

      const encChunk = await encryptChunk(fk, fileId, 0, 1, utf8Encode('hello'));
      const digest = await sha256Hex(encChunk);
      const putRes = await cluster.app.inject({
        method: 'PUT',
        url: `/files/${fileId}/chunks/0`,
        headers: {
          origin: cluster.origin,
          cookie: bob.cookie,
          'content-type': 'application/octet-stream',
          [CHUNK_SHA256_HEADER]: digest
        },
        payload: Buffer.from(encChunk)
      });
      expect(putRes.statusCode).toBe(507);
    } finally {
      await cluster.destroy();
    }
  });

  it('caps scrubbing to at most daily and respects byte budget while downloads still verify hashes', async () => {
    const cluster = await createTestCluster(3, {
      scrubIntervalMs: 86_400_000,
      scrubByteBudgetBytes: 70_000 // fits one 65,564-byte padded chunk, not two
    });
    try {
      const user = await registerUser(cluster, 'scrub@example.com', 'scrub-strong-pass-1');
      const dataA = utf8Encode('file A content');
      const dataB = utf8Encode('file B content');
      const { fileId: fileA } = await uploadBuffer(cluster, user, dataA, 'a.txt');
      await uploadBuffer(cluster, user, dataB, 'b.txt');

      // First run respects byte budget (scrubs at most 1 replica <= 70,000 bytes)
      const first = await cluster.maintenance.runScrubCycle();
      expect(first.skipped).toBe(false);
      expect(first.scrubVerified).toBe(1);
      expect(first.bytesScrubbed).toBeLessThanOrEqual(70_000);

      // Immediate second run is skipped due to daily cap
      const second = await cluster.maintenance.runScrubCycle();
      expect(second.skipped).toBe(true);
      expect(second.bytesScrubbed).toBe(0);

      // Download still verifies SHA-256 even though scrub is skipped
      const downloaded = await downloadBuffer(cluster, user, fileA);
      expect(Buffer.from(downloaded.data).toString('utf8')).toBe('file A content');

      // Setting budget to 0 disables background scrubbing completely
      const zeroBudget = await cluster.maintenance.runScrubCycle({ byteBudgetBytes: 0 });
      expect(zeroBudget.skipped).toBe(true);
      expect(zeroBudget.bytesScrubbed).toBe(0);
    } finally {
      await cluster.destroy();
    }
  });
});
