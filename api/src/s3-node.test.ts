import { createHash, randomBytes } from 'node:crypto';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand
} from '@aws-sdk/client-s3';
import { describe, expect, it } from 'vitest';
import {
  CHUNK_SHA256_HEADER,
  DEFAULT_KDF_PARAMS_TYPED,
  bytesToBase64,
  calculateChunkCount,
  decryptChunk,
  decryptMetadata,
  deriveAccountKeys,
  encryptChunk,
  encryptMetadata,
  importAesGcmKey,
  randomUuid,
  recoveryAad,
  sha256Hex,
  unpadLastChunk,
  unwrapFileKey,
  utf8Encode,
  vaultAad,
  wrapFileKey,
  wrapKey
} from '@vault/shared';
import { createVaultApp } from './app.js';
import { loadConfigFromEnv, type AppConfig } from './config.js';
import { MultiS3StorageNodeClient, S3StorageNodeClient, type S3CommandSender } from './s3-node.js';
import { createPgliteTestDb, extractCookie } from './test-helpers.js';

function sha256(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

function createFakeS3(state?: { down?: boolean }): {
  sender: S3CommandSender;
  store: Map<string, Buffer>;
} {
  const store = new Map<string, Buffer>();
  const sender: S3CommandSender = {
    async send(command: unknown) {
      if (state?.down) {
        throw new Error('Backend unavailable');
      }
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

describe('S3/R2/B2 multi-backend distributed storage', () => {
  it('stores, verifies, detects corruption, and deletes blobs using only 32-hex chunk IDs', async () => {
    const { sender, store } = createFakeS3();
    const client = new S3StorageNodeClient(
      {
        id: 's3',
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

    expect((await client.checkHealth('s3')).status).toBe('ok');
    await expect(client.putBlob('s3', '../evil', payload, digest)).rejects.toThrow(/Invalid chunk ID/);
    await expect(client.putBlob('s3', chunkId, payload, '0'.repeat(64))).rejects.toThrow(/mismatch/);

    await client.putBlob('s3', chunkId, payload, digest);
    expect(store.has(`chunks/${chunkId}`)).toBe(true);

    const fetched = await client.getVerifiedBlob('s3', chunkId, digest, payload.byteLength);
    expect(fetched.ok).toBe(true);

    const verified = await client.verifyBlob('s3', chunkId);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.result).toEqual({ chunkId, size: payload.byteLength, sha256: digest });
    }

    const corrupted = Buffer.from(store.get(`chunks/${chunkId}`)!);
    corrupted[10]! ^= 0xff;
    store.set(`chunks/${chunkId}`, corrupted);
    expect(await client.getVerifiedBlob('s3', chunkId, digest, payload.byteLength)).toEqual({
      ok: false,
      reason: 'corrupt'
    });

    expect(await client.deleteBlob('s3', chunkId)).toBe(true);
    expect(await client.getVerifiedBlob('s3', chunkId, digest, payload.byteLength)).toEqual({
      ok: false,
      reason: 'missing'
    });
  });

  it('parses S3_BACKENDS_JSON for s3 (Neon), r2, and b2 with defaults REPLICA_COUNT=3, MIN_WRITE_REPLICAS=2', () => {
    const cfg = loadConfigFromEnv({
      DATABASE_URL: 'postgres://u:p@localhost:5432/db',
      PRELOGIN_HMAC_SECRET: 'x'.repeat(32),
      STORAGE_BACKEND: 's3',
      S3_BACKENDS_JSON: JSON.stringify([
        { id: 's3', bucketEnv: 'N_B', endpointEnv: 'N_E', regionEnv: 'N_R', accessKeyIdEnv: 'N_AK', secretAccessKeyEnv: 'N_SK' },
        { id: 'r2', bucketEnv: 'R_B', endpointEnv: 'R_E', regionEnv: 'R_R', accessKeyIdEnv: 'R_AK', secretAccessKeyEnv: 'R_SK' },
        { id: 'b2', bucketEnv: 'B_B', endpointEnv: 'B_E', regionEnv: 'B_R', accessKeyIdEnv: 'B_AK', secretAccessKeyEnv: 'B_SK' }
      ]),
      N_B: 'neon-bucket', N_E: 'https://neon.example', N_R: 'ap-southeast-1', N_AK: 'n-ak', N_SK: 'n-sk',
      R_B: 'r2-bucket', R_E: 'https://r2.example', R_R: 'auto', R_AK: 'r-ak', R_SK: 'r-sk',
      B_B: 'b2-bucket', B_E: 'https://b2.example', B_R: 'us-west-004', B_AK: 'b-ak', B_SK: 'b-sk'
    });

    expect(cfg.s3Backends?.map((b) => b.id)).toEqual(['s3', 'r2', 'b2']);
    expect(cfg.replicaCount).toBe(3);
    expect(cfg.minWriteReplicas).toBe(2);
    expect(cfg.scrubIntervalMs).toBe(86_400_000);
    // S3 mode defaults background full-blob scrubbing to 0 to avoid cloud egress charges
    expect(cfg.scrubByteBudgetBytes).toBe(0);
    expect(cfg.heartbeatIntervalMs).toBe(300_000);
    expect(cfg.nodeDeadAfterMs).toBe(600_000);
    expect(cfg.repairIntervalMs).toBe(600_000);

    const cfgWithBudget = loadConfigFromEnv({
      DATABASE_URL: 'postgres://u:p@localhost:5432/db',
      PRELOGIN_HMAC_SECRET: 'x'.repeat(32),
      STORAGE_BACKEND: 's3',
      S3_BUCKET: 'b',
      S3_ACCESS_KEY_ID: 'ak',
      S3_SECRET_ACCESS_KEY: 'sk',
      SCRUB_BYTE_BUDGET_BYTES: '10485760'
    });
    expect(cfgWithBudget.scrubByteBudgetBytes).toBe(10_485_760);

    // Duplicate IDs rejected
    expect(() =>
      loadConfigFromEnv({
        DATABASE_URL: 'postgres://u:p@localhost:5432/db',
        PRELOGIN_HMAC_SECRET: 'x'.repeat(32),
        STORAGE_BACKEND: 's3',
        S3_BACKENDS_JSON: JSON.stringify([
          { id: 's3', bucketEnv: 'N_B', accessKeyIdEnv: 'N_AK', secretAccessKeyEnv: 'N_SK' },
          { id: 's3', bucketEnv: 'R_B', accessKeyIdEnv: 'R_AK', secretAccessKeyEnv: 'R_SK' }
        ]),
        N_B: 'a', N_AK: 'ak', N_SK: 'sk', R_B: 'b', R_AK: 'ak2', R_SK: 'sk2'
      })
    ).toThrow(/Duplicate S3 backend id/);
  });

  it('replicates existing s3 chunks to r2/b2, survives 1 backend down, and detects+repairs corruption', async () => {
    const s3State = { down: false };
    const r2State = { down: false };
    const b2State = { down: false };
    const s3Fake = createFakeS3(s3State);
    const r2Fake = createFakeS3(r2State);
    const b2Fake = createFakeS3(b2State);

    const multi = new MultiS3StorageNodeClient([
      { config: { id: 's3', bucket: 'neon', region: 'ap-southeast-1', accessKeyId: 'a', secretAccessKey: 'b' }, sender: s3Fake.sender },
      { config: { id: 'r2', bucket: 'r2', region: 'auto', accessKeyId: 'a', secretAccessKey: 'b' }, sender: r2Fake.sender },
      { config: { id: 'b2', bucket: 'b2', region: 'us-west-004', accessKeyId: 'a', secretAccessKey: 'b' }, sender: b2Fake.sender }
    ]);

    const db = await createPgliteTestDb();
    const origin = 'https://localhost';
    const config: AppConfig = {
      port: 0,
      host: '127.0.0.1',
      databaseUrl: 'pglite://memory',
      preloginHmacSecret: randomBytes(32).toString('hex'),
      publicOrigins: [origin],
      secureCookies: false,
      maxFileSizeBytes: 100 * 1024 * 1024,
      userQuotaBytes: 500 * 1024 * 1024,
      totalStorageBytes: 5_000_000_000,
      storageBackend: 's3',
      replicaCount: 3,
      minWriteReplicas: 2,
      heartbeatIntervalMs: 5000,
      nodeDeadAfterMs: 30000,
      repairIntervalMs: 10000,
      scrubIntervalMs: 86_400_000,
      scrubByteBudgetBytes: 100 * 1024 * 1024,
      sessionIdleMs: 30 * 60 * 1000,
      sessionAbsoluteMs: 12 * 60 * 60 * 1000,
      pendingUploadTtlMs: 24 * 60 * 60 * 1000,
      nodes: [],
      rateLimits: {
        prelogin: { max: 50, windowMs: 60_000 },
        login: { max: 50, windowMs: 60_000 },
        register: { max: 50, windowMs: 60_000 },
        recovery: { max: 50, windowMs: 60_000 }
      },
      serverArgon2MemoryKiB: 8192,
      serverArgon2TimeCost: 1,
      disableBackgroundLoops: true
    };

    const { app, maintenance } = await createVaultApp(db, config, { nodeClientOverride: multi });
    try {
      // Register user
      const userId = randomUuid();
      const master = randomBytes(32);
      const vaultKeyRaw = randomBytes(32);
      const vaultKey = await importAesGcmKey(vaultKeyRaw, false);
      const { authKey, kek } = await deriveAccountKeys(master);
      const reg = await app.inject({
        method: 'POST',
        url: '/auth/register',
        headers: { origin },
        payload: {
          userId,
          email: 'multi@example.com',
          salt: bytesToBase64(randomBytes(16)),
          kdfParams: DEFAULT_KDF_PARAMS_TYPED,
          authKey: bytesToBase64(authKey),
          wrappedVaultKey: bytesToBase64(await wrapKey(kek, vaultKeyRaw, vaultAad(userId))),
          recoveryWrappedKey: bytesToBase64(await wrapKey(kek, vaultKeyRaw, recoveryAad(userId))),
          recoveryAuth: bytesToBase64(randomBytes(32))
        }
      });
      expect(reg.statusCode).toBe(201);
      const cookie = extractCookie(reg);

      // Simulate an EXISTING chunk that lives ONLY on legacy node "s3" (Neon)
      const legacyFileId = randomUuid();
      const legacyFkRaw = randomBytes(32);
      const legacyFk = await importAesGcmKey(legacyFkRaw, false);
      const legacyPlain = utf8Encode('legacy neon-only file');
      const legacyEncChunk = await encryptChunk(legacyFk, legacyFileId, 0, 1, legacyPlain);
      const legacySha = await sha256Hex(legacyEncChunk);
      const legacyChunkId = randomBytes(16).toString('hex');
      await multi.putBlob('s3', legacyChunkId, Buffer.from(legacyEncChunk), legacySha);
      await db.query(
        `INSERT INTO files (id, owner_id, status, chunk_count, wrapped_file_key, encrypted_metadata)
         VALUES ($1, $2, 'ready', 1, $3, $4)`,
        [
          legacyFileId,
          userId,
          await wrapFileKey(vaultKey, userId, legacyFileId, legacyFkRaw),
          await encryptMetadata(legacyFk, legacyFileId, {
            filename: 'legacy.txt',
            mimeType: 'text/plain',
            size: legacyPlain.byteLength,
            chunkCount: 1
          })
        ]
      );
      await db.query(
        'INSERT INTO chunks (id, file_id, chunk_index, size, sha256) VALUES ($1, $2, 0, $3, $4)',
        [legacyChunkId, legacyFileId, legacyEncChunk.byteLength, legacySha]
      );
      await db.query(
        "INSERT INTO replicas (chunk_id, node_id, status, verified_at) VALUES ($1, 's3', 'healthy', NOW())",
        [legacyChunkId]
      );

      // Repair copies existing chunk from "s3" to "r2" and "b2"
      const migrateStats = await maintenance.runRepairCycle();
      expect(migrateStats.repairedReplicas).toBe(2);
      expect(r2Fake.store.has(`chunks/${legacyChunkId}`)).toBe(true);
      expect(b2Fake.store.has(`chunks/${legacyChunkId}`)).toBe(true);

      // With r2 UNAVAILABLE, upload still succeeds (2/3 confirmed) and download succeeds
      r2State.down = true;
      await maintenance.runHeartbeatCycle();

      const newFileId = randomUuid();
      const newFkRaw = randomBytes(32);
      const newFk = await importAesGcmKey(newFkRaw, false);
      const newPlain = utf8Encode('uploaded while r2 is down');
      const newEncChunk = await encryptChunk(newFk, newFileId, 0, 1, newPlain);
      const newSha = await sha256Hex(newEncChunk);

      expect(
        (
          await app.inject({
            method: 'POST',
            url: '/files',
            headers: { origin, cookie },
            payload: {
              id: newFileId,
              chunkCount: calculateChunkCount(newPlain.byteLength),
              wrappedFileKey: await wrapFileKey(vaultKey, userId, newFileId, newFkRaw),
              encryptedMetadata: await encryptMetadata(newFk, newFileId, {
                filename: 'during-outage.txt',
                mimeType: 'text/plain',
                size: newPlain.byteLength,
                chunkCount: 1
              })
            }
          })
        ).statusCode
      ).toBe(201);

      const putRes = await app.inject({
        method: 'PUT',
        url: `/files/${newFileId}/chunks/0`,
        headers: {
          origin,
          cookie,
          'content-type': 'application/octet-stream',
          [CHUNK_SHA256_HEADER]: newSha
        },
        payload: Buffer.from(newEncChunk)
      });
      expect(putRes.statusCode).toBe(201);
      expect(putRes.json().replicas).toBe(2);
      const newChunkId = putRes.json().chunkId as string;

      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/files/${newFileId}/complete`,
            headers: { origin, cookie }
          })
        ).statusCode
      ).toBe(200);

      // Download works while r2 is still down and decrypts identically
      const dlOutage = await app.inject({
        method: 'GET',
        url: `/files/${newFileId}/chunks/0`,
        headers: { cookie }
      });
      expect(dlOutage.statusCode).toBe(200);
      const metaRes = await app.inject({ method: 'GET', url: `/files/${newFileId}`, headers: { cookie } });
      const unwrappedFk = await unwrapFileKey(vaultKey, userId, newFileId, metaRes.json().wrappedFileKey);
      const decMeta = await decryptMetadata(unwrappedFk, newFileId, metaRes.json().encryptedMetadata);
      const decPadded = await decryptChunk(unwrappedFk, newFileId, 0, 1, new Uint8Array(dlOutage.rawPayload));
      expect(Buffer.from(unpadLastChunk(decPadded, decMeta.size)).toString('utf8')).toBe(
        'uploaded while r2 is down'
      );

      // Restore r2 -> repair creates the missing 3rd replica
      r2State.down = false;
      await maintenance.runHeartbeatCycle();
      await maintenance.runRepairCycle();
      expect(r2Fake.store.has(`chunks/${newChunkId}`)).toBe(true);

      // Corrupt b2's copy -> without force/allowS3Scrub, periodic scrub refuses to download blobs in s3 mode
      const b2Key = `chunks/${newChunkId}`;
      const corruptBytes = Buffer.from(b2Fake.store.get(b2Key)!);
      corruptBytes[5]! ^= 0xff;
      b2Fake.store.set(b2Key, corruptBytes);

      const skippedScrub = await maintenance.runScrubCycle();
      expect(skippedScrub.skipped).toBe(true);
      expect(skippedScrub.bytesScrubbed).toBe(0);

      // Explicit force scrub detects it -> repair restores valid bytes
      const scrubRes = await maintenance.runScrubCycle({ force: true });
      expect(scrubRes.scrubCorrupt).toBe(1);

      const repairRes = await maintenance.runRepairCycle();
      expect(repairRes.repairedReplicas).toBeGreaterThanOrEqual(1);
      expect(sha256(b2Fake.store.get(b2Key)!)).toBe(newSha);
    } finally {
      await app.close();
      await db.close();
    }
  });
});
