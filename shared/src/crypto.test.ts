import { describe, expect, it } from 'vitest';
import {
  CHUNK_SIZE_BYTES,
  PAD_GRANULARITY_BYTES,
  bytesToBase64,
  bytesToHex,
  calculateChunkCount,
  chunkAad,
  decryptChunk,
  decryptMetadata,
  deriveAccountKeys,
  deriveRecoveryKeys,
  encryptChunk,
  encryptMetadata,
  fileKeyAad,
  formatRecoveryKey,
  importAesGcmKey,
  metaAad,
  padChunk,
  paddedChunkLength,
  parseRecoveryKey,
  randomBytes,
  randomUuid,
  recoveryAad,
  sha256Hex,
  unpadLastChunk,
  unwrapFileKey,
  unwrapKey,
  unwrapKeyBytes,
  vaultAad,
  wrapFileKey,
  wrapKey
} from './index.js';

describe('canonical AAD', () => {
  it('produces deterministic, domain-separated byte sequences', () => {
    const userA = randomUuid();
    const userB = randomUuid();
    const fileId = randomUuid();

    expect(bytesToHex(vaultAad(userA))).toBe(bytesToHex(vaultAad(userA)));
    expect(bytesToHex(vaultAad(userA))).not.toBe(bytesToHex(vaultAad(userB)));
    expect(bytesToHex(vaultAad(userA))).not.toBe(bytesToHex(recoveryAad(userA)));
    expect(bytesToHex(metaAad(fileId))).not.toBe(bytesToHex(chunkAad(fileId, 0, 1)));
    expect(bytesToHex(chunkAad(fileId, 0, 2))).not.toBe(bytesToHex(chunkAad(fileId, 1, 2)));
    expect(bytesToHex(chunkAad(fileId, 0, 2))).not.toBe(bytesToHex(chunkAad(fileId, 0, 3)));
    expect(bytesToHex(fileKeyAad(userA, fileId))).not.toBe(bytesToHex(fileKeyAad(userB, fileId)));
  });
});

describe('account and recovery keys', () => {
  it('derives distinct non-extractable kek and authKey from master', async () => {
    const master = randomBytes(32);
    const userId = randomUuid();
    const vaultKeyRaw = randomBytes(32);

    const { authKey, kek } = await deriveAccountKeys(master);
    expect(authKey.byteLength).toBe(32);
    expect(kek.extractable).toBe(false);
    expect(bytesToBase64(authKey)).not.toBe(bytesToBase64(master));

    const wrapped = await wrapKey(kek, vaultKeyRaw, vaultAad(userId));
    expect(wrapped.byteLength).toBe(12 + 32 + 16);

    const unwrappedRaw = await unwrapKeyBytes(kek, wrapped, vaultAad(userId));
    expect(bytesToHex(unwrappedRaw)).toBe(bytesToHex(vaultKeyRaw));

    const unwrappedKey = await unwrapKey(kek, wrapped, vaultAad(userId), false);
    expect(unwrappedKey.extractable).toBe(false);

    // Wrong userId AAD must fail
    await expect(unwrapKey(kek, wrapped, vaultAad(randomUuid()))).rejects.toThrow();
    // Recovery AAD must fail against vault wrap
    await expect(unwrapKey(kek, wrapped, recoveryAad(userId))).rejects.toThrow();
  });

  it('formats, parses, and wraps/unwraps with recoveryKey', async () => {
    const recoveryKeyRaw = randomBytes(32);
    const formatted = formatRecoveryKey(recoveryKeyRaw);
    expect(formatted.split('-')).toHaveLength(8);
    expect(bytesToHex(parseRecoveryKey(` ${formatted.toLowerCase()} `))).toBe(
      bytesToHex(recoveryKeyRaw)
    );
    expect(() => parseRecoveryKey('not-a-valid-key')).toThrow();

    const userId = randomUuid();
    const vaultKeyRaw = randomBytes(32);
    const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recoveryKeyRaw);
    expect(recoveryAuth.byteLength).toBe(32);
    expect(recoveryKek.extractable).toBe(false);

    const wrapped = await wrapKey(recoveryKek, vaultKeyRaw, recoveryAad(userId));
    const unwrapped = await unwrapKeyBytes(recoveryKek, wrapped, recoveryAad(userId));
    expect(bytesToHex(unwrapped)).toBe(bytesToHex(vaultKeyRaw));
    await expect(unwrapKey(recoveryKek, wrapped, vaultAad(userId))).rejects.toThrow();
  });
});

describe('padding and chunking', () => {
  it('computes expected chunk counts and padded lengths', () => {
    expect(calculateChunkCount(0)).toBe(1);
    expect(calculateChunkCount(1)).toBe(1);
    expect(calculateChunkCount(CHUNK_SIZE_BYTES - 1)).toBe(1);
    expect(calculateChunkCount(CHUNK_SIZE_BYTES)).toBe(1);
    expect(calculateChunkCount(CHUNK_SIZE_BYTES + 1)).toBe(2);
    expect(calculateChunkCount(100 * 1024 * 1024)).toBe(25);

    expect(paddedChunkLength(0)).toBe(PAD_GRANULARITY_BYTES);
    expect(paddedChunkLength(1)).toBe(PAD_GRANULARITY_BYTES);
    expect(paddedChunkLength(PAD_GRANULARITY_BYTES)).toBe(PAD_GRANULARITY_BYTES);
    expect(paddedChunkLength(PAD_GRANULARITY_BYTES + 1)).toBe(PAD_GRANULARITY_BYTES * 2);
    expect(paddedChunkLength(CHUNK_SIZE_BYTES - 1)).toBe(CHUNK_SIZE_BYTES);
    expect(paddedChunkLength(CHUNK_SIZE_BYTES)).toBe(CHUNK_SIZE_BYTES);
  });

  it('rejects non-zero padding bytes on unpad', () => {
    const data = new Uint8Array([1, 2, 3]);
    const padded = padChunk(data);
    expect(padded.byteLength).toBe(PAD_GRANULARITY_BYTES);
    expect(Array.from(unpadLastChunk(padded, 3))).toEqual([1, 2, 3]);

    padded[10] = 42;
    expect(() => unpadLastChunk(padded, 3)).toThrow(/padding/i);
  });

  it('round-trips files across boundary sizes with identical SHA-256', async () => {
    const sizes = [
      0,
      1,
      PAD_GRANULARITY_BYTES - 1,
      PAD_GRANULARITY_BYTES,
      CHUNK_SIZE_BYTES - 1,
      CHUNK_SIZE_BYTES,
      CHUNK_SIZE_BYTES + 1
    ];

    const userId = randomUuid();
    const vaultKey = await importAesGcmKey(randomBytes(32), false);

    for (const size of sizes) {
      const fileId = randomUuid();
      const rawFileKey = randomBytes(32);
      const fileKey = await importAesGcmKey(rawFileKey, false);
      const wrappedFk = await wrapFileKey(vaultKey, userId, fileId, rawFileKey);

      const original = new Uint8Array(size);
      for (let off = 0; off < size; off += 65536) {
        const end = Math.min(off + 65536, size);
        original.subarray(off, end).set(randomBytes(end - off));
      }
      const chunkCount = calculateChunkCount(size);
      const meta = { filename: `test-${size}.bin`, mimeType: 'application/octet-stream', size, chunkCount };
      const encMeta = await encryptMetadata(fileKey, fileId, meta);

      const encChunks: Uint8Array[] = [];
      for (let i = 0; i < chunkCount; i++) {
        const start = i * CHUNK_SIZE_BYTES;
        const end = Math.min(start + CHUNK_SIZE_BYTES, size);
        const slice = original.subarray(start, end);
        encChunks.push(await encryptChunk(fileKey, fileId, i, chunkCount, slice));
      }

      // Decrypt path
      const unwrappedFk = await unwrapFileKey(vaultKey, userId, fileId, wrappedFk);
      const decMeta = await decryptMetadata(unwrappedFk, fileId, encMeta);
      expect(decMeta).toEqual(meta);

      const reconstructed = new Uint8Array(decMeta.size);
      let cursor = 0;
      for (let i = 0; i < decMeta.chunkCount; i++) {
        const decPadded = await decryptChunk(unwrappedFk, fileId, i, decMeta.chunkCount, encChunks[i]!);
        const chunkPlain =
          i === decMeta.chunkCount - 1
            ? unpadLastChunk(decPadded, decMeta.size - i * CHUNK_SIZE_BYTES)
            : decPadded;
        reconstructed.set(chunkPlain, cursor);
        cursor += chunkPlain.byteLength;
      }
      expect(cursor).toBe(size);
      expect(await sha256Hex(reconstructed)).toBe(await sha256Hex(original));
    }
  });
});

describe('tamper resistance', () => {
  it('rejects swapped, reordered, truncated, modified ciphertext and wrong AAD', async () => {
    const fileIdA = randomUuid();
    const fileIdB = randomUuid();
    const userId = randomUuid();
    const vaultKey = await importAesGcmKey(randomBytes(32), false);
    const rawFk = randomBytes(32);
    const fileKey = await importAesGcmKey(rawFk, false);
    const wrappedFk = await wrapFileKey(vaultKey, userId, fileIdA, rawFk);

    const c0 = await encryptChunk(fileKey, fileIdA, 0, 2, randomBytes(CHUNK_SIZE_BYTES));
    const c1 = await encryptChunk(fileKey, fileIdA, 1, 2, new Uint8Array([9, 8, 7]));

    // Reordered
    await expect(decryptChunk(fileKey, fileIdA, 0, 2, c1)).rejects.toThrow();
    await expect(decryptChunk(fileKey, fileIdA, 1, 2, c0)).rejects.toThrow();
    // Wrong total chunk count
    await expect(decryptChunk(fileKey, fileIdA, 0, 3, c0)).rejects.toThrow();
    // Swapped to different fileId
    await expect(decryptChunk(fileKey, fileIdB, 0, 2, c0)).rejects.toThrow();
    // Truncated
    await expect(decryptChunk(fileKey, fileIdA, 1, 2, c1.subarray(0, c1.byteLength - 1))).rejects.toThrow();
    await expect(decryptChunk(fileKey, fileIdA, 1, 2, c1.subarray(0, 10))).rejects.toThrow();
    // Single bit flip
    const tampered = new Uint8Array(c1);
    tampered[Math.floor(tampered.byteLength / 2)]! ^= 0x01;
    await expect(decryptChunk(fileKey, fileIdA, 1, 2, tampered)).rejects.toThrow();
    // Wrong userId / fileId on wrappedFileKey
    await expect(unwrapFileKey(vaultKey, randomUuid(), fileIdA, wrappedFk)).rejects.toThrow();
    await expect(unwrapFileKey(vaultKey, userId, fileIdB, wrappedFk)).rejects.toThrow();
    // Metadata swapped to wrong fileId
    const encMeta = await encryptMetadata(fileKey, fileIdA, {
      filename: 'secret.txt',
      mimeType: 'text/plain',
      size: 3,
      chunkCount: 2
    });
    await expect(decryptMetadata(fileKey, fileIdB, encMeta)).rejects.toThrow();
  });
});
