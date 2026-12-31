import {
  CHUNK_SIZE_BYTES,
  GCM_IV_BYTES,
  GCM_TAG_BYTES,
  HKDF_INFO,
  KEY_BYTES,
  MAX_FILE_SIZE_BYTES,
  MAX_METADATA_PLAINTEXT_BYTES,
  PAD_GRANULARITY_BYTES
} from './constants.js';
import { chunkAad, fileKeyAad, metaAad } from './aad.js';
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  randomBytes,
  toArrayBuffer,
  utf8Decode,
  utf8Encode
} from './encoding.js';

export interface FileMetadata {
  filename: string;
  mimeType: string;
  size: number;
  chunkCount: number;
}

export async function importAesGcmKey(
  rawKey: Uint8Array,
  extractable = false
): Promise<CryptoKey> {
  if (rawKey.byteLength !== KEY_BYTES) {
    throw new Error(`AES-256-GCM key must be ${KEY_BYTES} bytes`);
  }
  return globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt']
  );
}

export async function aesGcmEncrypt(
  key: CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  const iv = randomBytes(GCM_IV_BYTES);
  const sealed = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
      tagLength: GCM_TAG_BYTES * 8
    },
    key,
    toArrayBuffer(plaintext)
  );
  return concatBytes(iv, new Uint8Array(sealed));
}

export async function aesGcmDecrypt(
  key: CryptoKey,
  ivAndCiphertextAndTag: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (ivAndCiphertextAndTag.byteLength < GCM_IV_BYTES + GCM_TAG_BYTES) {
    throw new Error('Ciphertext too short');
  }
  const iv = ivAndCiphertextAndTag.subarray(0, GCM_IV_BYTES);
  const ciphertextAndTag = ivAndCiphertextAndTag.subarray(GCM_IV_BYTES);
  const plain = await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
      tagLength: GCM_TAG_BYTES * 8
    },
    key,
    toArrayBuffer(ciphertextAndTag)
  );
  return new Uint8Array(plain);
}

async function importHkdfKey(ikm: Uint8Array): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(ikm),
    'HKDF',
    false,
    ['deriveBits', 'deriveKey']
  );
}

export async function hkdfDeriveBytes(
  ikm: Uint8Array,
  info: string,
  length = KEY_BYTES
): Promise<Uint8Array> {
  const baseKey = await importHkdfKey(ikm);
  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new ArrayBuffer(0),
      info: toArrayBuffer(utf8Encode(info))
    },
    baseKey,
    length * 8
  );
  return new Uint8Array(bits);
}

export async function hkdfDeriveAesGcmKey(
  ikm: Uint8Array,
  info: string,
  extractable = false
): Promise<CryptoKey> {
  const baseKey = await importHkdfKey(ikm);
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new ArrayBuffer(0),
      info: toArrayBuffer(utf8Encode(info))
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt']
  );
}

export async function deriveAccountKeys(masterBytes: Uint8Array): Promise<{
  authKey: Uint8Array;
  kek: CryptoKey;
}> {
  if (masterBytes.byteLength !== KEY_BYTES) {
    throw new Error(`Master key must be ${KEY_BYTES} bytes`);
  }
  const [authKey, kek] = await Promise.all([
    hkdfDeriveBytes(masterBytes, HKDF_INFO.AUTH, KEY_BYTES),
    hkdfDeriveAesGcmKey(masterBytes, HKDF_INFO.KEK, false)
  ]);
  return { authKey, kek };
}

export async function deriveRecoveryKeys(recoveryKeyBytes: Uint8Array): Promise<{
  recoveryAuth: Uint8Array;
  recoveryKek: CryptoKey;
}> {
  if (recoveryKeyBytes.byteLength !== KEY_BYTES) {
    throw new Error(`Recovery key must be ${KEY_BYTES} bytes`);
  }
  const [recoveryAuth, recoveryKek] = await Promise.all([
    hkdfDeriveBytes(recoveryKeyBytes, HKDF_INFO.RECOVERY_AUTH, KEY_BYTES),
    hkdfDeriveAesGcmKey(recoveryKeyBytes, HKDF_INFO.RECOVERY_KEK, false)
  ]);
  return { recoveryAuth, recoveryKek };
}

export async function wrapKey(
  wrappingKey: CryptoKey,
  rawKeyToWrap: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (rawKeyToWrap.byteLength !== KEY_BYTES) {
    throw new Error(`Key to wrap must be ${KEY_BYTES} bytes`);
  }
  return aesGcmEncrypt(wrappingKey, rawKeyToWrap, aad);
}

export async function unwrapKeyBytes(
  wrappingKey: CryptoKey,
  wrappedBytes: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  const raw = await aesGcmDecrypt(wrappingKey, wrappedBytes, aad);
  if (raw.byteLength !== KEY_BYTES) {
    raw.fill(0);
    throw new Error(`Unwrapped key has unexpected length: ${raw.byteLength}`);
  }
  return raw;
}

export async function unwrapKey(
  wrappingKey: CryptoKey,
  wrappedBytes: Uint8Array,
  aad: Uint8Array,
  extractable = false
): Promise<CryptoKey> {
  const raw = await unwrapKeyBytes(wrappingKey, wrappedBytes, aad);
  try {
    return await importAesGcmKey(raw, extractable);
  } finally {
    raw.fill(0);
  }
}

export function calculateChunkCount(fileSize: number, maxFileSize = MAX_FILE_SIZE_BYTES): number {
  if (!Number.isInteger(fileSize) || fileSize < 0 || fileSize > maxFileSize) {
    throw new Error(`File size out of bounds: ${fileSize}`);
  }
  if (fileSize === 0) return 1;
  return Math.ceil(fileSize / CHUNK_SIZE_BYTES);
}

export function paddedChunkLength(plaintextLen: number): number {
  if (!Number.isInteger(plaintextLen) || plaintextLen < 0 || plaintextLen > CHUNK_SIZE_BYTES) {
    throw new Error(`Invalid chunk plaintext length: ${plaintextLen}`);
  }
  if (plaintextLen === 0) return PAD_GRANULARITY_BYTES;
  return Math.ceil(plaintextLen / PAD_GRANULARITY_BYTES) * PAD_GRANULARITY_BYTES;
}

export function padChunk(plaintext: Uint8Array): Uint8Array {
  const targetLen = paddedChunkLength(plaintext.byteLength);
  if (plaintext.byteLength === targetLen) {
    return plaintext;
  }
  const padded = new Uint8Array(targetLen); // zero-initialized
  padded.set(plaintext, 0);
  return padded;
}

export function unpadLastChunk(padded: Uint8Array, exactRemainingLen: number): Uint8Array {
  const expectedPaddedLen = paddedChunkLength(exactRemainingLen);
  if (padded.byteLength !== expectedPaddedLen) {
    throw new Error(
      `Invalid padded last chunk length: got ${padded.byteLength}, expected ${expectedPaddedLen}`
    );
  }
  for (let i = exactRemainingLen; i < padded.byteLength; i++) {
    if (padded[i] !== 0) {
      throw new Error('Invalid non-zero padding byte detected');
    }
  }
  return padded.subarray(0, exactRemainingLen);
}

export async function encryptChunk(
  fileKey: CryptoKey,
  fileId: string,
  chunkIndex: number,
  totalChunks: number,
  plaintextChunk: Uint8Array
): Promise<Uint8Array> {
  if (chunkIndex < 0 || chunkIndex >= totalChunks) {
    throw new Error(`Chunk index ${chunkIndex} out of range [0, ${totalChunks})`);
  }
  const isLast = chunkIndex === totalChunks - 1;
  if (!isLast && plaintextChunk.byteLength !== CHUNK_SIZE_BYTES) {
    throw new Error(`Non-final chunk must be exactly ${CHUNK_SIZE_BYTES} bytes`);
  }
  const payload = isLast ? padChunk(plaintextChunk) : plaintextChunk;
  const aad = chunkAad(fileId, chunkIndex, totalChunks);
  return aesGcmEncrypt(fileKey, payload, aad);
}

export async function decryptChunk(
  fileKey: CryptoKey,
  fileId: string,
  chunkIndex: number,
  totalChunks: number,
  encryptedChunk: Uint8Array
): Promise<Uint8Array> {
  if (chunkIndex < 0 || chunkIndex >= totalChunks) {
    throw new Error(`Chunk index ${chunkIndex} out of range [0, ${totalChunks})`);
  }
  const aad = chunkAad(fileId, chunkIndex, totalChunks);
  const plain = await aesGcmDecrypt(fileKey, encryptedChunk, aad);
  if (chunkIndex < totalChunks - 1 && plain.byteLength !== CHUNK_SIZE_BYTES) {
    throw new Error(`Decrypted non-final chunk has unexpected length: ${plain.byteLength}`);
  }
  return plain;
}

export async function encryptMetadata(
  fileKey: CryptoKey,
  fileId: string,
  metadata: FileMetadata
): Promise<string> {
  const bytes = utf8Encode(JSON.stringify(metadata));
  if (bytes.byteLength > MAX_METADATA_PLAINTEXT_BYTES) {
    throw new Error('Encrypted metadata exceeds maximum allowed size');
  }
  const sealed = await aesGcmEncrypt(fileKey, bytes, metaAad(fileId));
  return bytesToBase64(sealed);
}

export async function decryptMetadata(
  fileKey: CryptoKey,
  fileId: string,
  encryptedMetadataBase64: string
): Promise<FileMetadata> {
  const sealed = base64ToBytes(encryptedMetadataBase64);
  const plain = await aesGcmDecrypt(fileKey, sealed, metaAad(fileId));
  const parsed: unknown = JSON.parse(utf8Decode(plain));
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    typeof (parsed as FileMetadata).filename !== 'string' ||
    typeof (parsed as FileMetadata).mimeType !== 'string' ||
    typeof (parsed as FileMetadata).size !== 'number' ||
    typeof (parsed as FileMetadata).chunkCount !== 'number'
  ) {
    throw new Error('Decrypted metadata has invalid structure');
  }
  const meta = parsed as FileMetadata;
  if (
    !Number.isInteger(meta.size) ||
    meta.size < 0 ||
    !Number.isInteger(meta.chunkCount) ||
    meta.chunkCount < 1
  ) {
    throw new Error('Decrypted metadata contains invalid numeric bounds');
  }
  return meta;
}

export async function wrapFileKey(
  vaultKey: CryptoKey,
  userId: string,
  fileId: string,
  rawFileKey: Uint8Array
): Promise<string> {
  const wrapped = await wrapKey(vaultKey, rawFileKey, fileKeyAad(userId, fileId));
  return bytesToBase64(wrapped);
}

export async function unwrapFileKey(
  vaultKey: CryptoKey,
  userId: string,
  fileId: string,
  wrappedFileKeyBase64: string
): Promise<CryptoKey> {
  const wrapped = base64ToBytes(wrappedFileKeyBase64);
  return unwrapKey(vaultKey, wrapped, fileKeyAad(userId, fileId), false);
}
