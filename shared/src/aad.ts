import { AAD_LABELS } from './constants.js';
import { concatBytes, uint16BE, uint32BE, utf8Encode, uuidToBytes } from './encoding.js';

/**
 * Canonical AAD encoding:
 *   uint16BE(labelByteLength) || utf8(label) || fixedWidthFields...
 */
export function encodeAad(label: string, ...fixedFields: readonly Uint8Array[]): Uint8Array {
  const labelBytes = utf8Encode(label);
  return concatBytes(uint16BE(labelBytes.byteLength), labelBytes, ...fixedFields);
}

export function vaultAad(userId: string): Uint8Array {
  return encodeAad(AAD_LABELS.VAULT, uuidToBytes(userId));
}

export function recoveryAad(userId: string): Uint8Array {
  return encodeAad(AAD_LABELS.RECOVERY, uuidToBytes(userId));
}

export function fileKeyAad(userId: string, fileId: string): Uint8Array {
  return encodeAad(AAD_LABELS.FILEKEY, uuidToBytes(userId), uuidToBytes(fileId));
}

export function metaAad(fileId: string): Uint8Array {
  return encodeAad(AAD_LABELS.META, uuidToBytes(fileId));
}

export function chunkAad(fileId: string, chunkIndex: number, totalChunks: number): Uint8Array {
  return encodeAad(
    AAD_LABELS.CHUNK,
    uuidToBytes(fileId),
    uint32BE(chunkIndex),
    uint32BE(totalChunks)
  );
}
