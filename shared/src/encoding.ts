import { CHUNK_ID_HEX_LENGTH, KEY_BYTES } from './constants.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CHUNK_ID_REGEX = new RegExp(`^[0-9a-f]{${CHUNK_ID_HEX_LENGTH}}$`);
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export function utf8Encode(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

/** Ensures a standalone ArrayBuffer backing copy for Web Crypto strict typing. */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += 65536) {
    const end = Math.min(offset + 65536, length);
    globalThis.crypto.getRandomValues(buf.subarray(offset, end));
  }
  return buf;
}

export function randomUuid(): string {
  return globalThis.crypto.randomUUID();
}

export function isValidUuid(value: string): boolean {
  return UUID_REGEX.test(value);
}

export function isValidChunkId(value: string): boolean {
  return CHUNK_ID_REGEX.test(value);
}

export function isValidSha256Hex(value: string): boolean {
  return SHA256_HEX_REGEX.test(value);
}

export function uuidToBytes(uuid: string): Uint8Array {
  if (!isValidUuid(uuid)) {
    throw new Error(`Invalid UUID: ${uuid}`);
  }
  const hex = uuid.replace(/-/g, '').toLowerCase();
  return hexToBytes(hex);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

export function uint16BE(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new Error(`uint16 out of range: ${value}`);
  }
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value, false);
  return out;
}

export function uint32BE(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error(`uint32 out of range: ${value}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

export function zeroBytes(bytes: Uint8Array): void {
  bytes.fill(0);
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(data));
  return new Uint8Array(digest);
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  return bytesToHex(await sha256Bytes(data));
}

export function formatRecoveryKey(keyBytes: Uint8Array): string {
  if (keyBytes.byteLength !== KEY_BYTES) {
    throw new Error(`Recovery key must be ${KEY_BYTES} bytes`);
  }
  const hex = bytesToHex(keyBytes).toUpperCase();
  const groups: string[] = [];
  for (let i = 0; i < hex.length; i += 8) {
    groups.push(hex.slice(i, i + 8));
  }
  return groups.join('-');
}

export function parseRecoveryKey(input: string): Uint8Array {
  const cleaned = input.replace(/[\s-]/g, '').toLowerCase();
  if (cleaned.length !== KEY_BYTES * 2 || !/^[0-9a-f]+$/.test(cleaned)) {
    throw new Error('Recovery key must contain 64 hexadecimal characters');
  }
  return hexToBytes(cleaned);
}
