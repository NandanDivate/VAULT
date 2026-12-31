import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';

let cachedDummyHash: string | null = null;

export function sha256HexNode(input: Buffer | Uint8Array | string): string {
  return createHash('sha256').update(input).digest('hex');
}

export function randomTokenHex(byteLength = 32): string {
  return randomBytes(byteLength).toString('hex');
}

export function computeFakeSalt(hmacSecret: string, normalizedEmail: string): string {
  const mac = createHmac('sha256', hmacSecret)
    .update(`fs/v1/fake-salt:${normalizedEmail}`)
    .digest();
  return mac.subarray(0, 16).toString('base64');
}

export async function hashAuthSecret(
  secretBase64: string,
  opts?: { memoryKiB?: number; timeCost?: number }
): Promise<string> {
  return argon2.hash(secretBase64, {
    type: argon2.argon2id,
    memoryCost: opts?.memoryKiB ?? 65536,
    timeCost: opts?.timeCost ?? 3,
    parallelism: 1,
    hashLength: 32
  });
}

export async function verifyAuthSecret(hash: string, secretBase64: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, secretBase64);
  } catch {
    return false;
  }
}

export async function dummyVerifyAuthSecret(
  secretBase64: string,
  opts?: { memoryKiB?: number; timeCost?: number }
): Promise<void> {
  if (!cachedDummyHash) {
    cachedDummyHash = await hashAuthSecret('dummy-constant-value-for-timing-defense', opts);
  }
  await verifyAuthSecret(cachedDummyHash, secretBase64);
}

export function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.byteLength !== bufB.byteLength) return false;
  return timingSafeEqual(bufA, bufB);
}

export function isOriginAllowed(
  originHeader: string | undefined,
  allowedOrigins: readonly string[],
  requireOrigin = true
): boolean {
  if (!originHeader) {
    return !requireOrigin;
  }
  return allowedOrigins.includes(originHeader);
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  check(key: string, max: number, windowMs: number): { allowed: boolean; retryAfterSeconds: number } {
    const now = Date.now();
    const cutoff = now - windowMs;
    const timestamps = this.buckets.get(key) ?? [];
    const recent = timestamps.filter((ts) => ts > cutoff);

    if (recent.length >= max) {
      const oldest = recent[0]!;
      const retryAfterMs = Math.max(1000, oldest + windowMs - now);
      this.buckets.set(key, recent);
      return { allowed: false, retryAfterSeconds: Math.ceil(retryAfterMs / 1000) };
    }

    recent.push(now);
    this.buckets.set(key, recent);

    // Opportunistic pruning if map grows large
    if (this.buckets.size > 10_000) {
      for (const [k, v] of this.buckets.entries()) {
        if (v.every((ts) => ts <= cutoff)) this.buckets.delete(k);
      }
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }
}
