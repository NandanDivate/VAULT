import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import argon2 from 'argon2';
import type { FastifyRequest } from 'fastify';
import type { AppConfig } from './config.js';

export const PROXY_SECRET_HEADER = 'x-vault-proxy-secret';
export const PROXY_CLIENT_IP_HEADER = 'x-vault-client-ip';

/**
 * Resolves the authentic client IP without trusting arbitrary client-sent X-Forwarded-For headers.
 * - If PROXY_SHARED_SECRET is configured and matches X-Vault-Proxy-Secret using timingSafeEqual,
 *   trusts the valid IP in X-Vault-Client-IP (sent by Cloudflare Pages Function from CF-Connecting-IP).
 * - Otherwise returns req.ip, which Fastify computes strictly from the socket address when
 *   trustProxy is false, or via the explicit TRUSTED_PROXIES CIDR allowlist (e.g. Caddy).
 */
export function getClientIp(req: FastifyRequest, config: AppConfig): string {
  if (config.proxySharedSecret) {
    const providedSecret = req.headers[PROXY_SECRET_HEADER];
    const forwardedClientIp = req.headers[PROXY_CLIENT_IP_HEADER];
    if (
      typeof providedSecret === 'string' &&
      safeEqualStrings(providedSecret, config.proxySharedSecret) &&
      typeof forwardedClientIp === 'string' &&
      isIP(forwardedClientIp.trim()) !== 0
    ) {
      return forwardedClientIp.trim();
    }
  }
  return req.ip || req.socket.remoteAddress || 'unknown';
}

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
