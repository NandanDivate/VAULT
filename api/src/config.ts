import { z } from 'zod';
import {
  DEFAULT_TOTAL_STORAGE_BYTES,
  DEFAULT_USER_QUOTA_BYTES,
  MAX_FILE_SIZE_BYTES,
  PENDING_UPLOAD_TTL_MS,
  SESSION_ABSOLUTE_MS,
  SESSION_IDLE_MS
} from '@vault/shared';
import type { S3BackendConfig } from './s3-node.js';

export const DEFAULT_SCRUB_INTERVAL_MS = 24 * 60 * 60 * 1000; // daily
export const DEFAULT_SCRUB_BYTE_BUDGET_BYTES = 100 * 1024 * 1024; // 100 MiB per scrub cycle
export const DEFAULT_MAX_ACCOUNTS = 50;

export interface StorageNodeConfig {
  id: string;
  url: string;
  secret: string;
}

export interface RateLimitConfig {
  max: number;
  windowMs: number;
}

export interface AppConfig {
  port: number;
  host: string;
  databaseUrl: string;
  preloginHmacSecret: string;
  publicOrigins: string[];
  secureCookies: boolean;
  maxFileSizeBytes: number;
  userQuotaBytes: number;
  totalStorageBytes: number;
  registrationEnabled?: boolean;
  maxAccounts?: number;
  /** Normalized lowercase email addresses permitted to access /admin/* routes (hidden as 404 otherwise). */
  adminEmails?: string[];
  /** Explicit trusted proxy IPs/CIDRs (e.g. Docker internal network for Caddy). Empty = false (never true). */
  trustedProxies?: string[];
  /** Shared secret verified on X-Vault-Proxy-Secret from Cloudflare Pages Function before trusting X-Vault-Client-IP. */
  proxySharedSecret?: string;
  storageBackend?: 'nodes' | 's3';
  s3?: S3BackendConfig;
  s3Backends?: S3BackendConfig[];
  replicaCount: number;
  minWriteReplicas: number;
  heartbeatIntervalMs: number;
  nodeDeadAfterMs: number;
  repairIntervalMs: number;
  scrubIntervalMs: number;
  scrubByteBudgetBytes?: number;
  /** Must be explicitly true to allow periodic full-blob scrubbing in s3 mode (prevents accidental egress burn). */
  allowS3Scrub?: boolean;
  sessionIdleMs: number;
  sessionAbsoluteMs: number;
  pendingUploadTtlMs: number;
  nodes: StorageNodeConfig[];
  rateLimits: {
    prelogin: RateLimitConfig;
    login: RateLimitConfig;
    register: RateLimitConfig;
    recovery: RateLimitConfig;
  };
  /** Optional hook to suppress Argon2id parameter cost only in fast unit tests if explicitly overridden. */
  serverArgon2MemoryKiB?: number;
  serverArgon2TimeCost?: number;
  /** Disable background intervals when managed directly by tests. */
  disableBackgroundLoops?: boolean;
  /** Allow skipping strict Origin header match only in synthetic unit tests if disabled. */
  requireOriginHeader?: boolean;
}

const nodeEntrySchema = z.object({
  id: z.string().min(1),
  url: z.string().url(),
  secret: z.string().min(16).optional(),
  secretEnv: z.string().min(1).optional()
});

const s3BackendEntrySchema = z.object({
  id: z.string().min(1).regex(/^[a-z0-9][a-z0-9_-]*$/),
  bucket: z.string().min(1).optional(),
  bucketEnv: z.string().min(1).optional(),
  endpoint: z.string().url().optional(),
  endpointEnv: z.string().min(1).optional(),
  region: z.string().min(1).optional(),
  regionEnv: z.string().min(1).optional(),
  accessKeyIdEnv: z.string().min(1),
  secretAccessKeyEnv: z.string().min(1),
  forcePathStyle: z.boolean().optional(),
  keyPrefix: z.string().optional()
});

function parseIntEnv(value: string | undefined, fallback: number): number {
  if (value === undefined || value === '') return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid positive integer env value: ${value}`);
  }
  return parsed;
}

function parseNonNegativeIntEnv(value: string | undefined, fallback: number): number {
  if (value === undefined || value === '') return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new Error(`Invalid non-negative integer env value: ${value}`);
  }
  return parsed;
}

export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const databaseUrl = env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required');
  }
  const preloginHmacSecret = env['PRELOGIN_HMAC_SECRET'];
  if (!preloginHmacSecret || preloginHmacSecret.length < 32) {
    throw new Error('PRELOGIN_HMAC_SECRET must be set and at least 32 characters');
  }

  const storageBackendRaw = env['STORAGE_BACKEND'] ?? 'nodes';
  if (storageBackendRaw !== 'nodes' && storageBackendRaw !== 's3') {
    throw new Error(`Invalid STORAGE_BACKEND: ${storageBackendRaw}`);
  }
  const storageBackend: 'nodes' | 's3' = storageBackendRaw;

  let nodes: StorageNodeConfig[] = [];
  let s3: S3BackendConfig | undefined;
  let s3Backends: S3BackendConfig[] | undefined;

  if (storageBackend === 's3') {
    const rawS3Backends = env['S3_BACKENDS_JSON'];
    if (rawS3Backends) {
      const parsed = z.array(s3BackendEntrySchema).min(1).parse(JSON.parse(rawS3Backends));
      const seenIds = new Set<string>();
      s3Backends = parsed.map((entry) => {
        if (seenIds.has(entry.id)) {
          throw new Error(`Duplicate S3 backend id in S3_BACKENDS_JSON: ${entry.id}`);
        }
        seenIds.add(entry.id);
        const bucket = entry.bucket ?? (entry.bucketEnv ? env[entry.bucketEnv] : undefined);
        const endpoint = entry.endpoint ?? (entry.endpointEnv ? env[entry.endpointEnv] : undefined);
        const region = entry.region ?? (entry.regionEnv ? env[entry.regionEnv] : undefined) ?? 'auto';
        const accessKeyId = env[entry.accessKeyIdEnv];
        const secretAccessKey = env[entry.secretAccessKeyEnv];
        if (!bucket || !accessKeyId || !secretAccessKey) {
          throw new Error(
            `Missing bucket or credentials (${entry.accessKeyIdEnv}/${entry.secretAccessKeyEnv}) for S3 backend "${entry.id}"`
          );
        }
        return {
          id: entry.id,
          bucket,
          region,
          endpoint: endpoint || undefined,
          accessKeyId,
          secretAccessKey,
          forcePathStyle: entry.forcePathStyle ?? Boolean(endpoint),
          keyPrefix: entry.keyPrefix ?? 'chunks/'
        };
      });
    } else {
      const bucket = env['S3_BUCKET'];
      const accessKeyId = env['S3_ACCESS_KEY_ID'];
      const secretAccessKey = env['S3_SECRET_ACCESS_KEY'];
      if (!bucket || !accessKeyId || !secretAccessKey) {
        throw new Error(
          'S3_BACKENDS_JSON or (S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY) required when STORAGE_BACKEND=s3'
        );
      }
      s3 = {
        id: 's3',
        bucket,
        region: env['S3_REGION'] ?? 'auto',
        endpoint: env['S3_ENDPOINT'] || undefined,
        accessKeyId,
        secretAccessKey,
        forcePathStyle: env['S3_FORCE_PATH_STYLE'] === 'true',
        keyPrefix: env['S3_KEY_PREFIX'] ?? 'chunks/'
      };
    }
  } else {
    const rawNodes = env['STORAGE_NODES_JSON'];
    if (rawNodes) {
      const parsed = z.array(nodeEntrySchema).parse(JSON.parse(rawNodes));
      nodes = parsed.map((entry) => {
        const secret = entry.secret ?? (entry.secretEnv ? env[entry.secretEnv] : undefined);
        if (!secret || secret.length < 16) {
          throw new Error(`Missing or short secret for storage node ${entry.id}`);
        }
        return {
          id: entry.id,
          url: entry.url.replace(/\/+$/, ''),
          secret
        };
      });
    }
  }

  const publicOriginRaw = env['PUBLIC_ORIGIN'] ?? 'https://localhost';
  const publicOrigins = publicOriginRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const trustedProxiesRaw = env['TRUSTED_PROXIES'] ?? '';
  const trustedProxies = trustedProxiesRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const adminEmailsRaw = env['ADMIN_EMAILS'] ?? '';
  const adminEmails = adminEmailsRaw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const proxySharedSecret = env['PROXY_SHARED_SECRET'] || undefined;
  if (proxySharedSecret !== undefined && proxySharedSecret.length < 32) {
    throw new Error('PROXY_SHARED_SECRET must be at least 32 characters when set');
  }

  const s3Count = s3Backends?.length ?? (s3 ? 1 : 0);
  const defaultReplicaCount = storageBackend === 's3' ? Math.min(3, s3Count) : 3;
  const defaultMinWrite = storageBackend === 's3' ? Math.min(2, s3Count) : 2;
  // Cloud S3 providers handle internal bit-rot checksumming and bill public egress,
  // so default background full-blob scrubbing to 0 bytes (disabled) in s3 mode.
  // Downloads still verify full SHA-256 on every read.
  const defaultScrubBudget = storageBackend === 's3' ? 0 : DEFAULT_SCRUB_BYTE_BUDGET_BYTES;
  // Use calmer heartbeat/repair polling in s3 mode so idle servers don't burn Postgres compute/egress.
  const defaultHeartbeatIntervalMs = storageBackend === 's3' ? 300_000 : 5000;
  const defaultNodeDeadAfterMs = storageBackend === 's3' ? 600_000 : 30000;
  const defaultRepairIntervalMs = storageBackend === 's3' ? 600_000 : 10000;

  return {
    port: parseIntEnv(env['PORT'], 3000),
    host: env['HOST'] ?? '0.0.0.0',
    databaseUrl,
    preloginHmacSecret,
    publicOrigins,
    secureCookies: env['SECURE_COOKIES'] !== 'false',
    maxFileSizeBytes: parseIntEnv(env['MAX_FILE_SIZE_BYTES'], MAX_FILE_SIZE_BYTES),
    userQuotaBytes: parseIntEnv(env['USER_QUOTA_BYTES'], DEFAULT_USER_QUOTA_BYTES),
    totalStorageBytes: parseIntEnv(env['TOTAL_STORAGE_BYTES'], DEFAULT_TOTAL_STORAGE_BYTES),
    registrationEnabled: env['REGISTRATION_ENABLED'] !== 'false',
    maxAccounts: parseNonNegativeIntEnv(env['MAX_ACCOUNTS'], DEFAULT_MAX_ACCOUNTS),
    adminEmails,
    trustedProxies,
    proxySharedSecret,
    storageBackend,
    s3,
    s3Backends,
    replicaCount: parseIntEnv(env['REPLICA_COUNT'], defaultReplicaCount),
    minWriteReplicas: parseIntEnv(env['MIN_WRITE_REPLICAS'], defaultMinWrite),
    heartbeatIntervalMs: parseIntEnv(env['HEARTBEAT_INTERVAL_MS'], defaultHeartbeatIntervalMs),
    nodeDeadAfterMs: parseIntEnv(env['NODE_DEAD_AFTER_MS'], defaultNodeDeadAfterMs),
    repairIntervalMs: parseIntEnv(env['REPAIR_INTERVAL_MS'], defaultRepairIntervalMs),
    scrubIntervalMs: parseIntEnv(env['SCRUB_INTERVAL_MS'], DEFAULT_SCRUB_INTERVAL_MS),
    scrubByteBudgetBytes: parseNonNegativeIntEnv(
      env['SCRUB_BYTE_BUDGET_BYTES'],
      defaultScrubBudget
    ),
    allowS3Scrub: env['ALLOW_S3_SCRUB'] === 'true',
    sessionIdleMs: parseIntEnv(env['SESSION_IDLE_MS'], SESSION_IDLE_MS),
    sessionAbsoluteMs: parseIntEnv(env['SESSION_ABSOLUTE_MS'], SESSION_ABSOLUTE_MS),
    pendingUploadTtlMs: parseIntEnv(env['PENDING_UPLOAD_TTL_MS'], PENDING_UPLOAD_TTL_MS),
    nodes,
    rateLimits: {
      prelogin: {
        max: parseIntEnv(env['RATE_LIMIT_PRELOGIN_MAX'], 30),
        windowMs: parseIntEnv(env['RATE_LIMIT_WINDOW_MS'], 60_000)
      },
      login: {
        max: parseIntEnv(env['RATE_LIMIT_LOGIN_MAX'], 10),
        windowMs: parseIntEnv(env['RATE_LIMIT_WINDOW_MS'], 60_000)
      },
      register: {
        max: parseIntEnv(env['RATE_LIMIT_REGISTER_MAX'], 10),
        windowMs: parseIntEnv(env['RATE_LIMIT_WINDOW_MS'], 60_000)
      },
      recovery: {
        max: parseIntEnv(env['RATE_LIMIT_RECOVERY_MAX'], 8),
        windowMs: parseIntEnv(env['RATE_LIMIT_WINDOW_MS'], 60_000)
      }
    }
  };
}
