import { z } from 'zod';
import {
  DEFAULT_USER_QUOTA_BYTES,
  MAX_FILE_SIZE_BYTES,
  PENDING_UPLOAD_TTL_MS,
  SESSION_ABSOLUTE_MS,
  SESSION_IDLE_MS
} from '@vault/shared';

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
  replicaCount: number;
  minWriteReplicas: number;
  heartbeatIntervalMs: number;
  nodeDeadAfterMs: number;
  repairIntervalMs: number;
  scrubIntervalMs: number;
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

function parseIntEnv(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid positive integer env value: ${value}`);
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

  const rawNodes = env['STORAGE_NODES_JSON'];
  let nodes: StorageNodeConfig[] = [];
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

  const publicOriginRaw = env['PUBLIC_ORIGIN'] ?? 'https://localhost';
  const publicOrigins = publicOriginRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    port: parseIntEnv(env['PORT'], 3000),
    host: env['HOST'] ?? '0.0.0.0',
    databaseUrl,
    preloginHmacSecret,
    publicOrigins,
    secureCookies: env['SECURE_COOKIES'] !== 'false',
    maxFileSizeBytes: parseIntEnv(env['MAX_FILE_SIZE_BYTES'], MAX_FILE_SIZE_BYTES),
    userQuotaBytes: parseIntEnv(env['USER_QUOTA_BYTES'], DEFAULT_USER_QUOTA_BYTES),
    replicaCount: parseIntEnv(env['REPLICA_COUNT'], 3),
    minWriteReplicas: parseIntEnv(env['MIN_WRITE_REPLICAS'], 2),
    heartbeatIntervalMs: parseIntEnv(env['HEARTBEAT_INTERVAL_MS'], 5000),
    nodeDeadAfterMs: parseIntEnv(env['NODE_DEAD_AFTER_MS'], 30000),
    repairIntervalMs: parseIntEnv(env['REPAIR_INTERVAL_MS'], 10000),
    scrubIntervalMs: parseIntEnv(env['SCRUB_INTERVAL_MS'], 60000),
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
