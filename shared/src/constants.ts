export const MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024; // 100 MiB
export const CHUNK_SIZE_BYTES = 4 * 1024 * 1024; // 4 MiB plaintext per chunk
export const PAD_GRANULARITY_BYTES = 64 * 1024; // 64 KiB padding block size
export const GCM_IV_BYTES = 12;
export const GCM_TAG_BYTES = 16;
export const KEY_BYTES = 32;
export const SALT_BYTES = 16;
export const TOKEN_BYTES = 32;
export const CHUNK_ID_BYTES = 16;
export const CHUNK_ID_HEX_LENGTH = 32;
export const MAX_ENCRYPTED_CHUNK_BYTES = CHUNK_SIZE_BYTES + GCM_IV_BYTES + GCM_TAG_BYTES;
export const MIN_ENCRYPTED_CHUNK_BYTES = PAD_GRANULARITY_BYTES + GCM_IV_BYTES + GCM_TAG_BYTES;
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_METADATA_PLAINTEXT_BYTES = 64 * 1024;
export const MAX_METADATA_ENCODED_BYTES = 96 * 1024;
export const DEFAULT_USER_QUOTA_BYTES = 500 * 1024 * 1024; // 500 MiB
export const DEFAULT_TOTAL_STORAGE_BYTES = 5_000_000_000; // 5 GB decimal (Neon free Object Storage limit)
export const SESSION_IDLE_MS = 30 * 60 * 1000; // 30 minutes
export const SESSION_ABSOLUTE_MS = 12 * 60 * 60 * 1000; // 12 hours
export const RECOVERY_TOKEN_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const PENDING_UPLOAD_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const SESSION_COOKIE_NAME = 'vault_session';
export const CHUNK_SHA256_HEADER = 'x-chunk-sha256';

export const DEFAULT_KDF_PARAMS = {
  alg: 'argon2id' as const,
  memoryKiB: 65536, // 64 MiB
  iterations: 3,
  parallelism: 1,
  hashLen: 32 as const
};

export const AAD_LABELS = {
  VAULT: 'fs/v1/vault',
  RECOVERY: 'fs/v1/recovery',
  CHUNK: 'fs/v1/chunk',
  META: 'fs/v1/meta',
  FILEKEY: 'fs/v1/filekey'
} as const;

export const HKDF_INFO = {
  AUTH: 'fs/v1/auth',
  KEK: 'fs/v1/kek',
  RECOVERY_KEK: 'fs/v1/recovery-kek',
  RECOVERY_AUTH: 'fs/v1/recovery-auth'
} as const;
