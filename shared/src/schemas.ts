import { z } from 'zod';
import {
  DEFAULT_KDF_PARAMS,
  MAX_METADATA_ENCODED_BYTES
} from './constants.js';

export const uuidSchema = z.string().uuid();

export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .email()
  .max(254);

export const base64Schema = z
  .string()
  .min(1)
  .regex(/^[A-Za-z0-9+/]+=*$/, 'Invalid base64 string');

export const kdfParamsSchema = z.object({
  alg: z.literal('argon2id'),
  memoryKiB: z.number().int().min(1024).max(1024 * 1024),
  iterations: z.number().int().min(1).max(20),
  parallelism: z.number().int().min(1).max(16),
  hashLen: z.literal(32)
});

export type KdfParams = z.infer<typeof kdfParamsSchema>;

export const DEFAULT_KDF_PARAMS_TYPED: KdfParams = { ...DEFAULT_KDF_PARAMS };

export const registerRequestSchema = z.object({
  userId: uuidSchema,
  email: emailSchema,
  salt: base64Schema.max(64),
  kdfParams: kdfParamsSchema,
  authKey: base64Schema.max(128),
  wrappedVaultKey: base64Schema.max(256),
  recoveryWrappedKey: base64Schema.max(256),
  recoveryAuth: base64Schema.max(128)
});

export const preloginRequestSchema = z.object({
  email: emailSchema
});

export const loginRequestSchema = z.object({
  email: emailSchema,
  authKey: base64Schema.max(128)
});

export const passwordChangeRequestSchema = z.object({
  currentAuthKey: base64Schema.max(128),
  newSalt: base64Schema.max(64),
  newKdfParams: kdfParamsSchema,
  newAuthKey: base64Schema.max(128),
  newWrappedVaultKey: base64Schema.max(256)
});

export const recoveryStartRequestSchema = z.object({
  email: emailSchema,
  recoveryAuth: base64Schema.max(128)
});

export const recoveryFinishRequestSchema = z.object({
  recoveryToken: z.string().regex(/^[0-9a-f]{64}$/),
  newSalt: base64Schema.max(64),
  newKdfParams: kdfParamsSchema,
  newAuthKey: base64Schema.max(128),
  newWrappedVaultKey: base64Schema.max(256),
  newRecoveryWrappedKey: base64Schema.max(256),
  newRecoveryAuth: base64Schema.max(128)
});

export const createFileRequestSchema = z.object({
  id: uuidSchema,
  chunkCount: z.number().int().min(1),
  wrappedFileKey: base64Schema.max(256),
  encryptedMetadata: base64Schema.max(MAX_METADATA_ENCODED_BYTES)
});

export const updateMetadataRequestSchema = z.object({
  encryptedMetadata: base64Schema.max(MAX_METADATA_ENCODED_BYTES)
});

export interface FileRecordSummary {
  id: string;
  status: 'pending' | 'ready' | 'deleting';
  chunkCount: number;
  wrappedFileKey: string;
  encryptedMetadata: string;
  totalEncryptedBytes: number;
  createdAt: string;
}
