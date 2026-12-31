import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand,
  S3Client
} from '@aws-sdk/client-s3';
import { isValidChunkId } from '@vault/shared';
import type { StorageNodeConfig } from './config.js';
import type { BlobStorageClient, NodeHealthResponse, NodeVerifyResponse } from './nodes.js';
import { sha256HexNode } from './security.js';

export interface S3BackendConfig {
  id?: string;
  bucket: string;
  region: string;
  endpoint?: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle?: boolean;
  keyPrefix?: string;
}

/** Minimal interface for injecting a mock client in unit tests. */
export interface S3CommandSender {
  send(command: unknown): Promise<unknown>;
}

function isNotFoundError(err: unknown): boolean {
  const e = err as { name?: string; Code?: string; $metadata?: { httpStatusCode?: number } };
  return (
    e?.name === 'NoSuchKey' ||
    e?.name === 'NotFound' ||
    e?.Code === 'NoSuchKey' ||
    e?.$metadata?.httpStatusCode === 404
  );
}

async function bodyToBuffer(body: unknown): Promise<Buffer> {
  if (!body) return Buffer.alloc(0);
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  const readable = body as {
    transformToByteArray?: () => Promise<Uint8Array>;
    [Symbol.asyncIterator]?: () => AsyncIterator<Uint8Array>;
  };
  if (typeof readable.transformToByteArray === 'function') {
    return Buffer.from(await readable.transformToByteArray());
  }
  if (typeof readable[Symbol.asyncIterator] === 'function') {
    const chunks: Buffer[] = [];
    for await (const chunk of readable as AsyncIterable<Uint8Array>) {
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }
  throw new Error('Unsupported S3 response body stream');
}

export class S3StorageNodeClient implements BlobStorageClient {
  private readonly nodeInfo: StorageNodeConfig;
  private readonly s3: S3CommandSender;
  private readonly bucket: string;
  private readonly prefix: string;

  constructor(config: S3BackendConfig, injectedClient?: S3CommandSender) {
    const id = config.id ?? 's3';
    this.bucket = config.bucket;
    this.prefix = (config.keyPrefix ?? 'chunks/').replace(/^\/+/, '');
    this.nodeInfo = {
      id,
      url: `s3://${id}/${config.bucket}`,
      secret: 's3-backend'
    };
    this.s3 =
      injectedClient ??
      new S3Client({
        region: config.region,
        endpoint: config.endpoint,
        forcePathStyle: config.forcePathStyle ?? Boolean(config.endpoint),
        credentials: {
          accessKeyId: config.accessKeyId,
          secretAccessKey: config.secretAccessKey
        }
      });
  }

  private objectKey(chunkId: string): string {
    if (!isValidChunkId(chunkId)) {
      throw new Error('Invalid chunk ID');
    }
    return `${this.prefix}${chunkId}`;
  }

  listNodes(): StorageNodeConfig[] {
    return [this.nodeInfo];
  }

  async checkHealth(_nodeId: string): Promise<NodeHealthResponse> {
    await this.s3.send(new HeadBucketCommand({ Bucket: this.bucket }));
    return {
      status: 'ok',
      nodeId: this.nodeInfo.id,
      usedBytes: 0,
      blobCount: 0
    };
  }

  async putBlob(
    _nodeId: string,
    chunkId: string,
    data: Buffer,
    sha256Hex: string
  ): Promise<void> {
    if (sha256HexNode(data) !== sha256Hex) {
      throw new Error('SHA-256 mismatch before S3 upload');
    }
    await this.s3.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: this.objectKey(chunkId),
        Body: data,
        ContentType: 'application/octet-stream',
        ContentLength: data.byteLength,
        Metadata: { sha256: sha256Hex }
      })
    );
  }

  async getBlob(
    _nodeId: string,
    chunkId: string
  ): Promise<{ ok: true; data: Buffer } | { ok: false; reason: 'missing' | 'error'; status?: number }> {
    try {
      const res = (await this.s3.send(
        new GetObjectCommand({
          Bucket: this.bucket,
          Key: this.objectKey(chunkId)
        })
      )) as { Body?: unknown };
      const data = await bodyToBuffer(res.Body);
      return { ok: true, data };
    } catch (err) {
      if (isNotFoundError(err)) {
        return { ok: false, reason: 'missing', status: 404 };
      }
      return { ok: false, reason: 'error' };
    }
  }

  async getVerifiedBlob(
    nodeId: string,
    chunkId: string,
    expectedSha256: string,
    expectedSize: number
  ): Promise<
    | { ok: true; data: Buffer }
    | { ok: false; reason: 'missing' | 'corrupt' | 'unreachable' }
  > {
    const fetched = await this.getBlob(nodeId, chunkId);
    if (!fetched.ok) {
      return { ok: false, reason: fetched.reason === 'missing' ? 'missing' : 'unreachable' };
    }
    if (fetched.data.byteLength !== expectedSize) {
      return { ok: false, reason: 'corrupt' };
    }
    if (sha256HexNode(fetched.data) !== expectedSha256) {
      return { ok: false, reason: 'corrupt' };
    }
    return { ok: true, data: fetched.data };
  }

  async verifyBlob(
    nodeId: string,
    chunkId: string
  ): Promise<
    | { ok: true; result: NodeVerifyResponse }
    | { ok: false; reason: 'missing' | 'unreachable' }
  > {
    const fetched = await this.getBlob(nodeId, chunkId);
    if (!fetched.ok) {
      return { ok: false, reason: fetched.reason === 'missing' ? 'missing' : 'unreachable' };
    }
    return {
      ok: true,
      result: {
        chunkId,
        size: fetched.data.byteLength,
        sha256: sha256HexNode(fetched.data)
      }
    };
  }

  async deleteBlob(_nodeId: string, chunkId: string): Promise<boolean> {
    try {
      await this.s3.send(
        new DeleteObjectCommand({
          Bucket: this.bucket,
          Key: this.objectKey(chunkId)
        })
      );
      return true;
    } catch (err) {
      return isNotFoundError(err);
    }
  }
}

/**
 * Coordinates multiple independent S3-compatible backends (e.g. Neon, Cloudflare R2, Backblaze B2),
 * exposing each backend as its own storage node ID for replication, fallback reads, and repair.
 */
export class MultiS3StorageNodeClient implements BlobStorageClient {
  private readonly clients = new Map<string, S3StorageNodeClient>();

  constructor(
    entries: readonly (S3BackendConfig | { config: S3BackendConfig; sender: S3CommandSender })[]
  ) {
    for (const entry of entries) {
      const cfg = 'config' in entry ? entry.config : entry;
      const sender = 'sender' in entry ? entry.sender : undefined;
      const id = cfg.id ?? 's3';
      if (this.clients.has(id)) {
        throw new Error(`Duplicate S3 backend node ID: ${id}`);
      }
      this.clients.set(id, new S3StorageNodeClient({ ...cfg, id }, sender));
    }
    if (this.clients.size === 0) {
      throw new Error('At least one S3 backend must be configured');
    }
  }

  private mustGet(nodeId: string): S3StorageNodeClient {
    const client = this.clients.get(nodeId);
    if (!client) {
      throw new Error(`Unknown S3 backend node: ${nodeId}`);
    }
    return client;
  }

  listNodes(): StorageNodeConfig[] {
    const out: StorageNodeConfig[] = [];
    for (const client of this.clients.values()) {
      out.push(...client.listNodes());
    }
    return out;
  }

  checkHealth(nodeId: string): Promise<NodeHealthResponse> {
    return this.mustGet(nodeId).checkHealth(nodeId);
  }

  putBlob(nodeId: string, chunkId: string, data: Buffer, sha256Hex: string): Promise<void> {
    return this.mustGet(nodeId).putBlob(nodeId, chunkId, data, sha256Hex);
  }

  getBlob(nodeId: string, chunkId: string) {
    return this.mustGet(nodeId).getBlob(nodeId, chunkId);
  }

  getVerifiedBlob(
    nodeId: string,
    chunkId: string,
    expectedSha256: string,
    expectedSize: number
  ) {
    return this.mustGet(nodeId).getVerifiedBlob(nodeId, chunkId, expectedSha256, expectedSize);
  }

  verifyBlob(nodeId: string, chunkId: string) {
    return this.mustGet(nodeId).verifyBlob(nodeId, chunkId);
  }

  deleteBlob(nodeId: string, chunkId: string): Promise<boolean> {
    return this.mustGet(nodeId).deleteBlob(nodeId, chunkId);
  }
}
