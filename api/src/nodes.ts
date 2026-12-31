import { CHUNK_SHA256_HEADER } from '@vault/shared';
import type { StorageNodeConfig } from './config.js';
import { sha256HexNode } from './security.js';

export interface NodeHealthResponse {
  status: string;
  nodeId: string;
  usedBytes: number;
  blobCount: number;
}

export interface NodeVerifyResponse {
  chunkId: string;
  size: number;
  sha256: string;
}

export interface BlobStorageClient {
  listNodes(): StorageNodeConfig[];
  checkHealth(nodeId: string): Promise<NodeHealthResponse>;
  putBlob(nodeId: string, chunkId: string, data: Buffer, sha256Hex: string): Promise<void>;
  getBlob(
    nodeId: string,
    chunkId: string
  ): Promise<{ ok: true; data: Buffer } | { ok: false; reason: 'missing' | 'error'; status?: number }>;
  getVerifiedBlob(
    nodeId: string,
    chunkId: string,
    expectedSha256: string,
    expectedSize: number
  ): Promise<
    | { ok: true; data: Buffer }
    | { ok: false; reason: 'missing' | 'corrupt' | 'unreachable' }
  >;
  verifyBlob(
    nodeId: string,
    chunkId: string
  ): Promise<
    | { ok: true; result: NodeVerifyResponse }
    | { ok: false; reason: 'missing' | 'unreachable' }
  >;
  deleteBlob(nodeId: string, chunkId: string): Promise<boolean>;
}

export class StorageNodeClient implements BlobStorageClient {
  private readonly nodeMap = new Map<string, StorageNodeConfig>();
  private readonly timeoutMs: number;

  constructor(nodes: readonly StorageNodeConfig[], timeoutMs = 10_000) {
    this.timeoutMs = timeoutMs;
    for (const node of nodes) {
      this.nodeMap.set(node.id, node);
    }
  }

  listNodes(): StorageNodeConfig[] {
    return Array.from(this.nodeMap.values());
  }

  getNode(nodeId: string): StorageNodeConfig | undefined {
    return this.nodeMap.get(nodeId);
  }

  async checkHealth(nodeId: string): Promise<NodeHealthResponse> {
    const node = this.mustGet(nodeId);
    const res = await fetch(`${node.url}/health`, {
      signal: AbortSignal.timeout(Math.min(this.timeoutMs, 3000))
    });
    if (!res.ok) {
      throw new Error(`Node ${nodeId} health returned ${res.status}`);
    }
    return (await res.json()) as NodeHealthResponse;
  }

  async putBlob(
    nodeId: string,
    chunkId: string,
    data: Buffer,
    sha256Hex: string
  ): Promise<void> {
    const node = this.mustGet(nodeId);
    const res = await fetch(`${node.url}/blobs/${chunkId}`, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${node.secret}`,
        'Content-Type': 'application/octet-stream',
        [CHUNK_SHA256_HEADER]: sha256Hex
      },
      body: new Uint8Array(data),
      signal: AbortSignal.timeout(this.timeoutMs)
    });
    if (!res.ok) {
      throw new Error(`Node ${nodeId} PUT ${chunkId} failed with ${res.status}`);
    }
  }

  async getBlob(
    nodeId: string,
    chunkId: string
  ): Promise<{ ok: true; data: Buffer } | { ok: false; reason: 'missing' | 'error'; status?: number }> {
    const node = this.mustGet(nodeId);
    try {
      const res = await fetch(`${node.url}/blobs/${chunkId}`, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${node.secret}`
        },
        signal: AbortSignal.timeout(this.timeoutMs)
      });
      if (res.status === 404) {
        return { ok: false, reason: 'missing', status: 404 };
      }
      if (!res.ok) {
        return { ok: false, reason: 'error', status: res.status };
      }
      const arr = await res.arrayBuffer();
      return { ok: true, data: Buffer.from(arr) };
    } catch {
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
    const node = this.mustGet(nodeId);
    try {
      const res = await fetch(`${node.url}/blobs/${chunkId}/verify`, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${node.secret}`
        },
        signal: AbortSignal.timeout(this.timeoutMs)
      });
      if (res.status === 404) {
        return { ok: false, reason: 'missing' };
      }
      if (!res.ok) {
        return { ok: false, reason: 'unreachable' };
      }
      return { ok: true, result: (await res.json()) as NodeVerifyResponse };
    } catch {
      return { ok: false, reason: 'unreachable' };
    }
  }

  async deleteBlob(nodeId: string, chunkId: string): Promise<boolean> {
    const node = this.mustGet(nodeId);
    try {
      const res = await fetch(`${node.url}/blobs/${chunkId}`, {
        method: 'DELETE',
        headers: {
          Authorization: `Bearer ${node.secret}`
        },
        signal: AbortSignal.timeout(this.timeoutMs)
      });
      return res.status === 204 || res.status === 200 || res.status === 404;
    } catch {
      return false;
    }
  }

  private mustGet(nodeId: string): StorageNodeConfig {
    const node = this.nodeMap.get(nodeId);
    if (!node) throw new Error(`Unknown storage node: ${nodeId}`);
    return node;
  }
}
