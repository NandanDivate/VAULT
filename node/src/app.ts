import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdir, open, readdir, readFile, rename, stat, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import {
  CHUNK_SHA256_HEADER,
  MAX_ENCRYPTED_CHUNK_BYTES,
  isValidChunkId,
  isValidSha256Hex
} from '@vault/shared';

export interface StorageNodeOptions {
  nodeId: string;
  dataDir: string;
  secret: string;
  maxBlobBytes?: number;
  logger?: boolean;
}

function bearerEquals(header: string | undefined, secret: string): boolean {
  if (!header || !header.startsWith('Bearer ')) return false;
  const provided = Buffer.from(header.slice(7), 'utf8');
  const expected = Buffer.from(secret, 'utf8');
  if (provided.byteLength !== expected.byteLength) return false;
  return timingSafeEqual(provided, expected);
}

function sha256Hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

export async function createStorageNodeApp(options: StorageNodeOptions): Promise<FastifyInstance> {
  const dataDir = resolve(options.dataDir);
  const tmpDir = join(dataDir, '.tmp');
  const maxBlobBytes = options.maxBlobBytes ?? MAX_ENCRYPTED_CHUNK_BYTES;

  await mkdir(dataDir, { recursive: true });
  await mkdir(tmpDir, { recursive: true });

  const app = Fastify({
    logger: options.logger ?? false,
    bodyLimit: maxBlobBytes
  });

  app.addContentTypeParser(
    'application/octet-stream',
    { parseAs: 'buffer', bodyLimit: maxBlobBytes },
    (_req, body, done) => {
      done(null, body);
    }
  );

  function requireAuth(req: FastifyRequest, reply: FastifyReply): boolean {
    if (!bearerEquals(req.headers.authorization, options.secret)) {
      reply.code(401).send({ error: 'Unauthorized' });
      return false;
    }
    return true;
  }

  function safeBlobPath(chunkId: string): string | null {
    if (!isValidChunkId(chunkId)) return null;
    const candidate = resolve(dataDir, chunkId);
    if (!candidate.startsWith(dataDir + (process.platform === 'win32' ? '\\' : '/'))) {
      return null;
    }
    return candidate;
  }

  async function computeDiskUsage(): Promise<{ usedBytes: number; blobCount: number }> {
    const entries = await readdir(dataDir);
    let usedBytes = 0;
    let blobCount = 0;
    for (const name of entries) {
      if (!isValidChunkId(name)) continue;
      try {
        const info = await stat(join(dataDir, name));
        if (info.isFile()) {
          usedBytes += info.size;
          blobCount += 1;
        }
      } catch {
        // Blob may have been deleted concurrently
      }
    }
    return { usedBytes, blobCount };
  }

  app.get('/health', async (_req, reply) => {
    const { usedBytes, blobCount } = await computeDiskUsage();
    return reply.send({
      status: 'ok',
      nodeId: options.nodeId,
      usedBytes,
      blobCount
    });
  });

  app.put<{ Params: { chunkId: string } }>('/blobs/:chunkId', async (req, reply) => {
    if (!requireAuth(req, reply)) return;
    const blobPath = safeBlobPath(req.params.chunkId);
    if (!blobPath) {
      return reply.code(400).send({ error: 'Invalid chunk ID' });
    }

    const body = req.body;
    if (!Buffer.isBuffer(body) || body.byteLength === 0) {
      return reply.code(400).send({ error: 'Expected non-empty binary body' });
    }
    if (body.byteLength > maxBlobBytes) {
      return reply.code(413).send({ error: 'Blob exceeds maximum chunk size' });
    }

    const expectedShaHeader = req.headers[CHUNK_SHA256_HEADER];
    const expectedSha = typeof expectedShaHeader === 'string' ? expectedShaHeader.toLowerCase() : '';
    if (!isValidSha256Hex(expectedSha)) {
      return reply.code(400).send({ error: 'Missing or invalid X-Chunk-SHA256 header' });
    }

    const actualSha = sha256Hex(body);
    if (actualSha !== expectedSha) {
      return reply.code(422).send({ error: 'SHA-256 checksum mismatch' });
    }

    const tmpPath = join(tmpDir, `${req.params.chunkId}.${randomBytes(8).toString('hex')}.tmp`);
    const fh = await open(tmpPath, 'w', 0o600);
    try {
      await fh.writeFile(body);
      await fh.sync();
    } catch (err) {
      await fh.close();
      await unlink(tmpPath).catch(() => {});
      throw err;
    }
    await fh.close();

    // Verify written file hash before atomic rename
    const readBack = await readFile(tmpPath);
    if (sha256Hex(readBack) !== expectedSha) {
      await unlink(tmpPath).catch(() => {});
      return reply.code(500).send({ error: 'Disk verification failed after write' });
    }

    await rename(tmpPath, blobPath);

    return reply.code(201).send({
      chunkId: req.params.chunkId,
      size: body.byteLength,
      sha256: actualSha
    });
  });

  app.get<{ Params: { chunkId: string } }>('/blobs/:chunkId', async (req, reply) => {
    if (!requireAuth(req, reply)) return;
    const blobPath = safeBlobPath(req.params.chunkId);
    if (!blobPath) {
      return reply.code(400).send({ error: 'Invalid chunk ID' });
    }

    try {
      const data = await readFile(blobPath);
      const digest = sha256Hex(data);
      reply.header('Content-Type', 'application/octet-stream');
      reply.header(CHUNK_SHA256_HEADER, digest);
      return reply.send(data);
    } catch (err: unknown) {
      if ((err as { code?: string })?.code === 'ENOENT') {
        return reply.code(404).send({ error: 'Blob not found' });
      }
      throw err;
    }
  });

  app.get<{ Params: { chunkId: string } }>('/blobs/:chunkId/verify', async (req, reply) => {
    if (!requireAuth(req, reply)) return;
    const blobPath = safeBlobPath(req.params.chunkId);
    if (!blobPath) {
      return reply.code(400).send({ error: 'Invalid chunk ID' });
    }

    try {
      const data = await readFile(blobPath);
      return reply.send({
        chunkId: req.params.chunkId,
        size: data.byteLength,
        sha256: sha256Hex(data)
      });
    } catch (err: unknown) {
      if ((err as { code?: string })?.code === 'ENOENT') {
        return reply.code(404).send({ error: 'Blob not found' });
      }
      throw err;
    }
  });

  app.delete<{ Params: { chunkId: string } }>('/blobs/:chunkId', async (req, reply) => {
    if (!requireAuth(req, reply)) return;
    const blobPath = safeBlobPath(req.params.chunkId);
    if (!blobPath) {
      return reply.code(400).send({ error: 'Invalid chunk ID' });
    }

    try {
      await unlink(blobPath);
    } catch (err: unknown) {
      if ((err as { code?: string })?.code !== 'ENOENT') {
        throw err;
      }
    }
    return reply.code(204).send();
  });

  return app;
}
