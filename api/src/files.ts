import { randomBytes } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import {
  CHUNK_SHA256_HEADER,
  MAX_ENCRYPTED_CHUNK_BYTES,
  MIN_ENCRYPTED_CHUNK_BYTES,
  calculateChunkCount,
  createFileRequestSchema,
  isValidSha256Hex,
  isValidUuid,
  updateMetadataRequestSchema
} from '@vault/shared';
import type { AppConfig } from './config.js';
import type { DbClient } from './db.js';
import { createRequireAuth } from './auth.js';
import type { BlobStorageClient } from './nodes.js';
import { sha256HexNode } from './security.js';

interface FileRow {
  id: string;
  owner_id: string;
  status: 'pending' | 'ready' | 'deleting';
  chunk_count: number;
  wrapped_file_key: string;
  encrypted_metadata: string;
  created_at: string | Date;
  total_encrypted_bytes?: string | number | null;
}

interface ChunkRow {
  id: string;
  file_id: string;
  chunk_index: number;
  size: number;
  sha256: string;
}

interface NodeRow {
  id: string;
  used_bytes: string | number;
  status: 'healthy' | 'dead';
}

interface ReplicaNodeRow {
  node_id: string;
  replica_status: 'healthy' | 'corrupt' | 'missing' | 'deleting';
  node_status: 'healthy' | 'dead';
}

function chooseNodesLeastUsed(healthyNodes: readonly NodeRow[], count: number): NodeRow[] {
  const withTieBreak = healthyNodes.map((n) => ({
    node: n,
    used: Number(n.used_bytes),
    tie: randomBytes(4).readUInt32BE(0)
  }));
  withTieBreak.sort((a, b) => (a.used !== b.used ? a.used - b.used : a.tie - b.tie));
  return withTieBreak.slice(0, count).map((x) => x.node);
}

export function registerFileRoutes(
  app: FastifyInstance,
  db: DbClient,
  config: AppConfig,
  nodeClient: BlobStorageClient
): void {
  const requireAuth = createRequireAuth(db, config);
  const maxChunkCount = calculateChunkCount(config.maxFileSizeBytes, config.maxFileSizeBytes);

  app.post('/files', { preHandler: requireAuth }, async (req, reply) => {
    const userId = req.session!.userId;
    const parsed = createFileRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid file creation payload' });
    }
    const data = parsed.data;
    if (data.chunkCount > maxChunkCount) {
      return reply.code(400).send({ error: `Chunk count exceeds limit of ${maxChunkCount}` });
    }

    const [usageRes, poolRes] = await Promise.all([
      db.query<{ used_bytes: string | number | null }>(
        `SELECT COALESCE(SUM(c.size), 0) AS used_bytes
         FROM chunks c
         JOIN files f ON f.id = c.file_id
         WHERE f.owner_id = $1 AND f.status IN ('pending', 'ready')`,
        [userId]
      ),
      db.query<{ total_bytes: string | number | null }>(
        `SELECT COALESCE(SUM(c.size), 0) AS total_bytes
         FROM chunks c
         JOIN files f ON f.id = c.file_id
         WHERE f.status IN ('pending', 'ready')`
      )
    ]);
    const usedBytes = Number(usageRes.rows[0]?.used_bytes ?? 0);
    if (usedBytes >= config.userQuotaBytes) {
      return reply.code(413).send({ error: 'Storage quota exceeded' });
    }
    const poolUsedBytes = Number(poolRes.rows[0]?.total_bytes ?? 0);
    if (poolUsedBytes >= config.totalStorageBytes) {
      return reply.code(507).send({ error: 'Shared storage pool is full. No space remaining.' });
    }

    try {
      await db.query(
        `INSERT INTO files (id, owner_id, status, chunk_count, wrapped_file_key, encrypted_metadata)
         VALUES ($1, $2, 'pending', $3, $4, $5)`,
        [data.id, userId, data.chunkCount, data.wrappedFileKey, data.encryptedMetadata]
      );
    } catch (err: unknown) {
      if ((err as { code?: string })?.code === '23505') {
        return reply.code(409).send({ error: 'File ID already exists' });
      }
      throw err;
    }

    return reply.code(201).send({
      id: data.id,
      status: 'pending',
      chunkCount: data.chunkCount
    });
  });

  app.put<{ Params: { id: string; index: string } }>(
    '/files/:id/chunks/:index',
    {
      preHandler: requireAuth,
      bodyLimit: MAX_ENCRYPTED_CHUNK_BYTES
    },
    async (req, reply) => {
      const userId = req.session!.userId;
      const fileId = req.params.id;
      if (!isValidUuid(fileId)) {
        return reply.code(404).send({ error: 'File not found' });
      }
      if (!/^\d+$/.test(req.params.index)) {
        return reply.code(400).send({ error: 'Invalid chunk index' });
      }
      const chunkIndex = Number.parseInt(req.params.index, 10);

      const fileRes = await db.query<FileRow>(
        'SELECT id, owner_id, status, chunk_count FROM files WHERE id = $1 AND owner_id = $2',
        [fileId, userId]
      );
      const file = fileRes.rows[0];
      if (!file || file.status === 'deleting') {
        return reply.code(404).send({ error: 'File not found' });
      }
      if (file.status !== 'pending') {
        return reply.code(409).send({ error: 'File upload already completed' });
      }
      if (chunkIndex < 0 || chunkIndex >= file.chunk_count) {
        return reply.code(400).send({ error: 'Chunk index out of range' });
      }

      const body = req.body;
      if (!Buffer.isBuffer(body)) {
        return reply.code(400).send({ error: 'Expected application/octet-stream body' });
      }
      if (body.byteLength < MIN_ENCRYPTED_CHUNK_BYTES || body.byteLength > MAX_ENCRYPTED_CHUNK_BYTES) {
        return reply.code(400).send({ error: 'Encrypted chunk size out of bounds' });
      }

      const shaHeader = req.headers[CHUNK_SHA256_HEADER];
      const expectedSha = typeof shaHeader === 'string' ? shaHeader.toLowerCase() : '';
      if (!isValidSha256Hex(expectedSha)) {
        return reply.code(400).send({ error: 'Missing or invalid X-Chunk-SHA256 header' });
      }
      const actualSha = sha256HexNode(body);
      if (actualSha !== expectedSha) {
        return reply.code(422).send({ error: 'Chunk SHA-256 mismatch' });
      }

      // Idempotent retry check
      const existingRes = await db.query<ChunkRow>(
        'SELECT id, size, sha256 FROM chunks WHERE file_id = $1 AND chunk_index = $2',
        [fileId, chunkIndex]
      );
      const existing = existingRes.rows[0];
      if (existing) {
        if (existing.sha256 === actualSha && existing.size === body.byteLength) {
          return reply.send({
            chunkId: existing.id,
            chunkIndex,
            size: existing.size,
            sha256: existing.sha256
          });
        }
        return reply.code(409).send({ error: 'Chunk already uploaded with different content' });
      }

      // Quota enforcement (per-user and global pool)
      const [usageRes, poolRes] = await Promise.all([
        db.query<{ used_bytes: string | number | null }>(
          `SELECT COALESCE(SUM(c.size), 0) AS used_bytes
           FROM chunks c
           JOIN files f ON f.id = c.file_id
           WHERE f.owner_id = $1 AND f.status IN ('pending', 'ready')`,
          [userId]
        ),
        db.query<{ total_bytes: string | number | null }>(
          `SELECT COALESCE(SUM(c.size), 0) AS total_bytes
           FROM chunks c
           JOIN files f ON f.id = c.file_id
           WHERE f.status IN ('pending', 'ready')`
        )
      ]);
      const usedBytes = Number(usageRes.rows[0]?.used_bytes ?? 0);
      if (usedBytes + body.byteLength > config.userQuotaBytes) {
        return reply.code(413).send({ error: 'Storage quota exceeded' });
      }
      const poolUsedBytes = Number(poolRes.rows[0]?.total_bytes ?? 0);
      if (poolUsedBytes + body.byteLength > config.totalStorageBytes) {
        return reply.code(507).send({ error: 'Shared storage pool is full. Upload cannot complete.' });
      }

      // Select healthy nodes favoring least used
      const nodesRes = await db.query<NodeRow>(
        "SELECT id, used_bytes, status FROM nodes WHERE status = 'healthy'"
      );
      const targetNodes = chooseNodesLeastUsed(nodesRes.rows, config.replicaCount);
      if (targetNodes.length < config.minWriteReplicas) {
        return reply.code(503).send({ error: 'Insufficient healthy storage nodes available' });
      }

      const chunkId = randomBytes(16).toString('hex');
      const writeResults = await Promise.all(
        targetNodes.map(async (node) => {
          try {
            await nodeClient.putBlob(node.id, chunkId, body, actualSha);
            return { nodeId: node.id, ok: true as const };
          } catch {
            return { nodeId: node.id, ok: false as const };
          }
        })
      );

      const confirmed = writeResults.filter((r) => r.ok).map((r) => r.nodeId);
      if (confirmed.length < config.minWriteReplicas) {
        // Best-effort cleanup of partial write so no orphan blobs remain
        await Promise.all(confirmed.map((nid) => nodeClient.deleteBlob(nid, chunkId)));
        return reply.code(503).send({
          error: `Chunk replicated to only ${confirmed.length}/${config.minWriteReplicas} required nodes`
        });
      }

      try {
        await db.transaction(async (tx) => {
          await tx.query(
            `INSERT INTO chunks (id, file_id, chunk_index, size, sha256)
             VALUES ($1, $2, $3, $4, $5)`,
            [chunkId, fileId, chunkIndex, body.byteLength, actualSha]
          );
          const nowIso = new Date().toISOString();
          for (const nodeId of confirmed) {
            await tx.query(
              `INSERT INTO replicas (chunk_id, node_id, status, verified_at)
               VALUES ($1, $2, 'healthy', $3)`,
              [chunkId, nodeId, nowIso]
            );
            await tx.query('UPDATE nodes SET used_bytes = used_bytes + $1 WHERE id = $2', [
              body.byteLength,
              nodeId
            ]);
          }
        });
      } catch (err: unknown) {
        // Clean up blobs if DB insert raced with a duplicate chunk upload
        await Promise.all(confirmed.map((nid) => nodeClient.deleteBlob(nid, chunkId)));
        if ((err as { code?: string })?.code === '23505') {
          const raceRes = await db.query<ChunkRow>(
            'SELECT id, size, sha256 FROM chunks WHERE file_id = $1 AND chunk_index = $2',
            [fileId, chunkIndex]
          );
          const race = raceRes.rows[0];
          if (race && race.sha256 === actualSha && race.size === body.byteLength) {
            return reply.send({
              chunkId: race.id,
              chunkIndex,
              size: race.size,
              sha256: race.sha256
            });
          }
          return reply.code(409).send({ error: 'Chunk conflict' });
        }
        throw err;
      }

      return reply.code(201).send({
        chunkId,
        chunkIndex,
        size: body.byteLength,
        sha256: actualSha,
        replicas: confirmed.length
      });
    }
  );

  app.post<{ Params: { id: string } }>(
    '/files/:id/complete',
    { preHandler: requireAuth },
    async (req, reply) => {
      const userId = req.session!.userId;
      const fileId = req.params.id;
      if (!isValidUuid(fileId)) {
        return reply.code(404).send({ error: 'File not found' });
      }

      const fileRes = await db.query<FileRow>(
        'SELECT id, status, chunk_count FROM files WHERE id = $1 AND owner_id = $2',
        [fileId, userId]
      );
      const file = fileRes.rows[0];
      if (!file || file.status === 'deleting') {
        return reply.code(404).send({ error: 'File not found' });
      }
      if (file.status === 'ready') {
        return reply.send({ id: file.id, status: 'ready', chunkCount: file.chunk_count });
      }

      const countRes = await db.query<{ cnt: string | number }>(
        'SELECT COUNT(*) AS cnt FROM chunks WHERE file_id = $1',
        [fileId]
      );
      const presentCount = Number(countRes.rows[0]?.cnt ?? 0);
      if (presentCount !== file.chunk_count) {
        return reply.code(409).send({
          error: `Upload incomplete: received ${presentCount} of ${file.chunk_count} chunks`
        });
      }

      await db.query(
        "UPDATE files SET status = 'ready' WHERE id = $1 AND owner_id = $2 AND status = 'pending'",
        [fileId, userId]
      );
      return reply.send({ id: file.id, status: 'ready', chunkCount: file.chunk_count });
    }
  );

  app.get('/files', { preHandler: requireAuth }, async (req, reply) => {
    const userId = req.session!.userId;
    const res = await db.query<FileRow>(
      `SELECT f.id, f.status, f.chunk_count, f.wrapped_file_key, f.encrypted_metadata, f.created_at,
              COALESCE(SUM(c.size), 0) AS total_encrypted_bytes
       FROM files f
       LEFT JOIN chunks c ON c.file_id = f.id
       WHERE f.owner_id = $1 AND f.status = 'ready'
       GROUP BY f.id
       ORDER BY f.created_at DESC`,
      [userId]
    );

    return reply.send({
      files: res.rows.map((r) => ({
        id: r.id,
        status: r.status,
        chunkCount: r.chunk_count,
        wrappedFileKey: r.wrapped_file_key,
        encryptedMetadata: r.encrypted_metadata,
        totalEncryptedBytes: Number(r.total_encrypted_bytes ?? 0),
        createdAt: new Date(r.created_at).toISOString()
      }))
    });
  });

  app.get<{ Params: { id: string } }>('/files/:id', { preHandler: requireAuth }, async (req, reply) => {
    const userId = req.session!.userId;
    const fileId = req.params.id;
    if (!isValidUuid(fileId)) {
      return reply.code(404).send({ error: 'File not found' });
    }
    const res = await db.query<FileRow>(
      `SELECT f.id, f.status, f.chunk_count, f.wrapped_file_key, f.encrypted_metadata, f.created_at,
              COALESCE(SUM(c.size), 0) AS total_encrypted_bytes
       FROM files f
       LEFT JOIN chunks c ON c.file_id = f.id
       WHERE f.id = $1 AND f.owner_id = $2 AND f.status != 'deleting'
       GROUP BY f.id`,
      [fileId, userId]
    );
    const r = res.rows[0];
    if (!r) {
      return reply.code(404).send({ error: 'File not found' });
    }
    return reply.send({
      id: r.id,
      status: r.status,
      chunkCount: r.chunk_count,
      wrappedFileKey: r.wrapped_file_key,
      encryptedMetadata: r.encrypted_metadata,
      totalEncryptedBytes: Number(r.total_encrypted_bytes ?? 0),
      createdAt: new Date(r.created_at).toISOString()
    });
  });

  app.get<{ Params: { id: string; index: string } }>(
    '/files/:id/chunks/:index',
    { preHandler: requireAuth },
    async (req, reply) => {
      const userId = req.session!.userId;
      const fileId = req.params.id;
      if (!isValidUuid(fileId) || !/^\d+$/.test(req.params.index)) {
        return reply.code(404).send({ error: 'Chunk not found' });
      }
      const chunkIndex = Number.parseInt(req.params.index, 10);

      const chunkRes = await db.query<ChunkRow>(
        `SELECT c.id, c.file_id, c.chunk_index, c.size, c.sha256
         FROM chunks c
         JOIN files f ON f.id = c.file_id
         WHERE c.file_id = $1 AND c.chunk_index = $2 AND f.owner_id = $3 AND f.status = 'ready'`,
        [fileId, chunkIndex, userId]
      );
      const chunk = chunkRes.rows[0];
      if (!chunk) {
        return reply.code(404).send({ error: 'Chunk not found' });
      }

      const replicaRes = await db.query<ReplicaNodeRow>(
        `SELECT r.node_id, r.status AS replica_status, n.status AS node_status
         FROM replicas r
         JOIN nodes n ON n.id = r.node_id
         WHERE r.chunk_id = $1 AND r.status != 'deleting'
         ORDER BY
           CASE WHEN r.status = 'healthy' AND n.status = 'healthy' THEN 0
                WHEN r.status = 'healthy' THEN 1
                ELSE 2 END`,
        [chunk.id]
      );

      for (const candidate of replicaRes.rows) {
        // Always attempt healthy nodes first; skip nodes marked dead only if fetch fails
        const fetched = await nodeClient.getVerifiedBlob(
          candidate.node_id,
          chunk.id,
          chunk.sha256,
          chunk.size
        );
        if (fetched.ok) {
          if (candidate.replica_status !== 'healthy') {
            await db.query(
              "UPDATE replicas SET status = 'healthy', verified_at = NOW() WHERE chunk_id = $1 AND node_id = $2",
              [chunk.id, candidate.node_id]
            );
          }
          reply.header('Content-Type', 'application/octet-stream');
          reply.header(CHUNK_SHA256_HEADER, chunk.sha256);
          return reply.send(fetched.data);
        }
        if (fetched.reason === 'corrupt' || fetched.reason === 'missing') {
          await db.query(
            'UPDATE replicas SET status = $1 WHERE chunk_id = $2 AND node_id = $3',
            [fetched.reason, chunk.id, candidate.node_id]
          );
        }
      }

      return reply.code(502).send({ error: 'Unable to retrieve verified chunk from storage nodes' });
    }
  );

  app.delete<{ Params: { id: string } }>(
    '/files/:id',
    { preHandler: requireAuth },
    async (req, reply) => {
      const userId = req.session!.userId;
      const fileId = req.params.id;
      if (!isValidUuid(fileId)) {
        return reply.code(404).send({ error: 'File not found' });
      }

      const marked = await db.transaction(async (tx) => {
        const fileRes = await tx.query<{ id: string }>(
          'SELECT id FROM files WHERE id = $1 AND owner_id = $2',
          [fileId, userId]
        );
        if (!fileRes.rows[0]) return false;

        await tx.query("UPDATE files SET status = 'deleting' WHERE id = $1", [fileId]);
        await tx.query(
          `UPDATE replicas SET status = 'deleting'
           WHERE chunk_id IN (SELECT id FROM chunks WHERE file_id = $1)`,
          [fileId]
        );
        return true;
      });

      if (!marked) {
        return reply.code(404).send({ error: 'File not found' });
      }

      // Immediate best-effort delete; remaining offline replicas are retried by repair loop
      const replicasRes = await db.query<{ chunk_id: string; node_id: string }>(
        `SELECT r.chunk_id, r.node_id
         FROM replicas r
         JOIN chunks c ON c.id = r.chunk_id
         WHERE c.file_id = $1`,
        [fileId]
      );

      let pending = 0;
      for (const rep of replicasRes.rows) {
        const deleted = await nodeClient.deleteBlob(rep.node_id, rep.chunk_id);
        if (deleted) {
          await db.query('DELETE FROM replicas WHERE chunk_id = $1 AND node_id = $2', [
            rep.chunk_id,
            rep.node_id
          ]);
        } else {
          pending += 1;
        }
      }

      if (pending === 0) {
        await db.query('DELETE FROM files WHERE id = $1', [fileId]);
      }

      return reply.code(200).send({ id: fileId, status: pending === 0 ? 'deleted' : 'deleting' });
    }
  );

  app.patch<{ Params: { id: string } }>(
    '/files/:id/metadata',
    { preHandler: requireAuth },
    async (req, reply) => {
      const userId = req.session!.userId;
      const fileId = req.params.id;
      if (!isValidUuid(fileId)) {
        return reply.code(404).send({ error: 'File not found' });
      }
      const parsed = updateMetadataRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'Invalid metadata payload' });
      }
      const res = await db.query<{ id: string }>(
        `UPDATE files
         SET encrypted_metadata = $1
         WHERE id = $2 AND owner_id = $3 AND status = 'ready'
         RETURNING id`,
        [parsed.data.encryptedMetadata, fileId, userId]
      );
      if (!res.rows[0]) {
        return reply.code(404).send({ error: 'File not found' });
      }
      return reply.send({ id: fileId, ok: true });
    }
  );
}
