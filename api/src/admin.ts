import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { SESSION_COOKIE_NAME, isValidUuid } from '@vault/shared';
import type { AppConfig } from './config.js';
import type { DbClient } from './db.js';
import type { BlobStorageClient } from './nodes.js';
import { sha256HexNode } from './security.js';

export function isAdminEmail(email: string, config: AppConfig): boolean {
  const list = config.adminEmails ?? [];
  if (list.length === 0) return false;
  return list.includes(email.trim().toLowerCase());
}

/**
 * Authenticates admin/owner requests strictly via session cookie + ADMIN_EMAILS.
 * Returns 404 (not 401/403) to non-admin or unauthenticated callers so the admin surface
 * is indistinguishable from a nonexistent route to normal users.
 */
function createRequireAdmin(db: DbClient, config: AppConfig) {
  return async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    if ((config.adminEmails ?? []).length === 0) {
      return reply.code(404).send({ message: 'Not Found', error: 'Not Found', statusCode: 404 });
    }
    const rawToken = req.cookies[SESSION_COOKIE_NAME];
    if (!rawToken || !/^[0-9a-f]{64}$/.test(rawToken)) {
      return reply.code(404).send({ message: 'Not Found', error: 'Not Found', statusCode: 404 });
    }
    const tokenHash = sha256HexNode(rawToken);
    const res = await db.query<{
      token_hash: string;
      user_id: string;
      email: string;
      wrapped_vault_key: string;
      last_seen: string | Date;
      expires_at: string | Date;
    }>(
      `SELECT s.token_hash, s.user_id, s.last_seen, s.expires_at, u.email, u.wrapped_vault_key
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1`,
      [tokenHash]
    );
    const row = res.rows[0];
    if (!row) {
      return reply.code(404).send({ message: 'Not Found', error: 'Not Found', statusCode: 404 });
    }
    const now = Date.now();
    if (
      now > new Date(row.expires_at).getTime() ||
      now - new Date(row.last_seen).getTime() > config.sessionIdleMs ||
      !isAdminEmail(row.email, config)
    ) {
      return reply.code(404).send({ message: 'Not Found', error: 'Not Found', statusCode: 404 });
    }

    req.session = {
      tokenHash: row.token_hash,
      userId: row.user_id,
      email: row.email,
      wrappedVaultKey: row.wrapped_vault_key
    };
  };
}

export function registerAdminRoutes(
  app: FastifyInstance,
  db: DbClient,
  config: AppConfig,
  nodeClient: BlobStorageClient
): void {
  const requireAdmin = createRequireAdmin(db, config);

  app.get('/admin/status', { preHandler: requireAdmin }, async (_req, reply) => {
    const [
      usersCountRes,
      sessionsRes,
      filesStatusRes,
      chunksRes,
      nodesRes,
      replicasByNodeRes,
      usersListRes
    ] = await Promise.all([
      db.query<{ cnt: string | number }>('SELECT COUNT(*) AS cnt FROM users'),
      db.query<{ cnt: string | number }>(
        `SELECT COUNT(*) AS cnt FROM sessions
         WHERE expires_at > NOW() AND last_seen > $1`,
        [new Date(Date.now() - config.sessionIdleMs).toISOString()]
      ),
      db.query<{ status: string; cnt: string | number }>(
        'SELECT status, COUNT(*) AS cnt FROM files GROUP BY status'
      ),
      db.query<{ cnt: string | number; total_bytes: string | number }>(
        `SELECT COUNT(c.id) AS cnt, COALESCE(SUM(c.size), 0) AS total_bytes
         FROM chunks c
         JOIN files f ON f.id = c.file_id
         WHERE f.status IN ('pending', 'ready')`
      ),
      db.query<{
        id: string;
        url: string;
        status: string;
        last_heartbeat: string | Date | null;
        used_bytes: string | number;
      }>('SELECT id, url, status, last_heartbeat, used_bytes FROM nodes ORDER BY id ASC'),
      db.query<{ node_id: string; status: string; cnt: string | number }>(
        'SELECT node_id, status, COUNT(*) AS cnt FROM replicas GROUP BY node_id, status'
      ),
      db.query<{
        id: string;
        email: string;
        created_at: string | Date;
        file_count: string | number;
        used_bytes: string | number;
        session_count: string | number;
      }>(
        `SELECT
           u.id,
           u.email,
           u.created_at,
           (SELECT COUNT(*) FROM files f WHERE f.owner_id = u.id AND f.status = 'ready') AS file_count,
           (SELECT COALESCE(SUM(c.size), 0)
            FROM chunks c
            JOIN files f ON f.id = c.file_id
            WHERE f.owner_id = u.id AND f.status IN ('pending', 'ready')) AS used_bytes,
           (SELECT COUNT(*) FROM sessions s
            WHERE s.user_id = u.id AND s.expires_at > NOW() AND s.last_seen > $1) AS session_count
         FROM users u
         ORDER BY u.created_at DESC`,
        [new Date(Date.now() - config.sessionIdleMs).toISOString()]
      )
    ]);

    const filesByStatus = { ready: 0, pending: 0, deleting: 0 };
    for (const row of filesStatusRes.rows) {
      if (row.status === 'ready' || row.status === 'pending' || row.status === 'deleting') {
        filesByStatus[row.status] = Number(row.cnt);
      }
    }

    const replicaMap = new Map<
      string,
      { healthy: number; corrupt: number; missing: number; deleting: number }
    >();
    for (const row of replicasByNodeRes.rows) {
      const entry = replicaMap.get(row.node_id) ?? {
        healthy: 0,
        corrupt: 0,
        missing: 0,
        deleting: 0
      };
      if (
        row.status === 'healthy' ||
        row.status === 'corrupt' ||
        row.status === 'missing' ||
        row.status === 'deleting'
      ) {
        entry[row.status] = Number(row.cnt);
      }
      replicaMap.set(row.node_id, entry);
    }

    return reply.send({
      overview: {
        totalAccounts: Number(usersCountRes.rows[0]?.cnt ?? 0),
        maxAccounts: config.maxAccounts ?? 0,
        registrationEnabled: config.registrationEnabled ?? true,
        activeSessions: Number(sessionsRes.rows[0]?.cnt ?? 0),
        files: filesByStatus,
        totalChunks: Number(chunksRes.rows[0]?.cnt ?? 0),
        totalUsedBytes: Number(chunksRes.rows[0]?.total_bytes ?? 0),
        totalStorageBytes: config.totalStorageBytes
      },
      config: {
        storageBackend: config.storageBackend ?? 'nodes',
        replicaCount: config.replicaCount,
        minWriteReplicas: config.minWriteReplicas,
        heartbeatIntervalMs: config.heartbeatIntervalMs,
        nodeDeadAfterMs: config.nodeDeadAfterMs,
        repairIntervalMs: config.repairIntervalMs,
        scrubIntervalMs: config.scrubIntervalMs,
        scrubByteBudgetBytes: config.scrubByteBudgetBytes ?? 0,
        allowS3Scrub: config.allowS3Scrub ?? false,
        userQuotaBytes: config.userQuotaBytes,
        maxFileSizeBytes: config.maxFileSizeBytes
      },
      nodes: nodesRes.rows.map((n) => ({
        id: n.id,
        url: n.url,
        status: n.status,
        lastHeartbeat: n.last_heartbeat ? new Date(n.last_heartbeat).toISOString() : null,
        usedBytes: Number(n.used_bytes),
        replicas: replicaMap.get(n.id) ?? { healthy: 0, corrupt: 0, missing: 0, deleting: 0 }
      })),
      users: usersListRes.rows.map((u) => ({
        id: u.id,
        email: u.email,
        createdAt: new Date(u.created_at).toISOString(),
        fileCount: Number(u.file_count),
        usedBytes: Number(u.used_bytes),
        sessionCount: Number(u.session_count),
        isSelf: u.id === _req.session!.userId
      }))
    });
  });

  app.delete<{ Params: { id: string } }>(
    '/admin/users/:id',
    { preHandler: requireAdmin },
    async (req, reply) => {
      const targetUserId = req.params.id;
      if (!isValidUuid(targetUserId)) {
        return reply.code(404).send({ error: 'User not found' });
      }
      if (targetUserId === req.session!.userId) {
        return reply.code(400).send({ error: 'Cannot delete your own active admin account' });
      }

      const found = await db.transaction(async (tx) => {
        const userRes = await tx.query<{ id: string }>('SELECT id FROM users WHERE id = $1', [
          targetUserId
        ]);
        if (!userRes.rows[0]) return false;

        // Immediately lock account out and queue all encrypted blobs for deletion
        await tx.query('DELETE FROM sessions WHERE user_id = $1', [targetUserId]);
        await tx.query('DELETE FROM recovery_tokens WHERE user_id = $1', [targetUserId]);
        await tx.query("UPDATE files SET status = 'deleting' WHERE owner_id = $1", [targetUserId]);
        await tx.query(
          `UPDATE replicas SET status = 'deleting'
           WHERE chunk_id IN (
             SELECT c.id FROM chunks c JOIN files f ON f.id = c.file_id WHERE f.owner_id = $1
           )`,
          [targetUserId]
        );
        return true;
      });

      if (!found) {
        return reply.code(404).send({ error: 'User not found' });
      }

      const replicasRes = await db.query<{ chunk_id: string; node_id: string }>(
        `SELECT r.chunk_id, r.node_id
         FROM replicas r
         JOIN chunks c ON c.id = r.chunk_id
         JOIN files f ON f.id = c.file_id
         WHERE f.owner_id = $1`,
        [targetUserId]
      );

      let pendingReplicas = 0;
      for (const rep of replicasRes.rows) {
        const ok = await nodeClient.deleteBlob(rep.node_id, rep.chunk_id);
        if (ok) {
          await db.query('DELETE FROM replicas WHERE chunk_id = $1 AND node_id = $2', [
            rep.chunk_id,
            rep.node_id
          ]);
        } else {
          pendingReplicas += 1;
        }
      }

      if (pendingReplicas === 0) {
        await db.query('DELETE FROM users WHERE id = $1', [targetUserId]);
      }

      return reply.send({
        id: targetUserId,
        status: pendingReplicas === 0 ? 'deleted' : 'deleting',
        pendingReplicas
      });
    }
  );
}
