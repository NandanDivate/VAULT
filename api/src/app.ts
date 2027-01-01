import Fastify, { type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import { MAX_ENCRYPTED_CHUNK_BYTES } from '@vault/shared';
import type { AppConfig } from './config.js';
import type { DbClient } from './db.js';
import { registerAuthRoutes } from './auth.js';
import { registerFileRoutes } from './files.js';
import { registerAdminRoutes } from './admin.js';
import { MaintenanceCoordinator } from './maintenance.js';
import { StorageNodeClient, type BlobStorageClient } from './nodes.js';
import { MultiS3StorageNodeClient, S3StorageNodeClient } from './s3-node.js';
import { SlidingWindowRateLimiter, isOriginAllowed } from './security.js';

export interface VaultAppHandle {
  app: FastifyInstance;
  maintenance: MaintenanceCoordinator;
  nodeClient: BlobStorageClient;
}

export async function createVaultApp(
  db: DbClient,
  config: AppConfig,
  options?: { logger?: boolean | Record<string, unknown>; nodeClientOverride?: BlobStorageClient }
): Promise<VaultAppHandle> {
  const trustedProxies = config.trustedProxies ?? [];
  const app = Fastify({
    logger: (options?.logger ?? false) as boolean,
    bodyLimit: MAX_ENCRYPTED_CHUNK_BYTES,
    // Never trust arbitrary client-sent X-Forwarded-For headers (never use trustProxy: true)
    trustProxy: trustedProxies.length > 0 ? trustedProxies : false
  });

  await app.register(cookie);

  app.addContentTypeParser(
    'application/octet-stream',
    { parseAs: 'buffer', bodyLimit: MAX_ENCRYPTED_CHUNK_BYTES },
    (_req, body, done) => {
      done(null, body);
    }
  );

  // Security headers + strict Origin verification on state-changing requests
  app.addHook('onRequest', async (req, reply) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('X-Frame-Options', 'DENY');
    reply.header(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
    );
    if (config.secureCookies) {
      reply.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    }

    const method = req.method.toUpperCase();
    if (method === 'POST' || method === 'PUT' || method === 'DELETE' || method === 'PATCH') {
      const origin = req.headers.origin;
      const requireOrigin = config.requireOriginHeader ?? true;
      if (!isOriginAllowed(origin, config.publicOrigins, requireOrigin)) {
        return reply.code(403).send({ error: 'Forbidden origin' });
      }
    }
  });

  const limiter = new SlidingWindowRateLimiter();
  const nodeClient: BlobStorageClient =
    options?.nodeClientOverride ??
    (config.storageBackend === 's3'
      ? config.s3Backends && config.s3Backends.length > 0
        ? new MultiS3StorageNodeClient(config.s3Backends)
        : config.s3
          ? new S3StorageNodeClient(config.s3)
          : new StorageNodeClient(config.nodes)
      : new StorageNodeClient(config.nodes));
  const maintenance = new MaintenanceCoordinator(db, config, nodeClient);
  await maintenance.syncNodes();

  app.get('/health', async (_req, reply) => {
    const nodesRes = await db.query<{ status: string; cnt: string | number }>(
      'SELECT status, COUNT(*) AS cnt FROM nodes GROUP BY status'
    );
    const counts: Record<string, number> = {};
    for (const row of nodesRes.rows) {
      counts[row.status] = Number(row.cnt);
    }
    return reply.send({
      status: 'ok',
      healthyNodes: counts['healthy'] ?? 0,
      deadNodes: counts['dead'] ?? 0
    });
  });

  app.get('/ready', async (_req, reply) => {
    try {
      await db.query('SELECT 1');
      const nodesRes = await db.query<{ cnt: string | number }>(
        "SELECT COUNT(*) AS cnt FROM nodes WHERE status = 'healthy'"
      );
      const healthyNodes = Number(nodesRes.rows[0]?.cnt ?? 0);
      const ready = healthyNodes >= config.minWriteReplicas;
      return reply.code(ready ? 200 : 503).send({
        status: ready ? 'ready' : 'not_ready',
        db: 'ok',
        healthyNodes,
        minWriteReplicas: config.minWriteReplicas
      });
    } catch {
      return reply.code(503).send({
        status: 'not_ready',
        db: 'error'
      });
    }
  });

  registerAuthRoutes(app, db, config, limiter);
  registerFileRoutes(app, db, config, nodeClient);
  registerAdminRoutes(app, db, config, nodeClient);

  if (!config.disableBackgroundLoops) {
    void maintenance.runHeartbeatCycle().catch(() => {});
    maintenance.start();
  }

  app.addHook('onClose', async () => {
    maintenance.stop();
  });

  return { app, maintenance, nodeClient };
}
