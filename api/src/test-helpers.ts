import { randomBytes } from 'node:crypto';
import type { OutgoingHttpHeaders } from 'node:http';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import type { FastifyInstance } from 'fastify';
import { createStorageNodeApp } from '../../node/src/app.js';
import type { AppConfig, StorageNodeConfig } from './config.js';
import { createPgDb, runMigrations, type DbClient, type DbExecutor, type QueryResult } from './db.js';
import { createVaultApp, type VaultAppHandle } from './app.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const MIGRATIONS_DIR = join(__dirname, '..', 'migrations');

export async function createTestDb(): Promise<DbClient> {
  const externalUrl = process.env['TEST_DATABASE_URL'];
  if (externalUrl) {
    const db = createPgDb(externalUrl);
    await runMigrations(db, MIGRATIONS_DIR);
    await db.query(
      'TRUNCATE TABLE replicas, chunks, files, recovery_tokens, sessions, nodes, users RESTART IDENTITY CASCADE'
    );
    return db;
  }
  return createPgliteTestDb();
}

export async function createPgliteTestDb(): Promise<DbClient> {
  const pg = new PGlite();
  await pg.waitReady;

  const execQuery = async <T = Record<string, unknown>>(
    text: string,
    params?: readonly unknown[]
  ): Promise<QueryResult<T>> => {
    const res = await pg.query(text, params ? [...params] : undefined);
    return {
      rows: res.rows as T[],
      rowCount: res.affectedRows ?? res.rows.length
    };
  };

  const client: DbClient = {
    query: execQuery,
    async transaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T> {
      return pg.transaction(async (tx) => {
        const wrapper: DbExecutor = {
          async query<R = Record<string, unknown>>(
            text: string,
            params?: readonly unknown[]
          ): Promise<QueryResult<R>> {
            const res = await tx.query(text, params ? [...params] : undefined);
            return {
              rows: res.rows as R[],
              rowCount: res.affectedRows ?? res.rows.length
            };
          }
        };
        return fn(wrapper);
      });
    },
    async close(): Promise<void> {
      await pg.close();
    }
  };

  // Run SQL migrations using pg.exec (supports multi-statement SQL files cleanly)
  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith('.sql')).sort();
  for (const file of files) {
    const sql = await readFile(join(MIGRATIONS_DIR, file), 'utf8');
    await pg.exec(sql);
  }
  return client;
}

export interface RunningTestNode {
  id: string;
  url: string;
  secret: string;
  dataDir: string;
  app: FastifyInstance;
  port: number;
  running: boolean;
  stop(): Promise<void>;
  start(): Promise<void>;
}

export async function createTestCluster(
  nodeCount = 6,
  configOverrides?: Partial<AppConfig>,
  appOptions?: { logger?: boolean | Record<string, unknown> }
) {
  const rootDir = await mkdtemp(join(tmpdir(), 'vault-cluster-test-'));
  const nodes: RunningTestNode[] = [];
  const nodeConfigs: StorageNodeConfig[] = [];

  for (let i = 1; i <= nodeCount; i++) {
    const id = `node${i}`;
    const secret = randomBytes(32).toString('hex');
    const dataDir = join(rootDir, id);
    let app = await createStorageNodeApp({ nodeId: id, dataDir, secret });
    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    const port = Number(new URL(address).port);
    const url = `http://127.0.0.1:${port}`;

    const nodeHandle: RunningTestNode = {
      id,
      url,
      secret,
      dataDir,
      app,
      port,
      running: true,
      async stop() {
        if (!this.running) return;
        this.running = false;
        await this.app.close();
      },
      async start() {
        if (this.running) return;
        this.app = await createStorageNodeApp({ nodeId: id, dataDir, secret });
        await this.app.listen({ port: this.port, host: '127.0.0.1' });
        this.running = true;
      }
    };
    nodes.push(nodeHandle);
    nodeConfigs.push({ id, url, secret });
  }

  const db = await createTestDb();
  const origin = 'https://localhost';
  const config: AppConfig = {
    port: 0,
    host: '127.0.0.1',
    databaseUrl: 'pglite://memory',
    preloginHmacSecret: randomBytes(32).toString('hex'),
    publicOrigins: [origin],
    secureCookies: false,
    maxFileSizeBytes: 100 * 1024 * 1024,
    userQuotaBytes: 500 * 1024 * 1024,
    totalStorageBytes: 5_000_000_000,
    replicaCount: 3,
    minWriteReplicas: 2,
    heartbeatIntervalMs: 5000,
    nodeDeadAfterMs: 30000,
    repairIntervalMs: 10000,
    scrubIntervalMs: 86_400_000,
    scrubByteBudgetBytes: 100 * 1024 * 1024,
    trustedProxies: [],
    registrationEnabled: true,
    maxAccounts: 50,
    sessionIdleMs: 30 * 60 * 1000,
    sessionAbsoluteMs: 12 * 60 * 60 * 1000,
    pendingUploadTtlMs: 24 * 60 * 60 * 1000,
    nodes: nodeConfigs,
    rateLimits: {
      prelogin: { max: 50, windowMs: 60_000 },
      login: { max: 50, windowMs: 60_000 },
      register: { max: 50, windowMs: 60_000 },
      recovery: { max: 50, windowMs: 60_000 }
    },
    // Faster server-side Argon2id ONLY in automated unit/integration tests
    serverArgon2MemoryKiB: 8192,
    serverArgon2TimeCost: 1,
    disableBackgroundLoops: true,
    ...configOverrides
  };

  const handle: VaultAppHandle = await createVaultApp(db, config, appOptions);

  const destroy = async () => {
    await handle.app.close();
    await Promise.all(nodes.map((n) => n.stop()));
    await db.close();
    await rm(rootDir, { recursive: true, force: true });
  };

  return { db, config, origin, nodes, rootDir, ...handle, destroy };
}

export function extractCookie(res: { headers: OutgoingHttpHeaders }): string {
  const raw = res.headers['set-cookie'];
  const first = Array.isArray(raw) ? raw[0] : raw;
  if (!first) return '';
  return String(first).split(';')[0]!;
}
