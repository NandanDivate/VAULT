/**
 * Runs the complete Vault stack locally WITHOUT Docker:
 *   - 6 Fastify storage nodes on 127.0.0.1:4001..4006 (persisted in .local-vault/node1..6)
 *   - Real PostgreSQL WASM (@electric-sql/pglite) persisted in .local-vault/pg
 *   - Fastify coordinator API on 127.0.0.1:3000
 *   - Static proxy serving web/dist + /api/* on http://127.0.0.1:4173
 *
 * Requires `npm run build` to have been run first.
 * Stop cleanly with Ctrl+C.
 */

import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import { createStorageNodeApp } from '../node/dist/app.js';
import { createVaultApp } from '../api/dist/app.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const webDistDir = join(rootDir, 'web', 'dist');
const migrationsDir = join(rootDir, 'api', 'migrations');
const stateDir = join(rootDir, '.local-vault');

if (!existsSync(join(webDistDir, 'index.html'))) {
  console.error('web/dist not found. Run `npm run build` first.');
  process.exit(1);
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.wasm': 'application/wasm'
};

const CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

async function loadOrCreateSecrets() {
  const secretFile = join(stateDir, 'secrets.json');
  await mkdir(stateDir, { recursive: true });
  if (existsSync(secretFile)) {
    return JSON.parse(await readFile(secretFile, 'utf8'));
  }
  const secrets = {
    preloginHmacSecret: randomBytes(32).toString('hex'),
    nodes: Array.from({ length: 6 }, () => randomBytes(32).toString('hex'))
  };
  await writeFile(secretFile, JSON.stringify(secrets, null, 2), { mode: 0o600 });
  return secrets;
}

async function openLocalDb() {
  const pgDir = join(stateDir, 'pg');
  await mkdir(pgDir, { recursive: true });
  const pg = new PGlite(pgDir);
  await pg.waitReady;

  const files = (await readdir(migrationsDir)).filter((f) => f.endsWith('.sql')).sort();
  await pg.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  for (const file of files) {
    const check = await pg.query('SELECT name FROM schema_migrations WHERE name = $1', [file]);
    if (check.rows.length > 0) continue;
    const sql = await readFile(join(migrationsDir, file), 'utf8');
    await pg.exec(sql);
    await pg.query('INSERT INTO schema_migrations (name) VALUES ($1)', [file]);
  }

  return {
    async query(text, params) {
      const res = await pg.query(text, params ? [...params] : undefined);
      return { rows: res.rows, rowCount: res.affectedRows ?? res.rows.length };
    },
    async transaction(fn) {
      return pg.transaction(async (tx) => {
        const exec = {
          async query(text, params) {
            const res = await tx.query(text, params ? [...params] : undefined);
            return { rows: res.rows, rowCount: res.affectedRows ?? res.rows.length };
          }
        };
        return fn(exec);
      });
    },
    async close() {
      await pg.close();
    }
  };
}

const secrets = await loadOrCreateSecrets();
const apiPort = Number.parseInt(process.env['LOCAL_API_PORT'] ?? '3000', 10);
const webPort = Number.parseInt(process.env['LOCAL_WEB_PORT'] ?? '4173', 10);
const baseNodePort = Number.parseInt(process.env['LOCAL_NODE_BASE_PORT'] ?? '4001', 10);

const nodeApps = [];
const nodeConfigs = [];
for (let i = 0; i < 6; i++) {
  const id = `node${i + 1}`;
  const port = baseNodePort + i;
  const dataDir = join(stateDir, id);
  const secret = secrets.nodes[i];
  const nodeApp = await createStorageNodeApp({ nodeId: id, dataDir, secret });
  await nodeApp.listen({ port, host: '127.0.0.1' });
  nodeApps.push(nodeApp);
  nodeConfigs.push({ id, url: `http://127.0.0.1:${port}`, secret });
}

const db = await openLocalDb();
const { app: apiApp } = await createVaultApp(db, {
  port: apiPort,
  host: '127.0.0.1',
  databaseUrl: 'pglite://local',
  preloginHmacSecret: secrets.preloginHmacSecret,
  publicOrigins: [`http://127.0.0.1:${webPort}`, `http://localhost:${webPort}`],
  secureCookies: false, // local HTTP only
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
  trustedProxies: ['127.0.0.1', '::1'],
  registrationEnabled: true,
  maxAccounts: 50,
  sessionIdleMs: 30 * 60 * 1000,
  sessionAbsoluteMs: 12 * 60 * 60 * 1000,
  pendingUploadTtlMs: 24 * 60 * 60 * 1000,
  nodes: nodeConfigs,
  rateLimits: {
    prelogin: { max: 30, windowMs: 60_000 },
    login: { max: 15, windowMs: 60_000 },
    register: { max: 15, windowMs: 60_000 },
    recovery: { max: 10, windowMs: 60_000 }
  }
});
await apiApp.listen({ port: apiPort, host: '127.0.0.1' });

const webServer = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', CSP);

  const reqUrl = new URL(req.url ?? '/', `http://127.0.0.1:${webPort}`);

  if (reqUrl.pathname.startsWith('/api/')) {
    const proxyPath = reqUrl.pathname.slice(4) + reqUrl.search;
    const proxyReq = http.request(
      {
        hostname: '127.0.0.1',
        port: apiPort,
        path: proxyPath,
        method: req.method,
        headers: { ...req.headers, host: `127.0.0.1:${apiPort}` }
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
        proxyRes.pipe(res);
      }
    );
    proxyReq.on('error', () => {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'API proxy error' }));
    });
    req.pipe(proxyReq);
    return;
  }

  // Static SPA serving from web/dist
  const relPath = reqUrl.pathname === '/' ? 'index.html' : reqUrl.pathname.replace(/^\/+/, '');
  let target = resolve(webDistDir, relPath);
  if (!target.startsWith(webDistDir)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  try {
    const info = await stat(target);
    if (!info.isFile()) target = join(webDistDir, 'index.html');
  } catch {
    target = join(webDistDir, 'index.html');
  }
  const content = await readFile(target);
  const mime = MIME_TYPES[extname(target)] ?? 'application/octet-stream';
  res.writeHead(200, { 'Content-Type': mime });
  res.end(content);
});

await new Promise((resolveListen) => webServer.listen(webPort, '127.0.0.1', resolveListen));

console.log(`Vault local stack running (HTTP dev mode, no Docker):`);
console.log(`  Web UI : http://127.0.0.1:${webPort}`);
console.log(`  API    : http://127.0.0.1:${apiPort}`);
console.log(`  Nodes  : 6 nodes on 127.0.0.1:${baseNodePort}-${baseNodePort + 5}`);
console.log(`  Data   : ${stateDir}`);
console.log(`Press Ctrl+C to stop.`);

let shuttingDown = false;
async function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  webServer.close();
  await apiApp.close();
  await Promise.all(nodeApps.map((n) => n.close()));
  await db.close();
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
