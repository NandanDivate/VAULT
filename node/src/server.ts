import { createStorageNodeApp } from './app.js';

const nodeId = process.env['NODE_ID'] ?? 'node1';
const port = Number.parseInt(process.env['PORT'] ?? '4001', 10);
const host = process.env['HOST'] ?? '0.0.0.0';
const dataDir = process.env['DATA_DIR'] ?? './data';
const secret = process.env['NODE_SECRET'];

if (!secret || secret.length < 16) {
  console.error('NODE_SECRET must be set and at least 16 characters');
  process.exit(1);
}

const app = await createStorageNodeApp({
  nodeId,
  dataDir,
  secret,
  logger: { level: 'info' } as unknown as boolean
});

const shutdown = async () => {
  await app.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

await app.listen({ port, host });
