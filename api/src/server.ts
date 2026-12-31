import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfigFromEnv } from './config.js';
import { createPgDb, runMigrations } from './db.js';
import { createVaultApp } from './app.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const migrationsDir = join(__dirname, '..', 'migrations');

const config = loadConfigFromEnv(process.env);
const db = createPgDb(config.databaseUrl);
await runMigrations(db, migrationsDir);

const { app } = await createVaultApp(db, config, { logger: true });

const shutdown = async () => {
  await app.close();
  await db.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

await app.listen({ port: config.port, host: config.host });
