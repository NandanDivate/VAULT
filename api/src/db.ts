import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import pg from 'pg';

export interface QueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number;
}

export interface DbExecutor {
  query<T = Record<string, unknown>>(text: string, params?: readonly unknown[]): Promise<QueryResult<T>>;
}

export interface DbClient extends DbExecutor {
  transaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export function createPgDb(connectionString: string): DbClient {
  const pool = new pg.Pool({ connectionString, max: 20 });

  return {
    async query<T = Record<string, unknown>>(
      text: string,
      params?: readonly unknown[]
    ): Promise<QueryResult<T>> {
      const res = await pool.query(text, params ? [...params] : undefined);
      return {
        rows: res.rows as T[],
        rowCount: res.rowCount ?? res.rows.length
      };
    },
    async transaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T> {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const tx: DbExecutor = {
          async query<R = Record<string, unknown>>(
            text: string,
            params?: readonly unknown[]
          ): Promise<QueryResult<R>> {
            const res = await client.query(text, params ? [...params] : undefined);
            return {
              rows: res.rows as R[],
              rowCount: res.rowCount ?? res.rows.length
            };
          }
        };
        const result = await fn(tx);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },
    async close(): Promise<void> {
      await pool.end();
    }
  };
}

export async function runMigrations(db: DbClient, migrationsDir: string): Promise<void> {
  await db.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  const files = (await readdir(migrationsDir))
    .filter((f) => f.endsWith('.sql'))
    .sort();

  for (const file of files) {
    const existing = await db.query<{ name: string }>(
      'SELECT name FROM schema_migrations WHERE name = $1',
      [file]
    );
    if (existing.rowCount > 0) continue;

    const sql = await readFile(join(migrationsDir, file), 'utf8');
    await db.transaction(async (tx) => {
      await tx.query(sql);
      await tx.query('INSERT INTO schema_migrations (name) VALUES ($1)', [file]);
    });
  }
}
