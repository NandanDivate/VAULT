import { DEFAULT_SCRUB_BYTE_BUDGET_BYTES, type AppConfig } from './config.js';
import type { DbClient } from './db.js';
import type { BlobStorageClient } from './nodes.js';

export interface ScrubOptions {
  batchSize?: number;
  byteBudgetBytes?: number;
  force?: boolean;
}

export interface MaintenanceStats {
  heartbeatsOk: number;
  nodesDead: number;
  repairedReplicas: number;
  removedExtras: number;
  cleanedDeletes: number;
  expiredPending: number;
  scrubVerified: number;
  scrubCorrupt: number;
}

export class MaintenanceCoordinator {
  private timers: NodeJS.Timeout[] = [];
  private repairRunning = false;
  private scrubRunning = false;
  private heartbeatRunning = false;
  private lastScrubRunAt: number | null = null;

  constructor(
    private readonly db: DbClient,
    private readonly config: AppConfig,
    private readonly nodeClient: BlobStorageClient
  ) {}

  async syncNodes(): Promise<void> {
    for (const node of this.nodeClient.listNodes()) {
      await this.db.query(
        `INSERT INTO nodes (id, url, status, used_bytes)
         VALUES ($1, $2, 'healthy', 0)
         ON CONFLICT (id) DO UPDATE SET url = EXCLUDED.url`,
        [node.id, node.url]
      );
    }
  }

  async runHeartbeatCycle(): Promise<{ heartbeatsOk: number; nodesDead: number }> {
    if (this.heartbeatRunning) return { heartbeatsOk: 0, nodesDead: 0 };
    this.heartbeatRunning = true;
    let heartbeatsOk = 0;
    let nodesDead = 0;
    try {
      const now = Date.now();
      for (const node of this.nodeClient.listNodes()) {
        try {
          const health = await this.nodeClient.checkHealth(node.id);
          if (health.status === 'ok') {
            await this.db.query(
              `UPDATE nodes
               SET status = 'healthy', last_heartbeat = $1, used_bytes = $2
               WHERE id = $3`,
              [new Date(now).toISOString(), health.usedBytes, node.id]
            );
            heartbeatsOk += 1;
            continue;
          }
        } catch {
          // Handled below via last_heartbeat staleness check
        }

        const rowRes = await this.db.query<{ last_heartbeat: string | Date | null }>(
          'SELECT last_heartbeat FROM nodes WHERE id = $1',
          [node.id]
        );
        const lastHb = rowRes.rows[0]?.last_heartbeat
          ? new Date(rowRes.rows[0].last_heartbeat).getTime()
          : 0;
        if (lastHb === 0 || now - lastHb >= this.config.nodeDeadAfterMs) {
          await this.db.query("UPDATE nodes SET status = 'dead' WHERE id = $1", [node.id]);
          nodesDead += 1;
        }
      }
      return { heartbeatsOk, nodesDead };
    } finally {
      this.heartbeatRunning = false;
    }
  }

  async runRepairCycle(): Promise<{
    repairedReplicas: number;
    removedExtras: number;
    cleanedDeletes: number;
    expiredPending: number;
  }> {
    if (this.repairRunning) {
      return { repairedReplicas: 0, removedExtras: 0, cleanedDeletes: 0, expiredPending: 0 };
    }
    this.repairRunning = true;
    let repairedReplicas = 0;
    let removedExtras = 0;
    let cleanedDeletes = 0;
    let expiredPending = 0;
    try {
      // 1. Expire stale pending uploads older than pendingUploadTtlMs (24h default)
      const cutoffIso = new Date(Date.now() - this.config.pendingUploadTtlMs).toISOString();
      const staleRes = await this.db.query<{ id: string }>(
        `UPDATE files
         SET status = 'deleting'
         WHERE status = 'pending' AND created_at < $1
         RETURNING id`,
        [cutoffIso]
      );
      expiredPending = staleRes.rowCount;
      for (const stale of staleRes.rows) {
        await this.db.query(
          `UPDATE replicas SET status = 'deleting'
           WHERE chunk_id IN (SELECT id FROM chunks WHERE file_id = $1)`,
          [stale.id]
        );
      }

      // 2. Retry pending deletes until offline nodes confirm
      const deletingReplicas = await this.db.query<{ chunk_id: string; node_id: string }>(
        "SELECT chunk_id, node_id FROM replicas WHERE status = 'deleting'"
      );
      for (const rep of deletingReplicas.rows) {
        const ok = await this.nodeClient.deleteBlob(rep.node_id, rep.chunk_id);
        if (ok) {
          await this.db.query('DELETE FROM replicas WHERE chunk_id = $1 AND node_id = $2', [
            rep.chunk_id,
            rep.node_id
          ]);
          cleanedDeletes += 1;
        }
      }

      // Remove deleting files once all replica rows are cleared
      await this.db.query(
        `DELETE FROM files f
         WHERE f.status = 'deleting'
           AND NOT EXISTS (
             SELECT 1 FROM chunks c
             JOIN replicas r ON r.chunk_id = c.id
             WHERE c.file_id = f.id
           )`
      );

      // 3. Ensure every active chunk has replicaCount healthy replicas on distinct healthy nodes
      const healthyNodesRes = await this.db.query<{ id: string; used_bytes: string | number }>(
        "SELECT id, used_bytes FROM nodes WHERE status = 'healthy' ORDER BY used_bytes ASC, id ASC"
      );
      const healthyNodeMap = new Map<string, number>();
      for (const n of healthyNodesRes.rows) {
        healthyNodeMap.set(n.id, Number(n.used_bytes));
      }

      const chunksRes = await this.db.query<{
        id: string;
        size: number;
        sha256: string;
      }>(
        `SELECT c.id, c.size, c.sha256
         FROM chunks c
         JOIN files f ON f.id = c.file_id
         WHERE f.status IN ('pending', 'ready')`
      );

      for (const chunk of chunksRes.rows) {
        const repRes = await this.db.query<{
          node_id: string;
          status: 'healthy' | 'corrupt' | 'missing' | 'deleting';
        }>('SELECT node_id, status FROM replicas WHERE chunk_id = $1', [chunk.id]);

        const goodNodes = new Set<string>();
        const badOnHealthyNodes: string[] = [];

        for (const r of repRes.rows) {
          if (r.status === 'healthy' && healthyNodeMap.has(r.node_id)) {
            goodNodes.add(r.node_id);
          } else if (
            (r.status === 'corrupt' || r.status === 'missing') &&
            healthyNodeMap.has(r.node_id)
          ) {
            badOnHealthyNodes.push(r.node_id);
          }
        }

        // Under-replicated: fetch a verified copy and replicate to least-used healthy nodes
        if (goodNodes.size < this.config.replicaCount && healthyNodeMap.size > goodNodes.size) {
          let verifiedData: Buffer | null = null;
          for (const sourceNodeId of Array.from(goodNodes)) {
            const fetched = await this.nodeClient.getVerifiedBlob(
              sourceNodeId,
              chunk.id,
              chunk.sha256,
              chunk.size
            );
            if (fetched.ok) {
              verifiedData = fetched.data;
              break;
            }
            if (fetched.reason === 'corrupt' || fetched.reason === 'missing') {
              await this.db.query(
                'UPDATE replicas SET status = $1 WHERE chunk_id = $2 AND node_id = $3',
                [fetched.reason, chunk.id, sourceNodeId]
              );
              goodNodes.delete(sourceNodeId);
              badOnHealthyNodes.push(sourceNodeId);
            }
          }

          if (verifiedData) {
            const needed = this.config.replicaCount - goodNodes.size;
            // Prefer healthy nodes that do not already hold a good copy; least used first
            const candidates = Array.from(healthyNodeMap.entries())
              .filter(([nid]) => !goodNodes.has(nid))
              .sort((a, b) => (a[1] !== b[1] ? a[1] - b[1] : a[0].localeCompare(b[0])));

            let added = 0;
            for (const [targetNodeId] of candidates) {
              if (added >= needed) break;
              try {
                await this.nodeClient.putBlob(targetNodeId, chunk.id, verifiedData, chunk.sha256);
                await this.db.query(
                  `INSERT INTO replicas (chunk_id, node_id, status, verified_at)
                   VALUES ($1, $2, 'healthy', NOW())
                   ON CONFLICT (chunk_id, node_id)
                   DO UPDATE SET status = 'healthy', verified_at = NOW()`,
                  [chunk.id, targetNodeId]
                );
                goodNodes.add(targetNodeId);
                healthyNodeMap.set(
                  targetNodeId,
                  (healthyNodeMap.get(targetNodeId) ?? 0) + chunk.size
                );
                added += 1;
                repairedReplicas += 1;
              } catch {
                // Node failed during repair; try next candidate
              }
            }
          }
        }

        // Clean up any remaining corrupt/missing replica rows once healthy count is met
        if (goodNodes.size >= this.config.replicaCount) {
          for (const badNodeId of badOnHealthyNodes) {
            if (!goodNodes.has(badNodeId)) {
              const delOk = await this.nodeClient.deleteBlob(badNodeId, chunk.id);
              if (delOk) {
                await this.db.query(
                  'DELETE FROM replicas WHERE chunk_id = $1 AND node_id = $2',
                  [chunk.id, badNodeId]
                );
              }
            }
          }
        }

        // Over-replicated (e.g., dead node returned): delete extras from most-used nodes
        if (goodNodes.size > this.config.replicaCount) {
          const sortedByMostUsed = Array.from(goodNodes).sort(
            (a, b) => (healthyNodeMap.get(b) ?? 0) - (healthyNodeMap.get(a) ?? 0)
          );
          const toDrop = sortedByMostUsed.slice(0, goodNodes.size - this.config.replicaCount);
          for (const dropNodeId of toDrop) {
            const ok = await this.nodeClient.deleteBlob(dropNodeId, chunk.id);
            if (ok) {
              await this.db.query(
                'DELETE FROM replicas WHERE chunk_id = $1 AND node_id = $2',
                [chunk.id, dropNodeId]
              );
              removedExtras += 1;
            }
          }
        }
      }

      return { repairedReplicas, removedExtras, cleanedDeletes, expiredPending };
    } finally {
      this.repairRunning = false;
    }
  }

  async runScrubCycle(opts?: ScrubOptions): Promise<{
    scrubVerified: number;
    scrubCorrupt: number;
    bytesScrubbed: number;
    skipped: boolean;
  }> {
    if (this.scrubRunning) {
      return { scrubVerified: 0, scrubCorrupt: 0, bytesScrubbed: 0, skipped: true };
    }
    const now = Date.now();
    // Enforce at-most-once-per-scrubIntervalMs (defaults to daily = 24h)
    if (
      !opts?.force &&
      this.lastScrubRunAt !== null &&
      now - this.lastScrubRunAt < this.config.scrubIntervalMs
    ) {
      return { scrubVerified: 0, scrubCorrupt: 0, bytesScrubbed: 0, skipped: true };
    }

    const batchSize = opts?.batchSize ?? 50;
    const byteBudgetBytes =
      opts?.byteBudgetBytes ?? this.config.scrubByteBudgetBytes ?? DEFAULT_SCRUB_BYTE_BUDGET_BYTES;
    if (!opts?.force) {
      if (this.config.storageBackend === 's3' && !this.config.allowS3Scrub) {
        return { scrubVerified: 0, scrubCorrupt: 0, bytesScrubbed: 0, skipped: true };
      }
      if (byteBudgetBytes <= 0) {
        return { scrubVerified: 0, scrubCorrupt: 0, bytesScrubbed: 0, skipped: true };
      }
    }

    this.scrubRunning = true;
    let scrubVerified = 0;
    let scrubCorrupt = 0;
    let bytesScrubbed = 0;
    try {
      const res = await this.db.query<{
        chunk_id: string;
        node_id: string;
        size: number;
        sha256: string;
      }>(
        `SELECT r.chunk_id, r.node_id, c.size, c.sha256
         FROM replicas r
         JOIN chunks c ON c.id = r.chunk_id
         JOIN nodes n ON n.id = r.node_id
         WHERE r.status = 'healthy' AND n.status = 'healthy'
         ORDER BY r.verified_at ASC NULLS FIRST
         LIMIT $1`,
        [batchSize]
      );

      for (const row of res.rows) {
        if (bytesScrubbed + row.size > byteBudgetBytes) {
          break;
        }
        const verified = await this.nodeClient.verifyBlob(row.node_id, row.chunk_id);
        bytesScrubbed += row.size;
        if (!verified.ok) {
          if (verified.reason === 'missing') {
            await this.db.query(
              "UPDATE replicas SET status = 'missing' WHERE chunk_id = $1 AND node_id = $2",
              [row.chunk_id, row.node_id]
            );
            scrubCorrupt += 1;
          }
          continue;
        }
        if (
          verified.result.size !== row.size ||
          verified.result.sha256 !== row.sha256
        ) {
          await this.db.query(
            "UPDATE replicas SET status = 'corrupt' WHERE chunk_id = $1 AND node_id = $2",
            [row.chunk_id, row.node_id]
          );
          scrubCorrupt += 1;
        } else {
          await this.db.query(
            'UPDATE replicas SET verified_at = NOW() WHERE chunk_id = $1 AND node_id = $2',
            [row.chunk_id, row.node_id]
          );
          scrubVerified += 1;
        }
      }

      this.lastScrubRunAt = Date.now();
      return { scrubVerified, scrubCorrupt, bytesScrubbed, skipped: false };
    } finally {
      this.scrubRunning = false;
    }
  }

  start(): void {
    const hbTimer = setInterval(() => {
      void this.runHeartbeatCycle().catch(() => {});
    }, this.config.heartbeatIntervalMs);
    hbTimer.unref();

    const repairTimer = setInterval(() => {
      void this.runRepairCycle().catch(() => {});
    }, this.config.repairIntervalMs);
    repairTimer.unref();

    this.timers.push(hbTimer, repairTimer);

    const scrubAllowed =
      (this.config.scrubByteBudgetBytes ?? DEFAULT_SCRUB_BYTE_BUDGET_BYTES) > 0 &&
      (this.config.storageBackend !== 's3' || Boolean(this.config.allowS3Scrub));

    if (scrubAllowed) {
      const scrubTimer = setInterval(() => {
        void this.runScrubCycle().catch(() => {});
      }, this.config.scrubIntervalMs);
      scrubTimer.unref();
      this.timers.push(scrubTimer);
    }
  }

  stop(): void {
    for (const timer of this.timers) {
      clearInterval(timer);
    }
    this.timers = [];
  }
}
