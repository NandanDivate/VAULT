# Vault — Secure Distributed File Storage

Zero-knowledge, end-to-end encrypted distributed file storage. Files are split into 4 MiB chunks, padded to 64 KiB granularity, and encrypted in the browser with AES-256-GCM before leaving your device. The coordinator API stores metadata in PostgreSQL and replicates encrypted chunks across 6 storage nodes (3 replicas per chunk, tolerating any 2 simultaneous node failures).

## Architecture

```
Browser (React + Web Crypto + Argon2id Web Worker)
   │  HTTPS (strict CSP, HttpOnly/Secure/SameSite=Strict cookie)
   ▼
Caddy Reverse Proxy (publishes :80 / :443 only)
   │  serves web/dist & proxies /api/*
   ▼
Coordinator API (Fastify + PostgreSQL)   ◄─── internal network only
   │  per-node bearer secret + SHA-256 verified writes
   ▼
Storage Nodes 1–6 (Fastify + local volume) ◄─── internal network only
```

## Quick Start (Docker Compose)

1. Generate fresh random secrets into `.env`:
   ```sh
   ./scripts/setup.sh
   ```
2. Build and start the full stack:
   ```sh
   docker compose up --build
   ```
3. Open `https://localhost` in your browser and accept Caddy's local self-signed TLS certificate (`tls internal`).

> Only the `proxy` container exposes ports (`80`, `443`). PostgreSQL and `node1`–`node6` stay on the private Docker `internal` network. For a public domain with automatic Let's Encrypt TLS, mount [Caddyfile.prod](Caddyfile.prod) instead of `Caddyfile` and set `VAULT_DOMAIN` + `PUBLIC_ORIGIN=https://<your-domain>`.

## Local Development & Tests

### Without Docker (Windows / macOS / Linux)

Generate `.env` on Windows PowerShell (optional, for Docker later):
```powershell
.\scripts\setup.ps1
```

Build and run the full stack locally (6 Fastify storage nodes + persisted PostgreSQL WASM + coordinator API + strict-CSP web proxy on `http://127.0.0.1:4173`):
```sh
npm ci
npm run build
npm run dev:local
```

> `dev:local` runs over plain HTTP (`secureCookies: false`) with data persisted in `.local-vault/` (gitignored). Use Docker Compose + Caddy for HTTPS production-like operation.

### Automated Tests

```sh
npm run ci          # runs typecheck + build + Vitest unit/cluster integration tests
```

Run the Playwright browser E2E test against a running instance:

```sh
npx playwright install chromium
VAULT_E2E_URL=https://localhost npm run test:e2e
```

## Chaos Testing

Exercise node outages and on-disk replica corruption against the running Compose stack:

```sh
./scripts/chaos.sh status
./scripts/chaos.sh kill node1 node2      # stop 2 nodes; downloads still succeed
./scripts/chaos.sh restore node1 node2   # bring nodes back; repair restores 3 replicas
./scripts/chaos.sh corrupt node1         # flip a byte in a replica; scrub/download/repair fixes it
```

## Configuration

All limits and intervals live in `.env` (see `.env.example`):

| Variable | Default | Description |
| --- | --- | --- |
| `MAX_FILE_SIZE_BYTES` | `104857600` (100 MiB) | Maximum upload size |
| `USER_QUOTA_BYTES` | `1073741824` (1 GiB) | Per-user encrypted storage quota |
| `REPLICA_COUNT` | `3` | Target healthy replicas per chunk |
| `MIN_WRITE_REPLICAS` | `2` | Minimum confirmed replicas for chunk upload |
| `HEARTBEAT_INTERVAL_MS` | `5000` | Node health poll interval |
| `NODE_DEAD_AFTER_MS` | `30000` | Time without heartbeat before node marked dead |
| `REPAIR_INTERVAL_MS` | `10000` | Repair, delete-retry, and stale-upload GC interval |
| `SCRUB_INTERVAL_MS` | `60000` | Background replica integrity scrub interval |

## Backup and Restore

### Backup

Run the automated backup script (saves `postgres.dump`, `.env`, and `node1`–`node6` volume tarballs with `0600` permissions):
```sh
./scripts/backup.sh
```

Or run the commands manually:

1. **PostgreSQL database** (holds user auth hashes, wrapped keys, encrypted metadata, chunk manifests):
   ```sh
   docker compose exec -T postgres pg_dump -U vault -d vault -Fc > vault-db-$(date +%F).dump
   ```
2. **Environment secrets** (`.env` — store securely offline, never commit to git):
   ```sh
   cp .env vault-env-$(date +%F).bak
   chmod 600 vault-env-$(date +%F).bak
   ```
3. **Storage node volumes** (`node1_data` through `node6_data` — encrypted blobs only):
   ```sh
   for n in node1 node2 node3 node4 node5 node6; do
     docker run --rm -v vault_${n}_data:/data:ro -v "$PWD:/backup" alpine \
       tar czf "/backup/${n}-$(date +%F).tar.gz" -C /data .
   done
   ```

### Restore

1. Restore `.env` and bring up `postgres` first:
   ```sh
   docker compose up -d postgres
   ```
2. Restore the PostgreSQL dump:
   ```sh
   docker compose exec -T postgres pg_restore -U vault -d vault --clean --if-exists < vault-db-YYYY-MM-DD.dump
   ```
3. Restore each node volume:
   ```sh
   for n in node1 node2 node3 node4 node5 node6; do
     docker volume create vault_${n}_data
     docker run --rm -v vault_${n}_data:/data -v "$PWD:/backup:ro" alpine \
       tar xzf "/backup/${n}-YYYY-MM-DD.tar.gz" -C /data
   done
   ```
4. Start the full stack (`docker compose up -d`). Because each chunk has 3 replicas, the repair loop can even rebuild missing blobs if up to 2 node backups are lost.

## Features Included

- Registration with one-time recovery key and confirmation checkbox
- Login, logout, idle (30 min) and absolute (12 hr) sessions
- Client-side Argon2id key derivation in a Web Worker (`hash-wasm`)
- Upload with progress, retry-safe idempotent chunks, 0-byte to 100 MiB support
- Encrypted file list, verified download (aborts and saves nothing on error), delete with offline retry
- Password change (re-wraps vault key only; revokes old sessions)
- Account recovery with recovery key (issues new recovery key; revokes all sessions)

Not included: sharing, folders, previews, resumable uploads, mobile app.
