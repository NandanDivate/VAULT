# Vault

**Zero-knowledge, end-to-end encrypted file storage.**

Upload any file from your browser (0 bytes to 100 MiB). Your browser splits it into 4 MiB pieces, pads the last piece, and encrypts everything—including the filename, MIME type, and exact file size—before a single byte leaves your device. The server never sees your password, your keys, your filenames, or your file contents.

---

## Table of Contents

- [Who Is This For?](#who-is-this-for)
- [How It Works (Plain English)](#how-it-works-plain-english)
- [Features](#features)
- [Architecture](#architecture)
- [Security Summary & Honest Limits](#security-summary--honest-limits)
- [Tech Stack & Project Layout](#tech-stack--project-layout)
- [Quick Start](#quick-start)
  - [Option 1: Run Locally Without Docker](#option-1-run-locally-without-docker-fastest)
  - [Option 2: Run the Full 6-Node Docker Compose Stack](#option-2-run-the-full-6-node-docker-compose-stack)
  - [Option 3: Deploy Publicly for $0/Month](#option-3-deploy-publicly-for-0month)
- [Using Vault (For End Users)](#using-vault-for-end-users)
- [Testing & CI](#testing--ci)
- [Chaos Testing (Self-Hosted 6-Node Mode)](#chaos-testing-self-hosted-6-node-mode)
- [Configuration](#configuration)
- [Backup & Restore](#backup--restore)
- [More Documentation](#more-documentation)

---

## Who Is This For?

- **Everyday users** who want a private cloud drive where the hosting provider cannot read their files.
- **Developers and students** who want a clean, readable reference implementation of:
  - Client-side zero-knowledge cryptography (Argon2id in a Web Worker, HKDF, AES-256-GCM key wrapping, canonical AAD)
  - Distributed chunk storage with replication, heartbeats, integrity scrubbing, and automatic repair
  - Strict web security (`HttpOnly; Secure; SameSite=Strict` cookies, same-origin API proxy, strict CSP, rate limiting, CSRF `Origin` checks)
  - End-to-end testing with Vitest, live PostgreSQL 16, Docker Compose, and Playwright

---

## How It Works (Plain English)

1. **You enter your password.** Your browser runs **Argon2id** (64 MiB memory, 3 iterations) in a background Web Worker to derive a master key. Your password never leaves the browser.
2. **One master key splits into two.** Using **HKDF-SHA256**, the browser derives:
   - `authKey` — sent to the server only to prove who you are (the server hashes it again with Argon2id).
   - `kek` — stays strictly in browser memory to lock/unlock your personal `vaultKey`.
3. **Every file gets its own random key (`fileKey`).**
   - Your file is split into **4 MiB chunks**. The last chunk is zero-padded to the next multiple of **64 KiB** (minimum 64 KiB, so even 0-byte files are hidden inside a padded block).
   - Each chunk and metadata blob (`filename`, `mimeType`, exact `size`, `chunkCount`) is encrypted with **AES-256-GCM** using a fresh random 12-byte IV and canonical **Associated Authenticated Data (AAD)** binding it to the exact `fileId`, `chunkIndex`, and `totalChunks`.
   - `fileKey` is wrapped with your `vaultKey` (bound to `userId` and `fileId`).
4. **Encrypted chunks are stored safely.**
   - In **Docker Compose mode** (`STORAGE_BACKEND=nodes`): each chunk is replicated across **3 of 6 storage nodes** (upload succeeds at ≥ 2 confirmed; repair builds the 3rd). Nodes only see random 32-hex chunk IDs—never user IDs, file IDs, or filenames.
   - In **Cloud / S3 mode** (`STORAGE_BACKEND=s3`): each chunk is stored under `chunks/<32-hex-id>` in any S3-compatible bucket (such as **Neon Object Storage**, Cloudflare R2, Backblaze B2, or AWS S3).
5. **Downloading verifies everything first.** Every chunk is hash-checked, decrypted, AAD-verified, checked for valid zero padding, and trimmed back to the exact original size. If anything fails, the download aborts and saves nothing.

---

## Features

| Included | Not Included (by design) |
| --- | --- |
| Account registration with one-time recovery key (copy + `.txt` download) | File sharing links |
| Login, logout, 30-min idle / 12-hr absolute sessions | Folders |
| Chunked upload with progress, byte-identical retry, and **Cancel** | In-browser file previews |
| Client-side filename search & sorting (Newest / Name / Size) | Resumable uploads across page reloads |
| Encrypted rename (re-encrypts metadata only—chunks untouched) | Native mobile app |
| Verified download (forces `application/octet-stream`, never rendered in app origin) | Password reset without recovery key |
| Delete with asynchronous retry for offline storage nodes | |
| Password change (re-wraps `vaultKey` only—files not re-encrypted; revokes old sessions) | |
| Account recovery with recovery key (issues a new recovery key; revokes all sessions) | |
| Zero-byte files up to 100 MiB (configurable) | |
| Responsive flat, high-contrast UI (desktop & phone) | |

---

## Architecture

### Mode A: Self-Hosted 6-Node Cluster (`STORAGE_BACKEND=nodes`, default)

```text
Browser (React + Vite + Web Crypto + Argon2id Web Worker)
   │  HTTPS (strict CSP, HttpOnly; Secure; SameSite=Strict cookie)
   ▼
Caddy Reverse Proxy (publishes :80 / :443 only)
   │  serves web/dist & proxies /api/*
   ▼
Coordinator API (Fastify + PostgreSQL)        ◄── internal network only
   │  per-node bearer secret + SHA-256 verification
   ▼
Storage Nodes 1–6 (Fastify + local volumes)   ◄── internal network only
   (3 replicas per chunk, atomic write: temp → hash → fsync → rename)
```

### Mode B: Free Cloud Deployment (`STORAGE_BACKEND=s3`)

```text
Browser
   │  HTTPS (same-origin)
   ▼
Cloudflare Pages (serves web/dist + Functions proxy /api/*)
   │  preserves SameSite=Strict cookies & strict CSP
   ▼
Render Web Service (Fastify Coordinator API)
   ├── Neon PostgreSQL (accounts, sessions, wrapped keys, manifests)
   └── Neon Object Storage / S3 / R2 (private bucket, chunks/<32-hex-id>)
```

---

## Security Summary & Honest Limits

**Protections built in:**
- **No custom crypto** — uses Web Crypto API, `hash-wasm` (browser Argon2id), and `argon2` (server Argon2id).
- **In-memory keys only** — `CryptoKey` objects are marked non-extractable where possible and never written to `localStorage`, `sessionStorage`, `IndexedDB`, cookies, URLs, or logs. Reloading the page locks the vault.
- **Anti-tampering** — canonical length-prefixed AAD prevents swapping, reordering, truncating, or cross-user mixing of chunks, metadata, or wrapped keys.
- **Anti-enumeration & CSRF** — unknown emails return a deterministic HMAC-derived fake salt on `/auth/prelogin`; login/recovery run dummy Argon2id verification; state-changing endpoints enforce the `Origin` header; auth routes are rate-limited.
- **Tenant isolation** — every file and chunk route filters by `owner_id` and returns `404` for other users' files.
- **Strict headers** — `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'`, HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
- **Storage node safety** — separate bearer secret per node (`timingSafeEqual`), strict 32-hex chunk ID regex (no path traversal), atomic disk writes.

**Honest limitations (read before storing critical data):**
1. **A compromised server can serve malicious JavaScript** — because this is a web app, a malicious host could alter the JS sent to your browser to steal passwords or unwrapped keys.
2. **Metadata is partially visible** — while filenames, MIME types, and contents are encrypted, the server still sees email addresses, padded file sizes, chunk counts, timestamps, and IP addresses.
3. **PostgreSQL is a single point of failure** in the default Docker Compose setup (use managed Postgres or regular backups).
4. **6 nodes on one machine are not independent** — real fault tolerance requires separate physical machines/disks.
5. **Losing both password and recovery key is permanent.** There is no backdoor.

See [SECURITY.md](SECURITY.md) for the full threat model.

---

## Tech Stack & Project Layout

All packages use strict TypeScript with exact pinned dependency versions in `package-lock.json` (npm workspaces).

```text
.
├── shared/                 # Canonical AAD, Web Crypto helpers, chunking/padding, Zod schemas
├── api/                    # Fastify coordinator API, Postgres migrations, S3/R2 adapter, maintenance loops
│   └── migrations/         # 001_init.sql (auto-applied on startup)
├── node/                   # Fastify storage node service (atomic blob storage, bearer auth)
├── web/                    # React + Vite frontend, Argon2id Web Worker, strict CSP headers
├── functions/api/          # Cloudflare Pages Function same-origin /api/* proxy
├── e2e/                    # Playwright end-to-end browser tests
├── scripts/
│   ├── setup.sh / .ps1     # Generate fresh random secrets into .env
│   ├── run-local.mjs       # Run full 6-node stack locally WITHOUT Docker
│   ├── chaos.sh            # Stop/restart nodes and corrupt blobs for fault testing
│   └── backup.sh           # Back up Postgres dump, .env, and node volumes
├── compose.yaml            # Caddy + API + Postgres + node1–node6
├── Caddyfile / .prod       # Local TLS (internal) and production Let's Encrypt configs
├── render.yaml             # Render Blueprint for cloud API deployment
├── neon.ts                 # Neon infrastructure config (Postgres + Object Storage bucket)
└── .github/workflows/      # CI: build/typecheck/unit + live Postgres 16 + Docker/Playwright E2E
```

---

## Quick Start

### Option 1: Run Locally Without Docker (Fastest)

Runs **6 real Fastify storage nodes**, persisted **PostgreSQL WASM** (`@electric-sql/pglite`), the **coordinator API**, and a **strict-CSP web proxy** locally in one command:

```sh
git clone https://github.com/NandanDivate/VAULT.git
cd VAULT
npm ci
npm run build
npm run dev:local
```

Open **`http://127.0.0.1:4173`**.

> Local data is stored in `.local-vault/` (gitignored). Delete `.local-vault/` to reset completely. Note that `dev:local` runs over plain HTTP (`secureCookies: false`) for convenience—use Docker Compose or cloud deployment for HTTPS.

### Option 2: Run the Full 6-Node Docker Compose Stack

Requires Docker and Docker Compose (on Windows PowerShell, use `.\scripts\setup.ps1` instead of `./scripts/setup.sh`):

```sh
./scripts/setup.sh          # generates .env with fresh CSPRNG secrets (mode 600)
docker compose up --build
```

Open **`https://localhost`** and accept Caddy's self-signed `tls internal` certificate.

- Only the `proxy` container exposes ports (`80`, `443`).
- `postgres` and `node1`–`node6` stay on the private Docker `internal` network.
- For a public domain with automatic Let's Encrypt TLS, mount `Caddyfile.prod` instead of `Caddyfile` and set `VAULT_DOMAIN` + `PUBLIC_ORIGIN=https://<your-domain>`.

### Option 3: Deploy Publicly for $0/Month

Follow the step-by-step guide in **[DEPLOY_FREE.md](DEPLOY_FREE.md)** using:
- **Neon** (free PostgreSQL + private S3-compatible Object Storage bucket `vault-chunks`)
- **Render** (free Docker web service via `render.yaml`)
- **Cloudflare Pages** (free global HTTPS frontend + same-origin proxy `functions/api/[[path]].ts`)

---

## Using Vault (For End Users)

1. **Create an account**: Choose a password of at least **12 characters**.
2. **Save your recovery key**: Vault displays a one-time 64-character hex recovery key. Click **Download .txt** or **Copy key**, store it safely offline, check the confirmation box, and click **Complete registration**.
3. **Upload files**: Drop any file into the upload box (or tap **Choose file**). You'll see live encryption/upload progress and can hit **Cancel** anytime.
4. **Find & manage files**: Use the search box and sort dropdown to filter/sort locally, **Download** to verify and decrypt directly to disk, **Rename** to update the encrypted filename without re-uploading, or **Delete** permanently.
5. **Reloading locks the vault**: Because keys live only in memory, refreshing or closing the tab signs you out of decryption and asks for your password again.
6. **Change password / Recover account**:
   - In **Settings**, changing your password re-wraps your vault key (instant, no file re-encryption) and revokes old sessions.
   - If you forget your password, click **Recover account** on the login screen, enter your recovery key and a new password, and **save the new recovery key** issued to you.

---

## Testing & CI

Run the full local verification suite:

```sh
npm run ci          # builds all 4 workspaces, typechecks in strict mode, runs Vitest suite
```

What is tested:
- **`shared/src/crypto.test.ts`** — canonical AAD, HKDF separation, recovery key format/wrap/unwrap, padding boundaries, tamper rejection (swapped, reordered, truncated, modified ciphertext, non-zero padding).
- **`node/src/app.test.ts`** — atomic write/read/verify/delete, bearer auth rejection, path traversal rejection, SHA-256 mismatch rejection.
- **`api/src/auth.test.ts`** — register, stable fake prelogin salt, login, wrong password, logout, `Origin` check, password change & recovery revoking old sessions/keys, rate limiting (`429`), idle & absolute session timeouts.
- **`api/src/integration.test.ts`** — full 6-node cluster tests covering:
  - `0 B`, `1 B`, `4 MiB − 1`, `4 MiB`, `4 MiB + 1`, and `100 MiB` round-trips with identical SHA-256
  - Survival with **any 2 stopped nodes**
  - Corrupt replica detection, bypass, and automatic repair
  - All-replica corruption failure (`502`, nothing saved)
  - Tenant isolation (`404` for other users' list/read/write/rename/delete)
  - Zero plaintext marker, filename, or password leakage in DB, node volumes, or logs
  - Interrupted upload isolation & >24h stale upload cleanup
  - Offline delete retry when a storage node returns
  - Encrypted rename (`PATCH /files/:id/metadata`) and readiness probe (`GET /ready`)
- **`api/src/s3-node.test.ts`** — S3/R2/Neon Object Storage adapter (`put`/`get`/`verify`/`delete`, corruption detection, invalid chunk ID rejection).
- **`e2e/vault.spec.ts`** — Playwright Chromium test covering real Argon2id Web Worker registration, recovery key confirmation, upload, zero `localStorage`/`sessionStorage`, reload lock, login, SHA-256 download verification, mobile viewport (`390×844`), delete, and logout.

Run Playwright E2E locally:

```sh
npx playwright install chromium
VAULT_E2E_URL=http://127.0.0.1:4173 npm run test:e2e   # with `npm run dev:local` running
```

GitHub Actions (`.github/workflows/ci.yml`) runs three jobs on every push/PR:
1. `unit-and-build` — full build, strict typecheck, Vitest suite
2. `postgres-integration` — API & cluster tests against live `postgres:16-alpine`
3. `docker-and-e2e` — `setup.sh`, `docker compose config/build`, and Playwright Chromium E2E

---

## Chaos Testing (Self-Hosted 6-Node Mode)

Test fault tolerance and repair against a running Docker Compose stack:

```sh
./scripts/chaos.sh status                # container status and API health
./scripts/chaos.sh kill node1 node2      # stop 2 nodes; downloads still succeed
./scripts/chaos.sh restore node1 node2   # bring nodes back; repair restores 3 replicas
./scripts/chaos.sh corrupt node1         # flip a byte in a stored blob; scrub/download/repair fixes it
```

---

## Configuration

All limits and intervals are configured via environment variables (see [.env.example](.env.example)):

| Variable | Default | Description |
| --- | --- | --- |
| `STORAGE_BACKEND` | `nodes` | `nodes` (6 Fastify nodes) or `s3` (S3/R2/Neon Object Storage) |
| `MAX_FILE_SIZE_BYTES` | `104857600` (100 MiB) | Maximum upload size |
| `USER_QUOTA_BYTES` | `524288000` (500 MiB) | Per-user encrypted storage quota |
| `TOTAL_STORAGE_BYTES` | `5000000000` (5 GB) | Global shared pool cap (rounded to 100 MiB in UI; returns `507` when full) |
| `REPLICA_COUNT` | `3` (`1` for `s3`) | Target healthy replicas per chunk |
| `MIN_WRITE_REPLICAS` | `2` (`1` for `s3`) | Minimum confirmed replicas for upload |
| `HEARTBEAT_INTERVAL_MS` | `5000` | Node health poll interval |
| `NODE_DEAD_AFTER_MS` | `30000` | Time without heartbeat before marking node dead |
| `REPAIR_INTERVAL_MS` | `10000` | Repair, delete-retry, and stale-upload cleanup interval |
| `SCRUB_INTERVAL_MS` | `60000` | Periodic replica integrity scrub interval |
| `PUBLIC_ORIGIN` | `https://localhost` | Allowed `Origin` header(s) for CSRF checks (comma-separated) |
| `SECURE_COOKIES` | `true` | Set `false` only for plain-HTTP local dev |

When `STORAGE_BACKEND=s3`, also set: `S3_BUCKET`, `S3_REGION`, `S3_ENDPOINT`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, and `S3_FORCE_PATH_STYLE=true` (required for Neon Object Storage, R2, and MinIO).

Health endpoints on the API:
- `GET /health` — liveness + healthy/dead node counts
- `GET /ready` — readiness (`200` when DB responds and healthy nodes ≥ `MIN_WRITE_REPLICAS`, otherwise `503`)

---

## Backup & Restore

Run the automated backup script (saves `postgres.dump`, `.env`, and `node1`–`node6` volume tarballs with `0600` permissions):

```sh
./scripts/backup.sh
```

Or manually:

```sh
# 1. PostgreSQL dump
docker compose exec -T postgres pg_dump -U vault -d vault -Fc > vault-db-$(date +%F).dump

# 2. Environment secrets (store encrypted and offline—never commit)
cp .env vault-env-$(date +%F).bak && chmod 600 vault-env-$(date +%F).bak

# 3. Storage node volumes (encrypted blobs only)
for n in node1 node2 node3 node4 node5 node6; do
  docker run --rm -v vault_${n}_data:/data:ro -v "$PWD:/backup" alpine \
    tar czf "/backup/${n}-$(date +%F).tar.gz" -C /data .
done
```

Restore:

```sh
docker compose up -d postgres
docker compose exec -T postgres pg_restore -U vault -d vault --clean --if-exists < vault-db-YYYY-MM-DD.dump
for n in node1 node2 node3 node4 node5 node6; do
  docker volume create vault_${n}_data
  docker run --rm -v vault_${n}_data:/data -v "$PWD:/backup:ro" alpine \
    tar xzf "/backup/${n}-YYYY-MM-DD.tar.gz" -C /data
done
docker compose up -d
```

Because each chunk has 3 replicas in `nodes` mode, the repair loop can rebuild missing blobs even if up to 2 node backups are lost.

---

## More Documentation

- **[DEPLOY_FREE.md](DEPLOY_FREE.md)** — step-by-step free cloud deployment (Neon + Render + Cloudflare Pages)
- **[LEARN.md](LEARN.md)** — beginner-friendly deep dive + 15 interview questions and answers
- **[SECURITY.md](SECURITY.md)** — cryptographic design, web defenses, threat model, and known limits
- **[DECISIONS.md](DECISIONS.md)** — every architectural decision made while building Vault
- **[BUILD_REPORT.md](BUILD_REPORT.md)** — build log and original verification results
