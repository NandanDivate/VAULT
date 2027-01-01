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
- [Security Documentation](#security-documentation)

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

![Vault Zero-Knowledge Key and File Encryption Flow](docs/crypto-flow.svg)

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
   - In **Cloud / S3 mode** (`STORAGE_BACKEND=s3` + `S3_BACKENDS_JSON`): each chunk is replicated across **3 independent S3-compatible backends**—**Neon Object Storage (`s3`)**, **Cloudflare R2 (`r2`)**, and **Backblaze B2 (`b2`)**—with `REPLICA_COUNT=3` and `MIN_WRITE_REPLICAS=2`. Uploads and downloads continue working with any one backend offline, and background repair copies existing/under-replicated chunks across backends. Backends only see random 32-hex chunk IDs (`chunks/<id>`).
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

![Vault System Architecture](docs/architecture.svg)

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
   └── 3 Independent S3 Backends (REPLICA_COUNT=3, MIN_WRITE_REPLICAS=2)
       ├── s3: Neon Object Storage  (chunks/<32-hex-id>)
       ├── r2: Cloudflare R2        (chunks/<32-hex-id>)
       └── b2: Backblaze B2         (chunks/<32-hex-id>)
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
- **Proxy IP anti-spoofing** — Fastify never uses `trustProxy: true`. Behind Caddy, `TRUSTED_PROXIES` restricts forwarding trust to explicit internal CIDRs; behind Cloudflare Pages + Render, `functions/api/[[path]].ts` strips client-sent forwarding headers and authenticates Cloudflare's `CF-Connecting-IP` using `PROXY_SHARED_SECRET`. Direct requests to Render ignore spoofed forwarding headers.
- **Registration controls** — `REGISTRATION_ENABLED=false` closes open signups (`403`), and `MAX_ACCOUNTS` caps total accounts atomically.
- **Bounded integrity scrubbing** — full-blob scrubbing runs at most once per day (`SCRUB_INTERVAL_MS=86400000`) with a per-cycle byte budget (`SCRUB_BYTE_BUDGET_BYTES`), while downloads always verify full SHA-256 hashes.
- **Zero-knowledge privacy** — see [SECURITY.md](SECURITY.md) for the full cryptographic design and threat model.

**Honest limitations (read before storing critical data):**
1. **A compromised server can serve malicious JavaScript** — because this is a web app, a malicious host could alter the JS sent to your browser to steal passwords or unwrapped keys.
2. **Metadata is partially visible** — while filenames, MIME types, and contents are encrypted, the server still sees email addresses, padded file sizes, chunk counts, timestamps, and IP addresses.
3. **The coordinator API and PostgreSQL database are still single points of failure** — even when chunks are replicated across 3 independent S3 providers (Neon, R2, B2) or 6 storage nodes, the API coordinator and PostgreSQL database are single points of failure in the default deployments. If the database is lost without a backup, wrapped keys and chunk manifests are lost even though encrypted blobs remain intact.
4. **6 nodes on one machine are not independent** — real fault tolerance requires separate physical machines/disks.
5. **Losing both password and recovery key is permanent.** There is no backdoor.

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

Deploy publicly for \$0/month using:
- **Neon** (free PostgreSQL + private S3-compatible Object Storage bucket `vault-chunks`, declared in `neon.ts`)
- **Render** (free Docker web service via `render.yaml` with `STORAGE_BACKEND=s3`)
- **Cloudflare Pages** (free global HTTPS frontend + same-origin proxy `functions/api/[[path]].ts` with `API_ORIGIN` pointing to Render, and `PUBLIC_ORIGIN` on Render set to your `*.pages.dev` URL)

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
| `SCRUB_INTERVAL_MS` | `86400000` (24 h) | Minimum interval between full-blob scrub cycles (at most daily) |
| `SCRUB_BYTE_BUDGET_BYTES` | `104857600` (`0` for `s3`) | Max bytes read per scrub cycle (`0` disables background scrubbing; downloads still verify SHA-256) |
| `REGISTRATION_ENABLED` | `true` | Set `false` to disable open registration (`403`) |
| `MAX_ACCOUNTS` | `50` | Atomic cap on total accounts (`0` = unlimited) |
| `ADMIN_EMAILS` | *(empty)* | Comma-separated owner email(s) allowed to view the hidden owner status panel (`/admin/*` returns `404` to everyone else) |
| `TRUSTED_PROXIES` | *(empty)* | Explicit trusted proxy IPs/CIDRs (e.g. Caddy's Docker network; never `trustProxy: true`) |
| `PROXY_SHARED_SECRET` | *(unset)* | Shared secret (≥ 32 chars) between Cloudflare Pages Function and Render API |
| `PUBLIC_ORIGIN` | `https://localhost` | Allowed `Origin` header(s) for CSRF checks (comma-separated) |
| `SECURE_COOKIES` | `true` | Set `false` only for plain-HTTP local dev |

When `STORAGE_BACKEND=s3`, configure **`S3_BACKENDS_JSON`** as a list of independent S3-compatible backends (each reading its bucket, endpoint, region, and credentials from environment variables)—for example `s3` (Neon Object Storage), `r2` (Cloudflare R2), and `b2` (Backblaze B2) with `REPLICA_COUNT=3` and `MIN_WRITE_REPLICAS=2`. For the single-backend free deployment, `render.yaml` uses the single Neon `s3` backend (`S3_BUCKET`, `S3_ENDPOINT`, `S3_REGION`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `REPLICA_COUNT=1`, `MIN_WRITE_REPLICAS=1`).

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

## Security Documentation

See **[SECURITY.md](SECURITY.md)** for the full cryptographic specification, proxy/header defenses, threat model, and known limitations (including coordinator and database single points of failure).

---

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE). Anyone who modifies Vault and runs it as a network service must release their modified source code under the same license.
