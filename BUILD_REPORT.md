# BUILD_REPORT.md

## Summary

Vault (Secure Distributed File Storage) has been implemented end-to-end across all four npm workspaces (`shared/`, `node/`, `api/`, `web/`), Docker Compose configuration, Caddy reverse proxy, operational scripts (`scripts/setup.sh`, `scripts/chaos.sh`), CI workflow (`.github/workflows/ci.yml`), automated tests (Vitest + Playwright spec), and documentation (`DECISIONS.md`, `README.md`, `SECURITY.md`, `LEARN.md`).

All dependency versions are pinned exactly (no `^` or `~`) with a committed `package-lock.json`. No secrets are committed to git.

## What Was Built

- **`shared/` (`@vault/shared`)**: Constants, strict Zod API schemas, encoding/SHA-256/recovery-key helpers, canonical length-prefixed AAD encoding (`fs/v1/vault`, `fs/v1/recovery`, `fs/v1/filekey`, `fs/v1/meta`, `fs/v1/chunk`), Web Crypto AES-256-GCM (128-bit tag, 12-byte random IV), HKDF-SHA256 derivation, key wrapping, 4 MiB chunking, 64 KiB padding (minimum 64 KiB for 0-byte files) with zero-byte verification on unpad.
- **`node/` (`@vault/node`)**: Fastify storage node service with per-node bearer auth (`timingSafeEqual`), strict 32-hex chunk ID validation (path traversal prevention), `PUT`/`GET`/`DELETE /blobs/:chunkId`, `GET /blobs/:chunkId/verify`, `GET /health`, and atomic writes (temp file → SHA-256 verification → `fsync` → `rename`).
- **`api/` (`@vault/api`)**: Fastify coordinator API with PostgreSQL migrations (`api/migrations/001_init.sql`), server-side Argon2id hashing (`argon2`), deterministic HMAC fake salt on unknown prelogin emails, `HttpOnly; Secure; SameSite=Strict` SHA-256 hashed sessions (30 min idle / 12 hr absolute timeout), `Origin` header CSRF checks, sliding-window rate limiting, file/chunk ownership enforcement (returns `404`), idempotent chunk uploads requiring ≥ 2 of 3 confirmed replicas favoring least-used healthy nodes, quota enforcement, verified fallback downloads, asynchronous offline-safe deletes, stale (>24h) pending upload cleanup, heartbeat (5s / 30s dead), repair (including over-replication cleanup when a node returns), and periodic scrub loop.
- **`web/` (`@vault/web`)**: Responsive React + Vite UI (no third-party scripts, fonts, or analytics; compatible with strict CSP including `'wasm-unsafe-eval'`). Argon2id runs in a dedicated Web Worker via `hash-wasm`. In-memory non-extractable `CryptoKey` handling only (page reload locks vault). Screens: Register (with one-time recovery key and confirmation checkbox), Login, Recovery, Files (quota bar, upload with progress & byte-identical retry, verified download forcing `application/octet-stream`, delete), and Settings (change password).
- **Infrastructure & Scripts**: `compose.yaml` (Caddy proxy publishing ports 80/443 only; internal network for `postgres`, `api`, and `node1`–`node6`), `Caddyfile` (`tls internal`, strict CSP, HSTS, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`), `api/Dockerfile`, `node/Dockerfile`, `web/Dockerfile`, `scripts/setup.sh`, `scripts/chaos.sh`, `.github/workflows/ci.yml`.
- **Tests**:
  - `shared/src/crypto.test.ts` (canonical AAD, HKDF separation, recovery wrap/unwrap, padding boundaries, tamper rejection for swapped/reordered/truncated/modified ciphertext).
  - `node/src/app.test.ts` (atomic write/read/verify/delete, auth rejection, path traversal rejection, checksum mismatch).
  - `api/src/auth.test.ts` (register, stable fake prelogin salt, login, wrong password, logout, Origin check, password change & recovery revoking old sessions/keys, rate limiting 429, idle & absolute session timeout).
  - `api/src/integration.test.ts` (full 6-node HTTP cluster + real PostgreSQL WASM via `@electric-sql/pglite` running `api/migrations/001_init.sql`): covers 0 B, 1 B, 4 MiB − 1, 4 MiB, 4 MiB + 1, and 100 MiB round-trips, 2-node outage survival, corrupt replica detection/bypass/repair, all-replica corruption failure (502), tenant isolation (404), zero plaintext marker/filename/password leakage in DB/node volumes/logs, password change & recovery keeping files readable, interrupted upload isolation & >24h cleanup, and offline delete retry.
  - `e2e/vault.spec.ts` (Playwright browser E2E test covering register + recovery confirmation, upload, zero `localStorage`/`sessionStorage`, reload locks vault, login, download SHA-256 verification, mobile viewport, delete, logout).

## Actual Command Output (`npm run ci`)

Executed on Windows (`node v24.18.0`, `npm 11.16.0`):

```text
> vault@1.0.0 ci
> npm run typecheck && npm run build && npm test

> @vault/shared@1.0.0 typecheck  -> tsc -p tsconfig.json --noEmit (exit 0)
> @vault/node@1.0.0 typecheck    -> tsc -p tsconfig.json --noEmit (exit 0)
> @vault/api@1.0.0 typecheck     -> tsc -p tsconfig.json --noEmit (exit 0)
> @vault/web@1.0.0 typecheck     -> tsc -p tsconfig.json --noEmit (exit 0)

> @vault/shared@1.0.0 build      -> tsc -p tsconfig.json (exit 0)
> @vault/node@1.0.0 build        -> tsc -p tsconfig.json (exit 0)
> @vault/api@1.0.0 build         -> tsc -p tsconfig.json (exit 0)
> @vault/web@1.0.0 build         -> vite build (exit 0)
  dist/index.html                          0.47 kB | gzip:  0.30 kB
  dist/assets/argon2.worker-BNtGd1OL.js   29.28 kB
  dist/assets/index-BQXVTaZg.css           6.32 kB | gzip:  2.01 kB
  dist/assets/index-DrNUkq0V.js          308.80 kB | gzip: 90.76 kB

> vitest run

 ✓ shared/src/crypto.test.ts (7 tests) 340ms
 ✓ node/src/app.test.ts (2 tests) 495ms
 ✓ api/src/auth.test.ts (3 tests) 7360ms
 ✓ api/src/integration.test.ts (3 tests) 17926ms
   ✓ round-trips 0B, 1B, 4MiB-1, 4MiB, 4MiB+1, and 100MiB files with identical SHA-256  13501ms
   ✓ survives any 2 stopped nodes, detects/bypasses/repairs corruption, and fails when all replicas corrupt  2185ms
   ✓ enforces tenant isolation, zero plaintext leakage, interrupted uploads, offline deletes, and password/recovery access  2238ms

 Test Files  4 passed (4)
      Tests  15 passed (15)
   Duration  19.91s
```

## Not Executed / Environment Deviations

1. **Docker Compose stack (`./scripts/setup.sh && docker compose up --build` and `./scripts/chaos.sh`)**:
   - **Not run** because neither `docker` nor POSIX `bash`/`sh` is installed on this Windows host. All Compose files, Dockerfiles, `Caddyfile`, `scripts/setup.sh`, and `scripts/chaos.sh` are created and ready for a Docker-capable Linux/macOS/WSL host.
2. **Playwright browser E2E (`npm run test:e2e`)**:
   - **Not run** because Playwright Chromium browser binaries are not installed in this environment (`%LOCALAPPDATA%\ms-playwright` does not exist) and Docker is unavailable to run the full HTTPS Caddy stack. The test suite is ready at `e2e/vault.spec.ts` (`npx playwright install chromium && VAULT_E2E_URL=https://localhost npm run test:e2e`).
3. **PostgreSQL in Vitest integration tests**:
   - Tests executed against real PostgreSQL compiled to WebAssembly (`@electric-sql/pglite`) using the exact `api/migrations/001_init.sql` schema, because no local PostgreSQL daemon or Docker is installed on this host. Production uses `pg` (`node-postgres`).
4. **Server-side Argon2id cost in unit/integration tests**:
   - Production defaults remain Argon2id `memoryCost: 65536` (64 MiB), `timeCost: 3`, `parallelism: 1`. Only the automated Vitest harness (`api/src/test-helpers.ts`) overrides server-side test Argon2id parameters to `8192 KiB / timeCost 1` to keep the suite fast while exercising the real `argon2` code path.
5. **Pinned dependency note**:
   - Used stable major versions (`typescript 5.9.3`, `zod 3.25.76`, `vite 6.4.6`, `vitest 3.2.7`, `@vitejs/plugin-react 4.7.0`, `@types/node 24.19.5`) alongside current `fastify 5.12.10`, `@fastify/cookie 11.1.6`, `pg 8.23.1`, `argon2 0.45.3`, `hash-wasm 4.13.0`, `react 19.3.1`, `react-dom 19.3.1`, `@electric-sql/pglite 0.6.4`, `@playwright/test 1.66.1`.
   - `npm install` reported 4 audit findings in transitive dev dependencies (not investigated with `--force` to avoid breaking pinned versions).
