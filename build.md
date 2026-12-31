# BUILD.md: Secure Distributed File Storage

## 0. Instructions to the coding agent

You are building this whole project from this file. Work through all milestones in section 12 without waiting for approval.

- If something is unspecified, pick the simplest secure option and record it in `DECISIONS.md`.
- Do not change the cryptography in section 4. If it cannot be implemented as written, stop and report why.
- Never write your own cryptographic primitives. Use Web Crypto, `hash-wasm` (browser Argon2id) and `argon2` (server).
- A milestone is done only when its tests pass. Never delete, skip or weaken a test to make it pass.
- Commit after each milestone. Pin exact dependency versions and commit the lockfile.
- No secrets in git. Generate them with a setup script into `.env`.
- Ask before spending money, creating cloud accounts, deploying publicly or deleting anything outside this project.

## 1. Product

A web app where a user uploads a file of any type. The browser splits and encrypts it, and the server stores the encrypted chunks across several storage nodes. Only that user can list, decrypt and download it.

Features: register, login, logout, upload with progress, file list, download, delete, change password, recover account with a recovery key.

Not included: sharing, folders, previews, resumable uploads, mobile app.

Maximum file size: 100 MiB (one config value). Zero-byte files must work.

## 2. Stack

- TypeScript (strict) everywhere, npm workspaces: `web/`, `api/`, `node/`, `shared/`
- Web: React, Vite
- Coordinator API: Node.js LTS, Fastify, Zod validation
- Database: PostgreSQL with migrations
- Storage node: small Fastify service writing to its own volume
- Reverse proxy: Caddy, serving `https://localhost` and the web build
- Docker Compose: proxy, api, postgres, node1 to node6
- Tests: Vitest, Playwright

Only the proxy publishes a port. Postgres and storage nodes stay on the internal network.

## 3. Architecture

Browser → Caddy → API → storage nodes. The API also talks to PostgreSQL.

The browser never talks to storage nodes. Plaintext files, filenames, passwords and unwrapped keys never reach the server.

## 4. Cryptography (mandatory)

All random values come from `crypto.getRandomValues`. All encryption is AES-256-GCM with a 128-bit tag and a fresh random 12-byte IV, stored as `IV || ciphertext || tag`.

AAD is a canonical byte encoding defined once in `shared/`: a version label, then fixed-width fields.

### 4.1 Account keys

- Password: at least 12 characters.
- `salt` = 16 random bytes, per user.
- `master` = Argon2id(password, salt, memory 64 MiB, iterations 3, parallelism 1, 32 bytes). Run it in a Web Worker. Store the parameters with the user.
- `authKey` = HKDF-SHA256(master, info `fs/v1/auth`)
- `kek` = HKDF-SHA256(master, info `fs/v1/kek`)
- `vaultKey` = 32 random bytes, created at registration.
- `wrappedVaultKey` = GCM(kek, vaultKey, AAD `fs/v1/vault` + userId)

The server receives `authKey`, never the password, and stores only a server-side Argon2id hash of it.

### 4.2 Recovery

- `recoveryKey` = 32 random bytes, shown once at registration. The user must confirm they saved it.
- From it derive, with HKDF, `recoveryKek` (info `fs/v1/recovery-kek`) and `recoveryAuth` (info `fs/v1/recovery-auth`).
- Store `GCM(recoveryKek, vaultKey, AAD fs/v1/recovery + userId)` and a hash of `recoveryAuth`.
- Recovery: prove `recoveryAuth`, unwrap the vault key, set a new password, issue a new recovery key, revoke all sessions.
- Password change: re-derive and re-wrap the vault key only. Files are not re-encrypted.

### 4.3 File encryption

- `fileId` = random UUID from the client. The server rejects duplicates.
- `fileKey` = 32 random bytes, new for every upload attempt.
- Split into 4 MiB plaintext chunks. Pad the last chunk with zeros to the next multiple of 64 KiB (minimum 64 KiB).
- Chunk AAD: `fs/v1/chunk`, fileId, chunk index (uint32), total chunks (uint32).
- Metadata (filename, MIME type, exact size, chunk count) is encrypted with `fileKey`, AAD `fs/v1/meta` + fileId.
- `wrappedFileKey` = GCM(vaultKey, fileKey, AAD `fs/v1/filekey` + userId + fileId)
- A retry resends the identical encrypted bytes.

### 4.4 Download

Verify and decrypt every chunk, check the index and count, then trim the padding using the encrypted size. If anything fails, abort and save nothing.

### 4.5 Key handling

Keys live only in memory, as non-extractable `CryptoKey` objects where possible. Never put them in localStorage, sessionStorage, IndexedDB, cookies, URLs or logs. A page reload requires login again.

## 5. Authentication and web security

- `POST /auth/prelogin` returns the salt and KDF parameters. For unknown emails return a stable fake salt made with HMAC and a server secret.
- Sessions: 32 random bytes in a `HttpOnly; Secure; SameSite=Strict` cookie. Store only its SHA-256. Idle timeout 30 minutes, absolute 12 hours.
- Check the `Origin` header on all state-changing requests.
- Rate limit prelogin, login, register and recovery.
- Every file and chunk route checks ownership. Return 404 for other users' files.
- Strict CSP: self only, plus `'wasm-unsafe-eval'` for Argon2. No third-party scripts, fonts or analytics.
- Add HSTS, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`.
- Treat decrypted filenames as untrusted text. Downloaded content is never rendered in the app's origin.

## 6. Database

- `users`: id, email, salt, kdf_params, auth_hash, wrapped_vault_key, recovery_wrapped_key, recovery_auth_hash, created_at
- `sessions`: token_hash, user_id, created_at, last_seen, expires_at
- `files`: id, owner_id, status (pending, ready, deleting), chunk_count, wrapped_file_key, encrypted_metadata, created_at
- `chunks`: id (random 128-bit), file_id, chunk_index, size, sha256; unique (file_id, chunk_index)
- `nodes`: id, url, last_heartbeat, status
- `replicas`: chunk_id, node_id, status, verified_at

## 7. API

- `POST /auth/register`, `/auth/prelogin`, `/auth/login`, `/auth/logout`
- `POST /auth/password`, `/auth/recovery/start`, `/auth/recovery/finish`
- `POST /files` creates a pending file
- `PUT /files/:id/chunks/:index` takes raw bytes and a SHA-256 header; idempotent
- `POST /files/:id/complete` checks every chunk is present
- `GET /files`, `GET /files/:id`, `GET /files/:id/chunks/:index`, `DELETE /files/:id`

Enforce body size, chunk count and a per-user quota (default 1 GiB).

## 8. Storage nodes

- `PUT`, `GET`, `DELETE /blobs/:chunkId`, `GET /blobs/:chunkId/verify`, `GET /health`
- Authenticate the API with a separate secret per node.
- Accept only 32 hex characters as a chunk ID (no path traversal).
- Write to a temp file, verify SHA-256, fsync, then rename.
- Nodes receive no user IDs, filenames or file IDs.

## 9. Placement, fault tolerance, repair

- 3 replicas per chunk on 3 different nodes, favouring the least used.
- An upload of a chunk succeeds with at least 2 confirmed replicas; repair creates the third.
- Nodes heartbeat every 5 seconds and are marked dead after 30.
- On download, verify the hash and fall back to another replica if it is missing or wrong.
- A repair loop replaces dead or corrupt replicas from a verified copy and removes extras when a node returns.
- A periodic scrub verifies stored replicas.
- Deletes are retried until offline nodes confirm. Remove pending uploads older than 24 hours.

## 10. UI

Screens: register (with recovery key), login, recovery, file list with upload, settings (change password). Show progress, clear errors and a warning that losing both password and recovery key loses the files. It must work on a phone screen.

## 11. Required tests

1. Files of 0 bytes, 1 byte, 4 MiB − 1, 4 MiB, 4 MiB + 1 and 100 MiB round-trip with identical SHA-256.
2. With any 2 nodes stopped, a previously uploaded file still downloads identically.
3. A corrupted replica is detected, bypassed and repaired.
4. With all replicas of a chunk corrupted, download fails and saves nothing.
5. Swapped, reordered, truncated or modified ciphertext fails to decrypt.
6. User B cannot list, read, overwrite or delete user A's files.
7. A marker string in the test file, its filename and the password do not appear in the database, node volumes or logs.
8. Password change and recovery keep old files readable; old password and sessions stop working.
9. Wrong password fails; rate limiting triggers.
10. An interrupted upload never appears as ready.

## 12. Milestones

1. Monorepo, Docker Compose, CI script
2. Shared crypto module with unit tests
3. Database and authentication
4. Storage nodes
5. Chunk upload, download, delete
6. Heartbeat, repair, scrub
7. Web UI
8. All tests in section 11, plus `scripts/chaos.sh` to kill and corrupt nodes
9. Documentation

## 13. Definition of done

- A clean clone runs with `./scripts/setup.sh && docker compose up --build`.
- `npm test` and the end-to-end tests pass.
- `README.md`: setup, usage, backup and restore of the database and volumes.
- `SECURITY.md`: threat model and these limits: a compromised server can serve malicious JavaScript; the server sees sizes, chunk grouping and access times; the database is a single point of failure; nodes on one machine are not independent.
- `LEARN.md`: a plain-English explanation of the design for a beginner, with 15 likely interview questions and answers.
- `BUILD_REPORT.md`: what was built, actual test output, anything incomplete or deviating. Do not claim a test passed unless you ran it.
