# SECURITY.md

## Security Goals

Vault ensures that plaintext files, filenames, MIME types, exact file sizes, passwords, and unwrapped encryption keys never reach the coordinator API, PostgreSQL database, or storage backends.

## Cryptographic Design

- **Randomness**: All salts, IVs, keys, UUIDs, session tokens, and chunk IDs use `crypto.getRandomValues` / CSPRNG.
- **AEAD**: AES-256-GCM with 128-bit tags and fresh random 12-byte IVs, encoded as `IV || ciphertext || tag`.
- **Domain Separation**: Every encryption operation binds a canonical length-prefixed AAD (`shared/src/aad.ts`):
  - Vault key wrap: `fs/v1/vault` + `userId`
  - Recovery key wrap: `fs/v1/recovery` + `userId`
  - File key wrap: `fs/v1/filekey` + `userId` + `fileId`
  - File metadata: `fs/v1/meta` + `fileId`
  - File chunks: `fs/v1/chunk` + `fileId` + `chunkIndex` (uint32BE) + `totalChunks` (uint32BE)
- **Password KDF**: Client-side Argon2id (64 MiB, 3 iterations, parallelism 1, 32 bytes) inside a Web Worker. Only the HKDF-derived `authKey` reaches the server, where it is Argon2id-hashed again before storage.
- **Key Wrapping & Rotation**: Files use unique random per-file keys (`fileKey`) wrapped by a random `vaultKey`. Password changes and recovery only re-wrap `vaultKey`, never re-encrypting stored chunks.
- **Padding**: Final chunk is zero-padded to the next 64 KiB multiple (minimum 64 KiB for 0-byte files) and strictly verified (all padding bytes must be zero) on download.
- **In-Memory Keys**: Keys live strictly in memory as non-extractable `CryptoKey` objects where possible. Nothing is stored in `localStorage`, `sessionStorage`, `IndexedDB`, cookies, URLs, or logs.

## Storage Distribution & Integrity

- **Self-hosted mode (`STORAGE_BACKEND=nodes`)**: 6 independent Fastify storage nodes with per-node bearer secrets (`timingSafeEqual`), strict 32-hex chunk ID validation (no path traversal), and atomic writes (temp file → SHA-256 verification → `fsync` → `rename`).
- **Multi-backend S3 mode (`STORAGE_BACKEND=s3` + `S3_BACKENDS_JSON`)**: Replicates chunks across independent S3-compatible providers—configured for **Neon Object Storage (`s3`)**, **Cloudflare R2 (`r2`)**, and **Backblaze B2 (`b2`)**—with `REPLICA_COUNT=3` and `MIN_WRITE_REPLICAS=2`.
  - Uploads and downloads continue working with any one backend unavailable.
  - Background repair copies under-replicated or existing single-backend chunks to the remaining healthy backends.
  - Storage backends receive only random 32-hex chunk IDs (`chunks/<id>`), never user IDs, file IDs, or filenames.
- **Full-blob scrubbing & download verification**:
  - Background scrubbing runs **at most once per day** (`SCRUB_INTERVAL_MS=86400000`) and stops once `SCRUB_BYTE_BUDGET_BYTES` is reached (default `100 MiB` in self-hosted `nodes` mode; **`0` / disabled** in `s3` mode to avoid cloud egress charges, since S3 providers perform internal checksumming).
  - Every download still verifies the full SHA-256 hash and AES-256-GCM tag of every chunk, bypassing corrupt replicas and triggering repair.

## Web, Proxy & API Defenses

- **Proxy IP anti-spoofing (no `trustProxy: true`)**:
  - Fastify never uses `trustProxy: true`.
  - Behind **Caddy**, `TRUSTED_PROXIES` restricts forwarding trust to explicit internal CIDRs, walking `X-Forwarded-For` right-to-left so client-sent spoofs are ignored.
  - Behind **Cloudflare Pages + Render**, `functions/api/[[path]].ts` strips client-sent forwarding headers, attaches Cloudflare's authentic `CF-Connecting-IP` as `X-Vault-Client-IP`, and authenticates with `PROXY_SHARED_SECRET` (`timingSafeEqual`).
  - Direct requests to Render with forged `X-Forwarded-For` or `X-Vault-Client-IP` headers (missing/invalid `PROXY_SHARED_SECRET`) ignore those headers and fall back to the TCP socket address.
- **Registration Controls**: `REGISTRATION_ENABLED=false` disables open signups (`403`), and `MAX_ACCOUNTS` enforces a hard atomic cap on total accounts inside a PostgreSQL transaction (`pg_advisory_xact_lock`).
- **Session Cookies**: 32 random bytes stored only as SHA-256 in PostgreSQL; cookie flags `HttpOnly; Secure; SameSite=Strict`. Idle timeout 30 minutes; absolute timeout 12 hours.
- **CSRF**: `Origin` header verified on all state-changing requests (`POST`, `PUT`, `DELETE`, `PATCH`).
- **Account Enumeration**: `POST /auth/prelogin` returns a deterministic HMAC-derived fake salt for unknown emails. Login and recovery execute a dummy Argon2id verify on unknown emails.
- **Rate Limiting**: Sliding-window rate limiting on `/auth/prelogin`, `/auth/login`, `/auth/register`, and `/auth/recovery/*`.
- **Ownership Enforcement**: Every file and chunk route scopes queries by `owner_id` and returns `404` for other users' files.
- **Headers & CSP**: Strict Content Security Policy (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'`), HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
- **Untrusted Content**: Decrypted filenames are rendered only as plain text nodes and sanitized before download. Downloaded files are triggered as `application/octet-stream` blobs and never rendered inside the app's origin.
- **Global & Per-User Quotas**: Per-user cap (`USER_QUOTA_BYTES`, default 500 MiB) and global shared pool cap (`TOTAL_STORAGE_BYTES`, default 5 GB, rounded to the nearest 100 MiB in the UI and returning `507` when full).
- **Schema Validation**: Uses patched `zod@4.6.7`.

## Threat Model & Known Limitations

Be explicit about what Vault **cannot** protect against:

1. **A compromised server can serve malicious JavaScript.**
   Because Vault is a web application, a malicious or compromised server/proxy/CDN can modify the JavaScript served to browsers to exfiltrate passwords or unwrapped keys as the user logs in.
2. **The server sees traffic and storage metadata.**
   Although filenames, types, and contents are encrypted, the coordinator server still observes account email addresses, approximate/padded file sizes, chunk counts and grouping, upload/download timestamps, access patterns, and client IP addresses.
3. **The coordinator API and PostgreSQL database are still single points of failure.**
   Even when encrypted chunks are replicated across 3 independent S3 providers (Neon, R2, B2) or 6 storage nodes, the coordinator API process and PostgreSQL database remain single points of failure in the default deployments. If the API is down, files cannot be uploaded or downloaded; if PostgreSQL is lost without a backup, wrapped keys and chunk manifests are permanently lost even if all encrypted blobs remain intact.
4. **Storage nodes on one machine are not independent.**
   In the local Docker Compose deployment, `node1`–`node6` share the same host CPU, disk, kernel, and power supply. True fault tolerance requires separate physical machines or independent cloud providers (e.g. Neon + R2 + B2 in multi-backend `s3` mode).
5. **No protection against compromised client devices or browser extensions.**
   Keyloggers, malware, or malicious extensions on the user's device can capture plaintext files, passwords, or recovery keys before encryption.
6. **Irrecoverable loss if both password and recovery key are forgotten.**
   There is no server-side backdoor or password reset without the recovery key.
7. **In-memory rate limiter is per-process.**
   Running multiple API replicas would require moving rate-limit buckets to a shared store (such as Redis).
8. **Session revocation relies on server enforcement.**
   While password change and recovery revoke all existing server sessions immediately, any file previously decrypted and downloaded by an attacker remains compromised.
