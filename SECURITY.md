# SECURITY.md

## Security Goals

Vault ensures that plaintext files, filenames, MIME types, exact file sizes, passwords, and unwrapped encryption keys never reach the coordinator API, PostgreSQL database, or storage nodes.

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

## Web & API Defenses

- **Session Cookies**: 32 random bytes stored only as SHA-256 in PostgreSQL; cookie flags `HttpOnly; Secure; SameSite=Strict`. Idle timeout 30 minutes; absolute timeout 12 hours.
- **CSRF**: `Origin` header verified on all state-changing requests (`POST`, `PUT`, `DELETE`, `PATCH`).
- **Account Enumeration**: `POST /auth/prelogin` returns a deterministic HMAC-derived fake salt for unknown emails. Login and recovery execute a dummy Argon2id verify on unknown emails.
- **Rate Limiting**: Sliding-window rate limiting on `/auth/prelogin`, `/auth/login`, `/auth/register`, and `/auth/recovery/*`.
- **Ownership Enforcement**: Every file and chunk route scopes queries by `owner_id` and returns `404` for other users' files.
- **Headers & CSP**: Strict Content Security Policy (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'`), HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
- **Untrusted Content**: Decrypted filenames are rendered only as plain text nodes and sanitized before download. Downloaded files are triggered as `application/octet-stream` blobs and never rendered inside the app's origin.
- **Storage Node Isolation**: Each node authenticates API requests with its own bearer secret (`timingSafeEqual`), accepts only 32 lowercase hex character chunk IDs (no path traversal), writes atomically (temp file → SHA-256 check → fsync → rename), and never receives user IDs, file IDs, or filenames.

## Threat Model & Known Limitations

Be explicit about what Vault **cannot** protect against:

1. **A compromised server can serve malicious JavaScript.**
   Because Vault is a web application, a malicious or compromised server/proxy/CDN can modify the JavaScript served to browsers to exfiltrate passwords or unwrapped keys as the user logs in.
2. **The server sees traffic and storage metadata.**
   Although filenames, types, and contents are encrypted, the coordinator server still observes account email addresses, approximate/padded file sizes, chunk counts and grouping, upload/download timestamps, access patterns, and client IP addresses.
3. **The PostgreSQL database is a single point of failure.**
   If the database is lost without a backup, users lose wrapped keys, chunk mappings, and account records—even if storage node volumes remain intact. The database is not replicated in the default Docker Compose deployment.
4. **Storage nodes on one machine are not independent.**
   In the local Compose deployment, `node1`–`node6` share the same host CPU, disk, kernel, and power supply. True fault tolerance requires running nodes on separate physical machines/failure domains.
5. **No protection against compromised client devices or browser extensions.**
   Keyloggers, malware, or malicious extensions on the user's device can capture plaintext files, passwords, or recovery keys before encryption.
6. **Irrecoverable loss if both password and recovery key are forgotten.**
   There is no server-side backdoor or password reset without the recovery key.
7. **In-memory rate limiter is per-process.**
   Running multiple API replicas would require moving rate-limit buckets to a shared store (such as Redis).
8. **Session revocation relies on server enforcement.**
   While password change and recovery revoke all existing server sessions immediately, any file previously decrypted and downloaded by an attacker remains compromised.
