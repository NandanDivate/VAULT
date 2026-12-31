# DECISIONS.md

Architectural and implementation decisions made where `build.md` leaves details unspecified. Every choice picks the simplest secure option.

1. **Canonical AAD Encoding (`shared/src/crypto.ts`)**
   - Format: `uint16BE(labelBytes.length) || utf8(label) || fixedWidthFields...`
   - UUID strings (`userId`, `fileId`) are parsed into exactly 16 raw bytes (fixed width, validated strictly against canonical UUID format).
   - Integer fields (`chunkIndex`, `totalChunks`) are encoded as unsigned 32-bit big-endian integers (4 bytes each).
   - Length-prefixing the version label prevents ambiguity between labels of different lengths while keeping every subsequent field fixed-width.

2. **Client-generated `userId` at registration**
   - The client generates a random UUID `userId` via `crypto.randomUUID()` at registration so it can compute `wrappedVaultKey` (`AAD = fs/v1/vault + userId`) and `recoveryWrappedKey` (`AAD = fs/v1/recovery + userId`) in a single step before calling `POST /auth/register`.
   - The server validates the UUID format and rejects duplicates with HTTP 409.

3. **Zero-byte files**
   - A 0-byte file produces 1 chunk (`chunkIndex = 0`, `chunkCount = 1`). The plaintext chunk is padded with zeros to the minimum 64 KiB (65,536 bytes), encrypted with AES-256-GCM to 65,564 bytes (`12 IV + 65536 ct + 16 tag`). On download, the exact size `0` inside `encrypted_metadata` trims the file back to 0 bytes after verifying the padding is all zeros.

4. **HKDF salt parameter**
   - HKDF-SHA256 calls pass an empty salt (`new Uint8Array(0)`), which per RFC 5869 defaults to 32 zero bytes, with distinct `info` labels (`fs/v1/auth`, `fs/v1/kek`, `fs/v1/recovery-kek`, `fs/v1/recovery-auth`) for cryptographic domain separation.

5. **Recovery key encoding & recovery flow token**
   - The 32-byte `recoveryKey` is displayed to the user once as uppercase hexadecimal grouped into 8 blocks of 8 characters (64 hex chars, e.g. `ABCD1234-...`) for reliable copy/paste and transcription. Whitespace and hyphens are stripped on input.
   - `POST /auth/recovery/start` verifies `recoveryAuth` against the stored Argon2id hash and issues a single-use random 32-byte `recoveryToken` (stored as its SHA-256 hash in the `recovery_tokens` table, expiring in 10 minutes) alongside `userId` and `recoveryWrappedKey`.
   - `POST /auth/recovery/finish` atomically consumes the token, updates `salt`, `kdf_params`, `auth_hash`, `wrapped_vault_key`, `recovery_wrapped_key`, `recovery_auth_hash`, and revokes **all** sessions for that user.

6. **Password change session handling**
   - `POST /auth/password` verifies the current `authKey` against the stored `auth_hash`, updates the user's `salt`, `kdf_params`, `auth_hash`, and `wrapped_vault_key`, revokes **all** existing sessions for the user (so any previously captured session cookie immediately returns 401), and issues a fresh session cookie with a new random 32-byte token.

7. **Key handling in memory**
   - `kek`, `recoveryKek`, `vaultKey`, and `fileKey` are held as non-extractable Web Crypto `CryptoKey` objects (`extractable: false`). Raw key byte buffers are zeroed via `.fill(0)` immediately after importing or wrapping. No key material is ever written to `localStorage`, `sessionStorage`, `IndexedDB`, cookies, URLs, or logs.

8. **Rate limiting**
   - In-memory sliding-window rate limiter on `/auth/prelogin`, `/auth/login`, `/auth/register`, `/auth/recovery/start`, and `/auth/recovery/finish`, keyed by both client IP (from `X-Forwarded-For` behind Caddy or socket IP) and normalized email where applicable. Returns HTTP 429 with `Retry-After`. Configurable via environment variables for production defaults vs. automated testing.

9. **Chunk SHA-256 header & metadata limits**
   - `PUT /files/:id/chunks/:index` expects raw `application/octet-stream` bytes and an `X-Chunk-SHA256` header (64 lowercase hex characters) matching the SHA-256 of the uploaded encrypted chunk bytes.
   - Maximum encrypted chunk body size is `4 MiB + 12 + 16 = 4,194,332` bytes.
   - Maximum `encrypted_metadata` payload size is 64 KiB (base64 encoded ≤ 88 KiB).
   - Maximum chunk count derived from `MAX_FILE_SIZE_BYTES` (default 100 MiB → 25 chunks).

10. **Storage node authentication & heartbeats**
    - Each storage node has its own distinct 32-byte hex secret (`NODE_1_SECRET` .. `NODE_6_SECRET`) validated using `crypto.timingSafeEqual` on `Authorization: Bearer <secret>` for every endpoint except `/health`.
    - The coordinator polls each node's `/health` every 5 seconds (`HEARTBEAT_INTERVAL_MS`), and nodes can also optionally report stats (`GET /health` returns used bytes and blob count). A node not responding within 30 seconds (`NODE_DEAD_AFTER_MS`) is marked `dead`.
    - Chunk IDs are strictly validated against `/^[0-9a-f]{32}$/` on both API and storage node sides.

11. **Repair, extra-replica cleanup, scrub, and GC loops**
    - Upload succeeds once ≥ 2 distinct nodes confirm write + SHA-256 verification.
    - Background repair loop (every `REPAIR_INTERVAL_MS`) detects:
      - Under-replicated chunks (< 3 healthy verified replicas) and copies from a verified healthy replica to least-used healthy nodes not yet holding that chunk.
      - Corrupt/missing replicas marked during download or scrub, deletes/overwrites them, and promotes/creates replacements.
      - Over-replicated chunks (> 3 healthy verified replicas, e.g., after a previously dead node returns) and deletes extras from the most-used nodes while keeping 3 verified replicas.
      - Files in `deleting` state: retries `DELETE /blobs/:chunkId` across all nodes holding replicas until all confirm (or blob already 404). Once all replicas are gone, removes DB rows for the file and its chunks.
      - Stale `pending` uploads older than 24 hours: transitions them to `deleting` so their chunks are cleaned up.
    - Background scrub loop verifies a batch of stored replicas against `GET /blobs/:chunkId/verify`, marking mismatches as `corrupt` for repair.

12. **PostgreSQL driver & local testability**
    - Production uses standard `pg` (`node-postgres`) with SQL migrations in `api/migrations/` run automatically on API startup (idempotent `schema_migrations` table).
    - Because the host build environment may not have Docker or PostgreSQL daemon installed, tests can run against either a real `DATABASE_URL` PostgreSQL instance or `@electric-sql/pglite` (real PostgreSQL compiled to WASM) via a thin `DbClient` interface with identical SQL queries and migrations.

13. **Encrypted rename & readiness probe**
    - `PATCH /files/:id/metadata` updates only `encrypted_metadata` for an owned `ready` file. Because `metaAad(fileId)` binds only `fileId`, renaming a file re-encrypts metadata client-side with a fresh random 12-byte IV without touching or re-encrypting any stored chunks.
    - `GET /ready` verifies PostgreSQL connectivity (`SELECT 1`) and confirms at least `MIN_WRITE_REPLICAS` nodes are currently `healthy`, returning `503` otherwise (complementing the `GET /health` liveness endpoint).

14. **Optional S3/R2 storage backend (`STORAGE_BACKEND=s3`)**
    - Keeps the default `STORAGE_BACKEND=nodes` (6 Fastify storage nodes, 3 replicas) intact for Docker Compose and all cluster tests.
    - Adds `S3StorageNodeClient` (`@aws-sdk/client-s3`) behind the shared `BlobStorageClient` interface so free-tier/managed deployments can store encrypted chunks in Cloudflare R2 / S3 / Backblaze B2 under `chunks/<32-hex-id>` only (no user IDs, filenames, or file IDs), defaulting `REPLICA_COUNT=1` and `MIN_WRITE_REPLICAS=1`.
    - Pairs with `functions/api/[[path]].ts` on Cloudflare Pages to proxy `/api/*` same-origin, preserving `HttpOnly; Secure; SameSite=Strict` cookies and strict CSP (`connect-src 'self'`).
