# LEARN.md — How Vault Works (Plain-English Guide)

## The Big Picture

Imagine you want to store private documents in a bank vault run by someone you do not fully trust. Instead of handing them your papers directly:

1. At home (in your **browser**), you shred each file into **4 MiB pieces (chunks)**.
2. You pad the last piece slightly so tiny files don't immediately reveal their exact byte length.
3. You lock every piece in a tamper-proof box (**AES-256-GCM**) with a unique random key for that file (**fileKey**).
4. You lock the file's name and real size inside its own box with the same key.
5. You put all the file keys inside your personal keyring (**vaultKey**), which is locked by your password (**kek**).
6. You send *only the locked boxes* to the coordinator server, which stores 3 copies of each box across 6 dumb storage warehouses (**node1–node6**).

The warehouses don't know who you are, what the file is called, or which pieces belong together. The coordinator knows which boxes belong to your account, but it can never open any of them because it never sees your password or unlocked keys.

## Why Each Piece Exists

- **Argon2id (in a Web Worker):** Turns a human password into a strong 32-byte key slowly and using 64 MiB of memory, making offline password guessing expensive for attackers. Running it in a Web Worker keeps the UI responsive.
- **HKDF (domain separation):** From one master key derived from your password, we split out two completely independent keys: `authKey` (sent to the server to prove who you are) and `kek` (kept in your browser to unwrap your `vaultKey`). Knowing `authKey` gives zero clue about `kek`.
- **Key Wrapping (`vaultKey` + `fileKey`):** If your files were encrypted straight with your password, changing your password would force you to download, decrypt, re-encrypt, and re-upload gigabytes of data. Wrapping a random `vaultKey` means changing your password only re-encrypts 32 bytes!
- **AAD (Associated Authenticated Data):** Like writing `"File 123, Chunk 2 of 5"` indelibly onto the lock itself. Even if an evil server swaps chunk 0 and chunk 1, or moves a chunk from another user's file into yours, decryption immediately fails.
- **3 Replicas Across 6 Nodes:** Uploading succeeds once at least 2 nodes confirm the write (and a background repair loop creates the 3rd). Even if 2 nodes die at the exact same moment, your file still downloads cleanly.
- **Scrub & Repair Loops:** Hard drives silently flip bits over time ("bit rot"). The coordinator periodically verifies SHA-256 checksums on stored chunks and replaces damaged copies from healthy ones.

## 15 Likely Interview Questions & Answers

### 1. Why doesn't the server just hash the user's password directly?
Because then the server would receive the password, violating zero-knowledge guarantees—a compromised server could use it to decrypt the user's `wrappedVaultKey`. Instead, the client runs Argon2id locally, derives separate `authKey` and `kek` keys via HKDF, and sends only `authKey`. The server hashes `authKey` with Argon2id before storing it.

### 2. If the database is leaked, why can't an attacker log in using the stored `auth_hash`?
Two reasons: (a) the server only stores an Argon2id hash of `authKey`, never `authKey` itself, and (b) even if an attacker broke `authKey`, they still wouldn't have `kek` (which never leaves the browser) to decrypt `wrappedVaultKey` or any files.

### 3. Why return a "fake salt" from `POST /auth/prelogin` for unknown emails?
If the endpoint returned `404` for unknown emails, attackers could enumerate which email addresses have accounts. Returning a stable HMAC-derived fake salt with identical KDF parameters makes unknown emails look indistinguishable from real ones.

### 4. Why generate a fresh `vaultKey` instead of encrypting files directly with `kek`?
Key separation and fast rotation. With a `vaultKey`, changing a password or using a recovery key only re-wraps the 32-byte `vaultKey`—files (potentially gigabytes) never need to be re-encrypted.

### 5. What happens if a server tries to swap Chunk 0 and Chunk 1 of a file?
Every chunk's AES-256-GCM authentication tag includes canonical AAD containing `fs/v1/chunk`, `fileId`, `chunkIndex`, and `totalChunks`. Swapping chunks causes the GCM tag check to fail, aborting the download before anything is saved.

### 6. Why pad the last chunk to a multiple of 64 KiB (minimum 64 KiB)?
Without padding, encrypted size leaks exact plaintext file length—even revealing 0-byte vs 1-byte files or fingerprinting known public files. Padding hides small size differences while keeping overhead modest. On download, we verify all padding bytes are zero and trim using the exact size stored inside encrypted metadata.

### 7. Why use `HttpOnly; Secure; SameSite=Strict` cookies AND check the `Origin` header?
`HttpOnly` prevents JavaScript (including XSS) from stealing the session token. `Secure` restricts it to HTTPS. `SameSite=Strict` prevents cross-site browsers from attaching the cookie, and checking `Origin` on all state-changing requests adds defense-in-depth against CSRF.

### 8. Why keep encryption keys only in memory instead of `localStorage`?
Anything in `localStorage`, `sessionStorage`, or `IndexedDB` persists on disk and can be read by XSS scripts or anyone with access to the browser profile. Keeping non-extractable `CryptoKey` objects strictly in memory limits exposure to the lifetime of the open tab.

### 9. Why do storage nodes write to a temp file, verify SHA-256, `fsync`, and then `rename`?
If a node crashes or loses power mid-write, writing directly to the final path leaves a truncated, corrupt file. Atomic temp-file write + `fsync` + POSIX `rename` guarantees either the complete verified blob exists or it does not.

### 10. Why do storage nodes only accept 32 hex characters as a chunk ID?
Two reasons: privacy (nodes never see user IDs, filenames, or file IDs, preventing correlation) and security (strict `/^[0-9a-f]{32}$/` validation completely eliminates path traversal attacks like `../../etc/passwd`).

### 11. Why does an upload succeed with 2 of 3 replicas instead of requiring all 3?
Availability! Requiring all 3 means a single offline node blocks all writes. Confirming 2 guarantees durability across a single failure right away, while the background repair loop asynchronously creates the 3rd replica.

### 12. How does the system handle deleting a file when one of its storage nodes is offline?
Deletes are asynchronous/eventual: the file is marked `deleting` immediately (so it disappears from the user's list and can't be downloaded), reachable nodes delete their copies, and offline node replicas remain marked `deleting` in PostgreSQL. The repair loop retries until every offline node returns and confirms deletion.

### 13. What stops a user from seeing half-uploaded files after a browser crash?
Files start in `status = 'pending'`. `GET /files` only returns `status = 'ready'`, and `POST /files/:id/complete` only flips to `ready` once all `0..chunkCount-1` chunks exist in the DB. Pending uploads older than 24 hours are expired and garbage-collected by the repair loop.

### 14. Why does Vault still have to warn about a compromised server?
In a web app, the server delivers the HTML/JS/WASM code to your browser every time you visit. If the server is actively malicious, it can serve modified JavaScript that steals your password or `vaultKey` as you type or unwrap it. True immunity would require audited, locally installed, signed native software.

### 15. Why is PostgreSQL still a single point of failure in this setup?
Chunks are replicated across 6 storage nodes, so losing 2 nodes causes zero data loss. However, the default Compose stack runs a single PostgreSQL container containing account records, wrapped keys, and chunk-to-node mappings. Production deployments would need PostgreSQL streaming replication, automated backups, and point-in-time recovery.
