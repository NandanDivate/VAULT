import {
  CHUNK_SIZE_BYTES,
  DEFAULT_KDF_PARAMS_TYPED,
  KEY_BYTES,
  MAX_FILE_SIZE_BYTES,
  SALT_BYTES,
  base64ToBytes,
  bytesToBase64,
  calculateChunkCount,
  decryptChunk,
  decryptMetadata,
  deriveAccountKeys,
  deriveRecoveryKeys,
  encryptChunk,
  encryptMetadata,
  formatRecoveryKey,
  importAesGcmKey,
  parseRecoveryKey,
  randomBytes,
  randomUuid,
  recoveryAad,
  sha256Hex,
  unpadLastChunk,
  unwrapFileKey,
  unwrapKey,
  unwrapKeyBytes,
  vaultAad,
  wrapFileKey,
  wrapKey,
  zeroBytes,
  type FileMetadata,
  type FileRecordSummary,
  type KdfParams
} from '@vault/shared';
import { api } from './api';
import type { Argon2ErrorResponse, Argon2Request, Argon2Response } from './argon2.worker';

let workerInstance: Worker | null = null;
let nextRequestId = 1;

function getArgon2Worker(): Worker {
  if (!workerInstance) {
    workerInstance = new Worker(new URL('./argon2.worker.ts', import.meta.url), {
      type: 'module'
    });
  }
  return workerInstance;
}

export function deriveMasterInWorker(
  password: string,
  salt: Uint8Array,
  kdfParams: KdfParams
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const worker = getArgon2Worker();
    const id = nextRequestId++;

    const handleMessage = (event: MessageEvent<Argon2Response | Argon2ErrorResponse>) => {
      if (event.data.id !== id) return;
      worker.removeEventListener('message', handleMessage);
      worker.removeEventListener('error', handleError);
      if (event.data.ok) {
        resolve(event.data.derived);
      } else {
        reject(new Error(event.data.error));
      }
    };

    const handleError = (err: ErrorEvent) => {
      worker.removeEventListener('message', handleMessage);
      worker.removeEventListener('error', handleError);
      reject(new Error(err.message || 'Argon2 worker error'));
    };

    worker.addEventListener('message', handleMessage);
    worker.addEventListener('error', handleError);

    const saltCopy = new Uint8Array(salt);
    const request: Argon2Request = {
      id,
      password,
      salt: saltCopy,
      memoryKiB: kdfParams.memoryKiB,
      iterations: kdfParams.iterations,
      parallelism: kdfParams.parallelism,
      hashLen: kdfParams.hashLen
    };
    worker.postMessage(request, [saltCopy.buffer]);
  });
}

export interface VaultSession {
  userId: string;
  email: string;
  wrappedVaultKey: string;
  vaultKey: CryptoKey; // non-extractable
}

export interface PreparedRegistration {
  userId: string;
  email: string;
  salt: string;
  kdfParams: KdfParams;
  authKey: string;
  wrappedVaultKey: string;
  recoveryWrappedKey: string;
  recoveryAuth: string;
  recoveryKeyFormatted: string;
}

export async function prepareRegistration(
  email: string,
  password: string
): Promise<PreparedRegistration> {
  const userId = randomUuid();
  const salt = randomBytes(SALT_BYTES);
  const kdfParams = { ...DEFAULT_KDF_PARAMS_TYPED };
  const master = await deriveMasterInWorker(password, salt, kdfParams);
  const vaultKeyRaw = randomBytes(KEY_BYTES);
  const recoveryKeyRaw = randomBytes(KEY_BYTES);

  try {
    const { authKey, kek } = await deriveAccountKeys(master);
    const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recoveryKeyRaw);
    const wrappedVault = await wrapKey(kek, vaultKeyRaw, vaultAad(userId));
    const wrappedRecovery = await wrapKey(recoveryKek, vaultKeyRaw, recoveryAad(userId));

    const result: PreparedRegistration = {
      userId,
      email: email.trim().toLowerCase(),
      salt: bytesToBase64(salt),
      kdfParams,
      authKey: bytesToBase64(authKey),
      wrappedVaultKey: bytesToBase64(wrappedVault),
      recoveryWrappedKey: bytesToBase64(wrappedRecovery),
      recoveryAuth: bytesToBase64(recoveryAuth),
      recoveryKeyFormatted: formatRecoveryKey(recoveryKeyRaw)
    };
    zeroBytes(authKey);
    zeroBytes(recoveryAuth);
    return result;
  } finally {
    zeroBytes(master);
    zeroBytes(vaultKeyRaw);
    zeroBytes(recoveryKeyRaw);
  }
}

export async function loginWithPassword(email: string, password: string): Promise<VaultSession> {
  const normalizedEmail = email.trim().toLowerCase();
  const { salt: saltB64, kdfParams } = await api.prelogin(normalizedEmail);
  const salt = base64ToBytes(saltB64);
  const master = await deriveMasterInWorker(password, salt, kdfParams);

  try {
    const { authKey, kek } = await deriveAccountKeys(master);
    const authKeyB64 = bytesToBase64(authKey);
    zeroBytes(authKey);

    const loginRes = await api.login(normalizedEmail, authKeyB64);
    const vaultKey = await unwrapKey(
      kek,
      base64ToBytes(loginRes.wrappedVaultKey),
      vaultAad(loginRes.userId),
      false
    );
    return {
      userId: loginRes.userId,
      email: loginRes.email,
      wrappedVaultKey: loginRes.wrappedVaultKey,
      vaultKey
    };
  } finally {
    zeroBytes(master);
  }
}

export async function changeAccountPassword(
  session: VaultSession,
  currentPassword: string,
  newPassword: string
): Promise<{ newWrappedVaultKey: string }> {
  const { salt: curSaltB64, kdfParams: curKdfParams } = await api.prelogin(session.email);
  const curMaster = await deriveMasterInWorker(currentPassword, base64ToBytes(curSaltB64), curKdfParams);
  let vaultKeyRaw: Uint8Array | null = null;
  const newSalt = randomBytes(SALT_BYTES);
  const newKdfParams = { ...DEFAULT_KDF_PARAMS_TYPED };
  let newMaster: Uint8Array | null = null;

  try {
    const { authKey: curAuthKey, kek: curKek } = await deriveAccountKeys(curMaster);
    const currentAuthKeyB64 = bytesToBase64(curAuthKey);
    zeroBytes(curAuthKey);

    vaultKeyRaw = await unwrapKeyBytes(
      curKek,
      base64ToBytes(session.wrappedVaultKey),
      vaultAad(session.userId)
    );

    newMaster = await deriveMasterInWorker(newPassword, newSalt, newKdfParams);
    const { authKey: newAuthKey, kek: newKek } = await deriveAccountKeys(newMaster);
    const newWrappedVaultKey = bytesToBase64(
      await wrapKey(newKek, vaultKeyRaw, vaultAad(session.userId))
    );
    const newAuthKeyB64 = bytesToBase64(newAuthKey);
    zeroBytes(newAuthKey);

    await api.changePassword({
      currentAuthKey: currentAuthKeyB64,
      newSalt: bytesToBase64(newSalt),
      newKdfParams,
      newAuthKey: newAuthKeyB64,
      newWrappedVaultKey
    });

    return { newWrappedVaultKey };
  } finally {
    zeroBytes(curMaster);
    if (vaultKeyRaw) zeroBytes(vaultKeyRaw);
    if (newMaster) zeroBytes(newMaster);
  }
}

export async function recoverAccount(
  email: string,
  recoveryKeyInput: string,
  newPassword: string
): Promise<{ newRecoveryKeyFormatted: string }> {
  const normalizedEmail = email.trim().toLowerCase();
  const recoveryKeyRaw = parseRecoveryKey(recoveryKeyInput);
  let vaultKeyRaw: Uint8Array | null = null;
  let newMaster: Uint8Array | null = null;
  const newRecoveryKeyRaw = randomBytes(KEY_BYTES);

  try {
    const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recoveryKeyRaw);
    const recoveryAuthB64 = bytesToBase64(recoveryAuth);
    zeroBytes(recoveryAuth);

    const started = await api.recoveryStart(normalizedEmail, recoveryAuthB64);
    vaultKeyRaw = await unwrapKeyBytes(
      recoveryKek,
      base64ToBytes(started.recoveryWrappedKey),
      recoveryAad(started.userId)
    );

    const newSalt = randomBytes(SALT_BYTES);
    const newKdfParams = { ...DEFAULT_KDF_PARAMS_TYPED };
    newMaster = await deriveMasterInWorker(newPassword, newSalt, newKdfParams);
    const { authKey: newAuthKey, kek: newKek } = await deriveAccountKeys(newMaster);
    const { recoveryAuth: newRecAuth, recoveryKek: newRecKek } =
      await deriveRecoveryKeys(newRecoveryKeyRaw);

    const newWrappedVaultKey = bytesToBase64(
      await wrapKey(newKek, vaultKeyRaw, vaultAad(started.userId))
    );
    const newRecoveryWrappedKey = bytesToBase64(
      await wrapKey(newRecKek, vaultKeyRaw, recoveryAad(started.userId))
    );

    await api.recoveryFinish({
      recoveryToken: started.recoveryToken,
      newSalt: bytesToBase64(newSalt),
      newKdfParams,
      newAuthKey: bytesToBase64(newAuthKey),
      newWrappedVaultKey,
      newRecoveryWrappedKey,
      newRecoveryAuth: bytesToBase64(newRecAuth)
    });

    zeroBytes(newAuthKey);
    zeroBytes(newRecAuth);

    return { newRecoveryKeyFormatted: formatRecoveryKey(newRecoveryKeyRaw) };
  } finally {
    zeroBytes(recoveryKeyRaw);
    zeroBytes(newRecoveryKeyRaw);
    if (vaultKeyRaw) zeroBytes(vaultKeyRaw);
    if (newMaster) zeroBytes(newMaster);
  }
}

export interface DecryptedFileItem {
  summary: FileRecordSummary;
  metadata: FileMetadata;
  error?: string;
}

export async function decryptFileList(
  session: VaultSession,
  records: FileRecordSummary[]
): Promise<DecryptedFileItem[]> {
  const results: DecryptedFileItem[] = [];
  for (const summary of records) {
    try {
      const fileKey = await unwrapFileKey(
        session.vaultKey,
        session.userId,
        summary.id,
        summary.wrappedFileKey
      );
      const metadata = await decryptMetadata(fileKey, summary.id, summary.encryptedMetadata);
      results.push({ summary, metadata });
    } catch {
      results.push({
        summary,
        metadata: {
          filename: '(unable to decrypt metadata)',
          mimeType: 'application/octet-stream',
          size: 0,
          chunkCount: summary.chunkCount
        },
        error: 'Metadata decryption failed'
      });
    }
  }
  return results;
}

export async function uploadEncryptedFile(
  session: VaultSession,
  file: File,
  maxFileSizeBytes = MAX_FILE_SIZE_BYTES,
  onProgress?: (info: { phase: string; current: number; total: number; percent: number }) => void,
  signal?: AbortSignal
): Promise<void> {
  if (file.size > maxFileSizeBytes) {
    throw new Error(`File exceeds maximum allowed size (${Math.round(maxFileSizeBytes / (1024 * 1024))} MiB)`);
  }

  const fileId = randomUuid();
  const rawFileKey = randomBytes(KEY_BYTES);
  const chunkCount = calculateChunkCount(file.size, maxFileSizeBytes);
  const fileKey = await importAesGcmKey(rawFileKey, false);
  const wrappedFileKey = await wrapFileKey(session.vaultKey, session.userId, fileId, rawFileKey);
  zeroBytes(rawFileKey);

  const encryptedMetadata = await encryptMetadata(fileKey, fileId, {
    filename: file.name || 'unnamed',
    mimeType: file.type || 'application/octet-stream',
    size: file.size,
    chunkCount
  });

  if (signal?.aborted) throw new DOMException('Upload cancelled', 'AbortError');

  await api.createFile({
    id: fileId,
    chunkCount,
    wrappedFileKey,
    encryptedMetadata
  });

  for (let i = 0; i < chunkCount; i++) {
    if (signal?.aborted) throw new DOMException('Upload cancelled', 'AbortError');
    onProgress?.({
      phase: `Encrypting chunk ${i + 1} of ${chunkCount}`,
      current: i,
      total: chunkCount,
      percent: Math.round((i / chunkCount) * 100)
    });

    const start = i * CHUNK_SIZE_BYTES;
    const end = Math.min(start + CHUNK_SIZE_BYTES, file.size);
    const plainSlice = new Uint8Array(await file.slice(start, end).arrayBuffer());
    // Encrypt once so retries resend identical encrypted bytes
    const encryptedBytes = await encryptChunk(fileKey, fileId, i, chunkCount, plainSlice);
    const digest = await sha256Hex(encryptedBytes);

    onProgress?.({
      phase: `Uploading chunk ${i + 1} of ${chunkCount}`,
      current: i + 1,
      total: chunkCount,
      percent: Math.round(((i + 0.5) / chunkCount) * 100)
    });

    let lastErr: unknown;
    let uploaded = false;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (signal?.aborted) throw new DOMException('Upload cancelled', 'AbortError');
      try {
        await api.uploadChunk(fileId, i, encryptedBytes, digest, signal);
        uploaded = true;
        break;
      } catch (err) {
        if (signal?.aborted || (err instanceof DOMException && err.name === 'AbortError')) {
          throw new DOMException('Upload cancelled', 'AbortError');
        }
        lastErr = err;
        if (attempt < 2) {
          await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
        }
      }
    }
    if (!uploaded) {
      throw lastErr instanceof Error ? lastErr : new Error('Chunk upload failed');
    }
  }

  onProgress?.({
    phase: 'Finalizing upload',
    current: chunkCount,
    total: chunkCount,
    percent: 99
  });
  await api.completeFile(fileId, signal);
  onProgress?.({
    phase: 'Done',
    current: chunkCount,
    total: chunkCount,
    percent: 100
  });
}

function sanitizeDownloadFilename(name: string): string {
  const cleaned = name.replace(/[\\/\0-\x1f\x7f<>:"|?*]+/g, '_').trim();
  return cleaned || 'download';
}

export async function renameEncryptedFile(
  session: VaultSession,
  item: DecryptedFileItem,
  newFilename: string
): Promise<void> {
  const trimmed = newFilename.trim();
  if (!trimmed) {
    throw new Error('Filename cannot be empty');
  }
  const fileKey = await unwrapFileKey(
    session.vaultKey,
    session.userId,
    item.summary.id,
    item.summary.wrappedFileKey
  );
  const updatedMetadata: FileMetadata = {
    ...item.metadata,
    filename: trimmed
  };
  const encryptedMetadata = await encryptMetadata(fileKey, item.summary.id, updatedMetadata);
  await api.updateMetadata(item.summary.id, encryptedMetadata);
}

export async function downloadDecryptedFile(
  session: VaultSession,
  fileId: string,
  onProgress?: (info: { phase: string; current: number; total: number; percent: number }) => void,
  signal?: AbortSignal
): Promise<void> {
  const summary = await api.getFile(fileId);
  const fileKey = await unwrapFileKey(
    session.vaultKey,
    session.userId,
    fileId,
    summary.wrappedFileKey
  );
  const meta = await decryptMetadata(fileKey, fileId, summary.encryptedMetadata);
  if (meta.chunkCount !== summary.chunkCount) {
    throw new Error('Chunk count mismatch between metadata and server');
  }

  const plainParts: Uint8Array<ArrayBuffer>[] = [];
  let totalBytes = 0;

  for (let i = 0; i < meta.chunkCount; i++) {
    if (signal?.aborted) throw new DOMException('Download cancelled', 'AbortError');
    onProgress?.({
      phase: `Downloading & verifying chunk ${i + 1} of ${meta.chunkCount}`,
      current: i + 1,
      total: meta.chunkCount,
      percent: Math.round((i / meta.chunkCount) * 100)
    });

    const encryptedChunk = await api.downloadChunk(fileId, i, signal);
    const decPadded = await decryptChunk(fileKey, fileId, i, meta.chunkCount, encryptedChunk);
    const plain =
      i === meta.chunkCount - 1
        ? unpadLastChunk(decPadded, meta.size - i * CHUNK_SIZE_BYTES)
        : decPadded;

    const standalone = new Uint8Array(new ArrayBuffer(plain.byteLength));
    standalone.set(plain);
    plainParts.push(standalone);
    totalBytes += standalone.byteLength;
  }

  if (signal?.aborted) throw new DOMException('Download cancelled', 'AbortError');

  if (totalBytes !== meta.size) {
    throw new Error('Reconstructed file size mismatch; download aborted');
  }

  onProgress?.({
    phase: 'Saving file',
    current: meta.chunkCount,
    total: meta.chunkCount,
    percent: 100
  });

  // Never render downloaded content in the app's origin; force octet-stream download
  const blob = new Blob(plainParts, { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = sanitizeDownloadFilename(meta.filename);
  anchor.rel = 'noopener noreferrer';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
