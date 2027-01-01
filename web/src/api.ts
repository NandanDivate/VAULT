import {
  CHUNK_SHA256_HEADER,
  type FileRecordSummary,
  type KdfParams
} from '@vault/shared';

const API_BASE = '/api';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function readErrorMessage(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string };
    if (data && typeof data.error === 'string') return data.error;
  } catch {
    // ignore non-JSON body
  }
  return `Request failed (${res.status})`;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'same-origin',
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers ?? {})
    }
  });
  if (!res.ok) {
    throw new ApiError(res.status, await readErrorMessage(res));
  }
  return (await res.json()) as T;
}

export interface AdminStatusResponse {
  overview: {
    totalAccounts: number;
    maxAccounts: number;
    registrationEnabled: boolean;
    activeSessions: number;
    files: { ready: number; pending: number; deleting: number };
    totalChunks: number;
    totalUsedBytes: number;
    totalStorageBytes: number;
  };
  config: {
    storageBackend: string;
    replicaCount: number;
    minWriteReplicas: number;
    heartbeatIntervalMs: number;
    nodeDeadAfterMs: number;
    repairIntervalMs: number;
    scrubIntervalMs: number;
    scrubByteBudgetBytes: number;
    allowS3Scrub: boolean;
    userQuotaBytes: number;
    maxFileSizeBytes: number;
  };
  nodes: Array<{
    id: string;
    url: string;
    status: string;
    lastHeartbeat: string | null;
    usedBytes: number;
    replicas: { healthy: number; corrupt: number; missing: number; deleting: number };
  }>;
  users: Array<{
    id: string;
    email: string;
    createdAt: string;
    fileCount: number;
    usedBytes: number;
    sessionCount: number;
    isSelf: boolean;
  }>;
}

export const api = {
  authConfig() {
    return requestJson<{ registrationEnabled: boolean }>('/auth/config');
  },

  prelogin(email: string) {
    return requestJson<{ salt: string; kdfParams: KdfParams }>('/auth/prelogin', {
      method: 'POST',
      body: JSON.stringify({ email })
    });
  },

  register(payload: {
    userId: string;
    email: string;
    salt: string;
    kdfParams: KdfParams;
    authKey: string;
    wrappedVaultKey: string;
    recoveryWrappedKey: string;
    recoveryAuth: string;
  }) {
    return requestJson<{ userId: string; email: string }>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
  },

  login(email: string, authKey: string) {
    return requestJson<{ userId: string; email: string; wrappedVaultKey: string }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, authKey })
    });
  },

  logout() {
    return requestJson<{ ok: boolean }>('/auth/logout', { method: 'POST' });
  },

  me() {
    return requestJson<{
      userId: string;
      email: string;
      wrappedVaultKey: string;
      usedBytes: number;
      quotaBytes: number;
      poolUsedBytesRounded: number;
      poolQuotaBytes: number;
      maxFileSizeBytes: number;
      isAdmin?: boolean;
    }>('/auth/me');
  },

  adminStatus() {
    return requestJson<AdminStatusResponse>('/admin/status');
  },

  adminDeleteUser(userId: string) {
    return requestJson<{ id: string; status: string; pendingReplicas: number }>(
      `/admin/users/${encodeURIComponent(userId)}`,
      { method: 'DELETE' }
    );
  },

  changePassword(payload: {
    currentAuthKey: string;
    newSalt: string;
    newKdfParams: KdfParams;
    newAuthKey: string;
    newWrappedVaultKey: string;
  }) {
    return requestJson<{ ok: boolean }>('/auth/password', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
  },

  recoveryStart(email: string, recoveryAuth: string) {
    return requestJson<{
      recoveryToken: string;
      userId: string;
      recoveryWrappedKey: string;
    }>('/auth/recovery/start', {
      method: 'POST',
      body: JSON.stringify({ email, recoveryAuth })
    });
  },

  recoveryFinish(payload: {
    recoveryToken: string;
    newSalt: string;
    newKdfParams: KdfParams;
    newAuthKey: string;
    newWrappedVaultKey: string;
    newRecoveryWrappedKey: string;
    newRecoveryAuth: string;
  }) {
    return requestJson<{ ok: boolean }>('/auth/recovery/finish', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
  },

  listFiles() {
    return requestJson<{ files: FileRecordSummary[] }>('/files');
  },

  getFile(id: string) {
    return requestJson<FileRecordSummary>(`/files/${encodeURIComponent(id)}`);
  },

  createFile(payload: {
    id: string;
    chunkCount: number;
    wrappedFileKey: string;
    encryptedMetadata: string;
  }) {
    return requestJson<{ id: string; status: string; chunkCount: number }>('/files', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
  },

  async uploadChunk(
    fileId: string,
    index: number,
    data: Uint8Array,
    sha256Hex: string,
    signal?: AbortSignal
  ) {
    const res = await fetch(
      `${API_BASE}/files/${encodeURIComponent(fileId)}/chunks/${index}`,
      {
        method: 'PUT',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/octet-stream',
          [CHUNK_SHA256_HEADER]: sha256Hex
        },
        body: new Uint8Array(data),
        signal
      }
    );
    if (!res.ok) {
      throw new ApiError(res.status, await readErrorMessage(res));
    }
    return res.json();
  },

  completeFile(fileId: string, signal?: AbortSignal) {
    return requestJson<{ id: string; status: string; chunkCount: number }>(
      `/files/${encodeURIComponent(fileId)}/complete`,
      { method: 'POST', signal }
    );
  },

  async downloadChunk(fileId: string, index: number, signal?: AbortSignal): Promise<Uint8Array> {
    const res = await fetch(
      `${API_BASE}/files/${encodeURIComponent(fileId)}/chunks/${index}`,
      {
        method: 'GET',
        credentials: 'same-origin',
        signal
      }
    );
    if (!res.ok) {
      throw new ApiError(res.status, await readErrorMessage(res));
    }
    const buf = await res.arrayBuffer();
    return new Uint8Array(buf);
  },

  updateMetadata(fileId: string, encryptedMetadata: string) {
    return requestJson<{ id: string; ok: boolean }>(
      `/files/${encodeURIComponent(fileId)}/metadata`,
      {
        method: 'PATCH',
        body: JSON.stringify({ encryptedMetadata })
      }
    );
  },

  deleteFile(fileId: string) {
    return requestJson<{ id: string; status: string }>(
      `/files/${encodeURIComponent(fileId)}`,
      { method: 'DELETE' }
    );
  }
};
