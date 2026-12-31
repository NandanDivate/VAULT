CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  kdf_params JSONB NOT NULL,
  auth_hash TEXT NOT NULL,
  wrapped_vault_key TEXT NOT NULL,
  recovery_wrapped_key TEXT NOT NULL,
  recovery_auth_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS recovery_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_tokens_user_id ON recovery_tokens(user_id);

CREATE TABLE IF NOT EXISTS files (
  id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('pending', 'ready', 'deleting')),
  chunk_count INTEGER NOT NULL CHECK (chunk_count >= 1),
  wrapped_file_key TEXT NOT NULL,
  encrypted_metadata TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_files_owner_id ON files(owner_id);
CREATE INDEX IF NOT EXISTS idx_files_status_created_at ON files(status, created_at);

CREATE TABLE IF NOT EXISTS chunks (
  id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
  file_id UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL CHECK (chunk_index >= 0),
  size INTEGER NOT NULL CHECK (size > 0),
  sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  UNIQUE (file_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS idx_chunks_file_id ON chunks(file_id);

CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  url TEXT NOT NULL,
  last_heartbeat TIMESTAMPTZ,
  status TEXT NOT NULL CHECK (status IN ('healthy', 'dead')),
  used_bytes BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS replicas (
  chunk_id TEXT NOT NULL REFERENCES chunks(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('healthy', 'corrupt', 'missing', 'deleting')),
  verified_at TIMESTAMPTZ,
  PRIMARY KEY (chunk_id, node_id)
);

CREATE INDEX IF NOT EXISTS idx_replicas_node_id ON replicas(node_id);
CREATE INDEX IF NOT EXISTS idx_replicas_chunk_status ON replicas(chunk_id, status);
