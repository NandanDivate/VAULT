#!/usr/bin/env sh
set -eu

# Backs up Vault's PostgreSQL database, .env secrets, and storage node volumes.
# Usage: ./scripts/backup.sh [output-directory]

OUT_DIR="${1:-./backups/$(date -u +%Y%m%dT%H%M%SZ)}"
COMPOSE="docker compose"
POSTGRES_USER="${POSTGRES_USER:-vault}"
POSTGRES_DB="${POSTGRES_DB:-vault}"

umask 077
mkdir -p "$OUT_DIR"

echo "[backup] Writing backups to ${OUT_DIR}"

# 1. PostgreSQL dump (custom compressed format)
$COMPOSE exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc > "${OUT_DIR}/postgres.dump"
echo "[backup] Saved postgres.dump"

# 2. Environment secrets (required for HMAC prelogin secret and node secrets)
if [ -f .env ]; then
  cp .env "${OUT_DIR}/.env"
  chmod 600 "${OUT_DIR}/.env"
  echo "[backup] Saved .env"
fi

# 3. Encrypted blob volumes (node1..node6)
for n in node1 node2 node3 node4 node5 node6; do
  vol="vault_${n}_data"
  if docker volume inspect "$vol" >/dev/null 2>&1; then
    docker run --rm -v "${vol}:/data:ro" -v "$(pwd)/${OUT_DIR#./}:/backup" alpine \
      tar czf "/backup/${n}.tar.gz" -C /data .
    echo "[backup] Saved ${n}.tar.gz"
  else
    echo "[backup] Skipping missing volume ${vol}"
  fi
done

echo "[backup] Complete. Store ${OUT_DIR} encrypted and offline."
