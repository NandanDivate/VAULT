#!/usr/bin/env sh
set -eu

# Chaos testing script for the Vault Docker Compose stack.
# Usage:
#   ./scripts/chaos.sh kill <nodeA> <nodeB>       # Stop two storage nodes (e.g. node1 node2)
#   ./scripts/chaos.sh restore <nodeA> <nodeB>    # Restart stopped storage nodes
#   ./scripts/chaos.sh corrupt <node> [chunkId]   # Flip a byte in a stored replica (default: first blob)
#   ./scripts/chaos.sh status                     # Show container status and API health

CMD="${1:-help}"
COMPOSE="docker compose"

case "$CMD" in
  kill)
    shift
    if [ "$#" -lt 1 ]; then
      echo "Usage: $0 kill <node1> [node2 ...]" >&2
      exit 1
    fi
    echo "[chaos] Stopping nodes: $*"
    $COMPOSE stop "$@"
    echo "[chaos] Waiting for API heartbeat detection..."
    sleep 2
    $COMPOSE exec -T api node -e "fetch('http://127.0.0.1:3000/health').then(r=>r.text()).then(console.log)"
    ;;

  restore)
    shift
    if [ "$#" -lt 1 ]; then
      echo "Usage: $0 restore <node1> [node2 ...]" >&2
      exit 1
    fi
    echo "[chaos] Starting nodes: $*"
    $COMPOSE start "$@"
    echo "[chaos] Waiting for nodes to rejoin..."
    sleep 6
    $COMPOSE exec -T api node -e "fetch('http://127.0.0.1:3000/health').then(r=>r.text()).then(console.log)"
    ;;

  corrupt)
    NODE="${2:-node1}"
    CHUNK="${3:-}"
    if [ -z "$CHUNK" ]; then
      CHUNK="$($COMPOSE exec -T "$NODE" sh -c "ls /data | grep -E '^[0-9a-f]{32}$' | head -n 1")"
    fi
    if [ -z "$CHUNK" ]; then
      echo "[chaos] No blob found on $NODE to corrupt." >&2
      exit 1
    fi
    echo "[chaos] Flipping byte at offset 16 in ${NODE}:/data/${CHUNK}"
    $COMPOSE exec -T "$NODE" node -e "
      const fs = require('node:fs');
      const p = '/data/${CHUNK}';
      const buf = fs.readFileSync(p);
      buf[16] = buf[16] ^ 0xff;
      fs.writeFileSync(p, buf);
      console.log('Corrupted', p, 'size=', buf.length);
    "
    echo "[chaos] Triggering download or waiting for next scrub/repair cycle will detect and replace it."
    ;;

  status)
    $COMPOSE ps
    echo "[chaos] API health:"
    $COMPOSE exec -T api node -e "fetch('http://127.0.0.1:3000/health').then(r=>r.text()).then(console.log)" || true
    ;;

  *)
    cat <<EOF
Vault Chaos Script

Commands:
  ./scripts/chaos.sh kill node1 node2       Stop storage nodes
  ./scripts/chaos.sh restore node1 node2    Bring stopped nodes back online
  ./scripts/chaos.sh corrupt node1 [id]     Flip a byte inside a stored encrypted chunk
  ./scripts/chaos.sh status                 Show compose service status and API health
EOF
    ;;
esac
