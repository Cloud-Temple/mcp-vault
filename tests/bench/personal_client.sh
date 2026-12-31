#!/usr/bin/env bash
# Essais du client Rust contre le vrai serveur des coffres personnels (v0.40.0).
# Usage : tests/bench/personal_client.sh [image de test] [options cargo test…]
#         BANC_GARDER=3600 tests/bench/personal_client.sh [image]   serveur seul, pour essayer l'interface
set -euo pipefail
image=${1:-mcp-vault:ci-test}; shift || true
cd "$(dirname "$0")/../.."
source tests/bench/personal_pg_start.sh
docker run -d --name "$name-srv" --network "$name" -p 127.0.0.1::8080 -v "$work/ca.crt:/run/banc-ca.crt:ro" \
  -e MCP_VAULT_TEST_PG_REQUIRED=1 -e MCP_VAULT_TEST_PG_HOST=pg -e MCP_VAULT_TEST_PG_PASSWORD="$password" \
  -e MCP_VAULT_TEST_PG_CA=/run/banc-ca.crt --entrypoint python "$image" -m tests.bench.personal_server >/dev/null
port=$(docker port "$name-srv" 8080/tcp | head -1 | sed 's/.*://')
up=
for _ in $(seq 60); do curl -fsS -m 2 -X POST "http://127.0.0.1:$port/banc/maintain" >/dev/null 2>&1 && up=1 && break; sleep 0.5; done
[ "$up" = 1 ] || { docker logs "$name-srv" 2>&1 | tail -30; exit 1; }
if [ -n "${BANC_GARDER:-}" ]; then echo "serveur : http://127.0.0.1:$port"; sleep "$BANC_GARDER"; exit; fi
# Chiffrement, import, séquestre : sans serveur, mais eux aussi gardent la publication.
cargo test --manifest-path client/Cargo.toml -p mcp-vault-core -p mcp-vault-desk -p mcp-vault-sequestre --lib --bins --test crypto --test tool "$@"
# Un seul fil : chaque essai a sa base, mais le serveur n'en sert qu'une à la fois.
status=0
MCP_VAULT_TEST_SERVER="http://127.0.0.1:$port" cargo test --manifest-path client/Cargo.toml -p mcp-vault-core -p mcp-vault-desk --test sync --test desk "$@" -- --test-threads=1 || status=$?
[ $status = 0 ] || docker logs "$name-srv" 2>&1 | tail -30
exit $status
