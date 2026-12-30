#!/usr/bin/env bash
# Coffres personnels sur PostgreSQL et OpenBao RÉELS (#v0.40.0).
# Usage : tests/bench/personal_pg.sh [image de test] [options pytest…]
# Échoue si PostgreSQL ne démarre pas : jamais de vert sans rien avoir exercé.
set -euo pipefail
image=${1:-mcp-vault:ci-test}; shift || true
source "$(dirname "$0")/personal_pg_start.sh"
[ $# -gt 0 ] || set -- tests/test_personal_pg_040.py
docker run --rm --network "$name" -v "$work/ca.crt:/run/banc-ca.crt:ro" -e MCP_VAULT_TEST_PG_REQUIRED=1 -e MCP_VAULT_TEST_PG_HOST=pg \
  -e MCP_VAULT_TEST_PG_PASSWORD="$password" -e MCP_VAULT_TEST_PG_CA=/run/banc-ca.crt --entrypoint python "$image" \
  -m pytest -q -p no:cacheprovider --tb=short "$@"
