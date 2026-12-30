#!/usr/bin/env bash
# Coffres personnels sur PostgreSQL et OpenBao RÉELS (#v0.40.0).
# Usage : tests/bench/personal_pg.sh [image de test] [options pytest…]
# Échoue si PostgreSQL ne démarre pas : jamais de vert sans rien avoir exercé.
set -euo pipefail
image=${1:-mcp-vault:ci-test}; shift || true
name="mcpv-personal-$$"; work=$(mktemp -d)
clean() { docker rm -f "$name-pg" >/dev/null 2>&1 || true; docker network rm "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap clean EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=banc" \
  -keyout "$work/ca.key" -out "$work/ca.crt" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=pg" -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:pg' > "$work/san"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/san" -out "$work/server.crt" 2>/dev/null
password=$(openssl rand -hex 24)
docker network create "$name" >/dev/null
docker create --name "$name-pg" --network "$name" --network-alias pg -e POSTGRES_PASSWORD="$password" \
  --entrypoint bash "${PG_IMAGE:-postgres:16}" -c \
  'chown postgres /srv/server.key && chmod 600 /srv/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/srv/server.crt -c ssl_key_file=/srv/server.key' >/dev/null
docker cp "$work/server.key" "$name-pg:/srv/server.key" >/dev/null; docker cp "$work/server.crt" "$name-pg:/srv/server.crt" >/dev/null
docker start "$name-pg" >/dev/null
for _ in $(seq 60); do docker exec "$name-pg" pg_isready -q -h 127.0.0.1 -U postgres && ready=1 && break; sleep 0.5; done
[ "${ready:-}" = 1 ] || { docker logs "$name-pg" | tail -20; exit 1; }
chmod 755 "$work"; chmod 644 "$work/ca.crt"
[ $# -gt 0 ] || set -- tests/test_personal_pg_040.py
docker run --rm --network "$name" -v "$work/ca.crt:/run/banc-ca.crt:ro" -e MCP_VAULT_TEST_PG_REQUIRED=1 -e MCP_VAULT_TEST_PG_HOST=pg \
  -e MCP_VAULT_TEST_PG_PASSWORD="$password" -e MCP_VAULT_TEST_PG_CA=/run/banc-ca.crt --entrypoint python "$image" \
  -m pytest -q -p no:cacheprovider --tb=short "$@"
