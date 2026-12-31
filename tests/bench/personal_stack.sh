#!/usr/bin/env bash
# Pile complète des coffres personnels (v0.40.0) : pare-feu, image de PRODUCTION, PostgreSQL TLS, S3 local.
# Installée par les seules commandes d'exploitation documentées. Le client et la console passent par le pare-feu.
# Usage : tests/bench/personal_stack.sh                    parcours de bout en bout, puis destruction
#         BANC_GARDER=3600 tests/bench/personal_stack.sh   pile laissée ouverte, pour essayer à la main
set -euo pipefail
cd "$(dirname "$0")/../.."
port=${BANC_PORT:-18190}; url="http://127.0.0.1:$port"
docker build -q --target production -t mcp-vault:pile . >/dev/null
docker build -q -t mcp-vault-waf:pile waf >/dev/null
export CLI_IMAGE=${CLI_IMAGE:-$(docker build -q --target test .)}
source tests/bench/personal_pg_start.sh
trap 'docker rm -fv "$name-app" "$name-waf" "$name-s3" >/dev/null 2>&1 || true; docker volume rm "$name-bao" >/dev/null 2>&1 || true; clean' EXIT
umask 077
secret() { openssl rand -hex 32; }
pw_app=$(secret); pw_prov=$(secret); pw_maint=$(secret)
docker exec -i "$name-pg" psql -q -v ON_ERROR_STOP=1 -U postgres <<SQL
CREATE ROLE vault_owner NOLOGIN;
CREATE ROLE vault_app LOGIN PASSWORD '$pw_app';
CREATE ROLE vault_prov LOGIN PASSWORD '$pw_prov';
CREATE ROLE vault_audit_maintenance LOGIN PASSWORD '$pw_maint';
GRANT vault_owner TO vault_prov WITH INHERIT FALSE, SET TRUE;
CREATE DATABASE vault OWNER vault_owner;
REVOKE ALL ON DATABASE vault FROM PUBLIC;
GRANT CONNECT ON DATABASE vault TO vault_app, vault_prov, vault_audit_maintenance;
\c vault
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
connection() { printf '{"host":"pg","port":"5432","dbname":"vault","user":"%s","password":"%s"}' "$1" "$2" > "$work/$3.json"; }
connection vault_app "$pw_app" app; connection vault_prov "$pw_prov" prov
cat > "$work/env" <<ENV
ADMIN_BOOTSTRAP_KEY=Az-$(secret)
S3_ENDPOINT_URL=http://s3:9000
S3_ACCESS_KEY_ID=local
S3_SECRET_ACCESS_KEY=local
S3_BUCKET_NAME=b
MCP_ALLOWED_HOSTS=127.0.0.1:$port,127.0.0.1
METADATA_BACKEND=postgres
METADATA_INSTANCE_ID=pile
METADATA_PG_VAULT_ID=metadonnees
METADATA_PG_SECRET_PATH=sql/app
METADATA_PG_PROVISIONER_SECRET_PATH=sql/provisionneur
METADATA_PG_DATABASE=vault
METADATA_PG_OWNER_ROLE=vault_owner
METADATA_PG_APP_ROLE=vault_app
METADATA_PG_PROVISIONER_ROLE=vault_prov
METADATA_PG_CA_FILE=/run/banc-ca.crt
PERSONAL_VAULTS_ENABLED=true
ENV
docker run -d --name "$name-s3" --network "$name" --network-alias s3 --no-healthcheck \
  -v "$PWD/tests/bench/s3_memory.py:/s3.py:ro" --entrypoint python mcp-vault:pile /s3.py >/dev/null
docker volume create "$name-bao" >/dev/null
ready() { # En installation, /health et /ready restent fermés : seul l'état opérateur répond.
  if [ "$1" = install ]; then cli metadata status 2>/dev/null | grep -q '"openbao_ready": true'
  else docker exec "$name-app" python -c "import urllib.request as u;u.urlopen('http://127.0.0.1:8030/ready')" >/dev/null 2>&1; fi
}
start() { # $1 : mode opérateur
  docker rm -fv "$name-app" >/dev/null 2>&1 || true
  docker run -d --name "$name-app" --network "$name" --network-alias mcp-vault --cap-add IPC_LOCK --env-file "$work/env" \
    -e METADATA_OPERATOR_MODE="$1" -v "$work/ca.crt:/run/banc-ca.crt:ro" -v "$name-bao:/openbao/file" mcp-vault:pile >/dev/null
  for _ in $(seq 60); do
    ready "$1" && return
    sleep 1
  done
  docker logs "$name-app" 2>&1 | tail -40; return 1
}
# La CLI tourne dans l'image d'essai, sur le réseau privé pour l'installation, à travers le pare-feu ensuite.
cli() { docker run --rm --network "$name" -v "$work:/banc" -e COLUMNS=220 -e MCP_URL="$cli_url" -e MCP_TOKEN="$token" \
  --user "$(id -u)" --entrypoint python "$CLI_IMAGE" scripts/mcp_cli.py "$@"; }
token=$(sed -n 's/^ADMIN_BOOTSTRAP_KEY=//p' "$work/env"); cli_url=http://mcp-vault:8030
start install
cli metadata install-vault >/dev/null
cli metadata install-connections --app-file /banc/app.json --provisioner-file /banc/prov.json >/dev/null
cli metadata schema-init >/dev/null
cli metadata personal-schema-init --yes
cli metadata initial-admin --token-file /banc/admin-a --client-name alice >/dev/null
start disabled
docker run -d --name "$name-waf" --network "$name" -p "127.0.0.1:$port:8085" mcp-vault-waf:pile >/dev/null
for _ in $(seq 30); do curl -fsS -o /dev/null "$url/health" 2>/dev/null && break; sleep 1; done
curl -fsS "$url/health"; echo
export BANC_URL=$url BANC_DIR=$work BANC_NOM=$name
if [ -n "${BANC_GARDER:-}" ]; then
  echo "pile : $url  (console : $url/admin)  dossier : $work"; sleep "$BANC_GARDER"; exit
fi
python3 tests/bench/personal_journey.py || { docker logs "$name-app" 2>&1 | tail -40; exit 1; }
