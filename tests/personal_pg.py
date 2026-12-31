"""Banc des coffres personnels : PostgreSQL et OpenBao réels, vraie `connection()`.

Seule la lecture du login dans OpenBao est remplacée (`credentials`) : TLS, rôles, droits,
schéma et transactions sont ceux de la production.
"""
import base64
import hashlib
import json
import os
import secrets
import time
import uuid
from types import SimpleNamespace

import pytest

HOST = os.environ.get("MCP_VAULT_TEST_PG_HOST")
ROLES = {"owner": "personal_owner", "app": "personal_app", "provisioner": "personal_prov"}


def require_pg():
    if not HOST:
        if os.environ.get("MCP_VAULT_TEST_PG_REQUIRED") == "1":
            pytest.fail("PostgreSQL réel requis")
        pytest.skip("PostgreSQL réel absent : tests/bench/personal_pg.sh", allow_module_level=True)


def admin(dbname="postgres"):
    import psycopg
    return psycopg.connect(host=HOST, user="postgres", password=os.environ["MCP_VAULT_TEST_PG_PASSWORD"], dbname=dbname,
                           sslmode="verify-full", sslrootcert=os.environ["MCP_VAULT_TEST_PG_CA"], autocommit=True)


def create_roles():
    with admin() as conn:
        for role, login in (("owner", "NOLOGIN"), ("app", "LOGIN PASSWORD 'banc'"), ("provisioner", "LOGIN PASSWORD 'banc'")):
            conn.execute(f"CREATE ROLE {ROLES[role]} {login} NOSUPERUSER NOCREATEDB NOCREATEROLE")
        conn.execute(f"GRANT {ROLES['owner']} TO {ROLES['provisioner']} WITH INHERIT FALSE, SET TRUE")


def grant_connect(db):
    with admin() as conn:
        conn.execute(f"REVOKE ALL ON DATABASE {db} FROM PUBLIC")
        conn.execute(f"GRANT CONNECT ON DATABASE {db} TO {ROLES['app']},{ROLES['provisioner']}")


def create_world(bao):
    """Base et montage OpenBao neufs ; rend (nom, variables d'environnement)."""
    db = "p" + uuid.uuid4().hex[:12]
    with admin() as conn:
        conn.execute(f"CREATE DATABASE {db} OWNER {ROLES['owner']}")
    grant_connect(db)
    with admin(db) as conn:
        conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    bao.sys.enable_secrets_engine("kv", path=db, options={"version": "2"})
    for _ in range(50):
        try:
            bao.secrets.kv.v2.create_or_update_secret(path="pret", mount_point=db, secret={"x": "1"})
            break
        except Exception:
            time.sleep(0.1)
    return db, {"METADATA_BACKEND": "postgres", "METADATA_INSTANCE_ID": "banc", "METADATA_PG_VAULT_ID": db,
                "METADATA_PG_SECRET_PATH": "app/connection", "METADATA_PG_PROVISIONER_SECRET_PATH": "prov/connection",
                "METADATA_PG_DATABASE": db, "METADATA_PG_OWNER_ROLE": ROLES["owner"], "METADATA_PG_APP_ROLE": ROLES["app"],
                "METADATA_PG_PROVISIONER_ROLE": ROLES["provisioner"], "METADATA_PG_CA_FILE": os.environ["MCP_VAULT_TEST_PG_CA"],
                "ADMIN_BOOTSTRAP_KEY": "a" * 64, "PERSONAL_VAULTS_ENABLED": "true"}


def login(provisioner=False, **_):
    """Remplace la seule lecture du login dans OpenBao."""
    return {"host": HOST, "port": "5432", "dbname": os.environ["METADATA_PG_DATABASE"], "password": "banc",
            "user": ROLES["provisioner" if provisioner else "app"]}


def snapshot(db):
    """Photo de la base ; la fonction rendue la restaure, comme le ferait une sauvegarde ancienne."""
    copy = f"{db}_{uuid.uuid4().hex[:6]}"
    with admin() as conn:
        conn.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=%s", (db,))
        conn.execute(f"CREATE DATABASE {copy} TEMPLATE {db}")

    def restore():
        from mcp_vault.personal import journal
        with admin() as conn:
            conn.execute(f"DROP DATABASE {db} WITH (FORCE)")
            conn.execute(f"ALTER DATABASE {copy} RENAME TO {db}")
        grant_connect(db)
        journal.reset_for_tests()
    return restore


def b64(size):
    return base64.b64encode(secrets.token_bytes(size)).decode()


def bundle():
    return {"format": 1, "sealed": b64(200), "rank": 1, "signature": b64(64), "kdf": {"name": "argon2id-1.3", "salt": b64(16), "memory_kib": 65536,
                                                     "iterations": 3, "parallelism": 4}}


def record(generation):
    return {"format": 1, "generation": generation, "for_owner": b64(80), "for_escrow": b64(80), "signature": b64(64)}


def write(parent=None, *, state="live", generation=1, resolves=(), content=None, mutation_id=None):
    return {"mutation_id": mutation_id or str(uuid.uuid4()), "parent": parent, "resolves": list(resolves), "state": state,
            "generation": generation, "wrapped_key": b64(60), "content": content or b64(100)}


def revision(result):
    return {"epoch": result["epoch"], "revision": result["revision"]}


class Client:
    """Appelle l'application ASGI (vrai routage, vraie authentification)."""

    def __init__(self, app, token=None):
        self.app, self.token = app, token

    async def __call__(self, method, path, body=None, *, raw=None):
        path, _, query = path.partition("?")
        data = raw if raw is not None else b"" if body is None else json.dumps(body).encode()
        scope = {"type": "http", "method": method, "path": path, "query_string": query.encode(),
                 "headers": [(b"authorization", b"Bearer " + self.token.encode())] if self.token else []}
        out = {"body": b""}

        async def receive():
            return {"type": "http.request", "body": data, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
            else:
                out["body"] += message.get("body", b"")
        await self.app(scope, receive, send)
        return SimpleNamespace(status=out["status"], **{"json": json.loads(out["body"])})


class Device(Client):
    """Un poste, avec un contenu factice : le serveur ne sait pas que ce n'est pas du chiffré."""

    def __init__(self, app):
        super().__init__(app, secrets.token_urlsafe(32))
        self.device_id = str(uuid.uuid4())

    async def enroll(self, code, **changes):
        body = {"code": code, "device_id": self.device_id, "name": "poste", "platform": "macos",
                "token_hash": hashlib.sha256(self.token.encode()).hexdigest(), **changes}
        return await Client(self.app)("POST", "/personal/api/v1/enroll", body)

    async def ready(self, code):
        assert (await self.enroll(code)).status == 200
        done = await self("PUT", "/personal/api/v1/keys", {"expected_version": 0, "bundle": bundle(), "key_record": record(1)})
        assert done.status == 200, done.json
        return self

    async def put(self, item_id, request):
        return await self("PUT", f"/personal/api/v1/items/{item_id}", request)

    async def sync(self, since=0, epoch=None):
        return (await self("GET", f"/personal/api/v1/sync?since={since}" + (f"&epoch={epoch}" if epoch else ""))).json
