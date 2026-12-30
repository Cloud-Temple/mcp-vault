"""Banc des coffres personnels : PostgreSQL et OpenBao réels, vraie `connection()`.

Seule la lecture du login dans OpenBao est remplacée (`credentials`) : TLS, rôles, droits,
schéma et transactions sont ceux de la production.
"""
import base64
import hashlib
import json
import os
import secrets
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


def b64(size):
    return base64.b64encode(secrets.token_bytes(size)).decode()


def bundle():
    return {"format": 1, "sealed": b64(200), "kdf": {"name": "argon2id-1.3", "salt": b64(16), "memory_kib": 65536,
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
