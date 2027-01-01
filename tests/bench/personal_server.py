"""Vrai serveur des coffres personnels pour les essais du client Rust, avec PostgreSQL et OpenBao réels.

ESSAIS SEULEMENT : `/banc/*` donne sans authentification les gestes d'un administrateur et d'un
exploitant (créer une personne, restaurer la base). Lancé par tests/bench/personal_client.sh.
"""
import asyncio
import json
import os
import tempfile
from pathlib import Path

from tests import personal_pg as pg

ACTORS = ["tok_" + c * 32 for c in "abc"]
world = {}


def new_world():
    from mcp_vault.config import get_settings
    from mcp_vault.personal import journal, store
    from mcp_vault.personal.operator import action
    world["db"], environment = pg.create_world(world["bao"])
    os.environ.update(environment)
    get_settings.cache_clear()
    store._slots = None
    store.MAX_VAULT_BYTES = world.get("capacity", store.MAX_VAULT_BYTES)
    journal.reset_for_tests()
    action("personal-schema-init", {"confirm": "personal-schema-init"})
    world["snapshots"] = []
    return {}


def person(escrow_public, org_id=None):
    from mcp_vault.personal import store
    org_id = org_id or store.create_org(ACTORS[0], "Exemple", escrow_public, 3, 5)["org_id"]
    principal = store.create_principal(ACTORS[0], org_id, "Dominique", "d@exemple.test")["principal_id"]
    return {"org_id": org_id, "principal_id": principal, **store.invite(ACTORS[0], principal)}


def invite(principal_id):
    from mcp_vault.personal import store
    return store.invite(ACTORS[0], principal_id)


def sql(query):
    with pg.admin(world["db"]) as conn:
        cursor = conn.execute(query)
        return {"rows": [[str(c) for c in r] for r in cursor.fetchall()] if cursor.description else []}


def snapshot():
    world["snapshots"].append(pg.snapshot(world["db"]))
    return {}


def restore():
    from mcp_vault.personal import journal
    journal.flush()
    world["snapshots"].pop()()
    return journal.reopen()


def maintain():
    from mcp_vault.personal import store
    return store.maintain()


def recovery(principal_id):
    from mcp_vault.personal import store
    request = store.request_recovery(ACTORS[0], "a", principal_id, "départ sans passation")["recovery_id"]
    store.approve_recovery(ACTORS[1], "b", request)
    store.approve_recovery(ACTORS[2], "c", request)
    return {"export": store.download_recovery(ACTORS[0], request)}


def capacity(size):
    """Coffre presque plein sans écrire des mégaoctets ; remis à sa valeur par `new_world`."""
    from mcp_vault.personal import store
    world.setdefault("capacity", store.MAX_VAULT_BYTES)
    store.MAX_VAULT_BYTES = size
    return {}


ACTIONS = {f.__name__: f for f in (new_world, capacity, person, invite, sql, snapshot, restore, maintain, recovery)}


async def control(scope, receive, send):
    from mcp_vault.personal.api import read_json, respond
    if scope["type"] != "http":
        return
    action = ACTIONS.get(scope["path"].removeprefix("/banc/"))
    if action is None:
        return await respond(send, 404, {"status": "error", "error_type": "not_found"})
    body = await read_json(scope, receive, 1 << 20)
    await respond(send, 200, json.loads(json.dumps(await asyncio.to_thread(action, **body), default=str)))


def main():
    import uvicorn

    from mcp_vault.openbao import manager
    from mcp_vault.personal.api import PersonalMiddleware
    from mcp_vault.storage import postgres
    from tests.test_sauvegarde_031 import _ouvrir
    work = Path(tempfile.mkdtemp())
    (work / "data").mkdir()
    process, world["bao"], _ = _ouvrir(work / "data", work)
    manager._client = world["bao"]
    postgres.credentials = pg.login
    pg.create_roles()
    new_world()
    try:
        uvicorn.run(PersonalMiddleware(control), host="0.0.0.0", port=8080, log_level="warning")
    finally:
        process.kill()


if __name__ == "__main__":
    main()
