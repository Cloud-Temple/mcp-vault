"""API HTTP des coffres personnels.

- `/personal/api/v1/*` : postes, authentifiés par leur jeton d'appareil. Ce jeton n'ouvre
  ni /mcp ni /admin, et aucun jeton MCP n'ouvre cette API.
- `/admin/api/personal/*` : administrateur, derrière l'authentification et l'audit de l'API admin.
"""
import asyncio
import hashlib
import json
import logging
import re
import time

from ..async_offload import run_blocking
from ..auth.bearer import bearer_token
from ..config import get_settings
from ..storage.postgres import MetadataUnavailable
from . import codes, journal, store, validation as v
from .store import Refused

logger = logging.getLogger("mcp-vault.personal")
PREFIX = "/personal/api/v1/"
MAX_BODY = 1024 * 1024
# Changement de clé : une clé enveloppée par version, d'où `store.MAX_VERSIONS`.
MAX_REKEY_BODY = 8 * 1024 * 1024
_UUID = r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"


async def respond(send, status, value):
    body = json.dumps(value, ensure_ascii=False).encode()
    await send({"type": "http.response.start", "status": status, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
        (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]})
    await send({"type": "http.response.body", "body": body})


async def read_json(scope, receive, maximum):
    body = bytearray()
    while True:
        part = await receive()
        if part["type"] == "http.disconnect":
            raise asyncio.CancelledError
        body += part.get("body", b"")
        if len(body) > maximum:
            raise Refused(413, "too_large", "Requête trop volumineuse")
        if not part.get("more_body"):
            break
    if not body:
        return {}
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        v.invalid("JSON invalide")
    if not isinstance(value, dict):
        v.invalid("Objet JSON attendu")
    return value


def _query(scope):
    from urllib.parse import parse_qs
    values = parse_qs(scope.get("query_string", b"").decode("ascii", "replace"), keep_blank_values=True)
    if any(len(x) != 1 for x in values.values()):
        v.invalid("Paramètre répété")
    return {k: x[0] for k, x in values.items()}


async def _guarded(send, action):
    """Traduit refus et pannes. Une issue inconnue est un 503 : le client rejoue la MÊME demande."""
    try:
        status, value = 200, await action()
    except Refused as exc:
        status = exc.status
        value = {"status": "error", "error_type": exc.reason, "message": exc.message, **exc.facts}
    except MetadataUnavailable as exc:
        from ..storage.admission import log_unavailable
        log_unavailable(exc.reason)
        status, value = 503, {"status": "error", "error_type": "unavailable", "message": "Service momentanément indisponible"}
    else:
        value = {"status": "ok", **(value or {})}
    await respond(send, status, value)


async def _withdrawal(fn, *args):
    """Applique un retrait, puis dit s'il est recopié hors de la base."""
    result = await run_blocking(fn, *args)
    return {**result, "confirmed": await run_blocking(journal.flush)}


# ── Postes ───────────────────────────────────────────────────────────────────

class PersonalMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http" or not (path == "/personal" or path.startswith("/personal/")):
            return await self.app(scope, receive, send)
        if not get_settings().personal_vaults_enabled:
            return await respond(send, 404, {"status": "error", "error_type": "not_found", "message": "Introuvable"})
        await _guarded(send, lambda: _device_route(scope, receive))


async def _device_route(scope, receive):
    method, path = scope["method"], scope["path"]
    if not path.startswith(PREFIX):
        raise Refused(404, "not_found", "Introuvable")
    route = path[len(PREFIX):]
    leaving = method == "DELETE" and re.fullmatch("devices/" + _UUID, route)
    await run_blocking(lambda: journal.gate(withdrawal=bool(leaving)))

    if (method, route) == ("POST", "enroll"):
        body = v.exact(await read_json(scope, receive, 8192), ("code", "device_id", "token_hash", "name", "platform"))
        if not codes.normalize(body["code"]):
            v.invalid("Code d'invitation mal recopié")
        if body["platform"] not in v.PLATFORMS:
            v.invalid("platform inconnue")
        return await run_blocking(store.enroll, codes.code_hash(body["code"]), v.identifier(body["device_id"], "device_id"),
                                  v.token_hash(body["token_hash"]), v.text(body["name"], "name", 80), body["platform"])

    token = bearer_token(scope)
    if not 20 <= len(token) <= 256:
        raise Refused(401, "device_unknown", "Appareil inconnu ou révoqué")
    who = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()

    if (method, route) == ("GET", "sync"):
        query = v.exact(_query(scope), ("since",), ("epoch", "full"))
        if not re.fullmatch(r"[0-9]{1,18}", query["since"]):
            v.invalid("since : entier positif")
        if query.get("full", "1") != "1":
            v.invalid("full : 1, ou absent")
        result = await run_blocking(store.sync, who, query.get("epoch"), int(query["since"]), "full" in query)
        if result.pop("stale"):
            await run_blocking(store.touch, who)
        return result
    match = re.fullmatch("items/" + _UUID, route)
    if match and method == "PUT":
        body = v.item(await read_json(scope, receive, MAX_BODY))
        return await run_blocking(store.write_item, who, match[1], body)
    if (method, route) == ("PUT", "keys"):
        body = v.exact(await read_json(scope, receive, 16384), ("expected_version", "bundle"), ("key_record",))
        record = body.get("key_record")
        return await run_blocking(store.put_bundle, who, v.integer(body["expected_version"], "expected_version", 0, 2**31 - 1),
                                  v.bundle(body["bundle"]), None if record is None else v.key_record(record))
    if (method, route) == ("POST", "rekey"):
        # Jusqu'à 8 Mio : un inconnu est refusé avant d'occuper cette mémoire.
        await run_blocking(store.check_device, who)
        body = v.exact(await read_json(scope, receive, MAX_REKEY_BODY), ("expected_generation", "key_record", "wrapped"))
        if not isinstance(body["wrapped"], dict):
            v.invalid("wrapped : objet attendu")

        def check():
            for mutation_id, wrapped in body["wrapped"].items():
                v.identifier(mutation_id, "mutation_id")
                v.wrapped_key(wrapped)
        # Jusqu'à 60 000 clés : hors de la boucle, qui sert aussi tous les autres.
        await run_blocking(check)
        return await run_blocking(store.rekey, who, v.integer(body["expected_generation"], "expected_generation", 1, 2**31 - 1),
                                  v.key_record(body["key_record"]), body["wrapped"])
    if (method, route) == ("GET", "devices"):
        return await run_blocking(store.list_devices, who)
    if (method, route) == ("POST", "devices/invitation"):
        return await run_blocking(store.invite_device, who)
    if leaving:
        return await _withdrawal(store.revoke_own_device, who, leaving[1])
    raise Refused(404, "not_found", "Introuvable")


# ── Administrateur ───────────────────────────────────────────────────────────

ADMIN_PREFIX = "/admin/api/personal/"
_PERSON = "people/" + _UUID
_RECOVERY = "recoveries/" + _UUID
# Une seule table pour le routage ET le nom d'audit : une route ne peut pas échapper à la trace.
ADMIN_ROUTES = (
    ("GET", "orgs", "personal_org_list"),
    ("POST", "orgs", "personal_org_create"),
    ("GET", "people", "personal_person_list"),
    ("POST", "people", "personal_person_create"),
    ("GET", _PERSON, "personal_person_get"),
    ("POST", _PERSON + "/invitation", "personal_person_invite"),
    ("POST", _PERSON + "/suspend", "personal_person_suspend"),
    ("POST", _PERSON + "/resume", "personal_person_resume"),
    ("POST", _PERSON + "/hold", "personal_person_hold"),
    ("POST", _PERSON + "/close", "personal_person_close"),
    ("DELETE", _PERSON + "/devices/" + _UUID, "personal_device_revoke"),
    ("POST", _PERSON + "/recovery", "personal_recovery_request"),
    ("POST", _RECOVERY + "/approve", "personal_recovery_approve"),
    ("POST", _RECOVERY + "/cancel", "personal_recovery_cancel"),
    ("POST", _RECOVERY + "/export", "personal_recovery_export"),
)
ADMIN_TOOLS = frozenset(tool for _, _, tool in ADMIN_ROUTES)


def admin_tool(method, path):
    """(outil, identifiants) d'une route, ou (None, ())."""
    if path.startswith(ADMIN_PREFIX):
        for verb, pattern, tool in ADMIN_ROUTES:
            match = verb == method and re.fullmatch(pattern, path[len(ADMIN_PREFIX):])
            if match:
                return tool, match.groups()
    return None, ()


def _actor(token_info):
    """Identité stable de l'administrateur : son jeton, jamais un nom librement choisi."""
    from ..storage.postgres import request_facts
    digest = (request_facts.get() or {}).get("actor_hash")
    return ("tok_" + digest[:32]) if digest else "bootstrap", str(token_info.get("client_name") or "bootstrap")


async def handle_admin(scope, receive, send, token_info):
    if not get_settings().personal_vaults_enabled:
        return await respond(send, 404, {"status": "error", "error_type": "not_found", "message": "Coffres personnels désactivés"})
    tool, ids = admin_tool(scope["method"], scope["path"])
    if tool is None:
        return await respond(send, 404, {"status": "error", "error_type": "not_found", "message": "Introuvable"})
    await _guarded(send, lambda: _admin_route(tool, ids, scope, receive, token_info))


async def _admin(fn, *args):
    """Le jeton de l'administrateur a pu être révoqué depuis l'entrée de la requête."""
    def run():
        mark = store.as_admin.set(True)
        try:
            return fn(*args)
        finally:
            store.as_admin.reset(mark)
    return await run_blocking(run)


async def _admin_route(tool, ids, scope, receive, token_info):
    actor, name = _actor(token_info)
    body = await read_json(scope, receive, 65536) if scope["method"] == "POST" else {}
    cuts = tool in {"personal_person_suspend", "personal_device_revoke"}
    await run_blocking(lambda: journal.gate(withdrawal=cuts))
    if tool == "personal_org_list":
        return await _admin(store.list_orgs)
    if tool == "personal_org_create":
        v.exact(body, ("name", "escrow_public", "threshold", "shares"))
        shares = v.integer(body["shares"], "shares", 2, 16)
        return await _admin(store.create_org, actor, v.text(body["name"], "name", 120), v.escrow(body["escrow_public"]),
                                  v.integer(body["threshold"], "threshold", 2, shares), shares)
    if tool == "personal_person_list":
        org_id = v.exact(_query(scope), (), ("org_id",)).get("org_id")
        return await _admin(store.list_principals, org_id and v.identifier(org_id, "org_id"))
    if tool == "personal_person_create":
        v.exact(body, ("org_id", "display_name"), ("email",))
        return await _admin(store.create_principal, actor, v.identifier(body["org_id"], "org_id"),
                                  v.text(body["display_name"], "display_name", 120), v.text(body.get("email", ""), "email", 254, minimum=0))
    if tool == "personal_person_get":
        return await _admin(store.person_detail, *ids)
    if tool == "personal_person_hold":
        v.exact(body, ("reason",))
        return await _admin(store.hold, actor, *ids, v.text(body["reason"], "reason", 500, minimum=0))
    if tool == "personal_recovery_request":
        v.exact(body, ("reason",))
        return await _admin(store.request_recovery, actor, name, *ids, v.text(body["reason"], "reason", 500, minimum=10))
    v.exact(body, ())
    if tool == "personal_person_invite":
        return await _admin(store.invite, actor, *ids)
    if tool == "personal_recovery_approve":
        return await _admin(store.approve_recovery, actor, name, *ids)
    if tool == "personal_recovery_cancel":
        return await _admin(store.cancel_recovery, actor, *ids)
    if tool == "personal_recovery_export":
        return {"export": await _admin(store.download_recovery, actor, *ids)}
    withdrawal = {"personal_person_suspend": store.suspend, "personal_person_resume": store.resume,
                  "personal_person_close": store.close, "personal_device_revoke": store.revoke_device}[tool]
    result = await _admin(withdrawal, actor, *ids)
    return {**result, "confirmed": await run_blocking(journal.flush)}


# ── Entretien périodique ─────────────────────────────────────────────────────

FLUSH_SECONDS, MAINTAIN_SECONDS = 60, 3600
_task = None


async def _maintenance():
    """Chaque minute, les retraits non confirmés ; chaque heure, le reste."""
    due = 0.0
    while True:
        try:
            await run_blocking(journal.gate)
            # Les retraits d'abord : un entretien en échec ne doit ni les retenir, ni être retenté chaque minute.
            await run_blocking(journal.flush)
            done = {}
            if time.monotonic() >= due:
                due = time.monotonic() + MAINTAIN_SECONDS
                done = await run_blocking(store.maintain)
                await run_blocking(journal.flush)
            if any(done.values()):
                logger.info("Coffres personnels : %(purged)d fiches purgées, %(closed)d comptes clos", done)
        except asyncio.CancelledError:
            raise
        except Refused:
            pass  # Service fermé : déjà journalisé par gate().
        except Exception as exc:
            logger.warning("Entretien des coffres personnels reporté (%s)", type(exc).__name__)
        await asyncio.sleep(FLUSH_SECONDS)


def start():
    global _task
    if get_settings().personal_vaults_enabled and (_task is None or _task.done()):
        _task = asyncio.create_task(_maintenance())


async def stop():
    """Attend la fin RÉELLE de l'étape en cours : aucun SQL ne survit à l'arrêt d'OpenBao."""
    global _task
    task, _task = _task, None
    if task and not task.done():
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        # Dernière occasion d'inscrire un retrait dans la sauvegarde qui va partir.
        await run_blocking(journal.flush)
