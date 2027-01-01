"""Transactions des coffres personnels sur PostgreSQL.

Le serveur ne reçoit que du chiffré : il ordonne les écritures, garde les conflits et
applique les retraits. Chaque fonction publique ouvre UNE transaction. Un refus métier
est une `Refused` (code HTTP et motif fermés) ; une panne reste une `MetadataUnavailable`.
"""
import hashlib
import json
import threading
import uuid
from contextvars import ContextVar

from ..config import get_settings
from ..storage.postgres import MetadataUnavailable, connection, revalidate_actor, validate_durability
from . import codes

SCHEMA_VERSION = 1
MAX_ITEMS = 20_000
MAX_BRANCHES = 10
MAX_VERSIONS = 60_000  # Une clé enveloppée par version : le changement de clé doit tenir dans 8 Mio.
MAX_VAULT_BYTES = 64 * 1024 * 1024
# Mettre à la corbeille ou en sortir alourdit un peu la fiche : elle nomme les 32 dernières versions qu'elle
# remplace. Soit 2 052 octets au plus, une fois complétée et encodée, pour 20 000 fiches. Place réservée à ces gestes.
STATE_CHANGE_RESERVE = 40 * 1024 * 1024
MAX_DEVICES = 20
SYNC_PAGE = 200
SYNC_PAGE_BYTES = 4 * 1024 * 1024
TRASH_DAYS = 30
MARKER_DAYS = 180
CLOSE_DAYS = 90
INVITATION_HOURS = 24
DEVICE_INVITATION_MINUTES = 10
RECOVERY_HOURS = 24
APPROVALS = 2

_slots = None
_slots_lock = threading.Lock()


class Refused(Exception):
    """Refus métier : `reason` est un code fermé, compris du client."""

    def __init__(self, status, reason, message, **facts):
        super().__init__(reason)
        self.status, self.reason, self.message, self.facts = status, reason, message, facts


def _places():
    global _slots
    with _slots_lock:
        if _slots is None:
            _slots = threading.BoundedSemaphore(get_settings().personal_sql_concurrency)
        return _slots


def _instance():
    return get_settings().metadata_instance_id


# Vrai pendant une action d'administration : son auteur est revérifié dans CHAQUE transaction.
as_admin = ContextVar("personal_admin", default=False)


def transaction(operation, *, durable=True, snapshot=False):
    """Exécute `operation(conn, meta)` et valide. Rien n'est écrit si elle lève.

    `connection()` transforme toute exception en panne : un refus métier est donc rendu
    comme valeur, puis relevé à l'extérieur. `snapshot` : toutes les lectures voient le même état.
    """
    refused = None
    with connection(schema=False, admission=_places()) as conn:
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ" if snapshot else "BEGIN")
        try:
            if durable:
                validate_durability(conn)
            if as_admin.get():
                revalidate_actor(conn)  # Verrou gardé jusqu'au COMMIT : une révocation l'emporte ou attend.
            meta = conn.execute(
                "SELECT schema_version,epoch::text,withdrawals FROM vault_personal.meta WHERE instance_id=%s",
                (_instance(),)).fetchone()
            if not meta or meta["schema_version"] != SCHEMA_VERSION:
                raise MetadataUnavailable("personal_schema_invalid")
            result = operation(conn, meta)
        except Refused as exc:
            refused = exc
            conn.execute("ROLLBACK")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        else:
            conn.execute("COMMIT")
    if refused:
        raise refused
    return result


def _json(value):
    from psycopg.types.json import Jsonb
    return Jsonb(value)


def event(conn, kind, actor, *, org_id=None, principal_id=None, **detail):
    conn.execute("INSERT INTO vault_personal.events(instance_id,org_id,principal_id,kind,actor,detail) "
                 "VALUES(%s,%s,%s,%s,%s,%s)", (_instance(), org_id, principal_id, kind, actor, _json(detail)))


def withdraw(conn, **what):
    """Enregistre un retrait numéroté sans trou, dans la transaction qui l'applique."""
    n = conn.execute("UPDATE vault_personal.meta SET withdrawals=withdrawals+1 WHERE instance_id=%s "
                     "RETURNING withdrawals", (_instance(),)).fetchone()["withdrawals"]
    conn.execute("INSERT INTO vault_personal.withdrawals(instance_id,n,event) VALUES(%s,%s,%s)",
                 (_instance(), n, _json(what)))


# ── Organisations et personnes (administrateur) ──────────────────────────────

def create_org(actor, name, escrow_public, threshold, shares):
    def run(conn, meta):
        org_id = str(uuid.uuid4())
        row = conn.execute(
            "INSERT INTO vault_personal.orgs(instance_id,org_id,name,escrow_public,escrow_threshold,escrow_shares) "
            "VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING org_id",
            (_instance(), org_id, name, escrow_public, threshold, shares)).fetchone()
        if not row:
            raise Refused(409, "org_exists", "Une organisation porte déjà ce nom")
        event(conn, "org_created", actor, org_id=org_id, name=name)
        return {"org_id": org_id, "name": name, "escrow_fingerprint": codes.fingerprint(escrow_public)}
    return transaction(run)


def list_orgs():
    def run(conn, meta):
        rows = conn.execute(
            "SELECT o.org_id::text,o.name,o.escrow_public,o.escrow_threshold,o.escrow_shares,"
            " (SELECT count(*) FROM vault_personal.principals p WHERE p.instance_id=o.instance_id AND p.org_id=o.org_id) AS people"
            " FROM vault_personal.orgs o WHERE o.instance_id=%s ORDER BY o.name", (_instance(),)).fetchall()
        return {"orgs": [{**r, "escrow_fingerprint": codes.fingerprint(r["escrow_public"])} for r in rows]}
    return transaction(run, durable=False)


def create_principal(actor, org_id, display_name, email):
    def run(conn, meta):
        if not conn.execute("SELECT 1 FROM vault_personal.orgs WHERE instance_id=%s AND org_id=%s",
                            (_instance(), org_id)).fetchone():
            raise Refused(404, "not_found", "Organisation inconnue")
        principal_id = str(uuid.uuid4())
        conn.execute("INSERT INTO vault_personal.principals(instance_id,org_id,principal_id,display_name,email,vault_id) "
                     "VALUES(%s,%s,%s,%s,%s,%s)",
                     (_instance(), org_id, principal_id, display_name, email, str(uuid.uuid4())))
        event(conn, "person_created", actor, org_id=org_id, principal_id=principal_id)
        return {"principal_id": principal_id, "org_id": org_id, "display_name": display_name}
    return transaction(run)


def _principal(conn, principal_id, *, lock=True):
    row = conn.execute("SELECT org_id::text,principal_id::text,display_name,email,status,hold_reason,vault_id::text,"
                       "bundle,bundle_version,key_record,key_generation,seq,collected_seq,rekey_wanted "
                       "FROM vault_personal.principals WHERE instance_id=%s AND principal_id=%s"
                       + (" FOR UPDATE" if lock else ""), (_instance(), principal_id)).fetchone()
    if not row:
        raise Refused(404, "not_found", "Personne inconnue")
    return row


def list_principals(org_id=None):
    def run(conn, meta):
        rows = conn.execute(
            "SELECT p.org_id::text,p.principal_id::text,p.display_name,p.email,p.status,p.hold_reason,"
            " p.created_at::text,p.suspended_at::text,p.closed_at::text,p.key_generation>0 AS enrolled,"
            " (SELECT count(*) FROM vault_personal.devices d WHERE d.instance_id=p.instance_id"
            "   AND d.principal_id=p.principal_id AND d.revoked_at IS NULL) AS devices,"
            " (SELECT max(d.last_seen_at)::text FROM vault_personal.devices d WHERE d.instance_id=p.instance_id"
            "   AND d.principal_id=p.principal_id) AS last_seen_at"
            " FROM vault_personal.principals p WHERE p.instance_id=%s AND (%s::uuid IS NULL OR p.org_id=%s)"
            " ORDER BY p.display_name,p.principal_id", (_instance(), org_id, org_id)).fetchall()
        return {"people": rows}
    return transaction(run, durable=False)


def _invite(conn, principal_id, created_by, seconds):
    code = codes.new_code()
    invitation_id = str(uuid.uuid4())
    row = conn.execute(
        "INSERT INTO vault_personal.invitations(instance_id,invitation_id,code_hash,principal_id,created_by,expires_at) "
        "VALUES(%s,%s,%s,%s,%s,clock_timestamp()+make_interval(secs=>%s)) RETURNING expires_at::text",
        (_instance(), invitation_id, codes.code_hash(code), principal_id, created_by, seconds)).fetchone()
    return {"invitation_id": invitation_id, "code": code, "expires_at": row["expires_at"]}


def invite(actor, principal_id):
    def run(conn, meta):
        person = _principal(conn, principal_id)
        if person["status"] != "active":
            raise Refused(409, "not_active", "Cette personne est suspendue ou son compte est clos")
        result = _invite(conn, principal_id, actor, INVITATION_HOURS * 3600)
        event(conn, "invited", actor, org_id=person["org_id"], principal_id=principal_id,
              invitation_id=result["invitation_id"])
        org = conn.execute("SELECT name,escrow_public FROM vault_personal.orgs WHERE instance_id=%s AND org_id=%s",
                           (_instance(), person["org_id"])).fetchone()
        return {**result, "org": org["name"], "escrow_public": org["escrow_public"],
                "escrow_fingerprint": codes.fingerprint(org["escrow_public"])}
    return transaction(run)


def _revoke_access(conn, person):
    """Coupe tous les accès d'une personne ; rend les identifiants retirés."""
    devices = conn.execute("UPDATE vault_personal.devices SET revoked_at=clock_timestamp() WHERE instance_id=%s "
                           "AND principal_id=%s AND revoked_at IS NULL RETURNING device_id::text",
                           (_instance(), person["principal_id"])).fetchall()
    conn.execute("UPDATE vault_personal.invitations SET revoked_at=clock_timestamp() WHERE instance_id=%s "
                 "AND principal_id=%s AND revoked_at IS NULL AND device_id IS NULL",
                 (_instance(), person["principal_id"]))
    return [d["device_id"] for d in devices]


def suspend(actor, principal_id):
    def run(conn, meta):
        person = _principal(conn, principal_id)
        if person["status"] == "closed":
            raise Refused(409, "closed", "Ce compte est clos")
        if person["status"] == "active":
            conn.execute("UPDATE vault_personal.principals SET status='suspended',suspended_at=clock_timestamp() "
                         "WHERE instance_id=%s AND principal_id=%s", (_instance(), principal_id))
            devices = _revoke_access(conn, person)
            withdraw(conn, kind="suspended", principal_id=principal_id)
            event(conn, "suspended", actor, org_id=person["org_id"], principal_id=principal_id, devices=len(devices))
        return {"principal_id": principal_id, "person_status": "suspended"}
    return transaction(run)


def resume(actor, principal_id):
    """Rouvre un compte suspendu. Les anciens appareils restent révoqués : nouvelle invitation."""
    def run(conn, meta):
        person = _principal(conn, principal_id)
        if person["status"] == "closed":
            raise Refused(409, "closed", "Ce compte est clos")
        if person["status"] == "suspended":
            conn.execute("UPDATE vault_personal.principals SET status='active',suspended_at=NULL,hold_reason='' "
                         "WHERE instance_id=%s AND principal_id=%s", (_instance(), principal_id))
            withdraw(conn, kind="resumed", principal_id=principal_id)
            event(conn, "resumed", actor, org_id=person["org_id"], principal_id=principal_id)
        return {"principal_id": principal_id, "person_status": "active"}
    return transaction(run)


def hold(actor, principal_id, reason):
    """Gèle (motif) ou libère (motif vide) la clôture automatique d'un compte suspendu."""
    def run(conn, meta):
        person = _principal(conn, principal_id)
        if person["status"] != "suspended":
            raise Refused(409, "not_suspended", "Seul un compte suspendu peut être gelé")
        conn.execute("UPDATE vault_personal.principals SET hold_reason=%s WHERE instance_id=%s AND principal_id=%s",
                     (reason, _instance(), principal_id))
        event(conn, "hold_set" if reason else "hold_released", actor, org_id=person["org_id"],
              principal_id=principal_id, reason=reason)
        return {"principal_id": principal_id, "hold_reason": reason}
    return transaction(run)


def close(actor, principal_id, *, automatic=False):
    """Efface le coffre et les clés. `principal_id` reste réservé, les événements sont gardés."""
    def run(conn, meta):
        person = _principal(conn, principal_id)
        if person["status"] == "closed":
            return {"principal_id": principal_id, "person_status": "closed"}
        if person["status"] != "suspended":
            raise Refused(409, "not_suspended", "Suspendre le compte avant de le clore")
        if person["hold_reason"]:
            raise Refused(409, "on_hold", "La clôture est gelée")
        due = conn.execute("SELECT suspended_at<=clock_timestamp()-make_interval(days=>%s) AS due "
                           "FROM vault_personal.principals WHERE instance_id=%s AND principal_id=%s",
                           (CLOSE_DAYS, _instance(), principal_id)).fetchone()["due"]
        if not due:
            raise Refused(409, "too_early", f"Clôture possible {CLOSE_DAYS} jours après la suspension")
        _erase(conn, person)
        withdraw(conn, kind="closed", principal_id=principal_id)
        event(conn, "closed", actor, org_id=person["org_id"], principal_id=principal_id, automatic=automatic)
        return {"principal_id": principal_id, "person_status": "closed"}
    return transaction(run)


def _erase(conn, person):
    vault = (_instance(), person["vault_id"])
    conn.execute("DELETE FROM vault_personal.versions WHERE instance_id=%s AND vault_id=%s", vault)
    conn.execute("DELETE FROM vault_personal.items WHERE instance_id=%s AND vault_id=%s", vault)
    conn.execute("DELETE FROM vault_personal.mutations WHERE instance_id=%s AND vault_id=%s", vault)
    conn.execute("UPDATE vault_personal.principals SET status='closed',closed_at=clock_timestamp(),bundle=NULL,"
                 "bundle_version=0,key_record=NULL,key_generation=0 WHERE instance_id=%s AND principal_id=%s",
                 (_instance(), person["principal_id"]))


# ── Appareils ────────────────────────────────────────────────────────────────

def _closed_code():
    # Toujours une exception neuve : relevée, une instance partagée garderait chaque requête en mémoire.
    return Refused(403, "invitation_invalid", "Invitation inconnue, expirée ou déjà utilisée")


def enroll(code_hash, device_id, token_hash, name, platform):
    """Échange un code contre un appareil. Rejouable : même code, même appareil, même jeton."""
    def run(conn, meta):
        # La personne d'abord : même ordre de verrous que les retraits d'accès.
        owner = conn.execute("SELECT principal_id::text FROM vault_personal.invitations WHERE instance_id=%s AND code_hash=%s",
                             (_instance(), code_hash)).fetchone()
        if not owner:
            raise _closed_code()
        person = _principal(conn, owner["principal_id"])
        row = conn.execute("SELECT invitation_id::text,device_id::text,created_by,"
                           "expires_at>clock_timestamp() AS valid,revoked_at FROM vault_personal.invitations "
                           "WHERE instance_id=%s AND code_hash=%s FOR UPDATE", (_instance(), code_hash)).fetchone()
        if not row or row["revoked_at"]:
            raise _closed_code()
        if person["status"] != "active":
            raise _closed_code()
        if row["device_id"]:
            known = conn.execute("SELECT token_hash,revoked_at FROM vault_personal.devices WHERE instance_id=%s "
                                 "AND device_id=%s", (_instance(), row["device_id"])).fetchone()
            if row["device_id"] != device_id or known["token_hash"] != token_hash or known["revoked_at"]:
                raise _closed_code()
            return _welcome(conn, meta, person)
        if not row["valid"]:
            raise _closed_code()
        active = conn.execute("SELECT count(*) AS n FROM vault_personal.devices WHERE instance_id=%s AND principal_id=%s "
                              "AND revoked_at IS NULL", (_instance(), person["principal_id"])).fetchone()["n"]
        if active >= MAX_DEVICES:
            raise Refused(409, "too_many_devices", f"{MAX_DEVICES} appareils au plus par personne")
        added = conn.execute("INSERT INTO vault_personal.devices(instance_id,device_id,principal_id,token_hash,name,platform) "
                             "VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING device_id",
                             (_instance(), device_id, person["principal_id"], token_hash, name, platform)).fetchone()
        if not added:
            raise Refused(409, "device_exists", "Identifiant d'appareil déjà utilisé")
        conn.execute("UPDATE vault_personal.invitations SET device_id=%s WHERE instance_id=%s AND invitation_id=%s",
                     (device_id, _instance(), row["invitation_id"]))
        event(conn, "device_enrolled", "device_" + device_id, org_id=person["org_id"],
              principal_id=person["principal_id"], name=name, platform=platform)
        return _welcome(conn, meta, person)
    return transaction(run)


def _welcome(conn, meta, person):
    org = conn.execute("SELECT name,escrow_public,escrow_threshold,escrow_shares FROM vault_personal.orgs "
                       "WHERE instance_id=%s AND org_id=%s", (_instance(), person["org_id"])).fetchone()
    return {"epoch": meta["epoch"], "org": {"org_id": person["org_id"], **org},
            "principal": {k: person[k] for k in ("principal_id", "display_name", "email")},
            "vault_id": person["vault_id"], **_keys(person)}


def _keys(person):
    return {k: person[k] for k in ("bundle", "bundle_version", "key_record", "key_generation")}


def for_device(token_hash, operation, *, durable=True, lock=True):
    """Authentifie l'appareil DANS la transaction : une révocation concurrente l'emporte ou attend.

    Verrous toujours pris dans l'ordre personne, puis appareil, comme les retraits d'accès.
    Sans verrou, l'opération ne fait que lire : un seul instantané pour toutes ses lectures.
    """
    def find(conn, suffix=""):
        device = conn.execute(
            "SELECT device_id::text,principal_id::text,revoked_at,"
            "last_seen_at IS NULL OR last_seen_at<clock_timestamp()-interval '10 minutes' AS stale "
            "FROM vault_personal.devices WHERE instance_id=%s AND token_hash=%s" + suffix,
            (_instance(), token_hash)).fetchone()
        if not device or device["revoked_at"]:
            raise Refused(401, "device_unknown", "Appareil inconnu ou révoqué")
        return device

    def run(conn, meta):
        device = find(conn)
        person = _principal(conn, device["principal_id"], lock=lock)
        if lock:
            device = find(conn, " FOR SHARE")
        if person["status"] != "active":
            raise Refused(401, "device_unknown", "Appareil inconnu ou révoqué")
        return operation(conn, meta, device, person)
    return transaction(run, durable=durable, snapshot=not lock)


def check_device(token_hash):
    for_device(token_hash, lambda *_: None, durable=False, lock=False)


def touch(token_hash):
    """Date de dernière activité, au plus une écriture toutes les dix minutes."""
    def run(conn, meta):
        conn.execute("UPDATE vault_personal.devices SET last_seen_at=clock_timestamp() WHERE instance_id=%s "
                     "AND token_hash=%s AND revoked_at IS NULL", (_instance(), token_hash))
    return transaction(run, durable=False)


def list_devices(token_hash):
    def run(conn, meta, device, person):
        rows = conn.execute("SELECT device_id::text,name,platform,created_at::text,last_seen_at::text,revoked_at::text,"
                            "device_id=%s AS this_device FROM vault_personal.devices WHERE instance_id=%s AND principal_id=%s "
                            "ORDER BY created_at", (device["device_id"], _instance(), person["principal_id"])).fetchall()
        return {"devices": rows}
    return for_device(token_hash, run, durable=False, lock=False)


def invite_device(token_hash):
    """Code court d'ajout d'un autre poste, demandé depuis un poste enregistré."""
    def run(conn, meta, device, person):
        if not person["key_generation"]:
            raise Refused(409, "vault_not_ready", "Terminer d'abord la création du coffre sur ce poste")
        recent = conn.execute("SELECT count(*) AS n FROM vault_personal.invitations WHERE instance_id=%s AND principal_id=%s "
                              "AND created_by LIKE 'device\\_%%' AND created_at>clock_timestamp()-interval '1 day'",
                              (_instance(), person["principal_id"])).fetchone()["n"]
        if recent >= MAX_DEVICES:
            raise Refused(409, "too_many_invitations", f"{MAX_DEVICES} demandes d'ajout au plus par jour")
        result = _invite(conn, person["principal_id"], "device_" + device["device_id"], DEVICE_INVITATION_MINUTES * 60)
        event(conn, "device_invited", "device_" + device["device_id"], org_id=person["org_id"],
              principal_id=person["principal_id"], invitation_id=result["invitation_id"])
        return result
    return for_device(token_hash, run)


def _revoke_device(conn, actor, person, device_id):
    row = conn.execute("UPDATE vault_personal.devices SET revoked_at=clock_timestamp() WHERE instance_id=%s AND device_id=%s "
                       "AND principal_id=%s AND revoked_at IS NULL RETURNING device_id",
                       (_instance(), device_id, person["principal_id"])).fetchone()
    if not row:
        known = conn.execute("SELECT 1 FROM vault_personal.devices WHERE instance_id=%s AND device_id=%s AND principal_id=%s",
                             (_instance(), device_id, person["principal_id"])).fetchone()
        if not known:
            raise Refused(404, "not_found", "Appareil inconnu")
        return {"device_id": device_id, "revoked": True}
    # Un poste révoqué a pu préparer l'ajout d'un autre : ses codes en attente tombent aussi.
    conn.execute("UPDATE vault_personal.invitations SET revoked_at=clock_timestamp() WHERE instance_id=%s AND created_by=%s "
                 "AND device_id IS NULL AND revoked_at IS NULL", (_instance(), "device_" + device_id))
    conn.execute("UPDATE vault_personal.principals SET rekey_wanted=(key_generation>0) WHERE instance_id=%s AND principal_id=%s",
                 (_instance(), person["principal_id"]))
    withdraw(conn, kind="device_revoked", device_id=device_id, principal_id=person["principal_id"])
    event(conn, "device_revoked", actor, org_id=person["org_id"], principal_id=person["principal_id"], device_id=device_id)
    return {"device_id": device_id, "revoked": True}


def revoke_own_device(token_hash, device_id):
    return for_device(token_hash, lambda conn, meta, device, person:
                      _revoke_device(conn, "device_" + device["device_id"], person, device_id))


def revoke_device(actor, principal_id, device_id):
    return transaction(lambda conn, meta: _revoke_device(conn, actor, _principal(conn, principal_id), device_id))


def person_detail(principal_id):
    def run(conn, meta):
        person = _principal(conn, principal_id, lock=False)
        args = (_instance(), principal_id)
        return {
            "person": {k: person[k] for k in ("org_id", "principal_id", "display_name", "email", "status", "hold_reason")},
            "devices": conn.execute("SELECT device_id::text,name,platform,created_at::text,last_seen_at::text,"
                                    "revoked_at::text FROM vault_personal.devices WHERE instance_id=%s AND principal_id=%s "
                                    "ORDER BY created_at", args).fetchall(),
            "recoveries": [_recovery_view(r) for r in conn.execute(
                _RECOVERY + " WHERE instance_id=%s AND principal_id=%s ORDER BY created_at DESC LIMIT 50", args).fetchall()],
            "events": conn.execute("SELECT kind,actor,detail,created_at::text FROM vault_personal.events WHERE instance_id=%s "
                                   "AND principal_id=%s ORDER BY seq DESC LIMIT 100", args).fetchall()}
    return transaction(run, durable=False)


# ── Clés ─────────────────────────────────────────────────────────────────────

def put_bundle(token_hash, expected_version, bundle, key_record):
    """Dépose les clés chiffrées : création du coffre, ou changement de mot de passe maître."""
    def run(conn, meta, device, person):
        if person["bundle_version"] != expected_version:
            # Réponse perdue : le même dépôt est déjà en place.
            if person["bundle"] == bundle and (key_record is None or person["key_record"] == key_record):
                return _keys(person)
            raise Refused(409, "keys_changed", "Les clés ont changé sur un autre poste", **_keys(person))
        # Une clé déjà renouvelée est admise : base restaurée d'avant la création, un poste rend ses clés.
        first = person["key_generation"] == 0
        if first != (key_record is not None):
            raise Refused(400, "invalid_input", "Clé de coffre attendue à la création, et seulement là")
        conn.execute("UPDATE vault_personal.principals SET bundle=%s,bundle_version=bundle_version+1,"
                     "key_record=COALESCE(%s,key_record),key_generation=COALESCE(%s,key_generation) "
                     "WHERE instance_id=%s AND principal_id=%s",
                     (_json(bundle), _json(key_record) if first else None, key_record["generation"] if first else None, _instance(), person["principal_id"]))
        event(conn, "vault_created" if first else "bundle_changed", "device_" + device["device_id"],
              org_id=person["org_id"], principal_id=person["principal_id"])
        return _keys(_principal(conn, person["principal_id"]))
    return for_device(token_hash, run)


def rekey(token_hash, expected_generation, key_record, wrapped):
    """Remplace la clé du coffre : toutes les versions sont ré-enveloppées, ou aucune.

    `wrapped` : mutation_id → clé de fiche enveloppée par la nouvelle clé de coffre.
    """
    def run(conn, meta, device, person):
        if person["key_generation"] != expected_generation:
            if person["key_record"] == key_record:
                return _keys(person)
            raise Refused(409, "keys_changed", "La clé du coffre a changé sur un autre poste", **_keys(person))
        if key_record["generation"] <= expected_generation or not expected_generation:
            raise Refused(400, "invalid_input", "La nouvelle génération doit être supérieure")
        vault = (_instance(), person["vault_id"])
        present = {r["m"] for r in conn.execute("SELECT mutation_id::text AS m FROM vault_personal.versions "
                                                "WHERE instance_id=%s AND vault_id=%s", vault).fetchall()}
        if present != set(wrapped):
            raise Refused(409, "content_changed", "Le coffre a changé : synchroniser puis recommencer")
        if wrapped:
            changed = conn.execute(
                "UPDATE vault_personal.versions v SET wrapped_key=n.w,generation=%s FROM "
                "unnest(%s::uuid[],%s::text[]) AS n(m,w) WHERE v.instance_id=%s AND v.vault_id=%s AND v.mutation_id=n.m",
                (key_record["generation"], list(wrapped), list(wrapped.values()), *vault)).rowcount
            if changed != len(wrapped):
                raise MetadataUnavailable("personal_rekey_incomplete")
        # Chaque fiche reçoit un nouveau numéro de changement : les autres postes la relisent.
        # Sauf une fiche purgée, qui n'a plus de clé : renumérotée, elle ferait relire tout le coffre aux postes
        # à jour le jour où son marqueur, déjà ancien, disparaît.
        # Liste lue d'abord, puis rendue : jointe à elle-même, la table demande des statistiques à jour, qu'une base
        # restaurée n'a pas encore. Mesuré à 20 000 fiches : plus de 5 s, le délai permis, au lieu d'une fraction.
        order = [r["i"] for r in conn.execute("SELECT item_id::text AS i FROM vault_personal.items WHERE instance_id=%s AND vault_id=%s "
                                              "AND state<>'purged' ORDER BY change_seq", vault).fetchall()]
        conn.execute("UPDATE vault_personal.items i SET change_seq=%s+n.k FROM unnest(%s::uuid[]) WITH ORDINALITY AS n(item_id,k) "
                     "WHERE i.instance_id=%s AND i.vault_id=%s AND i.item_id=n.item_id", (person["seq"], order, *vault))
        conn.execute("UPDATE vault_personal.principals SET key_record=%s,key_generation=%s,rekey_wanted=false,seq=seq+%s "
                     "WHERE instance_id=%s AND principal_id=%s",
                     (_json(key_record), key_record["generation"], len(order), _instance(), person["principal_id"]))
        event(conn, "rekeyed", "device_" + device["device_id"], org_id=person["org_id"],
              principal_id=person["principal_id"], generation=key_record["generation"])
        return _keys(_principal(conn, person["principal_id"]))
    return for_device(token_hash, run)


# ── Fiches ───────────────────────────────────────────────────────────────────

_VERSION = ("SELECT item_id::text,mutation_id::text,parent_epoch::text,parent_revision,state,generation,wrapped_key,content,"
            "device_id::text,created_at::text FROM vault_personal.versions WHERE instance_id=%s AND vault_id=%s ")


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write_item(token_hash, item_id, request):
    """Applique une écriture, ou la garde comme branche. Jamais de remplacement silencieux.

    `request` : mutation_id, parent (epoch, revision) ou None, resolves, state, generation,
    wrapped_key, content.
    """
    digest = _digest([item_id, request])
    mutation_id, parent, resolves = request["mutation_id"], request["parent"], request["resolves"]

    def run(conn, meta, device, person):
        vault = (_instance(), person["vault_id"])
        seen = conn.execute("SELECT digest,result FROM vault_personal.mutations WHERE instance_id=%s AND vault_id=%s "
                            "AND mutation_id=%s", (*vault, mutation_id)).fetchone()
        if seen:
            if seen["digest"] != digest:
                raise Refused(409, "mutation_reused", "Identifiant d'écriture déjà utilisé pour un autre contenu")
            return seen["result"]
        # Numéro oublié depuis (180 jours), mais version toujours là : la clé primaire refuserait à chaque essai.
        if conn.execute("SELECT 1 FROM vault_personal.versions WHERE instance_id=%s AND vault_id=%s AND mutation_id=%s",
                        (*vault, mutation_id)).fetchone():
            raise Refused(409, "mutation_reused", "Écriture déjà reçue : synchroniser")
        if not person["key_generation"]:
            raise Refused(409, "vault_not_ready", "Le coffre n'a pas encore de clé")
        if request["generation"] != person["key_generation"]:
            raise Refused(409, "keys_changed", "La clé du coffre a changé : synchroniser puis recommencer")
        size = conn.execute("SELECT count(DISTINCT item_id) AS items,count(*) AS versions,"
                            "COALESCE(sum(octet_length(content)),0) AS bytes "
                            "FROM vault_personal.versions WHERE instance_id=%s AND vault_id=%s", vault).fetchone()
        item = conn.execute("SELECT epoch::text,revision,state,current_version::text FROM vault_personal.items "
                            "WHERE instance_id=%s AND vault_id=%s AND item_id=%s", (*vault, item_id)).fetchone()
        if item and item["state"] == "purged":
            raise Refused(410, "purged", "Fiche supprimée définitivement : la recréer comme nouvelle fiche")
        if not item and size["items"] >= MAX_ITEMS:
            raise Refused(409, "vault_full", f"{MAX_ITEMS} fiches au plus")
        branches = [] if not item else [r["m"] for r in conn.execute(
            "SELECT mutation_id::text AS m FROM vault_personal.versions WHERE instance_id=%s AND vault_id=%s "
            "AND item_id=%s AND mutation_id<>%s", (*vault, item_id, item["current_version"])).fetchall()]
        on_current = bool(item and parent and parent == {"epoch": item["epoch"], "revision": item["revision"]})
        if resolves and (not on_current or not set(resolves) <= set(branches)):
            raise Refused(409, "conflict_changed", "Le conflit a changé : synchroniser puis recommencer")

        # Ce qui est remplacé libère sa place : un coffre plein doit pouvoir être allégé.
        replaced = [item["current_version"], *resolves] if on_current else []
        freed = conn.execute("SELECT COALESCE(sum(octet_length(content)),0) AS n FROM vault_personal.versions "
                             "WHERE instance_id=%s AND vault_id=%s AND mutation_id=ANY(%s::uuid[])", (*vault, replaced)).fetchone()["n"]
        reserve = STATE_CHANGE_RESERVE if on_current and request["state"] != item["state"] else 0
        if len(request["content"]) > freed and size["bytes"] - freed + len(request["content"]) > MAX_VAULT_BYTES + reserve:
            raise Refused(409, "vault_full", "Le coffre a atteint sa taille maximale")
        if not replaced and size["versions"] >= MAX_VERSIONS:
            raise Refused(409, "vault_full", "Trop de versions en conflit dans ce coffre : en résoudre d'abord")

        seq = person["seq"] + 1
        # Une modification l'emporte sur une suppression encore en corbeille ; l'inverse non.
        revives = bool(item) and not on_current and item["state"] == "trash" and request["state"] == "live"
        if not item or on_current or revives:
            outcome = "applied"
            demoted = revives
            revision = {"epoch": meta["epoch"], "revision": seq}
            if on_current:
                conn.execute("DELETE FROM vault_personal.versions WHERE instance_id=%s AND vault_id=%s AND mutation_id=ANY(%s::uuid[])",
                             (*vault, replaced))
        else:
            outcome, demoted = "branched", False
            revision = {"epoch": item["epoch"], "revision": item["revision"]}
        if (outcome == "branched" or demoted) and len(branches) >= MAX_BRANCHES:
            raise Refused(409, "too_many_branches", "Trop de versions en conflit : résoudre la fiche d'abord")
        if outcome == "applied":
            conn.execute(
                "INSERT INTO vault_personal.items(instance_id,vault_id,item_id,epoch,revision,change_seq,state,trashed_at,current_version) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,CASE WHEN %s='trash' THEN clock_timestamp() END,%s) "
                "ON CONFLICT(instance_id,vault_id,item_id) DO UPDATE SET epoch=EXCLUDED.epoch,revision=EXCLUDED.revision,"
                "change_seq=EXCLUDED.change_seq,state=EXCLUDED.state,trashed_at=EXCLUDED.trashed_at,current_version=EXCLUDED.current_version",
                (*vault, item_id, meta["epoch"], seq, seq, request["state"], request["state"], mutation_id))
        else:
            conn.execute("UPDATE vault_personal.items SET change_seq=%s WHERE instance_id=%s AND vault_id=%s AND item_id=%s",
                         (seq, *vault, item_id))
        conn.execute(
            "INSERT INTO vault_personal.versions(instance_id,vault_id,item_id,mutation_id,parent_epoch,parent_revision,state,"
            "generation,wrapped_key,content,device_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (*vault, item_id, mutation_id, parent and parent["epoch"], parent and parent["revision"], request["state"],
             request["generation"], request["wrapped_key"], request["content"], device["device_id"]))
        conn.execute("UPDATE vault_personal.principals SET seq=%s WHERE instance_id=%s AND principal_id=%s",
                     (seq, _instance(), person["principal_id"]))
        result = {"outcome": outcome, "item_id": item_id, "mutation_id": mutation_id, **revision, "change_seq": seq,
                  "conflict": outcome == "branched" or demoted}
        conn.execute("INSERT INTO vault_personal.mutations(instance_id,vault_id,mutation_id,digest,result) VALUES(%s,%s,%s,%s,%s)",
                     (*vault, mutation_id, digest, _json(result)))
        return result
    return for_device(token_hash, run)


def sync(token_hash, epoch, since, full=False):
    """Changements depuis `since`, dans l'ordre. `reset` : le poste doit tout recharger.

    `full` : suite d'une lecture commencée au début. Les marqueurs oubliés ne la concernent pas ; sans cela, une
    première page plus ancienne que l'un d'eux la renverrait au début, sans fin.
    """
    def run(conn, meta, device, person):
        vault = (_instance(), person["vault_id"])
        reset = bool(since) and (epoch != meta["epoch"] or (since < person["collected_seq"] and not full) or since > person["seq"])
        start = 0 if reset else since
        heads = conn.execute(
            "SELECT i.item_id::text,i.epoch::text,i.revision,i.change_seq,i.state,i.trashed_at::text,i.purged_at::text,"
            "i.current_version::text,(SELECT COALESCE(sum(octet_length(v.content)),0) FROM vault_personal.versions v "
            " WHERE v.instance_id=i.instance_id AND v.vault_id=i.vault_id AND v.item_id=i.item_id) AS bytes "
            "FROM vault_personal.items i WHERE i.instance_id=%s AND i.vault_id=%s AND i.change_seq>%s "
            "ORDER BY i.change_seq LIMIT %s", (*vault, start, SYNC_PAGE + 1)).fetchall()
        page, total = [], 0
        for head in heads[:SYNC_PAGE]:
            total += head.pop("bytes")
            if page and total > SYNC_PAGE_BYTES:
                break
            page.append(head)
        versions = {}
        for row in conn.execute(_VERSION + "AND item_id=ANY(%s::uuid[]) ORDER BY created_at,mutation_id",
                                (*vault, [h["item_id"] for h in page])).fetchall():
            versions.setdefault(row.pop("item_id"), []).append(row)
        for head in page:
            current = head.pop("current_version")
            rows = versions.get(head["item_id"], [])
            head["current"] = next((r for r in rows if r["mutation_id"] == current), None)
            head["branches"] = [r for r in rows if r["mutation_id"] != current]
        more = len(page) < len(heads)
        notices = conn.execute("SELECT recovery_id::text,created_at::text,downloaded_at::text FROM vault_personal.recoveries "
                               "WHERE instance_id=%s AND principal_id=%s AND downloaded_at IS NOT NULL ORDER BY downloaded_at DESC LIMIT 50",
                               (_instance(), person["principal_id"])).fetchall()
        return {"epoch": meta["epoch"], "reset": reset, "items": page, "more": more,
                "cursor": page[-1]["change_seq"] if more else person["seq"],
                "rekey_wanted": person["rekey_wanted"], "recoveries": notices, "stale": device["stale"], **_keys(person)}
    return for_device(token_hash, run, durable=False, lock=False)


# ── Récupération par le séquestre ────────────────────────────────────────────

_RECOVERY = ("SELECT recovery_id::text,org_id::text,principal_id::text,reason,requested_by,requested_name,created_at::text,"
             "approvals,approved_at::text,downloaded_at::text,cancelled_at::text,"
             f"approved_at IS NOT NULL AND approved_at>clock_timestamp()-interval '{RECOVERY_HOURS} hours' AS open,"
             f"created_at<=clock_timestamp()-interval '{RECOVERY_HOURS * 7} hours' AS old "
             "FROM vault_personal.recoveries")


def _recovery_view(row):
    state = ("cancelled" if row["cancelled_at"] else "downloadable" if row["open"] else
             "expired" if row["approved_at"] or row["old"] else "waiting")
    return {**{k: row[k] for k in ("recovery_id", "org_id", "principal_id", "reason", "requested_name", "created_at",
                                   "approved_at", "downloaded_at")},
            "approved_by": [a["name"] for a in row["approvals"]], "state": state}


def _recovery(conn, recovery_id):
    row = conn.execute(_RECOVERY + " WHERE instance_id=%s AND recovery_id=%s FOR UPDATE", (_instance(), recovery_id)).fetchone()
    if not row:
        raise Refused(404, "not_found", "Demande inconnue")
    return row


def request_recovery(actor, actor_name, principal_id, reason):
    def run(conn, meta):
        person = _principal(conn, principal_id)
        if not person["key_generation"]:
            raise Refused(409, "vault_not_ready", "Cette personne n'a pas de coffre")
        recovery_id = str(uuid.uuid4())
        conn.execute("INSERT INTO vault_personal.recoveries(instance_id,recovery_id,org_id,principal_id,reason,requested_by,requested_name) "
                     "VALUES(%s,%s,%s,%s,%s,%s,%s)",
                     (_instance(), recovery_id, person["org_id"], principal_id, reason, actor, actor_name))
        event(conn, "recovery_requested", actor, org_id=person["org_id"], principal_id=principal_id, recovery_id=recovery_id)
        return _recovery_view(_recovery(conn, recovery_id))
    return transaction(run)


def approve_recovery(actor, actor_name, recovery_id):
    """Deux approbateurs distincts entre eux et du demandeur, par jeton ET par nom."""
    def run(conn, meta):
        row = _recovery(conn, recovery_id)
        if row["cancelled_at"] or row["approved_at"] or row["old"]:
            raise Refused(409, "recovery_closed", "Demande déjà approuvée, annulée ou expirée")
        involved = [{"id": row["requested_by"], "name": row["requested_name"]}, *row["approvals"]]
        if any(p["id"] == actor or p["name"] == actor_name for p in involved):
            raise Refused(403, "same_person", "Le demandeur et chaque approbateur doivent être des personnes distinctes")
        approvals = [*row["approvals"], {"id": actor, "name": actor_name}]
        conn.execute("UPDATE vault_personal.recoveries SET approvals=%s,approved_at=CASE WHEN %s THEN clock_timestamp() END "
                     "WHERE instance_id=%s AND recovery_id=%s",
                     (_json(approvals), len(approvals) >= APPROVALS, _instance(), recovery_id))
        event(conn, "recovery_approved", actor, org_id=row["org_id"], principal_id=row["principal_id"],
              recovery_id=recovery_id, approvals=len(approvals))
        return _recovery_view(_recovery(conn, recovery_id))
    return transaction(run)


def cancel_recovery(actor, recovery_id):
    def run(conn, meta):
        row = _recovery(conn, recovery_id)
        if not row["cancelled_at"]:
            conn.execute("UPDATE vault_personal.recoveries SET cancelled_at=clock_timestamp() WHERE instance_id=%s AND recovery_id=%s",
                         (_instance(), recovery_id))
            event(conn, "recovery_cancelled", actor, org_id=row["org_id"], principal_id=row["principal_id"], recovery_id=recovery_id)
        return _recovery_view(_recovery(conn, recovery_id))
    return transaction(run)


def close_recoveries(conn):
    """Après une restauration, une annulation a pu être oubliée : toute demande est à refaire."""
    conn.execute(f"UPDATE vault_personal.recoveries SET cancelled_at=clock_timestamp() WHERE instance_id=%s AND cancelled_at IS NULL "
                 f"AND (approved_at IS NULL OR approved_at>clock_timestamp()-interval '{RECOVERY_HOURS} hours')", (_instance(),))


def download_recovery(actor, recovery_id):
    """Export chiffré du seul coffre visé. La trace est validée AVANT que l'appelant l'envoie."""
    def run(conn, meta):
        row = _recovery(conn, recovery_id)
        if row["cancelled_at"] or not row["open"]:
            raise Refused(409, "recovery_closed", "Demande non approuvée, annulée ou expirée")
        person = _principal(conn, row["principal_id"])
        org = conn.execute("SELECT name,escrow_public,escrow_threshold FROM vault_personal.orgs WHERE instance_id=%s AND org_id=%s",
                           (_instance(), person["org_id"])).fetchone()
        if not person["key_generation"]:
            raise Refused(409, "vault_not_ready", "Ce coffre a été effacé")
        versions = conn.execute(_VERSION + "ORDER BY item_id,created_at", (_instance(), person["vault_id"])).fetchall()
        conn.execute("UPDATE vault_personal.recoveries SET downloaded_at=COALESCE(downloaded_at,clock_timestamp()) "
                     "WHERE instance_id=%s AND recovery_id=%s", (_instance(), recovery_id))
        conn.execute("UPDATE vault_personal.principals SET rekey_wanted=true WHERE instance_id=%s AND principal_id=%s",
                     (_instance(), person["principal_id"]))
        event(conn, "recovery_downloaded", actor, org_id=row["org_id"], principal_id=row["principal_id"],
              recovery_id=recovery_id, items=len({v["item_id"] for v in versions}))
        return {"format": "mcp-vault-recovery-1", "recovery_id": recovery_id, "org": {"org_id": person["org_id"], **org},
                "principal": {k: person[k] for k in ("principal_id", "display_name", "email")},
                "vault_id": person["vault_id"], "key_record": person["key_record"], "versions": versions}
    return transaction(run)


# ── Entretien ────────────────────────────────────────────────────────────────

# Une autre version, jamais tranchée, n'est pas effacée avec la fiche, même en corbeille elle aussi.
_NO_CONFLICT = ("AND NOT EXISTS (SELECT 1 FROM vault_personal.versions v WHERE v.instance_id=i.instance_id "
                "AND v.vault_id=i.vault_id AND v.item_id=i.item_id AND v.mutation_id<>i.current_version) ")


def maintain(limit=200):
    """Purge les corbeilles échues, oublie les marqueurs anciens, clôt les comptes échus."""
    def due(conn, meta):
        return [r["principal_id"] for r in conn.execute(
            "SELECT DISTINCT p.principal_id::text FROM vault_personal.items i JOIN vault_personal.principals p "
            "USING(instance_id,vault_id) WHERE i.instance_id=%s AND i.state='trash' " + _NO_CONFLICT +
            "AND i.trashed_at<=clock_timestamp()-make_interval(days=>%s) LIMIT %s", (_instance(), TRASH_DAYS, limit)).fetchall()]

    def purge(principal_id):
        # Une transaction par personne : même ordre de verrous que les autres retraits.
        def run(conn, meta):
            person = _principal(conn, principal_id)
            ids = [r["item_id"] for r in conn.execute(
                "SELECT item_id::text FROM vault_personal.items i WHERE instance_id=%s AND vault_id=%s AND state='trash' " + _NO_CONFLICT +
                "AND trashed_at<=clock_timestamp()-make_interval(days=>%s) ORDER BY item_id LIMIT %s",
                (_instance(), person["vault_id"], TRASH_DAYS, limit)).fetchall()]
            if ids:
                purge_items(conn, person, ids)
                withdraw(conn, kind="purged", principal_id=principal_id, items=ids)
            return len(ids)
        return transaction(run)

    def forget(conn, meta):
        conn.execute("DELETE FROM vault_personal.mutations WHERE instance_id=%s AND created_at<=clock_timestamp()-make_interval(days=>%s)",
                     (_instance(), MARKER_DAYS))
        conn.execute("DELETE FROM vault_personal.invitations WHERE instance_id=%s AND expires_at<=clock_timestamp()-interval '30 days'",
                     (_instance(),))
        conn.execute("WITH gone AS (DELETE FROM vault_personal.items WHERE instance_id=%s AND state='purged' "
                     "AND purged_at<=clock_timestamp()-make_interval(days=>%s) RETURNING vault_id,change_seq), "
                     "top AS (SELECT vault_id,max(change_seq) AS s FROM gone GROUP BY vault_id) "
                     "UPDATE vault_personal.principals p SET collected_seq=GREATEST(p.collected_seq,top.s) FROM top "
                     "WHERE p.instance_id=%s AND p.vault_id=top.vault_id", (_instance(), MARKER_DAYS, _instance()))
        return [r["principal_id"] for r in conn.execute(
            "SELECT principal_id::text FROM vault_personal.principals WHERE instance_id=%s AND status='suspended' AND hold_reason='' "
            "AND suspended_at<=clock_timestamp()-make_interval(days=>%s) LIMIT %s", (_instance(), CLOSE_DAYS, limit)).fetchall()]

    purged = sum(purge(principal_id) for principal_id in transaction(due, durable=False))
    closed = 0
    for principal_id in transaction(forget):
        try:
            close("maintenance", principal_id, automatic=True)
            closed += 1
        except Refused:
            pass  # Réouvert ou gelé entre-temps.
    return {"purged": purged, "closed": closed}


def purge_items(conn, person, ids):
    """Efface contenus et clés ; ne laisse qu'un marqueur daté par fiche."""
    vault = (_instance(), person["vault_id"])
    # Contrainte versions → items différée, items → versions absente : ordre libre.
    conn.execute("DELETE FROM vault_personal.versions WHERE instance_id=%s AND vault_id=%s AND item_id=ANY(%s::uuid[])", (*vault, ids))
    seq = conn.execute("SELECT seq FROM vault_personal.principals WHERE instance_id=%s AND principal_id=%s",
                       (_instance(), person["principal_id"])).fetchone()["seq"]
    for offset, item_id in enumerate(ids, 1):
        # Fiche absente (restauration d'avant sa création) : le marqueur est créé quand même,
        # sinon un poste qui rejoue sa création la ferait revenir.
        conn.execute("INSERT INTO vault_personal.items(instance_id,vault_id,item_id,epoch,revision,change_seq,state,purged_at) "
                     "SELECT %s,%s,%s,epoch,%s,%s,'purged',clock_timestamp() FROM vault_personal.meta WHERE instance_id=%s "
                     "ON CONFLICT(instance_id,vault_id,item_id) DO UPDATE SET state='purged',purged_at=EXCLUDED.purged_at,"
                     "trashed_at=NULL,current_version=NULL,change_seq=EXCLUDED.change_seq",
                     (*vault, item_id, seq + offset, seq + offset, _instance()))
    conn.execute("UPDATE vault_personal.principals SET seq=seq+%s WHERE instance_id=%s AND principal_id=%s",
                 (len(ids), _instance(), person["principal_id"]))
