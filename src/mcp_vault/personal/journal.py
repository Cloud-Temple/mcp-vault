"""Journal des retraits : une copie dans OpenBao, hors de PostgreSQL.

Restaurer PostgreSQL à un état ancien ferait revivre un appareil révoqué ou une fiche
purgée. Chaque retrait est donc numéroté sans trou et recopié dans OpenBao. Si le journal
en sait plus que la base, celle-ci a été restaurée : le service personnel reste fermé
jusqu'à l'action opérateur `personal-reopen`, qui rejoue ce qui manque.

Un retrait s'applique TOUT DE SUITE dans la base ; il est dit « confirmé » une fois copié.
"""
import hashlib
import json
import logging
import threading
import time
import uuid

from ..config import get_settings
from ..storage.postgres import MetadataUnavailable
from . import store
from .store import Refused, transaction

logger = logging.getLogger("mcp-vault.personal")
CHECK_SECONDS = 30
BATCH = 1000
_BASE = "personal/withdrawals"
_lock = threading.RLock()  # Réentrant : le contrôle peut le prendre, et la recopie l'appelle en le tenant.
_checked = {"at": None, "problem": None}
_JOURNAL_AWAY = {"vault_unavailable", "personal_journal_unavailable"}


def _digest(event):
    return hashlib.sha256(json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _read(name):
    """Contenu, ou None si l'entrée n'a JAMAIS existé. Une entrée effacée est une anomalie."""
    import hvac.exceptions
    from ..openbao.manager import get_hvac_client
    client = get_hvac_client()
    if client is None:
        raise MetadataUnavailable("vault_unavailable")
    try:
        return client.secrets.kv.v2.read_secret_version(
            path=f"{_BASE}/{name}", mount_point=get_settings().metadata_pg_vault_id,
            raise_on_deleted_version=True)["data"]["data"]
    except hvac.exceptions.InvalidPath as exc:
        if isinstance(exc.json, dict) and exc.json.get("data"):
            raise MetadataUnavailable("personal_journal_erased") from exc
        return None
    except Exception as exc:
        raise MetadataUnavailable("personal_journal_unavailable") from exc


def _numbers():
    """Tous les numéros présents dans OpenBao, même effacés."""
    import hvac.exceptions
    from ..openbao.manager import get_hvac_client
    client = get_hvac_client()
    if client is None:
        raise MetadataUnavailable("vault_unavailable")
    try:
        keys = client.secrets.kv.v2.list_secrets(path=_BASE, mount_point=get_settings().metadata_pg_vault_id)["data"]["keys"]
    except hvac.exceptions.InvalidPath:
        return set()
    except Exception as exc:
        raise MetadataUnavailable("personal_journal_unavailable") from exc
    return {int(key) for key in keys if key.isdecimal()}


def _write(name, value, *, once=False):
    from ..openbao.manager import get_hvac_client
    client = get_hvac_client()
    if client is None:
        raise MetadataUnavailable("vault_unavailable")
    try:
        client.secrets.kv.v2.create_or_update_secret(
            path=f"{_BASE}/{name}", mount_point=get_settings().metadata_pg_vault_id, secret=value,
            cas=0 if once else None)
    except Exception as exc:
        # Écriture déjà faite, réponse perdue : identique, elle vaut confirmation.
        if not once or _read(name) != value:
            raise MetadataUnavailable("personal_journal_unconfirmed") from exc


def flush():
    """Recopie les retraits en attente, dans l'ordre. True seulement s'il n'en reste aucun."""
    with _lock:
        try:
            return _flush() < BATCH
        except MetadataUnavailable as exc:
            logger.warning("Journal des retraits en attente : %s", exc.reason)
            return False


def _waiting():
    return transaction(lambda conn, meta: {"epoch": meta["epoch"], "rows": conn.execute(
        "SELECT n,event FROM vault_personal.withdrawals WHERE instance_id=%s AND journaled_at IS NULL ORDER BY n LIMIT %s",
        (store._instance(), BATCH)).fetchall()}, durable=False)


def _flush():
    if not _waiting()["rows"]:
        return 0
    problem = _problem()
    if problem:
        raise MetadataUnavailable(problem)
    pending = _waiting()  # Relu : le contrôle a pu remettre en attente des retraits que le journal a perdus.
    for row in pending["rows"]:
        _write(str(row["n"]), {"event": row["event"]}, once=True)
    last = pending["rows"][-1]
    _write("head", {"n": last["n"], "epoch": pending["epoch"], "digest": _digest(last["event"])})
    transaction(lambda conn, meta: conn.execute(
        "UPDATE vault_personal.withdrawals SET journaled_at=clock_timestamp() WHERE instance_id=%s AND n<=%s AND journaled_at IS NULL",
        (store._instance(), last["n"])) and None)
    return len(pending["rows"])


def _copied(conn):
    """Dernier retrait que la base dit recopié."""
    return conn.execute("SELECT COALESCE(max(n),0) AS n FROM vault_personal.withdrawals WHERE instance_id=%s AND journaled_at IS NOT NULL",
                        (store._instance(),)).fetchone()["n"]


def _copy_again(conn, after, until):
    """OpenBao restauré un peu en retard : la base a encore ces retraits, elle les lui rend. Sinon le numéro
    manquerait pour toujours, et la prochaine restauration de la base ne pourrait plus rien prouver."""
    conn.execute("UPDATE vault_personal.withdrawals SET journaled_at=NULL WHERE instance_id=%s AND n>%s AND n<=%s",
                 (store._instance(), after, until))


def _problem():
    """Motif de fermeture, ou None si la base est au moins aussi récente que le journal."""
    head = _read("head")
    if head is None and transaction(lambda conn, meta: _copied(conn), durable=False):
        # La tête est écrite avant que la base ne dise un retrait recopié : absente encore, elle est perdue.
        head = _read("head")
        if head is None:
            return "personal_journal_missing"
    present = set() if head else _numbers()
    # Écrits juste avant une panne, des retraits peuvent suivre la tête sans qu'elle le dise, ou exister
    # avant qu'il y en ait une. D'ordinaire, une seule lecture, qui ne trouve rien. La base est lue APRÈS :
    # un retrait y est toujours inscrit avant d'être copié.
    beyond, last = [], head["n"] if head else 0
    while (entry := _read(str(last + 1))) is not None:
        last += 1
        beyond.append({"n": last, "event": entry["event"]})

    def run(conn, meta):
        row, follows = None, True
        if beyond:
            follows = beyond == conn.execute(
                "SELECT n,event FROM vault_personal.withdrawals WHERE instance_id=%s AND n BETWEEN %s AND %s ORDER BY n",
                (store._instance(), beyond[0]["n"], last)).fetchall()
        if head:
            row = conn.execute("SELECT event FROM vault_personal.withdrawals WHERE instance_id=%s AND n=%s",
                               (store._instance(), head["n"])).fetchone()
        return meta, row, _copied(conn), follows
    meta, row, copied, follows = transaction(run, durable=False)
    if head is None and max(present, default=0) > last:
        return "personal_journal_missing"
    if not follows or head and (row is None or _digest(row["event"]) != head["digest"]):
        return "personal_database_restored"
    if head and head["epoch"] != meta["epoch"]:
        return "personal_epoch_mismatch"
    if head and copied > last:
        with _lock:
            if _read("head") == head:  # Relue : une recopie a pu aboutir entre-temps, et aucune ne passe ici.
                logger.warning("Journal des retraits en retard sur la base : retraits %s à %s à recopier", last + 1, copied)
                transaction(lambda conn, meta: _copy_again(conn, last, copied))
    return None


def gate(*, withdrawal=False):
    """Refuse tout service personnel pendant une installation ou une restauration.

    `withdrawal` : couper un accès n'attend pas le retour d'OpenBao, tant que le dernier contrôle réussi
    n'avait rien trouvé. Le retrait reste alors « non confirmé ».
    """
    if get_settings().metadata_operator_mode in {"install", "restore"}:
        # Une base restaurée peut contenir des accès ou des approbations retirés depuis : rien ne
        # sert avant que l'exploitant ait rouvert, même si le journal ne montre aucun écart.
        raise Refused(503, "service_closed", "Coffres personnels fermés pendant une intervention de l'exploitation")
    try:
        _concordance()
    except MetadataUnavailable as exc:
        if not (withdrawal and exc.reason in _JOURNAL_AWAY and _checked["at"] is not None and not _checked["problem"]):
            raise


def _concordance(*, force=False):
    """La base et le journal concordent, ou le service reste fermé."""
    now = time.monotonic()
    if force or _checked["at"] is None or now - _checked["at"] >= CHECK_SECONDS:
        problem = _problem()
        if problem and problem != _checked["problem"]:
            logger.error("Coffres personnels fermés : %s", problem)
        _checked.update(at=now, problem=problem)
    if _checked["problem"]:
        raise Refused(503, "service_closed", "Coffres personnels fermés après une restauration : l'exploitation doit les rouvrir")


def reset_for_tests():
    _checked.update(at=None, problem=None)


def _apply(conn, event):
    """Réapplique un retrait perdu par la restauration. Rejouable."""
    instance, kind = store._instance(), event["kind"]
    if kind == "all_revoked":
        return _revoke_everything(conn)
    known = conn.execute("SELECT principal_id::text,status,vault_id::text FROM vault_personal.principals WHERE instance_id=%s "
                         "AND principal_id=%s FOR UPDATE", (instance, event["principal_id"])).fetchone()
    if not known:
        return  # Personne créée pendant les minutes perdues : rien à retirer.
    if kind == "device_revoked":
        conn.execute("UPDATE vault_personal.devices SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE instance_id=%s AND device_id=%s",
                     (instance, event["device_id"]))
        conn.execute("UPDATE vault_personal.principals SET rekey_wanted=(key_generation>0) WHERE instance_id=%s AND principal_id=%s",
                     (instance, event["principal_id"]))
    elif kind == "suspended" and known["status"] == "active":
        conn.execute("UPDATE vault_personal.principals SET status='suspended',suspended_at=clock_timestamp() WHERE instance_id=%s AND principal_id=%s",
                     (instance, event["principal_id"]))
        store._revoke_access(conn, known)
    elif kind == "resumed" and known["status"] == "suspended":
        conn.execute("UPDATE vault_personal.principals SET status='active',suspended_at=NULL,hold_reason='' WHERE instance_id=%s AND principal_id=%s",
                     (instance, event["principal_id"]))
    elif kind == "closed" and known["status"] != "closed":
        store._revoke_access(conn, known)
        store._erase(conn, known)
    elif kind == "purged" and known["status"] != "closed":
        done = {r["i"] for r in conn.execute("SELECT item_id::text AS i FROM vault_personal.items WHERE instance_id=%s AND vault_id=%s "
                                             "AND item_id=ANY(%s::uuid[]) AND state='purged'",
                                             (instance, known["vault_id"], event["items"])).fetchall()}
        store.purge_items(conn, known, [i for i in event["items"] if i not in done])


def _revoke_everything(conn):
    for table, extra in (("devices", ""), ("invitations", " AND device_id IS NULL")):
        conn.execute(f"UPDATE vault_personal.{table} SET revoked_at=clock_timestamp() WHERE instance_id=%s AND revoked_at IS NULL{extra}",
                     (store._instance(),))
    conn.execute("UPDATE vault_personal.principals SET rekey_wanted=(key_generation>0) WHERE instance_id=%s", (store._instance(),))


def reopen(*, without_proof=False):
    """Rouvre après une restauration, sous une nouvelle époque.

    Avec la preuve : chaque retrait manquant est relu dans OpenBao et rejoué ; un seul trou
    et rien n'est rouvert. Sans la preuve (journal perdu) : TOUS les appareils sont révoqués
    et chaque personne doit être invitée de nouveau. Rejouable en cas d'interruption.

    La preuve part du dernier retrait que la base a, et qui doit être le même dans le journal : la
    relecture ne grandit pas avec l'âge de l'instance.
    """
    with _lock:
        try:
            head = _read("head")
        except MetadataUnavailable as exc:
            if not without_proof or exc.reason != "personal_journal_erased":
                raise
            head = None
        have, copied = transaction(lambda conn, meta: (meta["withdrawals"], _copied(conn)), durable=False)
        known = head["n"] if head else 0
        missing = []
        if not without_proof:
            if head is None and copied:
                raise Refused(409, "journal_missing", "Journal des retraits introuvable")
            for n in range(max(have, 1), known + 1) if known > have else ():
                entry = _read(str(n))
                if entry is None:
                    raise Refused(409, "journal_incomplete", f"Retrait {n} absent du journal")
                missing.append((n, entry["event"]))
            if missing and _digest(missing[-1][1]) != head["digest"]:
                raise Refused(409, "journal_incomplete", "La fin du journal ne correspond pas à son dernier numéro")
        # Retraits copiés sans que la tête ait suivi : ils comptent aussi, et leurs numéros sont pris.
        # Sans preuve, le journal peut avoir des trous ou des entrées effacées : aucun numéro n'est repris.
        taken = max(known, have, *_numbers()) if without_proof else known
        while not without_proof and (entry := _read(str(taken + 1))) is not None:
            taken += 1
            missing.append((taken, entry["event"]))
        if not without_proof and head is None and max(_numbers(), default=0) > taken:
            raise Refused(409, "journal_incomplete", "Le début du journal des retraits a disparu")

        def run(conn, meta):
            replayed = 0
            if known and known <= have and not without_proof:
                row = conn.execute("SELECT event FROM vault_personal.withdrawals WHERE instance_id=%s AND n=%s",
                                   (store._instance(), known)).fetchone()
                if not row or _digest(row["event"]) != head["digest"]:
                    raise Refused(409, "journal_diverged", "La base et le journal ont divergé")
            for n, event in missing:
                row = conn.execute("SELECT event FROM vault_personal.withdrawals WHERE instance_id=%s AND n=%s",
                                   (store._instance(), n)).fetchone()
                if row and row["event"] == event:
                    continue
                if row:
                    raise Refused(409, "journal_diverged", f"Le retrait {n} diffère entre la base et le journal")
                _apply(conn, event)
                conn.execute("INSERT INTO vault_personal.withdrawals(instance_id,n,event,journaled_at) VALUES(%s,%s,%s,clock_timestamp())",
                             (store._instance(), n, store._json(event)))
                replayed += 1
            if not without_proof:
                _copy_again(conn, taken, have)
            conn.execute("UPDATE vault_personal.meta SET withdrawals=GREATEST(withdrawals,%s),epoch=%s WHERE instance_id=%s",
                         (taken, str(uuid.uuid4()), store._instance()))
            # Une invitation consommée pendant les minutes perdues redeviendrait utilisable.
            conn.execute("UPDATE vault_personal.invitations SET revoked_at=clock_timestamp() WHERE instance_id=%s AND revoked_at IS NULL "
                         "AND device_id IS NULL", (store._instance(),))
            store.close_recoveries(conn)
            if without_proof:
                _revoke_everything(conn)
            # Coffre revenu à avant sa création : un poste va rendre ses clés, qu'un poste retiré a pu connaître.
            # Inscrit ici, le changement est demandé à tous ses postes, pas au seul qui les rend.
            conn.execute("UPDATE vault_personal.principals SET rekey_wanted=true WHERE instance_id=%s AND key_generation=0",
                         (store._instance(),))
            store.withdraw(conn, kind="all_revoked" if without_proof else "reopened", principal_id=str(uuid.UUID(int=0)))
            store.event(conn, "service_reopened", "operator", proof=not without_proof, replayed=replayed)
            row = conn.execute("SELECT epoch::text,withdrawals FROM vault_personal.meta WHERE instance_id=%s", (store._instance(),)).fetchone()
            last = conn.execute("SELECT event FROM vault_personal.withdrawals WHERE instance_id=%s AND n=%s",
                                (store._instance(), row["withdrawals"])).fetchone()
            pending = conn.execute("SELECT n,event FROM vault_personal.withdrawals WHERE instance_id=%s AND journaled_at IS NULL "
                                   "AND (n=%s OR NOT %s) ORDER BY n", (store._instance(), row["withdrawals"], without_proof)).fetchall()
            return {"epoch": row["epoch"], "n": row["withdrawals"], "event": last["event"], "replayed": replayed, "pending": pending}
        done = transaction(run)
        for row in done["pending"]:
            _write(str(row["n"]), {"event": row["event"]}, once=True)
        _write("head", {"n": done["n"], "epoch": done["epoch"], "digest": _digest(done["event"])})
        transaction(lambda conn, meta: conn.execute(
            "UPDATE vault_personal.withdrawals SET journaled_at=clock_timestamp() WHERE instance_id=%s AND journaled_at IS NULL AND n<=%s",
            (store._instance(), done["n"])) and None)
        reset_for_tests()
    _concordance(force=True)
    return {"status": "ok", "epoch": done["epoch"], "replayed": done["replayed"], "all_devices_revoked": without_proof}
