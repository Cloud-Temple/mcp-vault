"""Actions opérateur des coffres personnels (METADATA_OPERATOR_MODE=install)."""
import uuid
from pathlib import Path

from ..config import get_settings
from ..storage.postgres import MetadataUnavailable, MutationUnknown, connection, validate_durability

# Droits de l'application, table par table : rien n'est effaçable qui n'ait besoin de l'être.
GRANTS = {
    "meta": "SELECT,UPDATE", "orgs": "SELECT,INSERT", "principals": "SELECT,INSERT,UPDATE",
    "devices": "SELECT,INSERT,UPDATE", "invitations": "SELECT,INSERT,UPDATE,DELETE",
    "items": "SELECT,INSERT,UPDATE,DELETE", "versions": "SELECT,INSERT,UPDATE,DELETE",
    "mutations": "SELECT,INSERT,DELETE", "recoveries": "SELECT,INSERT,UPDATE",
    "withdrawals": "SELECT,INSERT,UPDATE", "events": "SELECT,INSERT",
}


def action(name, body):
    if body != {"confirm": name}:
        raise ValueError("Confirmation explicite requise")
    if name == "personal-schema-init":
        return _schema_init()
    from . import journal
    from .store import Refused
    try:
        return journal.reopen(without_proof=name == "personal-reopen-without-proof")
    except Refused as exc:
        return {"status": "error", "error_type": exc.reason, "message": exc.message}


def _schema_init():
    from psycopg import sql
    settings = get_settings()
    committing = False
    mid = str(uuid.uuid4())
    try:
        with connection(provisioner=True, schema=False) as conn:
            conn.execute("BEGIN")
            validate_durability(conn)
            conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(settings.metadata_pg_owner_role)))
            conn.execute(Path(__file__).with_name("schema.sql").read_text(), prepare=False)
            app = sql.Identifier(settings.metadata_pg_app_role)
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA vault_personal TO {}").format(app))
            for table, rights in GRANTS.items():
                conn.execute(sql.SQL("GRANT " + rights + " ON vault_personal.{} TO {}").format(sql.Identifier(table), app))
            conn.execute("INSERT INTO vault_personal.meta(instance_id,schema_version,epoch) VALUES(%s,1,%s)",
                         (settings.metadata_instance_id, str(uuid.uuid4())))
            committing = True
            conn.execute("COMMIT")
    except Exception as exc:
        if committing:
            raise MutationUnknown(mid) from exc
        if isinstance(exc, MetadataUnavailable):
            raise
        raise MetadataUnavailable("personal_schema_rejected") from exc
    from .store import list_orgs
    list_orgs()  # Sous le rôle applicatif : qualifie les droits accordés.
    return {"status": "ok", "schema_version": 1}
