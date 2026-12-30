# -*- coding: utf-8 -*-
"""
Vault Spaces — CRUD des espaces vault (mount points KV v2).

Chaque vault = un mount point KV v2 dans OpenBao.
L'utilisateur organise ses secrets librement (par serveur, app, env, etc.)

Métadonnées vault :
    Chaque vault contient un secret réservé `_vault_meta` qui stocke
    les informations de création, modification et propriété.
    Ce chemin est protégé contre l'écriture directe par les utilisateurs.
"""

from ..storage.audit_bao import bao_step, bao_step_sync

from ..reserved_metadata import business_target, target_error, pg_offload

import logging

import hvac

from datetime import datetime, timezone
from typing import Optional

from ..auth.context import get_current_client_name
from ..openbao.manager import get_hvac_client
from ..vault_ids import is_valid_vault_id
from .usage import VaultBusy, deleting

logger = logging.getLogger("mcp-vault.spaces")

# ─── Constantes ─────────────────────────────────────────────────────────────
VAULT_META_PATH = "_vault_meta"
_SSH_MOUNT_PREFIX = "ssh-ca-"  # montage de la CA SSH d'un coffre (vault/ssh_ca.py)
_META_ATTEMPTS = 3
_BACKEND_ERROR = "Erreur backend OpenBao"  # jamais le diagnostic brut (chemins, adresses)


def _mount_table(client) -> dict:
    mounts = client.sys.list_mounted_secrets_engines()
    return mounts.get("data", mounts)


def _now_iso() -> str:
    """Retourne la date/heure courante en ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _read_vault_meta(client, vault_id: str) -> dict:
    """
    Lit les métadonnées d'un vault depuis le secret réservé _vault_meta.

    Returns:
        dict des métadonnées, ou {} si absent
    """
    from ..config import get_settings
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        from ..storage.reader import owner_metadata
        return owner_metadata(vault_id)
    try:
        response = bao_step_sync(lambda: client.secrets.kv.v2.read_secret_version(
            path=VAULT_META_PATH,
            mount_point=vault_id,
        ))
        return response.get("data", {}).get("data", {})
    except Exception:
        return {}


def _load_vault_meta(client, vault_id: str) -> Optional[dict]:
    """Comme `_read_vault_meta`, mais distingue l'absence (None) d'une panne (exception).

    Requis avant toute RÉÉCRITURE : prendre une panne pour une absence effaçait le
    propriétaire du coffre (v0.31.0).
    """
    from ..config import get_settings
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        return _read_vault_meta(client, vault_id)
    try:
        response = bao_step_sync(lambda: client.secrets.kv.v2.read_secret_version(
            path=VAULT_META_PATH, mount_point=vault_id))
    except hvac.exceptions.InvalidPath:
        return None
    return response["data"]["data"]


def _write_vault_meta(client, vault_id: str, meta: dict):
    """Écrit les métadonnées dans le secret réservé _vault_meta."""
    error = target_error(vault_id)
    if error:
        from ..reserved_metadata import ReservedMetadataAccess
        raise ReservedMetadataAccess(error["message"])
    try:
        bao_step_sync(lambda: client.secrets.kv.v2.create_or_update_secret(
            path=VAULT_META_PATH,
            secret=meta,
            mount_point=vault_id,
        ))
    except Exception as e:
        from ..config import get_settings
        if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
            from ..storage.postgres import MetadataUnavailable
            raise MetadataUnavailable("metadata_write_unconfirmed") from e
        logger.warning(f"⚠️ Impossible d'écrire les métadonnées de {vault_id}: {type(e).__name__}")
        raise


# ═══════════════════════════════════════════════════════════════════════
# Owner check (utilisé par check_access pour l'isolation)
# ═══════════════════════════════════════════════════════════════════════

def check_vault_owner(vault_id: str, client_name: str, *, creating: bool = False) -> bool:
    """
    Vérifie si un client est le propriétaire d'un vault.

    Lit _vault_meta.created_by et compare avec client_name. Un coffre ABSENT n'est
    accessible à personne, sauf pour le créer (`creating=True`). Avant la v0.31.0,
    « absent » valait accord pour toute opération : un tiers pouvait préparer la CA
    SSH d'un nom libre, dont le futur propriétaire héritait.

    Note: synchrone car appelé depuis check_access() (contextvar).
    """
    from ..config import get_settings
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        from ..auth.context import check_access
        return check_access(vault_id) is None
    client = get_hvac_client()
    if not client:
        return False

    meta = _read_vault_meta(client, vault_id)
    if meta:
        return meta.get("created_by", "") == client_name
    if creating:
        try:
            return f"{vault_id}/" not in bao_step_sync(lambda: _mount_table(client))
        except Exception:
            return False
    # SÉCURITÉ V3-09 : fail-close — vault absent, illisible ou sans métadonnées
    logger.warning(f"SECURITY: vault {vault_id} absent or without _vault_meta — access denied")
    return False


# ═══════════════════════════════════════════════════════════════════════
# CRUD — Create
# ═══════════════════════════════════════════════════════════════════════

def _validate_vault_id(vault_id: str) -> Optional[str]:
    """
    Valide le format du vault_id.

    SÉCURITÉ : empêche les injections de mount path dans OpenBao.
    Accepte : alphanumérique + tirets + underscores, 1-64 chars, commence par alphanum.
    Rejette : chemins relatifs, caractères spéciaux, espaces, vide.

    Returns:
        None si OK, message d'erreur sinon
    """
    if not vault_id:
        return "vault_id est requis"
    if not is_valid_vault_id(vault_id):
        return (
            f"vault_id '{vault_id}' invalide — "
            "seuls les caractères alphanumériques, tirets et underscores sont autorisés "
            "(1-64 chars, doit commencer par une lettre ou un chiffre)"
        )
    return None


@business_target(ssh=False)
@pg_offload
async def create_space(vault_id: str, description: str = "") -> dict:
    """
    Crée un espace vault (mount KV v2 dans OpenBao).

    Écrit automatiquement les métadonnées (created_at, created_by)
    dans le secret réservé _vault_meta.

    Args:
        vault_id: Identifiant unique (utilisé comme mount path)
        description: Description optionnelle
    """
    # Validation du format vault_id (sécurité : empêche injections mount path)
    err = _validate_vault_id(vault_id)
    if err:
        return {"status": "error", "message": err}

    if vault_id.startswith(_SSH_MOUNT_PREFIX):
        # Ce nom est celui du montage de la CA SSH du coffre `<suite>` : l'occuper
        # détournerait cette CA, et la suppression de l'un détruirait l'autre.
        return {"status": "error", "error_type": "invalid_request",
                "message": f"Le préfixe '{_SSH_MOUNT_PREFIX}' est réservé aux autorités SSH"}

    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    from ..config import get_settings
    s3_profile = getattr(get_settings(), "metadata_backend", "s3") != "postgres"
    try:
        if f"{_SSH_MOUNT_PREFIX}{vault_id}/" in await bao_step(lambda: _mount_table(client)):
            return {"status": "error", "error_type": "orphan_ssh_ca",
                    "message": f"Une autorité SSH existe déjà pour '{vault_id}' sans coffre : ses clés et ses "
                               "rôles seraient hérités. Un administrateur doit d'abord la supprimer "
                               "(vault_delete sur ce nom)."}
        await bao_step(lambda: client.sys.enable_secrets_engine(
            backend_type="kv",
            path=vault_id,
            description=description or f"Vault: {vault_id}",
            options={"version": "2"},
        ))

        # ── Écrire les métadonnées ──────────────────────────────
        now = _now_iso()
        owner = get_current_client_name()
        meta = {
            "created_at": now,
            "created_by": owner,
            "updated_at": now,
            "updated_by": owner,
            "description": description or f"Vault: {vault_id}",
        }
        # Un coffre sans propriétaire enregistré est inaccessible à son créateur. Essais
        # immédiats : une attente rendrait la main avec un coffre à moitié créé.
        for attempt in range(1, _META_ATTEMPTS + 1):
            try:
                _write_vault_meta(client, vault_id, meta)
                break
            except Exception:
                if not s3_profile:
                    raise
                if attempt == _META_ATTEMPTS:
                    return await _undo_creation(client, vault_id)

        logger.info(f"✅ Vault créé: {vault_id} (owner={owner})")
        return {
            "status": "created",
            "vault_id": vault_id,
            "description": description,
            "created_at": now,
            "created_by": owner,
        }
    except Exception as e:
        if "existing mount" in str(e).lower() or "path is already in use" in str(e).lower():
            return {"status": "error", "message": f"Le vault '{vault_id}' existe déjà"}
        logger.error(f"❌ Erreur création vault {vault_id}: {type(e).__name__}")
        return {"status": "error", "message": _BACKEND_ERROR}


# ═══════════════════════════════════════════════════════════════════════
# CRUD — List
# ═══════════════════════════════════════════════════════════════════════

def _disable_if_empty(client, vault_id: str) -> bool:
    """Démonte un coffre où rien n'a été écrit. Jamais de secret effacé."""
    try:
        listing = client.secrets.kv.v2.list_secrets(path="", mount_point=vault_id)
        keys = set(listing["data"]["keys"])
    except hvac.exceptions.InvalidPath:
        keys = set()
    if keys - {VAULT_META_PATH}:
        return False
    client.sys.disable_secrets_engine(path=vault_id)
    return True


async def _undo_creation(client, vault_id: str) -> dict:
    try:
        undone = await bao_step(lambda: _disable_if_empty(client, vault_id), compensation=True)
    except Exception as e:
        logger.error(f"❌ Annulation de la création de {vault_id}: {type(e).__name__}")
        undone = False
    logger.error(f"❌ Création de {vault_id} : propriétaire non enregistré (annulée={undone})")
    return {"status": "error", "error_type": "backend_unavailable",
            "message": "Création annulée : propriétaire non enregistré, réessayez" if undone else
                       f"Création incomplète : le coffre '{vault_id}' existe sans propriétaire ; "
                       "un administrateur doit le supprimer ou le réparer"}


@pg_offload
async def list_spaces(
    allowed_vault_ids: Optional[list] = None,
    owner_filter: Optional[str] = None,
) -> dict:
    """
    Liste les espaces vault (mount points KV v2).

    Args:
        allowed_vault_ids: Si fourni, ne retourne que les vaults de cette liste.
                           None = pas de filtre par liste (admin ou owner-based).
        owner_filter: Si fourni, ne retourne que les vaults dont created_by == owner_filter.
                      Utilisé pour l'isolation owner-based (allowed_resources vide).
    """
    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    try:
        mounts = await bao_step(lambda: client.sys.list_mounted_secrets_engines())
        vaults = []
        for path, info in mounts.get("data", mounts).items():
            # Filtrer les mount points système (cubbyhole, identity, sys, secret)
            clean_path = path.rstrip("/")
            if target_error(clean_path):
                continue
            if info.get("type") == "kv" and clean_path not in ("cubbyhole", "identity", "sys", "secret"):
                # ── Filtrage par liste explicite ──────────────────
                if allowed_vault_ids and clean_path not in allowed_vault_ids:
                    continue

                # ── Filtrage par propriétaire (owner-based) ──────
                if owner_filter:
                    meta = _read_vault_meta(client, clean_path)
                    if meta.get("created_by", "") != owner_filter:
                        continue

                vault_entry = {
                    "vault_id": clean_path,
                    "description": info.get("description", ""),
                    "type": info.get("type"),
                    "options": info.get("options", {}),
                }
                vaults.append(vault_entry)

        return {"status": "ok", "vaults": vaults, "count": len(vaults)}
    except Exception as e:
        logger.error(f"❌ Erreur listing vaults: {type(e).__name__}")
        return {"status": "error", "message": _BACKEND_ERROR}


# ═══════════════════════════════════════════════════════════════════════
# CRUD — Info (détaillé, avec métadonnées)
# ═══════════════════════════════════════════════════════════════════════

@business_target(ssh=False)
async def get_space_info(vault_id: str, count: bool = True) -> dict:
    """
    Informations détaillées sur un espace vault, incluant les métadonnées.

    Retourne : description, created_at/by, etc. et, si `count` (défaut),
    `root_entries_count`/`secrets_count`.

    `count=False` (#81) : ne PAS lister le contenu — utilisé par la fiche vault
    admin, qui affiche la cardinalité à partir du listing contrôlé (canal soumis
    à `secret_list`). Évite un `list` indirect et une fuite de cardinalité à un
    token autorisé sur `vault_info` mais interdit sur `secret_list`.
    """
    from ..config import get_settings
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        from ..storage.postgres import offload, request_facts, MetadataUnavailable
        from ..storage.reader import owner_metadata
        try:
            meta = (request_facts.get() or {}).get("owners", {}).get(vault_id)
            if meta is None:
                meta = await offload(owner_metadata, vault_id)
            result = {"status":"ok", "vault_id":vault_id,"type":"kv", "options":{"version":"2"},
                      **{k:meta[k] for k in ("description","created_by","created_at","updated_by","updated_at") if k in meta}}
            if count:
                from ..storage.reader import root_keys
                entries = await offload(root_keys,vault_id)
                result.update(root_entries_count=len(entries),secrets_count=len(entries))
            return result
        except MetadataUnavailable:
            return {"status":"error","error_type":"metadata_incomplete", "message":"Métadonnées indisponibles"}
    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    try:
        mounts = await bao_step(lambda: client.sys.list_mounted_secrets_engines())
        mount_key = f"{vault_id}/"
        mount_info = mounts.get("data", mounts).get(mount_key)

        if not mount_info:
            return {"status": "error", "message": f"Vault '{vault_id}' non trouvé"}

        # ── Compter les ENTRÉES de premier niveau (dossiers ET feuilles) ─────
        # NB (#81) : le `list` KV v2 non récursif renvoie aussi les sous-dossiers
        # (suffixe '/'). Ce nombre n'est donc PAS le total de secrets feuilles ;
        # aucun comptage récursif (choix délibéré : pas de coût sur un gros vault).
        # root_entries : None = cardinalité inconnue (erreur backend) ; 0 = vault
        # vide CONFIRMÉ. On ne transforme jamais une erreur OpenBao en « 0 » muet.
        root_entries = None
        if count:
            try:
                secrets = await bao_step(lambda: client.secrets.kv.v2.list_secrets(path="", mount_point=vault_id))
                keys = secrets.get("data", {}).get("keys", [])
                root_entries = len([k for k in keys if k != VAULT_META_PATH])
            except Exception as e:
                if "InvalidPath" in type(e).__name__ or "404" in str(e):
                    root_entries = 0  # vault vide (cas normal, pas une erreur)
                # sinon : root_entries reste None → cardinalité omise, pas « 0 »

        # ── Lire les métadonnées ──────────────────────────────
        meta = _read_vault_meta(client, vault_id)

        result = {
            "status": "ok",
            "vault_id": vault_id,
            "description": meta.get("description", mount_info.get("description", "")),
            "type": mount_info.get("type"),
            "options": mount_info.get("options", {}),
        }
        # root_entries_count : nom honnête (#81) = entrées de 1er niveau.
        # secrets_count : conservé pour compat (MCP vault_info, CLI, dashboard) —
        # MÊME valeur ; sémantique = « entrées », pas « feuilles ». Champs omis si
        # la cardinalité n'a pas été calculée (count=False) ou est inconnue.
        if root_entries is not None:
            result["root_entries_count"] = root_entries
            result["secrets_count"] = root_entries

        # Ajouter les métadonnées si elles existent
        if meta:
            result["created_at"] = meta.get("created_at", "")
            result["created_by"] = meta.get("created_by", "")
            result["updated_at"] = meta.get("updated_at", "")
            result["updated_by"] = meta.get("updated_by", "")

        return result
    except Exception as e:
        logger.error(f"❌ Erreur info vault {vault_id}: {type(e).__name__}")
        return {"status": "error", "message": _BACKEND_ERROR}


# ═══════════════════════════════════════════════════════════════════════
# CRUD — Update
# ═══════════════════════════════════════════════════════════════════════

@business_target(ssh=False)
@pg_offload
async def update_space(vault_id: str, description: str = "") -> dict:
    """
    Met à jour les métadonnées d'un vault (description).

    Args:
        vault_id: Identifiant du vault
        description: Nouvelle description
    """
    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    try:
        # ── Vérifier que le vault existe ──────────────────────
        mounts = await bao_step(lambda: client.sys.list_mounted_secrets_engines())
        mount_key = f"{vault_id}/"
        if mount_key not in mounts.get("data", mounts):
            return {"status": "error", "message": f"Vault '{vault_id}' non trouvé"}

        # ── Lire AVANT toute écriture ─────────────────────────
        # Une panne remonte et rien n'est modifié. Une absence n'attribue le coffre à
        # personne : ni propriétaire ni date de création ne s'inventent.
        meta = _load_vault_meta(client, vault_id) or {}
        now = _now_iso()
        updater = get_current_client_name()
        if description:
            meta["description"] = description
        meta["updated_at"] = now
        meta["updated_by"] = updater

        # ── Mettre à jour la description du mount OpenBao ─────
        if description:
            await bao_step(lambda: client.sys.tune_mount_configuration(
                path=vault_id,
                description=description,
            ))

        _write_vault_meta(client, vault_id, meta)

        logger.info(f"✅ Vault mis à jour: {vault_id} (by={updater})")
        return {
            "status": "updated",
            "vault_id": vault_id,
            "description": meta.get("description", ""),
            "updated_at": now,
            "updated_by": updater,
            **({} if meta.get("created_by") else {"owner_missing": True}),
        }
    except Exception as e:
        logger.error(f"❌ Erreur mise à jour vault {vault_id}: {type(e).__name__}")
        return {"status": "error", "message": _BACKEND_ERROR}


# ═══════════════════════════════════════════════════════════════════════
# CRUD — Delete
# ═══════════════════════════════════════════════════════════════════════

@business_target(ssh=True, system_mounts=True)
@pg_offload
async def delete_space(vault_id: str) -> dict:
    """
    Supprime un espace vault (unmount KV v2) et sa CA SSH associée.

    Supprime automatiquement :
    - Tous les secrets et métadonnées (KV v2 mount)
    - Le mount SSH CA si configuré (ssh-ca-{vault_id})
    """
    # SÉCURITÉ PKI : les mounts _sys_pki_* sont hors du cycle de vie vault_delete
    from .pki_ca import is_reserved_mount
    if is_reserved_mount(vault_id):
        logger.warning(f"⚠️ Tentative de suppression du mount PKI protégé '{vault_id}' bloquée (spaces.delete_space)")
        return {
            "status": "error",
            "error": "reserved_mount",
            "message": f"Le vault '{vault_id}' est un mount système PKI protégé et ne peut pas être supprimé via cette API.",
        }

    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    try:
        async with deleting(vault_id):
            # 0. Un montage d'un autre type (CA SSH, PKI, système) n'est pas un coffre.
            target = (await bao_step(lambda: _mount_table(client))).get(f"{vault_id}/")
            if target is not None and target.get("type") != "kv":
                return {"status": "error", "error_type": "invalid_request",
                        "message": f"'{vault_id}' n'est pas un coffre"}

            # 1. Supprimer le mount SSH CA associé (si existant). S'il survivait, le
            #    prochain coffre du même nom signerait pour les mêmes serveurs.
            from .ssh_ca import cleanup_ssh_ca
            if not await cleanup_ssh_ca(vault_id):
                return {"status": "error", "error_type": "backend_unavailable",
                        "message": "Cleanup SSH non confirmé ; suppression refusée"}

            # 2. Supprimer le mount KV v2 (secrets + métadonnées)
            await bao_step(lambda: client.sys.disable_secrets_engine(path=vault_id))
        logger.info(f"🗑️ Vault supprimé: {vault_id}")
        return {"status": "deleted", "vault_id": vault_id}
    except VaultBusy as e:
        return {"status": "error", "error_type": "vault_busy", "message": str(e)}
    except Exception as e:
        logger.error(f"❌ Erreur suppression vault {vault_id}: {type(e).__name__}")
        return {"status": "error", "message": _BACKEND_ERROR}
