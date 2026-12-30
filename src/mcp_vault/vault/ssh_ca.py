# -*- coding: utf-8 -*-
"""
SSH Certificate Authority — Signature de clés publiques SSH.

Chaque vault peut avoir sa propre CA SSH (mount ssh engine par vault).
Les agents demandent la signature de leur clé publique et reçoivent
un certificat éphémère pour se connecter aux serveurs cibles.
"""

from ..storage.audit_bao import bao_step

from ..reserved_metadata import business_target, target_error

import logging
import re
from typing import Optional

import hvac
from cryptography.hazmat.primitives.serialization.ssh import load_ssh_public_identity

from ..openbao.manager import for_key_generation, get_hvac_client
from ._hvac_utils import safe_list_keys
from .usage import VaultBusy, in_use

logger = logging.getLogger("mcp-vault.ssh-ca")

# Préfixe pour le mount path SSH dans OpenBao
SSH_MOUNT_PREFIX = "ssh-ca-"

# SÉCURITÉ V3-11 : Validation regex de role_name (même pattern que vault_id)
_ROLE_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$')


# Durée d'un certificat quand l'appelant n'en demande pas, plafonnée par le rôle.
_DEFAULT_TTL_SECONDS = 1800


def _role_max_seconds(role: dict) -> int:
    """Durée maximale d'un rôle : `max_ttl`, sinon `ttl`.

    Les rôles créés avant la v0.31.0 n'ont pas de `max_ttl` : OpenBao n'y voit aucun
    plafond en dessous de celui du système (768 h).
    """
    return int(role.get("max_ttl") or role.get("ttl") or _DEFAULT_TTL_SECONDS)


def _too_long(max_seconds: int) -> dict:
    return {"status": "error", "error_type": "ttl_exceeds_role_max",
            "message": f"Durée demandée supérieure au maximum du rôle ({max_seconds} s). Demander "
                       "moins, ou relever `max_ttl` avec ssh_ca_setup."}


def _validate_role_name(role_name: str) -> Optional[dict]:
    """
    Valide le format d'un nom de rôle SSH.

    SÉCURITÉ V3-11 : empêche l'injection de chemin OpenBao via role_name.
    Accepte : alphanumérique + tirets + underscores, 1-64 chars.
    Rejette : ../, caractères spéciaux, chemins relatifs.
    """
    if not role_name:
        return {"status": "error", "message": "role_name est requis"}
    # fullmatch (pas match) : round 3/4 revue — `match`+`$` acceptait un `\n`
    # final, injecté ensuite dans les chemins OpenBao et les logs. Message
    # constant, sans refléter la valeur brute (cohérent avec le reste du
    # fichier — cf. sign_ssh_key()/setup_ssh_ca()).
    if not isinstance(role_name, str) or not _ROLE_NAME_PATTERN.fullmatch(role_name):
        return {"status": "error", "message": "role_name invalide (alphanum, tirets, underscores, 1-64 chars)"}
    return None


def _ssh_mount_point(vault_id: str) -> str:
    """Mount point SSH pour un vault donné."""
    return f"{SSH_MOUNT_PREFIX}{vault_id}"


async def _mounts_of_vault(client, vault_id: str) -> tuple[dict, Optional[dict]]:
    """Table des montages, et une erreur si `vault_id` n'est pas un coffre existant."""
    mounts = await bao_step(lambda: client.sys.list_mounted_secrets_engines())
    mounts = mounts.get("data", mounts)
    if (mounts.get(f"{vault_id}/") or {}).get("type") == "kv":
        return mounts, None
    return mounts, {"status": "error", "error_type": "not_found",
                    "message": f"Le coffre '{vault_id}' n'existe pas : le créer d'abord"}


def _ca_public_key(client, mount_point: str) -> str:
    """Clé publique de la CA, ou "" si elle n'est pas encore générée (400 d'OpenBao)."""
    try:
        response = client.read(f"{mount_point}/config/ca")
    except hvac.exceptions.InvalidRequest:
        return ""
    return ((response or {}).get("data") or {}).get("public_key", "")


@business_target(ssh=True)
async def setup_ssh_ca(vault_id: str, role_name: str, allowed_users: str = "*",
                       default_user: str = "ubuntu", ttl: str = "30m",
                       max_ttl: str = "") -> dict:
    """
    Configure un rôle SSH CA dans un espace vault.

    1. Monte le SSH secrets engine (si pas déjà monté)
    2. Génère la paire de clés CA (si pas déjà générée)
    3. Crée le rôle SSH

    `max_ttl` borne la durée demandée à la signature. Vide : égale à `ttl`.
    """
    # SÉCURITÉ V3-11 : validation de role_name
    role_err = _validate_role_name(role_name)
    if role_err:
        return role_err

    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    # Sans durée, OpenBao retient son maximum système : 32 jours.
    ttl = ttl or f"{_DEFAULT_TTL_SECONDS // 60}m"
    # Pris sans suspension depuis l'autorisation, rendu à la fin réelle de la génération :
    # le coffre ne peut pas changer de propriétaire entre-temps.
    try:
        with in_use(vault_id):
            return await _setup_ssh_ca(client, vault_id, role_name, allowed_users, default_user, ttl,
                                       max_ttl or ttl)
    except VaultBusy as e:
        return {"status": "error", "error_type": "vault_busy", "message": str(e)}


async def _setup_ssh_ca(client, vault_id, role_name, allowed_users, default_user, ttl,
                        max_ttl) -> dict:
    mount_point = _ssh_mount_point(vault_id)

    try:
        # 0. Une CA n'existe qu'attachée à un coffre : sinon le futur propriétaire de ce
        #    nom hériterait d'une CA préparée par un tiers.
        mounts, missing = await _mounts_of_vault(client, vault_id)
        if missing:
            return missing
        if (mounts.get(f"{mount_point}/") or {"type": "ssh"}).get("type") != "ssh":
            return {"status": "error", "error_type": "invalid_request",
                    "message": f"'{mount_point}' est un coffre : la CA SSH de '{vault_id}' est impossible"}

        # 1. Monter le SSH engine (ignore si déjà monté)
        try:
            await bao_step(lambda: client.sys.enable_secrets_engine(
                backend_type="ssh",
                path=mount_point,
                description=f"SSH CA for vault {vault_id}",
            ))
            logger.info(f"✅ SSH engine monté: {mount_point}")
        except Exception as e:
            if "existing mount" not in str(e).lower() and "path is already in use" not in str(e).lower():
                raise

        # 2. Générer la CA si absente. 0,3 à 1,5 s mesurées : hors de la boucle.
        if not await bao_step(lambda: _ca_public_key(client, mount_point)):
            await bao_step(lambda: for_key_generation(client).write(
                f"{mount_point}/config/ca",
                generate_signing_key=True,
            ), blocking=True)
            logger.info(f"✅ CA SSH générée pour {vault_id}")

        # 3. Créer le rôle
        try:
            await bao_step(lambda: client.write(
                f"{mount_point}/roles/{role_name}",
                key_type="ca",
                ttl=ttl,
                max_ttl=max_ttl,
                allowed_users=allowed_users,
                default_user=default_user,
                allow_user_certificates=True,
            ))
        except hvac.exceptions.InvalidRequest:
            return {"status": "error", "error_type": "invalid_request",
                    "message": "Rôle refusé par OpenBao : `ttl` et `max_ttl` doivent être des durées "
                               "valides (30m, 8h) et `ttl` ne pas dépasser `max_ttl`"}
        logger.info(f"✅ Rôle SSH créé: {role_name} dans {vault_id}")

        return {
            "status": "ok",
            "vault_id": vault_id,
            "role_name": role_name,
            "mount_point": mount_point,
            "allowed_users": allowed_users,
            "default_user": default_user,
            "ttl": ttl,
            "max_ttl": max_ttl,
        }
    except Exception as e:
        # Ne jamais refléter/logger le diagnostic OpenBao brut (peut contenir
        # des détails backend sensibles) — seul le type d'exception est utile
        # au diagnostic, le message retourné au client reste constant.
        logger.error(f"❌ Erreur setup SSH CA {vault_id}: {type(e).__name__}")
        return {"status": "error", "message": "Erreur backend OpenBao"}


@business_target(ssh=True)
async def sign_ssh_key(vault_id: str, role_name: str, public_key: str,
                       ttl: str = "", *, key_id: str = "",
                       valid_principals: str = "",
                       critical_options: Optional[dict] = None,
                       limit_to_role: bool = True) -> dict:
    """Signe une clé publique SSH avec la CA du vault.

    La durée ne dépasse jamais le maximum du rôle ; omise, 30 min ou ce maximum.
    `limit_to_role=False` : réservé au parcours opérateur, qui borne sa propre durée.
    """
    # SÉCURITÉ V3-11 : validation de role_name
    role_err = _validate_role_name(role_name)
    if role_err:
        return role_err

    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    mount_point = _ssh_mount_point(vault_id)

    try:
        # Une CA orpheline, antérieure à la v0.31.0, ne signe plus.
        _, missing = await _mounts_of_vault(client, vault_id)
        if missing:
            return missing
        max_seconds = None
        if limit_to_role:
            role = ((await bao_step(lambda: client.read(f"{mount_point}/roles/{role_name}"))) or {}).get("data")
            if not role:
                return {"status": "error", "message": f"Rôle SSH '{role_name}' non trouvé"}
            max_seconds = _role_max_seconds(role)
            backdate = int(role.get("not_before_duration", 30))
        ttl = ttl or f"{min(_DEFAULT_TTL_SECONDS, max_seconds or _DEFAULT_TTL_SECONDS)}s"
        payload = {"public_key": public_key, "ttl": ttl}
        if key_id:
            payload["key_id"] = key_id
        if valid_principals:
            payload["valid_principals"] = valid_principals
        if critical_options is not None:
            payload["critical_options"] = critical_options
        try:
            response = await bao_step(lambda: client.write(f"{mount_point}/sign/{role_name}", **payload))
        except hvac.exceptions.InvalidRequest as e:
            if max_seconds and "larger than maximum" in str(e):
                return _too_long(max_seconds)
            raise
        signed_key = response.get("data", {}).get("signed_key", "")
        # Mesuré sur le certificat : aucune écriture de la durée (« 1h30m », « 2592000 »)
        # n'échappe au contrôle. Trop long, il n'est pas remis.
        if max_seconds:
            cert = load_ssh_public_identity(signed_key.strip().encode())
            # Une seconde : OpenBao lit l'heure deux fois, pour le début puis pour la fin.
            if cert.valid_before - cert.valid_after - backdate > max_seconds + 1:
                return _too_long(max_seconds)
        serial = response.get("data", {}).get("serial_number", "")

        logger.info(f"✅ Clé SSH signée: rôle={role_name}, serial={serial}")
        return {
            "status": "ok",
            "signed_key": signed_key,
            "serial_number": serial,
            "ttl": ttl,
        }
    except Exception as e:
        # Cf. setup_ssh_ca() : jamais de diagnostic OpenBao brut côté client/log.
        logger.error(f"❌ Erreur signature SSH {vault_id}/{role_name}: {type(e).__name__}")
        return {"status": "error", "message": "Erreur backend OpenBao"}


# ═══════════════════════════════════════════════════════════════════════
# Frontière structurelle générique ↔ opérateur JIT (durcissement post-revue,
# round 3 — issue #96/PR #97)
#
# Rounds 1 et 2 avaient placé le garde anti-contournement UNIQUEMENT aux
# points d'entrée génériques (server.py, admin/api.py) : chaque appelant
# devait se souvenir d'appeler check_not_reserved_for_operator() avant
# sign_ssh_key()/setup_ssh_ca(). La revue round 3 a jugé ce choix
# insuffisant pour une mise en production d'accès privilégié — un futur
# point d'entrée pourrait réintroduire le contournement en oubliant le
# garde. Ces deux wrappers déplacent l'invariant DANS la primitive
# elle-même : toute nouvelle surface générique doit les appeler (pas
# sign_ssh_key()/setup_ssh_ca() directement) pour hériter du garde
# automatiquement, par construction plutôt que par discipline d'appelant.
# Le parcours opérateur JIT (ssh_operator.py) continue d'appeler
# sign_ssh_key() directement : c'est lui qui PORTE sa propre légitimité
# (bearer nominatif + policy dédiée + empreinte pré-enrôlée), il ne doit
# pas passer par son propre garde d'exclusion.
# ═══════════════════════════════════════════════════════════════════════

@business_target(ssh=True)
async def sign_ssh_key_generic(vault_id: str, role_name: str, public_key: str,
                                ttl: str = "") -> dict:
    """Point d'entrée générique gardé pour signer une clé SSH.

    Refuse structurellement tout coffre réservé à un profil opérateur JIT,
    quel que soit l'appelant. Voir le commentaire de section ci-dessus.
    """
    from ..ssh_operator import check_not_reserved_for_operator
    reserved_err = check_not_reserved_for_operator(vault_id)
    if reserved_err:
        return reserved_err
    return await sign_ssh_key(vault_id, role_name, public_key, ttl)


@business_target(ssh=True)
async def setup_ssh_ca_generic(vault_id: str, role_name: str, allowed_users: str = "*",
                                default_user: str = "ubuntu", ttl: str = "30m",
                                max_ttl: str = "") -> dict:
    """Point d'entrée générique gardé pour configurer un rôle SSH CA.

    Cf. sign_ssh_key_generic() — même garde structurel.
    """
    from ..ssh_operator import check_not_reserved_for_operator
    reserved_err = check_not_reserved_for_operator(vault_id)
    if reserved_err:
        return reserved_err
    return await setup_ssh_ca(vault_id, role_name, allowed_users, default_user, ttl, max_ttl)


@business_target(ssh=True)
async def get_ca_public_key(vault_id: str) -> dict:
    """Récupère la clé publique de la CA SSH."""
    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    mount_point = _ssh_mount_point(vault_id)

    try:
        response = await bao_step(lambda: client.read(f"{mount_point}/config/ca"))
        public_key = response.get("data", {}).get("public_key", "")

        return {
            "status": "ok",
            "vault_id": vault_id,
            "public_key": public_key,
            "usage": "Ajouter dans /etc/ssh/trusted-user-ca-keys.pem sur les serveurs cibles",
        }
    except Exception as e:
        # Cf. sign_ssh_key()/setup_ssh_ca() : jamais de diagnostic OpenBao brut.
        logger.error(f"❌ Erreur lecture CA publique {vault_id}: {type(e).__name__}")
        return {"status": "error", "message": "Erreur backend OpenBao"}


@business_target(ssh=True)
async def list_ssh_roles(vault_id: str) -> dict:
    """
    Liste les rôles SSH CA configurés dans un vault.

    Retourne la liste des noms de rôles disponibles pour la signature.
    """
    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    mount_point = _ssh_mount_point(vault_id)

    try:
        response = await bao_step(lambda: client.list(f"{mount_point}/roles"))
        roles = safe_list_keys(response)  # None si aucun rôle (issue #38)

        logger.info(f"📋 Rôles SSH listés pour {vault_id}: {roles}")
        return {
            "status": "ok",
            "vault_id": vault_id,
            "roles": roles,
            "count": len(roles),
        }
    except Exception as e:
        error_msg = str(e).lower()
        # Si aucun rôle n'existe, OpenBao retourne une 404
        if "404" in error_msg or "no entries" in error_msg:
            return {
                "status": "ok",
                "vault_id": vault_id,
                "roles": [],
                "count": 0,
            }
        logger.error(f"❌ Erreur listing rôles SSH {vault_id}: {type(e).__name__}")
        return {"status": "error", "message": "Erreur backend OpenBao"}


@business_target(ssh=True)
async def get_ssh_role_info(vault_id: str, role_name: str) -> dict:
    """
    Récupère les détails d'un rôle SSH CA.

    Retourne : key_type, ttl, max_ttl, allowed_users, default_user,
    allowed_extensions, allow_user_certificates, etc.
    """
    # SÉCURITÉ V3-11 : validation de role_name
    role_err = _validate_role_name(role_name)
    if role_err:
        return role_err

    client = get_hvac_client()
    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    mount_point = _ssh_mount_point(vault_id)

    try:
        response = await bao_step(lambda: client.read(f"{mount_point}/roles/{role_name}"))
        if not response or not response.get("data"):
            return {"status": "error", "message": f"Rôle SSH '{role_name}' non trouvé dans vault '{vault_id}'"}

        data = response["data"]

        return {
            "status": "ok",
            "vault_id": vault_id,
            "role_name": role_name,
            "key_type": data.get("key_type", ""),
            "ttl": data.get("ttl", ""),
            "max_ttl": data.get("max_ttl", ""),
            "default_user": data.get("default_user", ""),
            "allowed_users": data.get("allowed_users", ""),
            "allowed_extensions": data.get("allowed_extensions", ""),
            "allow_user_certificates": data.get("allow_user_certificates", False),
            "allow_host_certificates": data.get("allow_host_certificates", False),
        }
    except Exception as e:
        logger.error(f"❌ Erreur info rôle SSH {vault_id}/{role_name}: {type(e).__name__}")
        return {"status": "error", "message": "Erreur backend OpenBao"}


@business_target(ssh=True, raises=True)
async def cleanup_ssh_ca(vault_id: str) -> bool:
    """
    Supprime le mount SSH CA d'un vault (appelé lors de vault_delete).

    Retourne True si le mount a été supprimé ou n'existait pas, False en cas d'erreur.
    """
    client = get_hvac_client()
    if not client:
        return False

    mount_point = _ssh_mount_point(vault_id)

    try:
        # Vérifier si le mount SSH existe avant de le supprimer
        mounts = await bao_step(lambda: client.sys.list_mounted_secrets_engines())
        mount = mounts.get("data", mounts).get(f"{mount_point}/")
        if mount and mount.get("type") != "ssh":
            # Coffre KV historique nommé `ssh-ca-…` : ce n'est pas la CA de vault_id.
            logger.warning(f"⚠️ {mount_point} est un coffre, pas une CA SSH : conservé")
        elif mount:
            await bao_step(lambda: client.sys.disable_secrets_engine(path=mount_point))
            logger.info(f"🗑️ SSH CA supprimée pour vault {vault_id} (mount: {mount_point})")
        else:
            logger.debug(f"ℹ️ Pas de SSH CA à supprimer pour vault {vault_id}")
        return True
    except Exception as e:
        logger.warning(f"⚠️ Erreur suppression SSH CA {vault_id}: {type(e).__name__}")
        return False
