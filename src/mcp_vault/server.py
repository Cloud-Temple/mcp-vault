# -*- coding: utf-8 -*-
"""
MCP Vault — Serveur principal.

Stack ASGI :
    AdminMiddleware → HealthCheckMiddleware → AuthMiddleware → LoggingMiddleware → MCPServer

Lifecycle :
    startup  → S3 download → OpenBao start → unseal
    shutdown → seal → S3 upload
"""

from .storage.admission import request_target
from .storage.audit_call import audited_call

from typing import Literal
import logging
import sys
from pathlib import Path

from mcp.server import MCPServer
from pydantic import StrictBool

from .config import get_settings

# --- Logging ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("mcp-vault")

# --- Settings ---
settings = get_settings()


import time as _time

_TOOL_LABELS = {
    "vault_create": "Création vault", "vault_list": "Liste vaults",
    "vault_info": "Détails vault", "vault_update": "Modification vault",
    "vault_delete": "Suppression vault",
    "secret_write": "Écriture secret", "secret_read": "Lecture secret",
    "secret_list": "Liste secrets", "secret_delete": "Suppression secret",
    "ssh_ca_setup": "Setup SSH CA", "ssh_sign_key": "Signature clé SSH",
    "ssh_operator_access_profiles": "Profils accès SSH opérateur",
    "ssh_request_operator_access": "Demande accès SSH opérateur",
    "ssh_ca_public_key": "Clé publique CA", "ssh_ca_list_roles": "Liste rôles SSH",
    "ssh_ca_role_info": "Détails rôle SSH",
    "policy_create": "Création policy", "policy_list": "Liste policies",
    "policy_get": "Détails policy", "policy_delete": "Suppression policy",
    "token_update": "Modification token", "audit_log": "Consultation audit",
    "pki_ca_setup": "Setup PKI CA", "pki_ca_public_key": "Clé publique CA PKI",
    "pki_ca_list_roles": "Liste rôles PKI", "pki_ca_role_info": "Détails rôle PKI",
    "pki_list_certs": "Inventaire certs PKI", "pki_revoke_cert": "Révocation cert PKI",
    "pki_issue_cert": "Émission cert PKI",
    "pki_sign_csr": "Signature CSR PKI",
    "pki_ca_rotate_intermediate": "Rotation intermédiaire PKI",
    "secret_consume": "Consommation médiée (C18)",
}

def _r(tool: str, result: dict, vault_id: str = "", detail: str = "") -> dict:
    """Log audit event with human-readable detail, and return result."""
    from .audit import log_audit
    status = result.get("status", "?") if isinstance(result, dict) else "?"
    # Build a readable detail message (no emojis — breaks CLI table alignment)
    label = _TOOL_LABELS.get(tool, tool)
    parts = [label]
    if vault_id:
        parts.append(f"[{vault_id}]")
    if detail:
        parts.append(detail)
    if status in ("error",):
        msg = result.get("message", "") if isinstance(result, dict) else ""
        if msg:
            parts.append(f"- {msg[:60]}")
    readable = " ".join(parts)
    log_audit(tool, status, vault_id, readable)
    return result

# --- MCPServer instance ---
def _build_transport_security(cfg=None):
    """
    Construit les réglages anti-DNS-rebinding du SDK MCP pour le transport
    streamable-http.

    Sans ce réglage explicite, MCPServer auto-active la protection avec pour seul
    `host` le loopback (défaut interne 127.0.0.1), ce qui rejette toute requête
    portant le FQDN public en HTTP 421 « Invalid Host header » (cf. issue #3).

    Le loopback reste TOUJOURS autorisé (health checks internes, tests e2e via le
    WAF localhost). Les FQDN publics proviennent de la config (MCP_ALLOWED_HOSTS) ;
    pour chacun on autorise aussi la variante avec port (`fqdn:*`) et on dérive
    systématiquement l'origin `https://fqdn`. MCP_ALLOWED_ORIGINS ajoute d'éventuelles
    origins supplémentaires (sans remplacer les origins dérivées).

    NB : le matcher du SDK ne gère le wildcard que sur le port (`base:*`), pas sur
    les sous-domaines — chaque FQDN doit donc être listé explicitement. Les FQDN sont
    normalisés en minuscules (DNS insensible à la casse, matcher SDK sensible) ; les
    doublons sont éliminés en conservant l'ordre.

    Args:
        cfg: Settings à utiliser (défaut : la config globale du module). Paramétrable
             pour faciliter les tests unitaires.
    """
    from mcp.server.transport_security import TransportSecuritySettings

    cfg = cfg or settings

    hosts = ["localhost", "127.0.0.1", "localhost:*", "127.0.0.1:*", "[::1]", "[::1]:*"]
    origins = ["http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*"]

    for fqdn in cfg.allowed_hosts_list:
        hosts.extend([fqdn, f"{fqdn}:*"])
        origins.append(f"https://{fqdn}")

    origins.extend(cfg.allowed_origins_list)

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(dict.fromkeys(hosts)),
        allowed_origins=list(dict.fromkeys(origins)),
    )


mcp = MCPServer(
    settings.mcp_server_name,
    instructions="MCP Vault — Gestion sécurisée des secrets pour agents IA (OpenBao embedded)",
)


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — System
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
async def system_health() -> dict:
    """
    Vérifie l'état de santé du service MCP Vault.

    Teste la connectivité OpenBao et S3, retourne le statut de chaque service.
    """
    from .auth.context import enforce_mission_jwt_tool, enforce_wrap_only_token

    # Refusé aux identités mission JWT : expose des métadonnées d'infrastructure
    # (détails OpenBao/S3, bucket, exceptions). La liveness reste disponible sans
    # auth via l'endpoint HTTP /health (HealthCheckMiddleware).
    # Garde placée AVANT les imports backend (refuser sans rien charger).
    mission_err = enforce_mission_jwt_tool("system_health")
    if mission_err:
        return mission_err
    # #115 : refusé aux tokens wrap-only (allowlist stricte des 4 outils wrap).
    wrap_err = enforce_wrap_only_token("system_health")
    if wrap_err:
        return wrap_err

    from .openbao.lifecycle import get_vault_status
    from .s3_sync import check_s3_connectivity, get_backup_status

    openbao_ok, openbao_detail = await get_vault_status()
    s3_ok, s3_detail = await check_s3_connectivity()

    all_ok = openbao_ok and s3_ok
    # Fraîcheur des magasins (issue #123). Depuis que les décisions lisent un
    # instantané publié, un rafraîchisseur de fond mort ne se voit plus : le
    # service répond normalement jusqu'à la péremption, puis refuse tout d'un
    # coup. Ce champ rend l'écart visible AVANT le fail-close.
    from .store_refresh import freshness_report
    magasins = freshness_report()
    perimes = [nom for nom, vue in magasins.items() if vue.get("stale")]
    if perimes:
        all_ok = False

    return {
        "status": "ok" if all_ok else "degraded",
        "services": {
            "openbao": {"status": "ok" if openbao_ok else "error", "detail": openbao_detail},
            "s3": {"status": "ok" if s3_ok else "error", "detail": s3_detail},
        },
        "backup": get_backup_status(),
        "stores": magasins,
        **({"stores_stale": perimes} if perimes else {}),
    }


@mcp.tool()
@audited_call
async def system_about() -> dict:
    """
    Informations sur le service MCP Vault.

    Retourne la version, les outils disponibles, et les infos système.
    """
    import platform
    from .auth.context import enforce_mission_jwt_tool, enforce_wrap_only_token

    # Refusé aux identités mission JWT : expose openbao_addr, platform, python,
    # tools_count (reconnaissance d'infrastructure).
    mission_err = enforce_mission_jwt_tool("system_about")
    if mission_err:
        return mission_err
    # #115 : refusé aux tokens wrap-only (allowlist stricte des 4 outils wrap).
    wrap_err = enforce_wrap_only_token("system_about")
    if wrap_err:
        return wrap_err

    return {
        "service": settings.mcp_server_name,
        "description": "MCP Vault — Gestion sécurisée des secrets pour agents IA",
        "version": Path("VERSION").read_text().strip() if Path("VERSION").exists() else "0.1.0",
        "openbao_addr": settings.openbao_addr,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "tools_count": len(await mcp.list_tools()),
    }


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — Vaults (coffres de secrets, mount KV v2)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
@request_target(ssh=False, creating=True)
async def vault_create(vault_id: str, description: str = "") -> dict:
    """
    Crée un nouveau vault (coffre de secrets, mount KV v2 dans OpenBao).

    Args:
        vault_id: Identifiant unique du vault (alphanum + tirets)
        description: Description optionnelle du vault
    """
    from .auth.context import check_access, check_path_policy, check_write_permission, check_policy
    from .vault.spaces import create_space

    policy_err = check_policy("vault_create")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id, creating=True)
    if access_err:
        return access_err
    write_err = check_write_permission()
    if write_err:
        return write_err
    vault_err = check_path_policy(vault_id, None, "write", tool_name="vault_create")
    if vault_err:
        return vault_err

    return _r("vault_create", await create_space(vault_id, description), vault_id)


@mcp.tool()
@audited_call
async def vault_list() -> dict:
    """Liste tous les vaults (coffres de secrets) accessibles par le token courant."""
    from .auth.context import check_policy, get_listing_filter
    from .vault.spaces import list_spaces

    policy_err = check_policy("vault_list")
    if policy_err:
        return policy_err

    # ── Filtrage par token : projection centralisée (issue #47) ─────
    # get_listing_filter applique admin/allow-list/owner-based ET le
    # deny-by-default mission_jwt. Court-circuit si rien n'est visible :
    # list_spaces([]) ignorerait le filtre (liste vide falsy).
    listing = get_listing_filter()
    if not listing["visible"]:
        return _r("vault_list", {"status": "ok", "vaults": [], "count": 0})

    return _r("vault_list", await list_spaces(
        allowed_vault_ids=listing["allowed_vault_ids"],
        owner_filter=listing["owner_filter"],
    ))


@mcp.tool()
@audited_call
@request_target(ssh=False, creating=False)
async def vault_info(vault_id: str) -> dict:
    """
    Informations détaillées sur un vault.

    Args:
        vault_id: Identifiant du vault
    """
    from .auth.context import check_access, check_policy, can_read_vault_content
    from .vault.spaces import get_space_info

    policy_err = check_policy("vault_info")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err

    # #81 : n'exposer la cardinalité (secrets_count/root_entries_count) que si
    # l'identité peut LISTER le contenu (moindre privilège). Test silencieux, sans
    # faux 'denied'. Une identité autorisée conserve le compteur (contrat inchangé).
    return _r("vault_info",
              await get_space_info(vault_id, count=can_read_vault_content(vault_id)),
              vault_id)


@mcp.tool()
@audited_call
@request_target(ssh=False, creating=False)
async def vault_update(vault_id: str, description: str = "") -> dict:
    """
    Met à jour les métadonnées d'un vault (description).

    Args:
        vault_id: Identifiant du vault à modifier
        description: Nouvelle description du vault
    """
    from .auth.context import check_access, check_path_policy, check_write_permission, check_policy
    from .vault.spaces import update_space

    policy_err = check_policy("vault_update")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    write_err = check_write_permission()
    if write_err:
        return write_err
    vault_err = check_path_policy(vault_id, None, "write", tool_name="vault_update")
    if vault_err:
        return vault_err

    if not description:
        return {"status": "error", "message": "Au moins un champ à modifier est requis (description)"}

    return _r("vault_update", await update_space(vault_id, description), vault_id)


@mcp.tool()
@audited_call
@request_target(ssh=True, creating=False)
async def vault_delete(vault_id: str, confirm: bool = False) -> dict:
    """
    Supprime un vault et TOUS ses secrets (irréversible).

    Args:
        vault_id: Identifiant du vault à supprimer
        confirm: Doit être True pour confirmer la suppression
    """
    from .auth.context import check_access, check_admin_permission, check_policy
    from .vault.spaces import delete_space

    policy_err = check_policy("vault_delete")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    if not confirm:
        return {"status": "error", "message": "confirm=True requis pour supprimer un vault"}

    # SÉCURITÉ PKI : double guard défense en profondeur (spaces.py aussi vérifie)
    from .vault.pki_ca import is_reserved_mount
    if is_reserved_mount(vault_id):
        logger.warning(f"⚠️ Tentative de suppression du mount PKI protégé '{vault_id}' bloquée (vault_delete MCP tool)")
        return {"status": "error", "error": "reserved_mount",
                "message": f"'{vault_id}' est un mount système PKI protégé et ne peut pas être supprimé."}

    return _r("vault_delete", await delete_space(vault_id), vault_id)


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — Secrets (KV v2)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
@request_target(ssh=False, creating=False)
async def secret_write(vault_id: str, path: str, data: dict,
                       secret_type: str = "custom", tags: str = "",
                       favorite: bool = False,
                       create_only: StrictBool = False) -> dict:
    """
    Écrit un secret typé dans un vault.

    Types disponibles : login, password, secure_note, api_key, ssh_key,
    database, server, certificate, env_file, credit_card, identity,
    wifi, crypto_wallet, custom.

    Args:
        vault_id: Vault cible (coffre de secrets)
        path: Chemin du secret (ex: "web/github", "db/production")
        data: Données du secret (champs selon le type)
        secret_type: Type de secret (défaut: custom)
        tags: Tags séparés par des virgules (ex: "prod,critical")
        favorite: Marquer comme favori
        create_only: Créer avec CAS 0. Si le chemin possède déjà des métadonnées
            KV, retourne status="conflict" sans créer de version.
    """
    from .auth.context import check_access, check_write_permission, check_policy, check_path_policy
    from .vault.secrets import write_secret

    policy_err = check_policy("secret_write")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    path_err = check_path_policy(vault_id, path, "write")
    if path_err:
        return path_err
    write_err = check_write_permission()
    if write_err:
        return write_err

    result = await write_secret(
        vault_id, path, data, secret_type, tags, favorite, create_only=create_only,
    )
    return _r("secret_write", result, vault_id, path)


@mcp.tool()
@audited_call
@request_target(ssh=False, creating=False)
async def secret_read(vault_id: str, path: str, version: int = 0) -> dict:
    """
    Lit un secret depuis un vault.

    Args:
        vault_id: Vault cible
        path: Chemin du secret
        version: Version spécifique (0 = dernière)
    """
    from .auth.context import check_access, check_policy, check_path_policy
    from .vault.secrets import read_secret

    policy_err = check_policy("secret_read")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    path_err = check_path_policy(vault_id, path, "read")
    if path_err:
        return path_err

    return _r("secret_read", await read_secret(vault_id, path, version), vault_id, path)


@mcp.tool()
@audited_call
@request_target(ssh=False, creating=False)
async def secret_list(vault_id: str, path: str = "") -> dict:
    """
    Liste les secrets d'un vault.

    Args:
        vault_id: Vault cible
        path: Préfixe pour filtrer (optionnel)
    """
    from .auth.context import check_access, check_policy, check_path_policy
    from .vault.secrets import list_secrets, normalize_list_path

    policy_err = check_policy("secret_list")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    # SÉCURITÉ #81 : canonicaliser AVANT check_path_policy — le PDP et l'appel
    # OpenBao doivent porter sur la MÊME valeur (sinon `?prefix=%2F` contourne la
    # policy en listant la racine). Message constant (anti-injection d'audit).
    canonical = normalize_list_path(path)
    if canonical is None:
        return {"status": "error", "message": "Chemin de secret invalide"}
    # SÉCURITÉ V2-05b : check_path_policy sur secret_list (consistance avec read/write/delete)
    path_err = check_path_policy(vault_id, canonical, "read")
    if path_err:
        return path_err

    return _r("secret_list", await list_secrets(vault_id, canonical), vault_id)


@mcp.tool()
@audited_call
@request_target(ssh=False, creating=False)
async def secret_delete(vault_id: str, path: str) -> dict:
    """
    Supprime un secret et toutes ses versions.

    Args:
        vault_id: Vault cible
        path: Chemin du secret à supprimer
    """
    from .auth.context import check_access, check_write_permission, check_policy, check_path_policy
    from .vault.secrets import delete_secret

    policy_err = check_policy("secret_delete")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    path_err = check_path_policy(vault_id, path, "write")
    if path_err:
        return path_err
    write_err = check_write_permission()
    if write_err:
        return write_err

    return _r("secret_delete", await delete_secret(vault_id, path), vault_id, path)


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — JIT Wrap Broker (mcp-mission)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
@request_target(ssh=False, creating=False)
async def secret_wrap(
    vault_id: str,
    secret_path: str,
    mission_id: str,
    operation_id: str,
    ttl_seconds: int = 300,
    tenant_id: str = "",
    expected_aud: str = "",
) -> dict:
    """
    Crée un wrap token single-use pour (vault_id, secret_path) scopé à une mission JIT.

    Contrat VaultClient pour mcp-mission CredentialBrokerService.
    Le secret en clair ne transite jamais — OpenBao cubbyhole garantit le single-use.
    Le wrap_token retourné ne doit jamais être loggué côté broker.

    Args:
        vault_id: Vault source du secret
        secret_path: Chemin du secret dans le vault
        mission_id: Identifiant de la mission (scope)
        operation_id: Corrélation write-ahead pour compensation des orphelins (#74)
        ttl_seconds: TTL du wrap token en secondes (défaut: 300s = 5 min, borné
            entre 60 et 3600).
            ⚠️ Ce TTL borne la fenêtre pour OBTENIR le secret, PAS la durée de vie
            du secret OBTENU (#156). L'enveloppe est à usage unique et meurt à son
            TTL. MCP Vault n'impose AUCUNE expiration au secret KV ni au credential
            qu'il contient : sa validité réelle dépend de son ÉMETTEUR, pas de nous.
            Ni `secret_write` (qui ajoute une version — la précédente reste lisible
            par son numéro) ni `secret_delete` (qui retire les versions du coffre,
            pas le mot de passe de la machine) n'invalide un credential externe.
            Seule une révocation ou rotation coordonnée chez l'émetteur le fait.
            ⇒ Si la mission meurt après un déballage, la durée d'exposition n'est
            bornée par personne, et le remède n'est pas dans cet outil.
        tenant_id: Locataire propriétaire (binding C18). Optionnel hors mode
            durci ; **REQUIS** si ENFORCE_MISSION_TOKEN_VALIDATION=true — aucune
            source serveur ne peut le suppléer, un locataire déduit attesterait
            une appartenance inventée.
        expected_aud: Audience attendue (binding C18). Optionnelle : en mode
            durci, une valeur absente ou blanche est complétée depuis la
            configuration, et une audience désignant une AUTRE instance est
            refusée — le wrap serait inconsommable.

    Returns:
        {status, wrap_token (SENSIBLE), secret_id, accessor, vault_url, expires_at, intended_use}

    ⚠️ RUPTURE v0.13.0 — une clé `(operation_id, mission_id)` déjà engagée n'est
    JAMAIS rejouable, et le refus porte deux codes distincts :

        operation_pending — une intention est en cours ; on ignore si OpenBao a
                            été appelé
        operation_failed  — une tentative a échoué APRÈS un appel possible au
                            coffre : une ressource peut subsister sans accessor,
                            donc sans être révocable
        operation_revocable — une provision antérieure subsiste et porte un
                            accessor : la révoquer d'abord. Couvre `active`,
                            `consuming` ET `consume_outcome_unknown` — il est
                            nommé d'après la CONDUITE, pas d'après un état
        operation_terminated — provision déjà servie, tenue pour terminée par le
                            registre : rien à compenser, prendre une clé neuve
        registry_inconsistent — entrée illisible : rien ne peut en être déduit

    ⚠️ v0.14.0 — **une clé est à USAGE UNIQUE, sans condition.** La moindre
    entrée pour ce couple bloque, quel que soit son état, entrée corrompue
    comprise. **PLUS RIEN ne libère une clé.** En v0.13.0, `revoked`, `consumed`
    et `unusable` la rouvraient pour préserver la reprise « révoquer puis
    recréer » de `mcp-mission` ; ils l'ont retirée de leur conception, et la
    plateforme a établi qu'aucun autre composant ne portait de jeton `wrap`.

    Cette libération était aussi le dernier chemin d'exploitation de #140 : un
    jeton étranger présenté à `secret_consume` marquait une entrée `unusable` et
    libérait donc une clé dont le wrap réel vivait encore.

    ⚠️ La garde ne porte QUE sur la création. `secret_revoke_wrap`,
    `secret_wrap_status` et `secret_wrap_lookup` restent ouverts sur une clé
    engagée : sans cela l'appelant serait enfermé avec des ressources qu'il ne
    pourrait plus ni voir ni couper.

    Reprise = nouvel `operation_id`, dans tous les cas.
    """
    from .auth.context import (check_wrap_permission, check_access,
                               check_path_policy, check_wrap_path_policy,
                               check_policy, current_token_info)
    from .vault.wrapping import wrap_secret, is_safe_id

    # #115 : check_policy AVANT check_wrap_permission — la policy applicative
    # (allowed_tools/denied_tools) peut scoper les outils wrap ; les identités
    # mission restent refusées (deny-by-default) ; le verrou wrap-only s'applique.
    policy_err = check_policy("secret_wrap")
    if policy_err:
        return policy_err
    # #115 : permission wrap (ou admin). Pour un token wrap non-admin :
    # allowed_resources + policy avec allowed_tools explicites OBLIGATOIRES.
    wrap_perm_err = check_wrap_permission()
    if wrap_perm_err:
        return wrap_perm_err

    if ttl_seconds < 60 or ttl_seconds > 3600:
        # `error_type` OBLIGATOIRE : ce refus sortait en enveloppe SANS code, donc
        # un appelant qui clé sur `error_type` y lisait `None`. Signalé aux équipes
        # clientes comme un défaut de contrat.
        return {"status": "error", "error_type": "invalid_input",
                "message": "ttl_seconds doit être entre 60 et 3600"}

    # #78/D6 : valider les identifiants AVANT l'appel core ET l'audit (_r logge op_id[:32]).
    if not is_safe_id(operation_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "operation_id invalide (alphanum + _-:., 1-256 chars)"}
    if not is_safe_id(mission_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "mission_id invalide (alphanum + _-:., 1-256 chars)"}

    # En mode ENFORCE : valider JWKS et audience serveur, exiger `tenant_id`, puis
    # compléter ou valider `expected_aud`. Le binding complet porte sur les trois
    # champs mission_id + tenant_id + expected_aud (issue #29, durci #78).
    # ⚠️ La porte est `enforce` SEUL, jamais `enforce AND jwks` : avec JWKS vide,
    # `secret_consume` refuse systématiquement en `misconfigured`, donc créer le
    # wrap ici fabriquerait une provision morte-née à chaque appel.
    if settings.enforce_mission_token_validation:
        # Configuration invalide d'abord : mêmes verdicts que `secret_consume`,
        # pour ne pas envoyer l'appelant vérifier ses paramètres quand c'est le
        # serveur qui est incohérent.
        if not settings.mission_jwks_url:
            return {"status": "error", "error_type": "misconfigured",
                    "message": "ENFORCE_MISSION_TOKEN_VALIDATION=true mais "
                               "MISSION_JWKS_URL vide"}
        # Source unique d'audience (#47) : mcp_instance_id (canonique) ou
        # mission_token_aud (alias legacy). Cohérence garantie par
        # check_mission_pep_config au boot.
        resolved_aud = settings.resolved_mission_aud
        if not resolved_aud:
            return {"status": "error", "error_type": "misconfigured",
                    "message": "expected_aud requis en mode ENFORCE=true "
                               "(configurer MCP_INSTANCE_ID ou MISSION_TOKEN_AUD)"}

        # ── 2. ENTRÉE DE L'APPELANT ──────────────────────────────────
        # Finding 4 — SECOND BOUT du binding. `expected_aud` a une source
        # serveur et peut être complété ; `tenant_id` N'EN A AUCUNE. Le déduire
        # serait un FAUX binding : le coffre attesterait une appartenance qu'il
        # a inventée. Seul l'appelant connaît le locataire, donc le refus est la
        # seule réponse correcte.
        #
        # Sans ce refus, le coffre créait des provisions au binding incomplet
        # que `consume_wrap_secret` rejette ensuite en mode durci — l'incident se
        # découvrait au pire moment, quand la mission réclame son credential.
        if not (tenant_id or "").strip():
            return {"status": "error", "error_type": "binding_incomplete",
                    "message": "tenant_id requis en mode ENFORCE=true — il ne "
                               "peut pas être déduit côté serveur (binding C18)"}
        # `secret_consume` compare toujours l'audience stockée à
        # `resolved_mission_aud` de CETTE instance : l'appelant ne choisit pas la
        # valeur comparée. Donc :
        #
        #   - une audience blanche est ABSENTE, pas fournie : on l'enrichit.
        #     Stockée telle quelle, elle rendait le wrap inconsommable ;
        #   - une audience non blanche DIFFÉRENTE de cette instance produit un
        #     wrap définitivement inconsommable (`binding_mismatch` garanti à la
        #     consommation). La refuser ICI est le seul comportement honnête —
        #     l'écraser silencieusement serait pire : le coffre attesterait une
        #     audience que l'appelant n'a pas demandée.
        if not (expected_aud or "").strip():
            expected_aud = resolved_aud
        elif expected_aud != resolved_aud:
            return {"status": "error", "error_type": "binding_mismatch",
                    "message": "expected_aud ne désigne pas cette instance de "
                               "coffre — le wrap serait inconsommable"}

    # Vérification d'accès au vault (owner/allowed_resources) + policy path.
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    # #115 : pour une identité wrap non-admin, le chemin est évalué en mode
    # STRICT (path_rule matchante + allowed_paths explicites exigés — une
    # policy sans règle serait permissive via check_path_policy). Les admins
    # conservent le comportement historique (check_path_policy, bypass admin).
    _ti = current_token_info.get()
    if _ti is not None and "admin" not in _ti.get("permissions", []):
        path_err = check_wrap_path_policy(vault_id, secret_path)
    else:
        path_err = check_path_policy(vault_id, secret_path, "read")
    if path_err:
        return path_err

    result = await wrap_secret(vault_id, secret_path, mission_id, operation_id, ttl_seconds,
                               tenant_id=tenant_id, expected_aud=expected_aud)
    # Ne pas logguer le wrap_token dans l'audit — seuls les champs non-sensibles
    audit_result = {k: v for k, v in result.items() if k != "wrap_token"}
    _r("secret_wrap", audit_result, vault_id, f"op={operation_id[:32]}")
    return result


@mcp.tool()
@audited_call
async def secret_revoke_wrap(lease_id: str) -> dict:
    """
    Révoque un wrap token de façon IDEMPOTENTE.

    Contrat VaultClient pour mcp-mission : revoke(lease_id) → idempotent.
    lease_id introuvable DANS UN REGISTRE DISPONIBLE, ou déjà révoqué = SUCCÈS.
    Erreur réseau ou 5xx = erreur réelle (le broker doit retenter).

    ⚠️ `not_found` n'est PAS une preuve de révocation universelle (#120) : quand
    le registre n'est pas initialisé (S3 non configuré), l'outil renvoie
    `status="error"`, `error_type="registry_unavailable"` — aucune révocation
    n'a été tentée. Un client ne doit créditer une révocation que sur
    `state ∈ {revoked, already_revoked}`.

    Args:
        lease_id: Accessor du wrap token (retourné par secret_wrap)

    Returns:
        {status: "ok", state: "revoked" | "already_revoked" | "not_found"}
        ou {status: "error", error_type: "registry_unavailable" | ...}
    """
    from .auth.context import check_policy, check_wrap_permission
    from .vault.wrapping import revoke_wrap, is_safe_id

    # #115 : policy applicative puis permission wrap (ou admin). Le scoping des
    # entrées visibles (vault + chemins) est appliqué DANS la primitive.
    policy_err = check_policy("secret_revoke_wrap")
    if policy_err:
        return policy_err
    wrap_perm_err = check_wrap_permission()
    if wrap_perm_err:
        return wrap_perm_err

    # #78/D5 (annexe) : lease_id validé avant d'être reflété (réponse + audit).
    if not is_safe_id(lease_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "lease_id invalide (alphanum + _-:., 1-256 chars)"}

    result = await revoke_wrap(lease_id)
    _r("secret_revoke_wrap", result, detail=f"prefix={lease_id[:8]}...")
    return result


@mcp.tool()
@audited_call
async def secret_wrap_lookup(operation_id: str, mission_id: str) -> dict:
    """
    ⚠️ RÉVOQUE les wraps du couple (operation_id, mission_id) — effet de bord destructif.

    ⚠️ RUPTURE — `mission_id` est REQUIS (cloisonnement inter-missions). Un
    `operation_id` n'est PAS unique entre missions : sans ce paramètre, la
    sélection portait sur toutes les provisions partageant l'identifiant, toutes
    missions confondues. Le filtre d'identité (#115) ne protégeait pas — le
    broker porte un seul jeton pour toutes les missions.
    Auparavant, compenser un orphelin de la mission A révoquait la provision
    VIVANTE de la mission B.

    Utilisé par mcp-mission pour compenser les provisions orphelines (#74) :
    si le broker crashe entre un wrap réussi côté Vault et sa confirmation,
    ce tool retrouve **et révoque** les wraps non rattachés.

    ⚠️ Ce n'est PAS une consultation : appeler cet outil sur un wrap actif le
    RÉVOQUE. Pour consulter l'état SANS effet de bord, utiliser
    `secret_wrap_status` (issue #77).

    États retournés (idempotent) :
        not_found        — aucune provision pour cet operation_id
        found_unattached — provision orpheline (pending sans accessor) ; **NON**
                           révoquée (le TTL OpenBao l'expirera)
        already_revoked  — déjà révoqué lors d'un appel précédent
        revoked          — révocation effectuée maintenant
        ambiguous        — plusieurs entrées ; seules les révocables l'ont été

    Args:
        operation_id: Identifiant de corrélation write-ahead
        mission_id: Mission propriétaire — REQUIS. Un operation_id n'est pas
            unique entre missions, et cet outil RÉVOQUE : sans lui, la
            compensation d'un orphelin détruisait la provision vivante d'une
            autre mission.

    Returns:
        {status: "ok", state, operation_id, count_revoked, entries_found}

    ⚠️ Cas d'ERREUR ajouté (#78) : `status: "error"`,
    `error_type: "consume_terminal"` dès qu'au moins une entrée est figée sur un
    état terminal de consommation (`unusable` ou `consume_outcome_unknown`).
    Elle n'est ni révoquée ni attestée. C'est délibérément une ERREUR et non un
    succès : un appelant qui assimile `status: "ok"` à « compensation achevée »
    conclurait à tort que la ressource est neutralisée. Le corps porte alors
    `count_revoked`, `count_already_revoked` et `count_consume_terminal`.

    Si une révocation échoue EN PLUS, l'erreur reste `partial_revocation` (le
    retry est alors la bonne action), mais elle porte les mêmes compteurs et son
    message signale les entrées terminales qu'aucun retry ne résoudra.
    """
    from .auth.context import check_policy, check_wrap_permission
    from .vault.wrapping import lookup_and_revoke_by_operation_id, is_safe_id

    # #115 : policy applicative puis permission wrap (ou admin). Le scoping des
    # entrées visibles (vault + chemins) est appliqué DANS la primitive.
    policy_err = check_policy("secret_wrap_lookup")
    if policy_err:
        return policy_err
    wrap_perm_err = check_wrap_permission()
    if wrap_perm_err:
        return wrap_perm_err

    # #78/D6 : valider les deux identifiants avant tout audit qui les inclut. Les
    # gardes d'autorisation ci-dessus auditent un refus, mais ne reçoivent aucun
    # des deux — l'ordre autorisation-puis-validation est donc voulu.
    if not is_safe_id(operation_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "operation_id invalide (alphanum + _-:., 1-256 chars)"}
    if not is_safe_id(mission_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "mission_id invalide (alphanum + _-:., 1-256 chars)"}

    result = await lookup_and_revoke_by_operation_id(operation_id, mission_id)
    _r("secret_wrap_lookup", result, detail=f"op={operation_id[:32]}")
    return result


@mcp.tool()
@audited_call
async def secret_wrap_status(operation_id: str, mission_id: str) -> dict:
    """
    Consulte l'état d'un wrap par (operation_id, mission_id) — LECTURE SEULE.

    ⚠️ RUPTURE — `mission_id` est REQUIS (cloisonnement inter-missions). Un
    `operation_id` n'est PAS unique entre missions : sans ce paramètre, la
    sélection portait sur toutes les provisions partageant l'identifiant, toutes
    missions confondues. Le filtre d'identité (#115) ne protégeait pas — le
    broker porte un seul jeton pour toutes les missions.
    Sans lui, cette lecture divulguait à une mission l'existence, l'état et la
    durée de vie restante des provisions d'une AUTRE mission.

    Contrairement à `secret_wrap_lookup` (qui RÉVOQUE — compensation orpheline #74),
    cet outil ne modifie rien : il retourne un **instantané best-effort** du
    registre (cache court, S3 *last-write-wins*). `active` signifie « actif dans
    l'instantané », PAS une garantie de consommabilité (un wrap expiré côté OpenBao
    peut encore apparaître actif ; une consommation concurrente peut l'invalider).
    Aucune révocation, aucune écriture durable (issue #77).

    États : not_found | pending | active | consuming | consumed | revoked |
            failed | unusable | consume_outcome_unknown | ambiguous |
            registry_inconsistent (status=ok) ;
            backend_unavailable (status=error).

    Deux états TERMINAUX de consommation (issue #78) :

    - `unusable` — la consommation a été tentée et OpenBao a répondu de façon
      CERTAINE que le wrap est mort (invalide, expiré ou déjà consommé) ;
    - `consume_outcome_unknown` — la consommation a été tentée mais rien ne
      permet de savoir si OpenBao l'a consommée (délai dépassé, réseau, 5xx).

    Aucun des deux n'est réessayable, et **aucun des deux n'est une révocation** :
    personne n'a révoqué. Ils remplacent un retour à `active` qui annonçait
    « disponible » une provision peut-être définitivement brûlée.

    Args:
        operation_id: Identifiant de corrélation write-ahead.
        mission_id: Mission propriétaire — REQUIS (cloisonnement inter-missions).

    Returns:
        {status, state, expires_at?} — jamais d'accessor ni de wrap_token.
    """
    from .auth.context import check_policy, check_wrap_permission
    from .vault.wrapping import status_by_operation_id, is_safe_id

    # #115 : policy applicative puis permission wrap (ou admin). Le scoping des
    # entrées visibles (vault + chemins) est appliqué DANS la primitive.
    policy_err = check_policy("secret_wrap_status")
    if policy_err:
        return policy_err
    wrap_perm_err = check_wrap_permission()
    if wrap_perm_err:
        return wrap_perm_err

    # #78/D6 : valider les deux identifiants avant tout audit qui les inclut. Les
    # gardes d'autorisation ci-dessus auditent un refus, mais ne reçoivent aucun
    # des deux — l'ordre autorisation-puis-validation est donc voulu.
    if not is_safe_id(operation_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "operation_id invalide (alphanum + _-:., 1-256 chars)"}
    if not is_safe_id(mission_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "mission_id invalide (alphanum + _-:., 1-256 chars)"}

    result = await status_by_operation_id(operation_id, mission_id)
    _r("secret_wrap_status", result, detail=f"op={operation_id[:32]}")
    return result


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — Consommation médiée (issue #26, anti-confused-deputy C18)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
async def secret_consume(
    wrap_token: str,
    operation_id: str,
    mission_token: str,
) -> dict:
    """
    Libère un secret en validant l'identité de mission (anti-confused-deputy C18).

    Chemin C18 : valide le JWT mission_token (ES256/JWKS), vérifie les bindings
    registry (mission_id, tenant_id, aud), puis unwrap OpenBao cubbyhole.

    Modes :
    - ENFORCE_MISSION_TOKEN_VALIDATION=false (défaut, standalone) :
        JWT validé si MISSION_JWKS_URL configuré, sinon log warning + continue.
        Zéro impact sur les déploiements sans mcp-mission.
    - ENFORCE_MISSION_TOKEN_VALIDATION=true (E2E) :
        Hard-reject sur toute violation JWT ou binding.

    Sécurité :
    - wrap_token et mission_token ne sont JAMAIS loggués ni retournés
    - Erreurs sanitisées (reason code seulement, pas de données sensibles)
    - Anti-replay : entrée registry marquée "consumed" après succès

    Args:
        wrap_token: Token de déballage OpenBao (SENSIBLE — ne jamais loguer).
        operation_id: Identifiant de l'opération (corrélation registry).
        mission_token: JWT mission compact ES256 (SENSIBLE — ne jamais loguer).
    """
    from .auth.context import enforce_wrap_only_token
    from .vault.wrapping import consume_wrap_secret, is_safe_id

    # #115 : un bearer wrap-only ne consomme pas (allowlist stricte des 4 outils
    # wrap). L'autorité de secret_consume vient du mission_token + binding C18,
    # pas du bearer de transport — inchangé pour les autres identités.
    wrap_err = enforce_wrap_only_token("secret_consume")
    if wrap_err:
        return wrap_err

    # #78/D6 : valider operation_id AVANT toute logique/audit (anti-injection log).
    if not is_safe_id(operation_id):
        return {"status": "error", "error_type": "invalid_input",
                "message": "operation_id invalide (alphanum + _-:., 1-256 chars)"}

    enforce = settings.enforce_mission_token_validation
    jwks_url = settings.mission_jwks_url

    mission_id = ""
    jwt_claims: dict = {}

    # ── Validation JWT (si JWKS configuré) ──────────────────────────
    if jwks_url:
        from .auth.jwt_validator import get_mission_token_validator, MissionTokenError
        validator = get_mission_token_validator()
        if validator is None:
            # Singleton absent = lifecycle échoué ou JWKS_URL ajouté à chaud.
            #
            # ⚠️ #154 : refus dans les DEUX postures. C'est le même arbitrage que pour
            # `jwks_unavailable` ci-dessous — un validateur non initialisé est NOTRE
            # incapacité, pas un fait sur l'appelant. Laisser passer sous
            # `ENFORCE=false` faisait continuer avec un `mission_id` VIDE, donc un refus
            # en `not_found` (« opération inconnue ») pour une panne de démarrage de
            # notre côté : chez `mcp-agent`, secret condamné et alerte de sécurité.
            #
            # `misconfigured` et NON `backend_unavailable` : la condition est
            # PERSISTANTE (elle exige un redémarrage après correction), donc annoncer
            # une classe que l'appelant re-tente serait un second mensonge — il
            # bouclerait sur un état qui ne peut pas se résoudre seul.
            return {"status": "error", "error_type": "misconfigured",
                    "message": "Mission Token Validator non initialisé — redémarrer le service"}
        else:
            try:
                # #148 : hors boucle. `validate()` délègue la résolution de clé au
                # cache JWKS partagé, qui peut faire un `httpx.get` BLOQUANT. Ce
                # chemin est celui du déballage de chaque enveloppe de credentials
                # (mcp-agent présente un mission_token ES256 à chaque appel) : le
                # gel y aurait touché tout le service, pas seulement cette requête.
                from .auth.mission_jwt import get_jwks_cache, valider_hors_boucle
                import functools as _ft
                jwt_claims = await valider_hors_boucle(
                    get_jwks_cache(),
                    _ft.partial(validator.validate, mission_token),
                )
                mission_id = jwt_claims.get("mission_id", "")
            except Exception as e:
                reason = getattr(e, "reason", "jwt_validation_failed")
                logger.warning("secret_consume JWT rejected: %s", reason)

                # ── #154 : les motifs qui nomment NOTRE incapacité sortent AVANT la
                # garde `enforce`, délibérément. « Je n'ai pas pu vérifier » est un
                # fait sur notre capacité, pas une décision de politique : `enforce`
                # arbitre si un jeton INVALIDE est fatal, il n'arbitre pas si nous
                # disons la vérité sur le motif du refus.
                #
                # ⚠️ Sans ce hissage, #152 ne corrigeait que le chemin DORMANT. Sous
                # `enforce=False` (posture de production jusqu'à #47) l'échec était
                # journalisé puis « ignoré » — mais `mission_id` restait VIDE, donc la
                # clé composite `(operation_id, "")` ne correspondait à rien et le
                # refus sortait en `not_found` : « opération inconnue ou expirée », un
                # fait POSITIF et FAUX sur l'appelant, qui envoie chercher un défaut de
                # provisionnement inexistant. `mcp-agent` lisant tout code
                # ≠ `backend_unavailable` en consommation incertaine (leur #135), une
                # indisponibilité du JWKS mono-instance de `mcp-mission` produisait une
                # FAUSSE alerte de sécurité et un arrêt terminal de mission (leur #49).
                #
                # Court-circuiter ne supprime AUCUN succès possible : `secret_wrap`
                # refuse un `mission_id` vide (`is_safe_id` exige 1 caractère), donc
                # aucune entrée du registre n'en porte, et `get_by_composite_key`
                # compare par égalité stricte sans joker — la recherche ne pouvait pas
                # aboutir. Le court-circuit retire un mensonge, pas un chemin.
                if reason == "misconfigured_expected_aud":
                    # Misconfiguration serveur (MISSION_TOKEN_AUD/MCP_INSTANCE_ID
                    # non résolu), pas un JWT invalide — cohérent avec les autres
                    # retours "misconfigured" de ce bloc et de secret_wrap (#86).
                    return {"status": "error", "error_type": "misconfigured",
                            "message": "Configuration mission_token incomplète "
                                       "(audience non résolue) — redémarrer le "
                                       "service après correction"}
                if reason == "jwks_unavailable":
                    # #152 : « je n'ai pas pu vérifier » n'est PAS « le jeton est
                    # invalide ». Discipline #78 : ne jamais fondre un FAIT sur
                    # l'appelant et une IGNORANCE de notre côté sous un même nom.
                    #
                    # Ce refus précède tout effet OpenBao — il appartient donc
                    # exactement à la classe publiée `backend_unavailable` :
                    # aucun effet tenté, enveloppe intacte, re-tentable.
                    #
                    # Couvre `JWKSUnavailable` (endpoint injoignable, gelé au-delà
                    # du délai, backoff, 304 sans cache, document malformé) ET
                    # `bad_jwk`, que `_INVALID_REASON_MAP` traduit vers le même
                    # motif : dans les deux cas la clé publique est hors d'atteinte.
                    return {"status": "error", "error_type": "backend_unavailable",
                            "message": "Vérification de l'identité de mission "
                                       "impossible (service de clés indisponible) "
                                       "— aucun déballage tenté, réessayer"}

                if enforce:
                    # #78/D5 : message client GÉNÉRIQUE — le reason (potentiellement porteur
                    # d'une valeur non vérifiée) reste dans le log serveur ci-dessus, jamais
                    # renvoyé au client ni versé à l'audit humain.
                    #
                    # ⚠️ `kid_unknown_or_revoked` reste ICI, délibérément (#152). Il
                    # recouvre deux situations que nous ne distinguons pas encore : un
                    # jeton forgé (FAIT ⇒ correct ici) et une rotation récente que le
                    # throttle anti-DoS nous a empêché d'aller vérifier (IGNORANCE ⇒ il
                    # devrait rejoindre le cas ci-dessus). Arbitrage ouvert, avis
                    # demandé à `mcp-agent` : ne pas le déplacer sans leur réponse.
                    return {"status": "error", "error_type": "jwt_invalid",
                            "message": "Mission token invalide"}

                # ⚠️ #154 — « ignoré » ne veut PAS dire « sans conséquence ». Les motifs
                # qui restent ici sont des faits sur l'appelant (jeton forgé, périmé,
                # audience fausse) : ils ne sont pas opposés, mais `mission_id` reste
                # VIDE, donc la clé composite ne correspondra à rien et le refus sortira
                # en `not_found` au registre. Le journal le dit, pour que l'exploitant
                # n'aille pas chercher un défaut de provisionnement.
                # Ne PAS transformer ces motifs en refus explicite ici : ce serait
                # changer la posture `ENFORCE=false`, ce qui relève de #47.
                logger.warning(
                    "secret_consume : validation échouée et NON opposée (ENFORCE=false) "
                    "— reason=%s ; mission_id vide ⇒ refus attendu en not_found au "
                    "registre (#154)", reason
                )

    elif enforce:
        # ENFORCE=true mais pas de JWKS configuré → incohérence config
        return {"status": "error", "error_type": "misconfigured",
                "message": "ENFORCE_MISSION_TOKEN_VALIDATION=true mais MISSION_JWKS_URL vide"}

    # ── Vérification mission active (optionnel) ──────────────────────
    if mission_id and settings.mission_status_url:
        status_ok, status_reason = await _check_mission_active(
            mission_id=mission_id,
            status_url_template=settings.mission_status_url,
            cache_ttl=settings.mission_status_cache_ttl,
            bearer=mission_token or None,
        )
        if not status_ok:
            logger.warning("secret_consume : mission non validée — %s", status_reason)
            if enforce:
                # ⚠️ #86 finding 4 (revue de plan) — NE PAS fondre l'indisponibilité du
                # service de missions dans « mission inactive ». C'est le défaut de #152
                # et #154 sur un TROISIÈME chemin : une panne de notre vérification
                # annoncée comme un fait sur la mission de l'appelant.
                #
                # `mcp-agent` lit tout code ≠ `backend_unavailable` en consommation
                # incertaine (leur #135) ⇒ secret condamné et, depuis leur #49, arrêt
                # terminal de mission AVEC alerte de sécurité. Sous `mission_inactive`,
                # une indisponibilité du service de statut MONO-INSTANCE de
                # `mcp-mission` se lisait donc chez eux comme une mission révoquée.
                #
                # Le PEP transport faisait déjà cette distinction (503 sur
                # `service_unavailable`, 403 sinon) : c'est `secret_consume` qui était
                # l'exception — exactement l'incohérence entre les deux points
                # d'application que #86 finding 2 dénonçait.
                #
                # Ce refus précède tout effet OpenBao : aucun déballage tenté,
                # enveloppe intacte, re-tentable.
                if status_reason == "service_unavailable":
                    return {"status": "error", "error_type": "backend_unavailable",
                            "message": "Vérification de l'état de la mission "
                                       "impossible (service de missions indisponible) "
                                       "— aucun déballage tenté, réessayer"}
                # #78/D5 : message client générique — status_reason loggué serveur, non reflété.
                return {"status": "error", "error_type": "mission_inactive",
                        "message": "Mission non active"}

    # ── Consommation médiée ─────────────────────────────────────────
    # Extraire tenant_id depuis les claims JWT.
    # expected_aud utilise settings.mission_token_aud (validé par PyJWT decode) — pas
    # jwt_claims["aud"] qui peut être une liste non-ordonnée (MOYEN — issue #29).
    tenant_id_from_jwt = jwt_claims.get("tenant_id", "") if jwt_claims else ""
    expected_aud_from_jwt = settings.resolved_mission_aud  # source unique (#47)

    result = await consume_wrap_secret(
        wrap_token=wrap_token,
        operation_id=operation_id,
        mission_id=mission_id or "",
        tenant_id=tenant_id_from_jwt,
        expected_aud=expected_aud_from_jwt,
        enforce=enforce,
    )

    # Audit : jamais wrap_token, jamais mission_token, jamais le secret data
    audit_result = {
        k: v for k, v in result.items()
        if k not in ("data", "wrap_token")
    }
    _r("secret_consume", audit_result, detail=f"op={operation_id[:32]}")
    return result


# Vérification mission active : déplacée dans auth/mission_jwt.py (issue #47) —
# partagée entre le PEP /mcp (AuthMiddleware) et secret_consume, avec un cache
# commun et une allow-list d'états actifs {RUNNING, WAITING_HUMAN, PAUSED}
# (fail-close : état inconnu = inactif). Alias conservé pour secret_consume.
from .auth.mission_jwt import check_mission_active as _check_mission_active


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — Types & Utilitaires
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
async def secret_types() -> dict:
    """
    Liste tous les types de secrets disponibles (style 1Password).

    Retourne les 14 types avec leurs champs requis et optionnels :
    login, password, secure_note, api_key, ssh_key, database, server,
    certificate, env_file, credit_card, identity, wifi, crypto_wallet, custom.
    """
    from .auth.context import enforce_wrap_only_token
    from .vault.types import list_types

    # #115 : refusé aux tokens wrap-only (allowlist stricte des 4 outils wrap).
    wrap_err = enforce_wrap_only_token("secret_types")
    if wrap_err:
        return wrap_err

    types = list_types()
    return {"status": "ok", "types": types, "count": len(types)}


@mcp.tool()
@audited_call
async def secret_generate_password(length: int = 24, uppercase: bool = True,
                                    lowercase: bool = True, digits: bool = True,
                                    symbols: bool = True, exclude: str = "") -> dict:
    """
    Génère un mot de passe cryptographiquement sûr (CSPRNG).

    Args:
        length: Longueur du mot de passe (8-128, défaut: 24)
        uppercase: Inclure des majuscules A-Z
        lowercase: Inclure des minuscules a-z
        digits: Inclure des chiffres 0-9
        symbols: Inclure des symboles !@#$%...
        exclude: Caractères à exclure (ex: "lI10O")
    """
    from .auth.context import enforce_wrap_only_token
    from .vault.types import generate_password

    # #115 : refusé aux tokens wrap-only (allowlist stricte des 4 outils wrap).
    wrap_err = enforce_wrap_only_token("secret_generate_password")
    if wrap_err:
        return wrap_err

    password = generate_password(length, uppercase, lowercase, digits, symbols, exclude)
    return {
        "status": "ok",
        "password": password,
        "length": len(password),
        "charset": {
            "uppercase": uppercase,
            "lowercase": lowercase,
            "digits": digits,
            "symbols": symbols,
            "excluded": exclude,
        },
    }


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — Policies (Phase 8a — CRUD)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
async def policy_create(policy_id: str, description: str = "",
                        allowed_tools: list = None, denied_tools: list = None,
                        path_rules: list = None, pki_rules: list = None) -> dict:
    """
    Crée une nouvelle policy MCP (contrôle d'accès granulaire).

    Une policy définit quels outils MCP sont accessibles et quelles
    permissions s'appliquent par vault. Assignable à un token via policy_id.

    Logique d'évaluation :
    - denied_tools a PRIORITÉ sur allowed_tools
    - allowed_tools vide = tous les outils autorisés (sauf denied)
    - Les patterns supportent les wildcards (ex: "ssh_*", "secret_*")

    Args:
        policy_id: Identifiant unique (alphanum + tirets, max 64 chars)
        description: Description lisible de la policy
        allowed_tools: Patterns d'outils autorisés (ex: ["system_*", "vault_list", "secret_read"])
        denied_tools: Patterns d'outils refusés (ex: ["vault_delete", "ssh_*"])
        path_rules: Règles par vault (ex: [{"vault_pattern": "prod-*", "permissions": ["read"]}])
        pki_rules: Domaines et usages de `pki_sign_csr`, EN PLUS des droits d'outil
            (ex: [{"domain": "prod.exemple.fr", "usages": ["server", "client"]}]).
            Omis = domaine historique de l'instance seulement ; [] = aucun domaine.
    """
    from .auth.context import check_admin_permission, get_current_client_name
    from .auth.policies import get_policy_store

    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    store = get_policy_store()
    if not store:
        return {"status": "error", "message": "Policy Store non configuré (S3 requis)"}

    # `is None` STRICT (round 1 diff review #86 Lot 3) — jamais `x or []` : une
    # valeur falsy invalide (ex. False au lieu d'une liste) doit REMONTER jusqu'au
    # validateur du store (qui la rejette), pas être blanchie en [] avant.
    result = await store.acreate(
        policy_id=policy_id,
        description=description,
        allowed_tools=[] if allowed_tools is None else allowed_tools,
        denied_tools=[] if denied_tools is None else denied_tools,
        path_rules=[] if path_rules is None else path_rules,
        pki_rules=pki_rules,
        created_by=get_current_client_name(),
    )
    return _r("policy_create", result, detail=f"policy={policy_id}")


@mcp.tool()
@audited_call
async def policy_list() -> dict:
    """
    Liste toutes les policies MCP.

    Retourne un résumé de chaque policy (ID, description, compteurs).
    Requiert la permission admin.
    """
    from .auth.context import check_admin_permission
    from .auth.policies import get_policy_store, PolicyStoreUnavailable

    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    store = get_policy_store()
    if not store:
        return {"status": "error", "message": "Policy Store non configuré (S3 requis)"}

    try:
        policies = await store.alist_all() if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else store.list_all()
    except PolicyStoreUnavailable as e:
        return {"status": "error", "error_type": "policy_store_unavailable",
                "message": f"Policy Store indisponible ({e})"}
    return {"status": "ok", "policies": policies, "count": len(policies)}


@mcp.tool()
@audited_call
async def policy_get(policy_id: str) -> dict:
    """
    Détails complets d'une policy MCP.

    Retourne toutes les règles (allowed_tools, denied_tools, path_rules, et
    pki_rules si la policy en porte).
    Requiert la permission admin.

    Args:
        policy_id: Identifiant de la policy
    """
    from .auth.context import check_admin_permission
    from .auth.policies import get_policy_store, PolicyStoreUnavailable

    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    store = get_policy_store()
    if not store:
        return {"status": "error", "message": "Policy Store non configuré (S3 requis)"}

    try:
        policy = await store.aget(policy_id) if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else store.get(policy_id)
    except PolicyStoreUnavailable as e:
        return {"status": "error", "error_type": "policy_store_unavailable",
                "message": f"Policy Store indisponible ({e})"}
    if not policy:
        return {"status": "error", "message": f"Policy '{policy_id}' non trouvée"}

    return {"status": "ok", **policy}


@mcp.tool()
@audited_call
async def policy_delete(policy_id: str, confirm: bool = False) -> dict:
    """
    Supprime une policy MCP (irréversible).

    En profil PostgreSQL, une policy référencée ne peut être supprimée :
    réassigner les octrois avant suppression. En profil S3 historique :
    ⚠️ Les tokens qui référencent cette policy seront BLOQUÉS sur tout outil
    soumis à policy (fail-close, cf. is_tool_allowed()) — ils ne deviennent
    PAS non-restreints. Réassigner une autre policy si un accès doit persister.
    Le paramètre confirm doit être True pour confirmer.

    Args:
        policy_id: Identifiant de la policy à supprimer
        confirm: Doit être True pour confirmer la suppression
    """
    from .auth.context import check_admin_permission
    from .auth.policies import get_policy_store

    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    if not confirm:
        return {"status": "error", "message": "confirm=True requis pour supprimer une policy"}

    store = get_policy_store()
    if not store:
        return {"status": "error", "message": "Policy Store non configuré (S3 requis)"}

    result = await store.adelete(policy_id)
    if isinstance(result,dict):
        return result
    if result is True:
        return _r("policy_delete", {"status": "deleted", "policy_id": policy_id},
                  detail=f"policy={policy_id}")
    elif result in ("storage_error", "policy_store_unavailable"):
        # Suppression non persistée = la policy reste active → événement critique à tracer.
        # issue #86 Lot 3 : les deux sentinelles (échec PUT pendant l'écriture, ou store
        # déjà connu indisponible) sont unifiées côté client sous le même contrat d'erreur.
        return _r("policy_delete",
                  {"status": "error", "error_type": "policy_store_unavailable",
                   "message": "Suppression non persistée (Policy Store indisponible)"},
                  detail=f"policy={policy_id} NON PERSISTÉE (Policy Store indisponible)")
    else:
        return {"status": "error", "message": f"Policy '{policy_id}' non trouvée"}


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — SSH CA
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
@request_target(ssh=True, creating=False)
async def ssh_ca_setup(vault_id: str, role_name: str, allowed_users: str = "*",
                       default_user: str = "ubuntu", ttl: str = "30m",
                       max_ttl: str = "") -> dict:
    """
    Configure un rôle SSH CA dans un vault.

    Args:
        vault_id: Vault cible
        role_name: Nom du rôle SSH (ex: "prod-servers")
        allowed_users: Utilisateurs autorisés (virgules, * = tous)
        default_user: Utilisateur par défaut
        ttl: Durée de validité des certificats (ex: "30m", "1h")
        max_ttl: Durée maximale qu'une signature peut demander (défaut : égale à ttl)
    """
    from .auth.context import check_access, check_path_policy, check_write_permission, check_policy
    from .vault.ssh_ca import setup_ssh_ca_generic

    policy_err = check_policy("ssh_ca_setup")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    write_err = check_write_permission()
    if write_err:
        return write_err
    vault_err = check_path_policy(vault_id, None, "write", tool_name="ssh_ca_setup")
    if vault_err:
        return vault_err

    return _r("ssh_ca_setup", await setup_ssh_ca_generic(vault_id, role_name, allowed_users, default_user, ttl, max_ttl), vault_id, role_name)


@mcp.tool()
@audited_call
@request_target(ssh=True, creating=False)
async def ssh_sign_key(vault_id: str, role_name: str, public_key: str,
                       ttl: str = "") -> dict:
    """
    Signe une clé publique SSH avec la CA du vault.

    Args:
        vault_id: Vault cible
        role_name: Rôle SSH à utiliser
        public_key: Contenu de la clé publique SSH
        ttl: Durée de validité, dans la limite du rôle (défaut : 30m, ou moins si le rôle l'impose)
    """
    from .auth.context import check_access, check_path_policy, check_write_permission, check_policy
    from .vault.ssh_ca import sign_ssh_key_generic

    policy_err = check_policy("ssh_sign_key")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err
    write_err = check_write_permission()
    if write_err:
        return write_err
    vault_err = check_path_policy(vault_id, None, "write", tool_name="ssh_sign_key")
    if vault_err:
        return vault_err

    return _r("ssh_sign_key", await sign_ssh_key_generic(vault_id, role_name, public_key, ttl), vault_id, role_name)


@mcp.tool()
@audited_call
async def ssh_operator_access_profiles() -> dict:
    """Liste les profils JIT utilisables par le bearer opérateur courant.

    Les empreintes de clé pré-enrôlée, le rôle OpenBao et la policy interne
    ne sont jamais exposés. Une identité bootstrap, admin ou mission est
    refusée.
    """
    from .auth.context import enforce_wrap_only_token

    # #115 : refusé aux tokens wrap-only AVANT tout import et toute lecture de
    # configuration (la garde interne par identité opérateur refuse aussi,
    # mais après entrée dans le handler — défense à la porte, revue pré-commit).
    wrap_err = enforce_wrap_only_token("ssh_operator_access_profiles")
    if wrap_err:
        return wrap_err

    from .ssh_operator import list_operator_access_profiles
    return list_operator_access_profiles()


@mcp.tool()
@audited_call
async def ssh_request_operator_access(profile_id: str, public_key: str,
                                      reason: str) -> dict:
    """Demande un certificat SSH JIT opérateur lié à une clé pré-enrôlée.

    Args:
        profile_id: Profil serveur préautorisé
        public_key: Clé publique OpenSSH (``ssh-ed25519``/``ecdsa-sha2-nistp256``) pré-enrôlée
        reason: Motif opérationnel obligatoire

    Le coffre CA, le rôle, le principal, la cible et le TTL sont imposés par
    le profil serveur et ne sont pas des paramètres de cette opération.
    """
    from .auth.context import enforce_wrap_only_token

    # #115 : refusé aux tokens wrap-only AVANT tout import et toute logique
    # (défense à la porte — la garde interne par identité opérateur refuse aussi).
    wrap_err = enforce_wrap_only_token("ssh_request_operator_access")
    if wrap_err:
        return wrap_err

    from .ssh_operator import request_operator_ssh_access
    return await request_operator_ssh_access(profile_id, public_key, reason)


@mcp.tool()
@audited_call
@request_target(ssh=True, creating=False)
async def ssh_ca_public_key(vault_id: str) -> dict:
    """
    Récupère la clé publique de la CA SSH (pour configurer les serveurs cibles).

    Args:
        vault_id: Vault cible
    """
    from .auth.context import check_access, check_policy
    from .vault.ssh_ca import get_ca_public_key

    policy_err = check_policy("ssh_ca_public_key")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err

    return _r("ssh_ca_public_key", await get_ca_public_key(vault_id), vault_id)


@mcp.tool()
@audited_call
@request_target(ssh=True, creating=False)
async def ssh_ca_list_roles(vault_id: str) -> dict:
    """
    Liste les rôles SSH CA configurés dans un vault.

    Chaque rôle définit qui peut signer quoi (utilisateurs autorisés, TTL, extensions).

    Args:
        vault_id: Vault cible
    """
    from .auth.context import check_access, check_policy
    from .vault.ssh_ca import list_ssh_roles

    policy_err = check_policy("ssh_ca_list_roles")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err

    return _r("ssh_ca_list_roles", await list_ssh_roles(vault_id), vault_id)


@mcp.tool()
@audited_call
@request_target(ssh=True, creating=False)
async def ssh_ca_role_info(vault_id: str, role_name: str) -> dict:
    """
    Détails d'un rôle SSH CA (TTL, allowed_users, extensions, etc.).

    Args:
        vault_id: Vault cible
        role_name: Nom du rôle SSH à inspecter
    """
    from .auth.context import check_access, check_policy
    from .vault.ssh_ca import get_ssh_role_info

    policy_err = check_policy("ssh_ca_role_info")
    if policy_err:
        return policy_err
    access_err = check_access(vault_id)
    if access_err:
        return access_err

    return _r("ssh_ca_role_info", await get_ssh_role_info(vault_id, role_name), vault_id, role_name)


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — PKI Certificate Authority (Phase 5 — issue #15)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
async def pki_ca_setup(lab_mode: bool,
                       allowed_domains: str = "",
                       leaf_ttl: str = "720h",
                       root_ttl: str | None = None,
                       int_ttl: str | None = None,
                       acme: bool | None = None) -> dict:
    """Configure les autorités racine et intermédiaire et, sur demande, ACME.

    lab_mode est obligatoire. Avec ACME actif, True autorise l'enrôlement libre
    (laboratoire) et False exige une invitation.
    allowed_domains est la liste CSV des domaines du rôle ACME. Elle est
    obligatoire sauf avec acme=False. Chaque activation réécrit le rôle.
    acme=False ferme ACME et supprime son rôle maison. Un appel qui omet acme
    conserve cette fermeture. acme=True réactive le service. Sur une nouvelle
    PKI, ACME est actif par défaut.
    leaf_ttl est le plafond du rôle ACME. root_ttl et int_ttl règlent la durée
    des autorités et le plafond du mount. Omis, les plafonds en place persistent
    (87600h et 43800h à la création). Une racine existante garde sa durée.
    """
    from .auth.context import check_admin_permission, check_policy
    from .vault.pki_ca import setup_pki_ca

    policy_err = check_policy("pki_ca_setup")
    if policy_err:
        return policy_err
    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    domains_list = [d.strip() for d in allowed_domains.split(",") if d.strip()]
    if not domains_list and acme is not False:
        return {"status": "error", "error_type": "invalid_input",
                "message": "allowed_domains ne peut pas être vide : les domaines "
                           "autorisés par le rôle ACME doivent être nommés "
                           "explicitement (ils écrasent la liste en place)."}
    # Omission ≠ défaut : une durée absente n'est pas transmise et conserve les
    # plafonds d'une PKI existante (#206).
    options = {k: v for k, v in (("root_ttl", root_ttl), ("int_ttl", int_ttl)) if v is not None}
    if acme is not None:
        options["acme"] = acme
    return _r("pki_ca_setup", await setup_pki_ca(lab_mode, domains_list, leaf_ttl, **options))


@mcp.tool()
@audited_call
async def pki_ca_public_key() -> dict:
    """
    Retourne la CA racine PEM avec son empreinte SHA-256 et l'URL stable.

    crl_next_update donne l'échéance de la CRL intermédiaire (UTC), si disponible.
    Utiliser l'URL stable pour les clients httpx (bundle CA) et le Caddyfile.
    """
    from .auth.context import check_policy
    from .vault.pki_ca import get_ca_root_pem

    policy_err = check_policy("pki_ca_public_key")
    if policy_err:
        return policy_err

    return _r("pki_ca_public_key", await get_ca_root_pem())


@mcp.tool()
@audited_call
async def pki_ca_list_roles() -> dict:
    """Liste les rôles d'émission PKI configurés sur la CA intermédiaire."""
    from .auth.context import check_policy
    from .vault.pki_ca import list_pki_roles

    policy_err = check_policy("pki_ca_list_roles")
    if policy_err:
        return policy_err

    return _r("pki_ca_list_roles", await list_pki_roles())


@mcp.tool()
@audited_call
async def pki_ca_role_info(role_name: str) -> dict:
    """
    Détails d'un rôle d'émission PKI (domaines autorisés, TTL, flags TLS).

    Args:
        role_name: Nom du rôle (ex: acme-servers)
    """
    from .auth.context import check_policy
    from .vault.pki_ca import get_pki_role_info

    policy_err = check_policy("pki_ca_role_info")
    if policy_err:
        return policy_err

    return _r("pki_ca_role_info", await get_pki_role_info(role_name))


@mcp.tool()
@audited_call
async def pki_list_certs(limit: int = 100, offset: int = 0) -> dict:
    """
    Inventaire paginé des certificats émis (serials, SANs, expiration, révocation).

    Args:
        limit: Nombre max de certificats retournés (défaut 100).
        offset: Offset de pagination.
    """
    from .auth.context import check_policy
    from .vault.pki_ca import list_issued_certs

    policy_err = check_policy("pki_list_certs")
    if policy_err:
        return policy_err

    return _r("pki_list_certs", await list_issued_certs(limit, offset))


@mcp.tool()
@audited_call
async def pki_revoke_cert(serial_number: str) -> dict:
    """
    Révoque un certificat et force la mise à jour de la CRL.

    Args:
        serial_number: Numéro de série du certificat à révoquer (format hex, ex: 12:34:ab:cd:...).
    """
    from .auth.context import check_admin_permission, check_policy
    from .vault.pki_ca import revoke_cert

    policy_err = check_policy("pki_revoke_cert")
    if policy_err:
        return policy_err
    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    return _r("pki_revoke_cert", await revoke_cert(serial_number))


@mcp.tool()
@audited_call
async def pki_issue_cert(common_name: str, ttl: str = "720h",
                         alt_names: str = "", ip_sans: str = "") -> dict:
    """
    Émet un certificat serveur signé par la CA intermédiaire (émission manuelle, hors ACME).

    Réservé admin. La clé privée est retournée UNE FOIS et n'est jamais stockée
    côté Vault ni journalisée — à sauvegarder immédiatement côté appelant.

    Args:
        common_name: FQDN principal du certificat (doit appartenir aux domaines autorisés).
        ttl: Durée de validité (ex: 720h, 30m, 90d), bornée par le max_ttl du rôle.
        alt_names: SANs DNS supplémentaires, séparés par des virgules (optionnel).
        ip_sans: SANs IP, séparés par des virgules (optionnel).
    """
    from .auth.context import check_admin_permission, check_policy
    from .vault.pki_ca import issue_certificate

    policy_err = check_policy("pki_issue_cert")
    if policy_err:
        return policy_err
    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    result = await issue_certificate(common_name, ttl, alt_names, ip_sans)
    # Audit : jamais la clé privée ni le certificat complet — seulement CN + serial.
    audit_result = {k: v for k, v in result.items() if k not in ("private_key", "certificate", "ca_chain")}
    _r("pki_issue_cert", audit_result, detail=f"cn={common_name[:48]}")
    return result


@mcp.tool()
@audited_call
async def pki_sign_csr(csr: str,
                       usage: Literal["server", "client", "peer"] = "server") -> dict:
    """
    Signe une CSR (PEM) sous un rôle restreint fixe — la clé privée reste chez
    l'appelant : rien n'est généré, reçu ni rendu.

    Usage (v0.30.0, #229) : `server` (défaut, inchangé : EKU serverAuth),
    `client` (EKU clientAuth seul) ou `peer` (serverAuth + clientAuth, membre
    d'un quorum TLS mutuel). La réponse indique l'usage appliqué : un serveur
    antérieur à 0.30.0 ignore ce paramètre et ne le renvoie pas.

    Un seul SAN DNS, sous-domaine strict d'un domaine configuré sur l'instance
    (PKI_CSR_DOMAIN ; vide = fonction désactivée), clé EC P-256 ou plus, ni
    joker, ni IP, ni usage CA. Durée fixe : PKI_CSR_TTL. Un certificat plus
    court que cette durée n'est jamais remis (refus explicite).

    Autorisation : admin, ou permission `write` + policy nommant `pki_sign_csr`
    en toutes lettres dans `allowed_tools` ; pour `client` / `peer`, la policy
    doit AUSSI nommer `pki_sign_csr:client` / `pki_sign_csr:peer` (aucun joker).
    Domaine : celui que `pki_rules` accorde pour cet usage ; sans `pki_rules`, le
    premier domaine de l'instance seulement.

    Args:
        csr: Demande de signature PEM (« CERTIFICATE REQUEST »).
        usage: server (défaut), client ou peer.

    Returns: certificate (feuille PEM), ca_chain (intermédiaire(s) PEM, sans la
        racine : le serveur présente feuille + chaîne, le client ne garde que la
        racine), dns_name, serial_number, not_after, root_fingerprint_sha256.
    """
    from .auth.context import check_pki_domain_permission, check_pki_sign_permission
    from .vault.pki_ca import csr_parent_domain, sign_csr

    perm_err = check_pki_sign_permission(usage)
    if perm_err:
        return perm_err
    domain = csr_parent_domain(csr)  # None : CSR non conforme, sign_csr la refuse
    if domain is not None:
        domain_err = check_pki_domain_permission(domain, usage)
        if domain_err:
            return domain_err

    result = await sign_csr(csr, usage)
    # Audit : ni le certificat ni la chaîne — seulement l'usage, le nom et le serial.
    audit_result = {k: v for k, v in result.items() if k not in ("certificate", "ca_chain")}
    _r("pki_sign_csr", audit_result,
       detail=f"usage={usage} dns={str(result.get('dns_name', ''))[:64]} "
              f"serial={str(result.get('serial_number', ''))[:64]}")
    return result


@mcp.tool()
@audited_call
async def pki_ca_rotate_intermediate(keep_old_issuer: bool = True,
                                      overlap_ttl: str = "48h",
                                      int_ttl: str | None = None) -> dict:
    """
    Rotation sans coupure de la CA intermédiaire.

    Génère un nouveau CSR, signe avec la CA racine, importe comme nouvel issuer.

    Args:
        keep_old_issuer: False = l'ancien issuer n'émet plus. Dans les deux cas il est
            conservé pour publier la révocation des certificats qu'il a émis.
        overlap_ttl: Durée de chevauchement documentée (non appliquée automatiquement).
        int_ttl: Durée du nouvel intermédiaire (ex: 8760h = 1 an) ; règle aussi
            le plafond du mount intermédiaire. Omis : plafond actuel conservé.
            Un intermédiaire plus court que demandé n'est pas importé.
    """
    from .auth.context import check_admin_permission, check_policy
    from .vault.pki_ca import rotate_intermediate

    policy_err = check_policy("pki_ca_rotate_intermediate")
    if policy_err:
        return policy_err
    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    return _r("pki_ca_rotate_intermediate",
              await rotate_intermediate(keep_old_issuer, overlap_ttl,
                                        **({"int_ttl": int_ttl} if int_ttl is not None else {})))


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — Token Management (Phase 8b)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
@audited_call
async def token_update(hash_prefix: str, policy_id: str = "",
                       permissions: str = "", vaults: str = "") -> dict:
    """
    Met à jour un token existant (policy, permissions, vaults autorisés).

    Seuls les champs fournis (non vides) sont modifiés.
    Requiert la permission admin.

    Args:
        hash_prefix: Préfixe du hash du token à modifier (depuis token list)
        policy_id: Policy à assigner (vide = retirer la policy, "_remove" = retirer)
        permissions: Nouvelles permissions séparées par virgule (ex: "read,write")
        vaults: Vaults autorisés séparés par virgule (vide = pas de changement, "_all" = tous)
    """
    from .auth.context import check_admin_permission
    from .auth.token_store import get_token_store

    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    store = get_token_store()
    if not store:
        return {"status": "error", "message": "Token Store non configuré (S3 requis)"}

    # Préparer les champs à modifier (None = pas de changement)
    new_policy = None
    new_perms = None
    new_resources = None

    # issue #86 Lot 3 (round 2 diff review) : garde de type AVANT le test falsy —
    # défense en profondeur si un appelant contourne le typage de signature.
    if policy_id is not None and not isinstance(policy_id, str):
        return {"status": "error", "message": "policy_id doit être une chaîne"}

    if policy_id:
        if policy_id == "_remove":
            new_policy = ""  # Retirer la policy
        else:
            # Vérifier que la policy existe.
            # issue #86 Lot 3 : référence non vérifiable (store absent OU indisponible)
            # → refus explicite (bug historique corrigé : `if pstore and ...` acceptait
            # silencieusement tout policy_id quand pstore était None).
            from .auth.policies import get_policy_store, PolicyStoreUnavailable
            pstore = get_policy_store()
            if not pstore:
                return {"status": "error",
                        "message": "Policy Store non configuré — policy_id ne peut être vérifié"}
            try:
                policy_found = await pstore.aget(policy_id) if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else pstore.get(policy_id)
            except PolicyStoreUnavailable as e:
                return {"status": "error", "error_type": "policy_store_unavailable",
                        "message": f"Policy Store indisponible — policy_id ne peut être vérifié ({e})"}
            if not policy_found:
                return {"status": "error", "message": f"Policy '{policy_id}' non trouvée"}
            new_policy = policy_id

    if permissions:
        new_perms = [p.strip() for p in permissions.split(",") if p.strip()]

    if vaults:
        if vaults == "_all":
            new_resources = []  # Vide = accès à tous
        else:
            new_resources = [v.strip() for v in vaults.split(",") if v.strip()]

    result = await store.aupdate(
        hash_prefix=hash_prefix,
        policy_id=new_policy,
        permissions=new_perms,
        allowed_resources=new_resources,
    )
    return _r("token_update", result, detail=f"hash={hash_prefix[:12]}")


# ═══════════════════════════════════════════════════════════════════════
# OUTILS MCP — Audit Log (Phase 8c)
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool()
async def audit_log(limit: int = 50, client: str = "", vault_id: str = "",
                    tool: str = "", category: str = "", status: str = "",
                    since: str = "", cursor: str = "") -> dict:
    """
    Journal d'audit — toutes les opérations MCP avec filtres.

    Profil historique : admin. Profil PostgreSQL : admin ou auditeur read
    avec policy audit_log explicite et coffres autorisés ; champs expurgés.
    La pagination PG retourne total/complete/cursor ; un export invalidé reste incomplet.

    Retourne les événements les plus récents en premier. Chaque entrée
    contient : timestamp, client, outil, vault, statut, détail, durée.

    Filtres disponibles (combinables) :
    - client : nom du client (ex: "agent-sre")
    - vault_id : vault concerné (ex: "prod-servers")
    - tool : nom de l'outil (supporte préfixes, ex: "secret_*")
    - category : system, vault, secret, ssh, pki, policy, token, audit, personal
    - status : ok, error, created, deleted, updated, denied
    - since : date ISO 8601 (ex: "2026-03-18T10:00:00")

    Args:
        limit: Nombre max d'entrées (défaut 50, max 1000)
        client: Filtrer par client
        vault_id: Filtrer par vault
        tool: Filtrer par outil (wildcards)
        category: Filtrer par catégorie
        status: Filtrer par statut
        since: Entrées après cette date
    """
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        from .storage.audit_service import query
        return await query(limit=limit, cursor=cursor, filters={
            "client": client, "vault_id": vault_id, "tool": tool,
            "category": category, "status": status, "since": since})

    # SÉCURITÉ V2-03 : audit_log requiert admin (conformément à ARCHITECTURE.md §6.7)
    from .auth.context import check_admin_permission
    admin_err = check_admin_permission()
    if admin_err:
        return admin_err

    from .audit import get_audit_store

    store = get_audit_store()
    if not store:
        return {"status": "error", "message": "Audit Store non initialisé"}

    try:
        entries = store.get_entries(
            limit=limit, client=client, vault_id=vault_id,
            tool=tool, category=category, status=status, since=since,
        )
    except ValueError:
        return {"status": "error", "error_type": "invalid_input",
                "message": "`since` doit être une date ISO 8601"}
    stats = store.get_stats()

    return {
        "status": "ok",
        "entries": entries,
        "count": len(entries),
        "total_in_buffer": stats["total"],
        "stats": stats,
    }


# ═══════════════════════════════════════════════════════════════════════
# ASGI MIDDLEWARE STACK + MAIN
# ═══════════════════════════════════════════════════════════════════════

def _install_vault_lifespan(inner_app) -> None:
    """
    Compose le lifecycle du coffre AUTOUR du lifespan MCPServer (issue #110, lot 1).

    ⚠️ DÉFAUT CORRIGÉ : `vault_shutdown()` était appelé APRÈS `server.serve()`.
    uvicorn ré-émet le SIGTERM qu'il a capturé une fois son arrêt interne
    terminé — le code placé après l'`await` ne s'exécutait donc JAMAIS sur un
    `docker stop`. Conséquence en production : aucune sauvegarde finale, aucun
    seal explicite, aucun effacement des clés d'unseal au sens du lifecycle.
    Placé dans le lifespan ASGI, l'arrêt s'exécute pendant la phase de shutdown
    d'uvicorn, donc AVANT la ré-émission du signal.

    ⚠️ Le lifespan de MCPServer (`session_manager.run()`) DOIT être conservé :
    sans lui, toute requête MCP échoue sur « Task group is not initialized ».
    D'où la composition (et non le remplacement), dans cet ordre :
        vault_startup → lifespan MCPServer → service → arrêt MCPServer → vault_shutdown

    Le mode dégradé est préservé à l'identique : `ok = False` par défaut et
    capture de l'exception, pour que `skip_upload=not ok` reste fail-close
    (invariant #94 : un démarrage non abouti n'écrase jamais la sauvegarde S3).
    """
    import contextlib

    mcp_lifespan = inner_app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def _combined_lifespan(app):
        from .lifecycle import (mark_startup_ready, mark_startup_starting,
                                vault_shutdown, vault_startup)

        from .openbao.lifecycle import UnsealKeysUnrecoverable

        ok = False
        # Ouvre la génération AVANT toute tentative : un lifespan précédent ne
        # doit jamais laisser son « prêt » en héritage à celui-ci (issue #103).
        mark_startup_starting()
        try:
            try:
                ok = await vault_startup()
                if ok:
                    mark_startup_ready()
                else:
                    logger.warning("⚠️ Démarrage en mode dégradé (OpenBao indisponible)")
            except UnsealKeysUnrecoverable as e:
                # #121 : ÉCHEC BRUYANT — le service NE DOIT PAS servir avec un
                # coffre inouvrable. L'exception remonte à uvicorn, qui refuse de
                # démarrer (« Application startup failed »). Le message porte la
                # cause probable et l'interdit de réinitialisation.
                logger.critical(f"🚨 {e}")
                raise
            except Exception as e:
                logger.error(f"❌ Erreur critique au démarrage : {e}")
                logger.warning("⚠️ Démarrage en mode dégradé")

            async with mcp_lifespan(app) as state:
                yield state
        finally:
            try:
                await vault_shutdown(skip_upload=not ok)
            except Exception as e:
                logger.error(f"❌ Erreur au shutdown : {e}")

    inner_app.router.lifespan_context = _combined_lifespan


def create_app():
    """
    Construit la stack ASGI complète.

    Inclut le fail-fast bootstrap key : si ADMIN_BOOTSTRAP_KEY est vide/par défaut/faible,
    lève RuntimeError avant de construire la stack — protège les déploiements ASGI directs
    (ex: `uvicorn mcp_vault.server:create_app --factory`) en dehors du chemin server.main().
    """
    from .openbao.crypto import validate_bootstrap_key
    is_valid, msg = validate_bootstrap_key(settings.admin_bootstrap_key)
    if not is_valid:
        raise RuntimeError(
            f"ADMIN_BOOTSTRAP_KEY invalide — démarrage refusé : {msg}\n"
            "Définissez une clé forte via ADMIN_BOOTSTRAP_KEY "
            "(ex: python -c \"import secrets; print(secrets.token_urlsafe(48))\")."
        )

    # ── Mode d'exception `bearer-anonymous` (issue #116) ───────────────────
    # Émis ICI et non dans `main()` : `create_app` est le point commun aux deux
    # démarrages (`main()` l'appelle, et `uvicorn ...:create_app --factory`
    # l'invoque directement). Un avertissement placé dans `main()` seul serait
    # muet sur le second chemin — précisément celui d'un déploiement ASGI.
    if settings.mcp_auth_mode == "bearer-anonymous":
        logger.critical(
            "🚨 MCP_AUTH_MODE=bearer-anonymous — MODE D'EXCEPTION DANGEREUX. "
            "Toute requête SANS jeton, ou avec un jeton invalide, atteint les "
            "outils MCP : inventaire des coffres, certificats émis (donc les "
            "noms de domaine du parc), nom du bucket et état des backends sont "
            "lisibles sans aucune authentification. À n'utiliser que le temps "
            "de faire migrer un client sans jeton (issue #116)."
        )

    # ── Fail-fast validation mission JWT (issues #47, #86) ─────────────────
    # Refuse de démarrer avec une config incohérente : jwks_url/audience absents,
    # drift instance_id/mission_token_aud, PEP actif sans enforcement C18, statut
    # mission absent/mal formé/hors bornes — dès que le PEP transport (jwt/dual-stack)
    # OU l'enforcement C18 seul (bearer + ENFORCE_MISSION_TOKEN_VALIDATION=true) est
    # actif. Voir Settings.check_mission_pep_config() pour le détail des règles.
    # NB : un lancement `uvicorn ...:create_app --factory` passe par ce fail-fast
    # mais n'exécute pas vault_startup() (lifespan) — le validateur C18/JWKS ne sera
    # donc pas opérationnel malgré une config validée ici ; ce chemin reste fail-close
    # (503) mais n'est pas un mode de démarrage pleinement supporté en prod.
    pep_ok, pep_msg = settings.check_mission_pep_config()
    if not pep_ok:
        raise RuntimeError(f"Config mission JWT invalide — démarrage refusé : {pep_msg}")

    operator_ok, operator_msg = settings.check_operator_ssh_jit_config()
    if not operator_ok:
        raise RuntimeError(
            f"Config SSH JIT opérateur invalide — démarrage refusé : {operator_msg}"
        )

    s3_ok, s3_msg = settings.check_s3_timeouts()
    if not s3_ok:
        raise RuntimeError(f"Bornes S3 invalides — démarrage refusé : {s3_msg}")

    health_ok, health_msg = settings.check_openbao_health_bounds()
    if not health_ok:
        raise RuntimeError(
            f"Borne de sonde de santé invalide — démarrage refusé : {health_msg}"
        )

    tls_ok, tls_msg = settings.check_openbao_operator_tls()
    if not tls_ok:
        raise RuntimeError(f"TLS opérateur invalide — démarrage refusé : {tls_msg}")

    from .auth.middleware import AuthMiddleware, LoggingMiddleware, HealthCheckMiddleware
    from .admin.middleware import AdminMiddleware, RetentionOnlyMiddleware
    from .pki_middleware import PkiMiddleware

    # Pki reste devant Admin; retention-only enveloppe ensuite toute la pile HTTP.
    app = mcp.streamable_http_app(
        stateless_http=True,
        transport_security=_build_transport_security(),
    )
    _install_vault_lifespan(app)
    app = LoggingMiddleware(app)
    from .hub_vault_activity import HubVaultActivityMiddleware
    app = HubVaultActivityMiddleware(app, settings)
    app = AuthMiddleware(app, mcp)
    app = HealthCheckMiddleware(app)
    app = AdminMiddleware(app, mcp)
    from .personal.api import PersonalMiddleware
    app = PersonalMiddleware(app)  # /personal/* : jetons d'appareil, étrangers à /mcp et /admin
    app = PkiMiddleware(app)  # couche la plus externe — /acme/* et /pki/ca/* sans auth
    app = RetentionOnlyMiddleware(app, settings)

    from .technical_logs import TechnicalLogsMiddleware
    return TechnicalLogsMiddleware(app, settings)


def main():
    """
    Point d'entrée principal avec lifecycle complet.

    Séquence :
    1. Afficher la bannière
    2. Construire la stack ASGI
    3. Lancer le startup (S3 download → OpenBao start → init → unseal → sync)
    4. Démarrer uvicorn (bloquant jusqu'à SIGTERM/SIGINT)
    5. Lancer le shutdown (sync stop → seal → S3 upload → stop OpenBao)
    """
    import asyncio
    import uvicorn

    version = Path("VERSION").read_text().strip() if Path("VERSION").exists() else "0.1.0"

    logger.info("=" * 60)
    logger.info(f"  🔐 MCP Vault v{version}")
    logger.info(f"  📡 Port: {settings.mcp_server_port}")
    logger.info(f"  🏛️  OpenBao: {settings.openbao_addr}")
    logger.info(f"  ☁️  S3: {settings.s3_bucket_name or '(non configuré)'}")
    logger.info("=" * 60)

    # ── Fail-fast sécurité : refuser de démarrer avec une bootstrap key invalide ──
    # ADMIN_BOOTSTRAP_KEY chiffre les clés unseal (AES-256-GCM) et sert de credential
    # admin de secours. Une clé vide/par défaut/faible compromet tout le service — on
    # refuse donc de démarrer plutôt que de tourner avec un chiffrement cassé.
    from .openbao.crypto import validate_bootstrap_key
    is_valid, msg = validate_bootstrap_key(settings.admin_bootstrap_key)
    if not is_valid:
        logger.error(f"❌ ADMIN_BOOTSTRAP_KEY invalide : {msg}")
        logger.error(
            "   Démarrage refusé (fail-fast sécurité). Définissez une clé forte via la "
            "variable d'environnement ADMIN_BOOTSTRAP_KEY "
            "(ex: python -c \"import secrets; print(secrets.token_urlsafe(48))\")."
        )
        sys.exit(1)
    logger.info("✅ ADMIN_BOOTSTRAP_KEY validée (entropie suffisante)")

    # ── Fail-fast validation mission JWT (issues #47, #86) ─────────────────
    pep_ok, pep_msg = settings.check_mission_pep_config()
    if not pep_ok:
        logger.error(f"❌ Config mission JWT invalide : {pep_msg}")
        logger.error("   Démarrage refusé (fail-fast sécurité).")
        sys.exit(1)
    operator_ok, operator_msg = settings.check_operator_ssh_jit_config()
    if not operator_ok:
        logger.error(f"❌ Config SSH JIT opérateur invalide : {operator_msg}")
        logger.error("   Démarrage refusé (fail-fast sécurité).")
        sys.exit(1)
    health_ok, health_msg = settings.check_openbao_health_bounds()
    if not health_ok:
        logger.error(f"❌ Borne de sonde de santé invalide : {health_msg}")
        logger.error("   Démarrage refusé (fail-fast sécurité).")
        sys.exit(1)
    tls_ok, tls_msg = settings.check_openbao_operator_tls()
    if not tls_ok:
        logger.error("TLS opérateur invalide — démarrage refusé : %s", tls_msg)
        sys.exit(1)
    if settings.mission_pep_active:
        logger.info(f"🛡️  PEP mission JWT actif (mode={settings.mcp_auth_mode}, "
                    f"aud={settings.resolved_mission_aud})")
    if settings.enforce_mission_token_validation:
        logger.info("🎫  Enforcement C18 actif (secret_consume) — "
                     f"statut mission vérifié via {settings.mission_status_url}")

    app = create_app()

    # STARTUP/SHUTDOWN : portés par le lifespan ASGI composé
    # (`_install_vault_lifespan`, issue #110) — PAS ici. uvicorn ré-émet le
    # SIGTERM après son arrêt interne : tout code placé après `serve()` ne
    # s'exécute pas sur un `docker stop`.
    # `timeout_graceful_shutdown` borne le pré-drain des connexions ASGI, pour
    # que le budget d'arrêt du coffre (seal + effacement des clés + sauvegarde)
    # ne soit pas consommé par des connexions clientes qui traînent.
    config = uvicorn.Config(
        app,
        host=settings.mcp_server_host,
        port=settings.mcp_server_port,
        log_level="info" if not settings.mcp_server_debug else "debug",
        timeout_graceful_shutdown=settings.uvicorn_graceful_timeout,
    )
    server = uvicorn.Server(config)

    async def serve_with_lifecycle():
        """Lance le serveur ; le lifecycle du coffre est porté par le lifespan."""
        from .lifecycle import vault_shutdown

        try:
            await server.serve()
        except Exception as e:
            logger.error(f"❌ Erreur serveur : {e}")

        # Filet de sécurité IDEMPOTENT : si le lifespan n'a pas pu s'exécuter
        # (échec avant son démarrage), l'arrêt est tenté ici. `vault_shutdown`
        # est idempotent — un second appel ne refait ni seal ni upload.
        try:
            await vault_shutdown(skip_upload=True)
        except Exception as e:
            logger.error(f"❌ Erreur au shutdown (filet) : {e}")

    asyncio.run(serve_with_lifecycle())


@mcp.tool()
@audited_call
async def vault_metadata_batch(vault_ids: list[str], limit: int = 50, cursor: str | None = None) -> dict:
    """Lit un lot borné de metadata autorisées, sans contenu secret."""
    from .storage.admission import batch_metadata
    return await batch_metadata(vault_ids, limit, cursor)
