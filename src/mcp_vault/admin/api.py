# -*- coding: utf-8 -*-
"""
API REST admin — Endpoints pour la console d'administration.

Tous les endpoints requièrent un Bearer token valide ; l'autorisation dépend
ENSUITE de la route (lecture seule, `write`, ou `admin` — voir le routage).
Quelques routes système sont ouvertes à tout token valide (`health`, `whoami`,
`generate-password`, `pki/status`, `pki/roles`). Les tokens wrap-only sont
refusés dès l'entrée, quelle que soit la route (#115).
Routage depuis AdminMiddleware pour /admin/api/*.
"""

import hashlib
import json
import platform
from pathlib import Path

from ..config import get_settings
from ..auth.bearer import bearer_token, same_secret
from ..auth.context import current_token_info, check_policy, check_path_policy, can_read_vault_content
from ..vault_ids import is_valid_vault_id
from ..auth.token_store import get_token_store, TokenStore
from ..auth.middleware import get_activity_log
from ..audit import log_anonymous_refusal, log_audit, rest_trace

# Limite maximale de taille du body HTTP (10 MB)
_MAX_BODY_SIZE = 10 * 1024 * 1024


def _query_param(scope, name: str, default: str = "") -> str:
    """
    Extrait un paramètre de query string d'une requête ASGI.

    Retourne la première valeur (URL-décodée) ou `default`. Robuste : une
    query_string absente ou mal formée retombe sur `default`.
    """
    from urllib.parse import parse_qs
    qs = scope.get("query_string", b"")
    if isinstance(qs, (bytes, bytearray)):
        qs = qs.decode("utf-8", "replace")
    values = parse_qs(qs).get(name)
    return values[0] if values else default


async def _policy_error_response(send, err: dict):
    """
    Traduit un refus de check_policy()/check_path_policy() en réponse HTTP.

    issue #86 Lot 3 : distingue un refus de policy ORDINAIRE (403, l'identité
    n'a pas le droit) d'un refus dû à l'indisponibilité du PolicyStore (503,
    error_type="policy_store_unavailable" — panne/corruption S3 détectée après
    TTL). Centralisé : les ~18 sites REST qui consomment check_policy()/
    check_path_policy() passent tous par ce même helper, pour un mapping
    homogène (pas un traitement ad hoc par site).
    """
    status = 503 if err.get("error_type") == "policy_store_unavailable" else 403
    return await _json_response(send, status, err)


async def handle_admin_api(scope, receive, send, mcp):
    """Routeur principal de l'API admin."""
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        path = scope.get("path", "")
        if path.startswith("/admin/api/metadata-operator/"):
            from ..storage.operator import handle_operator
            return await handle_operator(scope, receive, send)
        from ..storage.admission import admitted_call
        return await admitted_call(scope, receive, send,
            lambda sc, rc, sd: _handle_authenticated_admin(sc, rc, sd, mcp))
    return await _handle_authenticated_admin(scope, receive, send, mcp)


async def _handle_authenticated_admin(scope, receive, send, mcp):
    # --- Auth : token valide requis ---
    token = _extract_admin_token(scope)
    token_info = _get_token_info(token)
    if not token_info:
        if getattr(get_settings(), 'metadata_backend', 's3') == 'postgres':
            from ..storage.audit_pg import record_auth_denial
            if not await record_auth_denial('bearer_auth'):
                return await _json_response(send, 503, {"status": "error", "error_type": "audit_unavailable"})
        log_anonymous_refusal("bearer_auth", "invalid_token" if token else "missing_token")
        return await _json_response(send, 401, {"status": "error", "message": "Valid token required"})

    # Défense en profondeur (#69, reco red team) : l'Admin API est bearer/bootstrap-only.
    # _get_token_info() ne dispatche JAMAIS un JWT mission — mais on refuse ici explicitement
    # toute identité mission_jwt sur TOUTE route /admin/api/*, pour que l'invariant tienne même
    # si un changement futur faisait remonter une telle identité jusqu'ici (belt-and-suspenders).
    if token_info.get("auth_type") == "mission_jwt":
        return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})

    # FIX: Injecter token_info dans le ContextVar pour que les fonctions
    # downstream (create_space, update_space, etc.) puissent résoudre
    # le client_name via get_current_client_name() au lieu de "anonymous".
    # Même pattern que AuthMiddleware._validate_token() → current_token_info.set()
    ctx_token = current_token_info.set(token_info)
    trace = {"written": False, "failed": False, "code": 0}
    ctx_trace = rest_trace.set(trace)
    try:
        # Le corps est lu EN ENTIER avant tout contrôle d'accès : attendre le réseau entre
        # l'autorisation et l'action laissait le temps de changer le coffre de mains.
        try:
            body = await _read_body(receive)
        except BodyTooLarge as e:
            await _json_response(send, 413, {"status": "error", "error_type": "invalid_request", "message": str(e)})
            return None
        except ClientDisconnected:
            return None

        async def replay():
            return {"type": "http.request", "body": body, "more_body": False}

        from ..storage.audit_http import audited_response
        await audited_response(scope, replay, send,
            lambda sc, rc, sd: _handle_admin_routes(sc, rc, sd, mcp, token_info))
    except BaseException:
        trace["code"] = trace["code"] or 500  # interrompu avant toute réponse
        raise
    finally:
        # Même si l'envoi échoue : l'action, elle, a pu avoir lieu.
        _audit_rest(scope, trace)
        rest_trace.reset(ctx_trace)
        current_token_info.reset(ctx_token)


def _audit_rest(scope, trace):
    """Trace l'action REST si son traitement ne l'a pas déjà fait (issue #225).

    L'outil et le coffre viennent de la même table que l'audit PostgreSQL. Aucun contenu
    de requête ni de réponse : seulement le code HTTP.
    """
    from .. import audit
    from ..storage.audit_http import route
    selected = route(scope)
    if trace["written"] or selected is None or not trace["code"]:
        return
    tool, vault_id = selected
    code = trace["code"]
    status = "denied" if code in (401, 403) else "error" if code >= 400 or trace["failed"] else "ok"
    audit.log_audit(tool, status, vault_id, f"REST http={code}")


async def _handle_admin_routes(scope, receive, send, mcp, token_info):
    """Routage interne ; un corps ou un champ invalide est un 400, jamais une erreur 500."""
    try:
        return await _dispatch_admin_route(scope, receive, send, mcp, token_info)
    except InvalidBody as e:
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input", "message": str(e)})


async def _dispatch_admin_route(scope, receive, send, mcp, token_info):
    """Routage interne des routes admin (appelé avec ContextVar injecté)."""
    path = scope.get("path", "")
    method = scope.get("method", "GET")

    perms = token_info.get("permissions", [])
    is_admin = "admin" in perms
    can_write = is_admin or "write" in perms
    # Typage défensif (cohérent avec auth.context, #47) : allowed_resources non-liste
    # (token mal formé) → traité comme vide, jamais comme un motif de sous-chaîne.
    allowed_vaults = token_info.get("allowed_resources", [])
    if not isinstance(allowed_vaults, list):
        allowed_vaults = []

    # SÉCURITÉ #115 : un token wrap-only (wrap sans read/write/admin) est confiné
    # aux 4 outils MCP du broker JIT — il n'a AUCUNE raison d'atteindre
    # l'admin-plane REST, y compris les routes « tout token » (health, whoami,
    # generate-password, pki/status, pki/roles). Refus uniforme dès l'entrée.
    from ..auth.context import is_wrap_only_token
    if is_wrap_only_token(token_info):
        return await _json_response(send, 403, {
            "status": "error",
            "message": "Token wrap : accès à l'API d'administration refusé "
                       "(périmètre limité au broker JIT via MCP)",
        })

    # --- Routes système (tout token) ---
    if path == "/admin/api/health" and method == "GET":
        return await _api_health(send, mcp)

    if path == "/admin/api/whoami" and method == "GET":
        return await _json_response(send, 200, {"status": "ok", **token_info})

    if path == "/admin/api/generate-password" and method == "GET":
        return await _api_generate_password(send)

    # --- Accès SSH JIT opérateur (bearer nominatif + profil serveur) ---
    if path == "/admin/api/ssh/operator-profiles" and method == "GET":
        from ..ssh_operator import list_operator_access_profiles
        result = list_operator_access_profiles()
        return await _json_response(send, _operator_ssh_http_status(result), result)

    if path == "/admin/api/ssh/operator-access" and method == "POST":
        body = await _read_body(receive)
        return await _api_ssh_operator_access(send, body)

    # SÉCURITÉ V3-02 : audit/logs requièrent admin (données sensibles de tous les clients)
    if path == "/admin/api/logs" and method == "GET":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        return await _api_logs(send)

    if path == "/admin/api/audit" and method == "GET":
        if not is_admin and getattr(get_settings(), "metadata_backend", "s3") != "postgres":
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        return await _api_audit(send, scope)

    # Coffres personnels (v0.40.0) : gestion des personnes, admin seulement.
    if path.startswith("/admin/api/personal/"):
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        from ..personal.api import handle_admin
        return await handle_admin(scope, receive, send, token_info)

    # SÉCURITÉ (issue #47) : reload JWKS = admin only (propagation urgente d'une
    # révocation de kid sans attendre le TTL du cache).
    if path == "/admin/api/auth/jwks/reload" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        return await _api_jwks_reload(send)

    if path == "/admin/api/vaults/metadata-batch" and method == "POST":
        from ..storage.admission import batch_metadata
        try:
            body = json.loads(await _read_body(receive))
            result = await batch_metadata(body.get("vault_ids"), body.get("limit", 50), body.get("cursor"))
        except (ValueError, AttributeError):
            return await _json_response(send, 400, {"status":"error","message":"Lot invalide"})
        status = 200 if result.get("status") == "ok" else (403 if result.get("error_type") == "access_denied" else 503)
        return await _json_response(send, status, result)

    if getattr(get_settings(), "metadata_backend", "s3") == "postgres" and path.startswith("/admin/api/vaults/"):
        from ..reserved_metadata import target_error
        from ..storage.admission import preload_owners
        from ..storage.postgres import MetadataUnavailable
        vid = path[len("/admin/api/vaults/"):].split("/",1)[0]
        composite = "/ssh/" in path or method == "DELETE" and "/secrets" not in path or method == "GET" and path == "/admin/api/vaults/" + vid
        reserved = target_error(vid, ssh=composite)
        if reserved:
            return await _json_response(send,403,reserved)
        if not allowed_vaults and not is_admin:
            try:
                await preload_owners([vid])
            except PermissionError:
                return await _json_response(send,403,{"status":"error","message":"Accès au coffre refusé"})
            except MetadataUnavailable:
                return await _json_response(send,503,{"status":"error","message":"Métadonnées indisponibles"})

    # --- Routes vaults (read = list/detail, write = create/update, admin = delete) ---
    if path == "/admin/api/vaults" and method == "GET":
        policy_err = check_policy("vault_list")
        if policy_err:
            return await _policy_error_response(send, policy_err)
        if is_admin:
            return await _api_list_vaults(send)
        elif allowed_vaults:
            return await _api_list_vaults(send, allowed_vault_ids=allowed_vaults)
        else:
            # Owner-based isolation : ne voir que ses propres vaults.
            client_name = token_info.get("client_name", "")
            if not client_name:
                # Identité incomplète : owner_filter="" serait ignoré par list_spaces
                # (falsy) et listerait TOUT → fail-close (aucun vault).
                return await _json_response(send, 200,
                                            {"status": "ok", "vaults": [], "count": 0})
            return await _api_list_vaults(send, owner_filter=client_name)

    if path == "/admin/api/vaults" and method == "POST":
        if not can_write:
            return await _json_response(send, 403, {"status": "error", "message": "Permission write requise"})
        policy_err = check_policy("vault_create")
        if policy_err:
            return await _policy_error_response(send, policy_err)
        body = await _read_body(receive)
        return await _api_create_vault(send, body, token_info)

    if path.startswith("/admin/api/vaults/") and "/secrets" not in path and "/ssh/" not in path:
        vault_id = path[len("/admin/api/vaults/"):]
        if "/" not in vault_id and vault_id:
            # SÉCURITÉ : vérifier l'accès au vault (owner/allowed_resources)
            access_err = _check_vault_access(token_info, vault_id)
            if access_err:
                return await _json_response(send, 403, access_err)
            if method == "GET":
                policy_err = check_policy("vault_info")
                if policy_err:
                    return await _policy_error_response(send, policy_err)
                return await _api_vault_detail(send, vault_id)
            if method == "PUT":
                if not can_write:
                    return await _json_response(send, 403, {"status": "error", "message": "Permission write requise"})
                policy_err = check_policy("vault_update")
                if policy_err:
                    return await _policy_error_response(send, policy_err)
                vault_err = check_path_policy(vault_id, None, "write", tool_name="vault_update")
                if vault_err:
                    return await _policy_error_response(send, vault_err)
                body = await _read_body(receive)
                return await _api_update_vault(send, vault_id, body)
            if method == "DELETE":
                if not is_admin:
                    return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
                policy_err = check_policy("vault_delete")
                if policy_err:
                    return await _policy_error_response(send, policy_err)
                return await _api_delete_vault(send, vault_id)

    # --- Routes SSH CA (write = setup/sign, read = ca-key/roles/role-info) ---
    if path.startswith("/admin/api/vaults/") and "/ssh/" in path:
        parts = path[len("/admin/api/vaults/"):].split("/ssh/", 1)
        vault_id = parts[0]
        ssh_path = parts[1] if len(parts) > 1 else ""

        # SÉCURITÉ : vérifier l'accès au vault (owner/allowed_resources)
        access_err = _check_vault_access(token_info, vault_id)
        if access_err:
            return await _json_response(send, 403, access_err)

        if method == "POST" and ssh_path == "setup":
            if not can_write:
                return await _json_response(send, 403, {"status": "error", "message": "Permission write requise"})
            policy_err = check_policy("ssh_ca_setup")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            vault_err = check_path_policy(vault_id, None, "write", tool_name="ssh_ca_setup")
            if vault_err:
                return await _policy_error_response(send, vault_err)
            body = await _read_body(receive)
            return await _api_ssh_setup(send, vault_id, body)

        if method == "POST" and ssh_path == "sign":
            if not can_write:
                return await _json_response(send, 403, {"status": "error", "message": "Permission write requise"})
            policy_err = check_policy("ssh_sign_key")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            vault_err = check_path_policy(vault_id, None, "write", tool_name="ssh_sign_key")
            if vault_err:
                return await _policy_error_response(send, vault_err)
            body = await _read_body(receive)
            return await _api_ssh_sign(send, vault_id, body)

        if method == "GET" and ssh_path == "ca-key":
            policy_err = check_policy("ssh_ca_public_key")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            return await _api_ssh_ca_key(send, vault_id)

        if method == "GET" and ssh_path == "roles":
            policy_err = check_policy("ssh_ca_list_roles")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            return await _api_ssh_roles(send, vault_id)

        if method == "GET" and ssh_path.startswith("roles/"):
            role_name = ssh_path[len("roles/"):]
            if role_name:
                policy_err = check_policy("ssh_ca_role_info")
                if policy_err:
                    return await _policy_error_response(send, policy_err)
                return await _api_ssh_role_info(send, vault_id, role_name)

    # --- Routes secrets (read = list/get, write = create, admin = delete) ---
    # SÉCURITÉ #81 : le segment "/secrets" est reconnu EXACTEMENT (pas comme
    # sous-chaîne → écarte "/secretsfoo"). vault_id = 1er segment (jamais de
    # '/'). On ne retire qu'UN slash de séparation : les '//' ne sont donc pas
    # masqués silencieusement, ils seront rejetés par la validation de chemin.
    _secrets_rest = path[len("/admin/api/vaults/"):] if path.startswith("/admin/api/vaults/") else ""
    _secrets_slash = _secrets_rest.find("/")
    _secrets_vault = _secrets_rest[:_secrets_slash] if _secrets_slash != -1 else ""
    _secrets_tail = _secrets_rest[_secrets_slash:] if _secrets_slash != -1 else ""
    if _secrets_vault and (_secrets_tail == "/secrets" or _secrets_tail.startswith("/secrets/")):
        vault_id = _secrets_vault
        _after = _secrets_tail[len("/secrets"):]            # "" ou "/<secret_path>"
        secret_path = _after[1:] if _after.startswith("/") else _after

        # SÉCURITÉ : vérifier l'accès au vault (owner/allowed_resources)
        access_err = _check_vault_access(token_info, vault_id)
        if access_err:
            return await _json_response(send, 403, access_err)

        if method == "GET" and not secret_path:
            # LIST d'un niveau : racine, ou sous-dossier via ?prefix=<sous-chemin>
            # (#81). Le listing passe TOUJOURS par ce chemin contrôlé
            # (check_policy secret_list + check_path_policy). La fiche vault ne
            # renvoie plus les clés → plus de fuite des noms de secrets à un token
            # autorisé sur vault_info mais interdit sur secret_list.
            policy_err = check_policy("secret_list")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            # SÉCURITÉ #81 : canonicaliser le préfixe AVANT le contrôle de policy,
            # pour que le PDP (check_path_policy) et l'appel OpenBao portent sur la
            # MÊME valeur canonique. Sinon `?prefix=%2F` (→ "/") est autorisé par une
            # policy sur "/" puis liste la racine ("") → contournement de policy.
            from ..vault.secrets import normalize_list_path
            prefix = normalize_list_path(_query_param(scope, "prefix"))
            if prefix is None:
                return await _json_response(send, 400,
                        {"status": "error", "message": "Préfixe de listing invalide"})
            path_err = check_path_policy(vault_id, prefix, "read")
            if path_err:
                return await _policy_error_response(send, path_err)
            return await _api_list_secrets(send, vault_id, prefix)
        if method == "GET" and secret_path:
            policy_err = check_policy("secret_read")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            path_err = check_path_policy(vault_id, secret_path, "read")
            if path_err:
                return await _policy_error_response(send, path_err)
            return await _api_read_secret(send, vault_id, secret_path)
        if method == "POST":
            if not can_write:
                return await _json_response(send, 403, {"status": "error", "message": "Permission write requise"})
            policy_err = check_policy("secret_write")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            body = await _read_body(receive)
            try:
                data = json.loads(body) if body else {}
            except (json.JSONDecodeError, ValueError):
                return await _json_response(send, 400, {"status": "error", "message": "JSON invalide"})
            if not isinstance(data, dict):
                return await _json_response(send, 400, {"status": "error", "message": "JSON objet requis"})
            raw_path = data.get("path", "")
            if not isinstance(raw_path, str):
                return await _json_response(send, 400, {"status": "error", "message": "path doit être une chaîne"})
            path_err = check_path_policy(vault_id, raw_path.strip(), "write")
            if path_err:
                return await _policy_error_response(send, path_err)
            return await _api_write_secret(send, vault_id, body)
        if method == "DELETE" and secret_path:
            if not can_write:
                return await _json_response(send, 403, {"status": "error", "message": "Permission write requise"})
            policy_err = check_policy("secret_delete")
            if policy_err:
                return await _policy_error_response(send, policy_err)
            path_err = check_path_policy(vault_id, secret_path, "write")
            if path_err:
                return await _policy_error_response(send, path_err)
            return await _api_delete_secret(send, vault_id, secret_path)

    # --- Routes policies (admin only) ---
    if path == "/admin/api/policies" and method == "GET":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        return await _api_list_policies(send)

    if path == "/admin/api/policies" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_create_policy(send, body)

    if path.startswith("/admin/api/policies/") and method == "GET":
        policy_id = path[len("/admin/api/policies/"):]
        if policy_id and "/" not in policy_id:
            if not is_admin:
                return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
            return await _api_get_policy(send, policy_id)

    if path.startswith("/admin/api/policies/") and method == "DELETE":
        policy_id = path[len("/admin/api/policies/"):]
        if policy_id and "/" not in policy_id:
            if not is_admin:
                return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
            return await _api_delete_policy(send, policy_id)

    # --- Routes tokens (admin only) ---
    if path == "/admin/api/tokens" and method == "GET":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        return await _api_list_tokens(send)

    if path == "/admin/api/tokens" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_create_token(send, body)

    if path == "/admin/api/tokens/purge" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_purge_revoked_tokens(send, body)

    if path.startswith("/admin/api/tokens/") and method == "PUT":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        hash_prefix = path.split("/")[-1]
        body = await _read_body(receive)
        return await _api_update_token(send, hash_prefix, body)

    if path.startswith("/admin/api/tokens/") and method == "DELETE":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        name = path.split("/")[-1]
        return await _api_revoke_token(send, name)

    # --- Routes mission-bindings (octroi périmètre vault mission JWT, admin only, #69) ---
    # Surface d'administration séparée : bearer/bootstrap admin uniquement. Une identité
    # mission_jwt ne peut JAMAIS l'atteindre (elle n'a pas la permission "admin").
    if path == "/admin/api/mission-bindings" and method == "GET":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        return await _api_list_mission_bindings(send)

    if path == "/admin/api/mission-bindings" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_create_mission_binding(send, body)

    # /purge AVANT le segment variable /{tenant_id} (sinon 'purge' serait pris pour un id).
    if path == "/admin/api/mission-bindings/purge" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_purge_mission_bindings(send, body)

    if path.startswith("/admin/api/mission-bindings/") and method == "GET":
        tenant_id = path[len("/admin/api/mission-bindings/"):]
        if tenant_id and "/" not in tenant_id:
            if not is_admin:
                return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
            return await _api_get_mission_binding(send, tenant_id)

    if path.startswith("/admin/api/mission-bindings/") and method == "DELETE":
        tenant_id = path[len("/admin/api/mission-bindings/"):]
        if tenant_id and "/" not in tenant_id:
            if not is_admin:
                return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
            return await _api_delete_mission_binding(send, tenant_id)

    # --- PKI Certificate Authority ---
    if path == "/admin/api/pki/status" and method == "GET":
        return await _api_pki_status(send)

    if path == "/admin/api/pki/setup" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_pki_setup(send, body)

    if path == "/admin/api/pki/issue" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_pki_issue(send, body)

    # Rôles PKI — non-secret (configuration de l'autorité ACME), accessible à tout token valide
    # pour permettre le diagnostic sans droits admin. Les données exposées sont les domaines
    # autorisés, les flags TLS, les TTL — aucune clé privée ni secret.
    if path == "/admin/api/pki/roles" and method == "GET":
        return await _api_pki_list_roles(send)

    if path.startswith("/admin/api/pki/roles/") and method == "GET":
        role_name = path[len("/admin/api/pki/roles/"):]
        if role_name and "/" not in role_name:
            return await _api_pki_role_info(send, role_name)

    if path == "/admin/api/pki/certs" and method == "GET":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        return await _api_pki_list_certs(send, scope)

    # Signature de CSR (#217) : parité avec l'outil MCP `pki_sign_csr`. Surface
    # d'administration : admin seulement, comme l'émission de certificat. Le
    # chemin non-admin par policy reste propre à MCP.
    if path == "/admin/api/pki/sign-csr" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_pki_sign_csr(send, body)

    if path.startswith("/admin/api/pki/certs/") and method == "POST" and path.endswith("/revoke"):
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        serial = path[len("/admin/api/pki/certs/"):-len("/revoke")]
        # Défense en profondeur : validation format serial avant transmission à pki_ca.
        # #160 : le motif était DUPLIQUÉ ici. Deux copies d'un validateur, c'est
        # deux occasions de divergence — la cause exacte qui avait rouvert la
        # faille de #78 (trois copies d'un motif d'identifiant avaient divergé).
        # Source unique, et `fullmatch` : `.match()` sur un motif ancré `^…$`
        # accepte un saut de ligne FINAL, donc `AA:BB\n` passait.
        from ..vault.pki_ca import _SERIAL_NUMBER_PATTERN
        if not _SERIAL_NUMBER_PATTERN.fullmatch(serial):
            return await _json_response(send, 400, {"status": "error", "message": "Serial invalide"})
        return await _api_pki_revoke_cert(send, serial)

    if path == "/admin/api/pki/ca/rotate" and method == "POST":
        if not is_admin:
            return await _json_response(send, 403, {"status": "error", "message": "Permission admin requise"})
        body = await _read_body(receive)
        return await _api_pki_rotate(send, body)

    return await _json_response(send, 404, {"status": "error", "message": f"Unknown admin route: {path}"})


# =============================================================================
# Endpoints
# =============================================================================

async def _api_health(send, mcp):
    """GET /admin/api/health — État du serveur.

    Surface AUTHENTIFIÉE — un bearer valide non wrap-only, pas nécessairement
    admin (route « tout token »). Contrairement à `/health`, elle a donc droit au
    diagnostic, mais le seuil reste « avoir une identité », pas « être admin ». Elle partage le MÊME prédicat que la sonde publique (issue
    #103) — deux implémentations divergentes finissent par se contredire, et
    c'est exactement ce qui a laissé `/health` annoncer `healthy` pendant que le
    service tournait en mode dégradé.

    `status` reste `ok`/`degraded` : la console consomme cette valeur. L'état fin
    est porté par `availability` et `availability_detail`.
    """
    from ..lifecycle import HEALTH_HEALTHY, availability_status
    from ..s3_sync import get_backup_status

    settings = get_settings()
    version = "dev"
    vf = Path(__file__).parent.parent.parent.parent / "VERSION"
    if vf.exists():
        version = vf.read_text().strip()

    tools = [t.name for t in await mcp.list_tools()] if mcp else []

    availability, availability_detail = await availability_status()

    await _json_response(send, 200, {
        "status": "ok" if availability == HEALTH_HEALTHY else "degraded",
        "availability": availability,
        "availability_detail": availability_detail,
        "service_name": settings.mcp_server_name,
        "version": version,
        "python_version": platform.python_version(),
        "tools_count": len(tools),
        "tools": tools,
        "s3_configured": bool(settings.s3_endpoint_url),
        "backup": get_backup_status(),
    })


async def _api_list_tokens(send):
    """GET /admin/api/tokens — Liste des tokens."""
    store = get_token_store()
    if not store:
        return await _json_response(send, 200, {"status": "ok", "tokens": [], "message": "S3 non configuré"})
    await _json_response(send, 200, {"status": "ok", "tokens": (await store.alist_all() if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else store.list_all())})


async def _api_create_token(send, body):
    """POST /admin/api/tokens — Créer un token."""
    store = get_token_store()
    if not store:
        return await _json_response(send, 400, {"status": "error", "message": "S3 non configuré"})

    try:
        data = json.loads(body) if body else {}
    except (json.JSONDecodeError, ValueError):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide"})
    # issue #86 Lot 3 (round 3 diff review) : un JSON valide mais non-objet
    # (ex. `[]`) lèverait AttributeError sur data.get() sans ce garde.
    if not isinstance(data, dict):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide (objet attendu)"})

    client_name = data.get("client_name", "")
    permissions = data.get("permissions", ["read"])
    allowed_resources = data.get("allowed_resources", [])

    # SÉCURITÉ V3-03 : validation whitelist des permissions
    # (source unique : TokenStore.VALID_PERMISSIONS — cohérent avec create/update)
    if not isinstance(permissions, list) or not all(isinstance(p, str) and p in TokenStore.VALID_PERMISSIONS for p in permissions):
        return await _json_response(send, 400, {"status": "error", "message": f"Permissions invalides: {permissions}. Valides: read, write, admin, wrap"})
    email = data.get("email", "")
    expires_in_days = data.get("expires_in_days", 90)
    policy_id = data.get("policy_id", "")

    if not client_name:
        return await _json_response(send, 400, {"status": "error", "message": "client_name requis"})

    # Validation expiration (issue #65) — source unique partagée avec le store. 0 = jamais
    # expirer (illimité EXPLICITE) ; tout invalide (null/négatif/string/float/bool/hors borne)
    # → 400, jamais d'illimité accidentel ni de TypeError 500. Double couche API + store
    # (même posture que la validation des permissions).
    exp_err = TokenStore.validate_expires_in_days(expires_in_days)
    if exp_err:
        return await _json_response(send, 400, {"status": "error", "message": exp_err})

    # Valider que la policy existe (cohérent avec l'outil MCP token_update).
    # issue #86 Lot 3 (round 2 diff review) : un policy_id de type invalide (ex.
    # `false`) est FALSY comme une chaîne vide — sans cette garde de type, le bloc
    # entier serait sauté et un token serait créé avec policy_id=False stocké tel
    # quel, jamais vérifié, alors qu'une valeur (même malformée) avait été fournie.
    if policy_id is not None and not isinstance(policy_id, str):
        return await _json_response(send, 400, {"status": "error",
                "message": "policy_id doit être une chaîne"})
    # issue #86 Lot 3 : un policy_id fourni DOIT être vérifiable — store absent OU
    # indisponible = référence NON vérifiable → refus explicite (bug historique
    # corrigé : `if pstore and ...` acceptait silencieusement tout policy_id
    # quand pstore était None).
    if policy_id:
        from ..auth.policies import get_policy_store, PolicyStoreUnavailable
        pstore = get_policy_store()
        if not pstore:
            return await _json_response(send, 400, {"status": "error",
                    "message": "Policy Store non configuré — policy_id ne peut être vérifié"})
        try:
            policy_found = (await pstore.aget(policy_id) if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else pstore.get(policy_id))
        except PolicyStoreUnavailable as e:
            return await _json_response(send, 503, {"status": "error",
                    "error_type": "policy_store_unavailable",
                    "message": f"Policy Store indisponible — policy_id ne peut être vérifié ({e})"})
        if not policy_found:
            return await _json_response(send, 400, {"status": "error", "message": f"Policy '{policy_id}' non trouvée"})

    result = await store.acreate(client_name, permissions, allowed_resources,
                          expires_in_days=expires_in_days, email=email,
                          policy_id=policy_id)
    if result.get("status") == "error":
        status_code = 503 if result.get("error_type") == "storage_unavailable" else 400
        return await _json_response(send, status_code, result)
    # Audit (SecNumCloud/HDS) — JAMAIS le token brut dans le détail
    log_audit("token_create", "created",
              detail=f"client={client_name} perms={permissions} "
                     f"scope={allowed_resources or 'owner-based'}")
    await _json_response(send, 201, {"status": "created", **result})


async def _api_update_token(send, hash_prefix, body):
    """PUT /admin/api/tokens/{hash_prefix} — Modifier un token."""
    store = get_token_store()
    if not store:
        return await _json_response(send, 400, {"status": "error", "message": "S3 non configuré"})

    try:
        data = json.loads(body) if body else {}
    except (json.JSONDecodeError, ValueError):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide"})
    if not isinstance(data, dict):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide (objet attendu)"})

    # Préparer les champs (None = pas de changement)
    policy_id = data.get("policy_id")  # None si absent
    permissions = data.get("permissions")  # None si absent
    allowed_resources = data.get("allowed_resources")  # None si absent

    # Valider que la policy existe si fournie et non vide (cohérent avec l'outil MCP).
    # issue #86 Lot 3 (round 2 diff review) : garde de type AVANT le test falsy —
    # même raison que _api_create_token (policy_id=false sauterait sinon la
    # vérification silencieusement).
    if policy_id is not None and not isinstance(policy_id, str):
        return await _json_response(send, 400, {"status": "error",
                "message": "policy_id doit être une chaîne"})
    # issue #86 Lot 3 : même correction que _api_create_token (fail-close explicite).
    if policy_id and policy_id != "_remove":
        from ..auth.policies import get_policy_store, PolicyStoreUnavailable
        pstore = get_policy_store()
        if not pstore:
            return await _json_response(send, 400, {"status": "error",
                    "message": "Policy Store non configuré — policy_id ne peut être vérifié"})
        try:
            policy_found = (await pstore.aget(policy_id) if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else pstore.get(policy_id))
        except PolicyStoreUnavailable as e:
            return await _json_response(send, 503, {"status": "error",
                    "error_type": "policy_store_unavailable",
                    "message": f"Policy Store indisponible — policy_id ne peut être vérifié ({e})"})
        if not policy_found:
            return await _json_response(send, 400, {"status": "error", "message": f"Policy '{policy_id}' non trouvée"})

    result = await store.aupdate(
        hash_prefix=hash_prefix,
        policy_id=policy_id,
        permissions=permissions,
        allowed_resources=allowed_resources,
    )
    if result.get("error_type") == "storage_unavailable":
        return await _json_response(send, 503, result)
    status_code = 200 if result.get("status") == "updated" else 400
    if result.get("status") == "updated":
        log_audit("token_update", "updated",
                  detail=f"hash={hash_prefix[:12]} fields={result.get('updated_fields', [])}")
    await _json_response(send, status_code, result)


async def _api_revoke_token(send, hash_prefix):
    """DELETE /admin/api/tokens/{hash_prefix} — Révoquer un token."""
    store = get_token_store()
    if not store:
        return await _json_response(send, 400, {"status": "error", "message": "S3 non configuré"})

    result = await store.arevoke(hash_prefix)
    revoke_status = result.get("status")
    # Normalise le corps de réponse : status="error" dans tous les cas d'échec
    # (le status interne dict est distinct du status JSON retourné au client)
    err_body = {"status": "error", "message": result.get("message", "Erreur révocation")}
    if revoke_status == "ok":
        # Audit (SecNumCloud/HDS) : trace persistante, indépendante du token store
        log_audit("token_revoke", "ok", detail=f"hash={hash_prefix[:12]}")
        await _json_response(send, 200, result)
    elif revoke_status == "storage_unavailable":
        # Révocation NON persistée = le token reste valide → événement critique
        log_audit("token_revoke", "error",
                  detail=f"hash={hash_prefix[:12]} NON PERSISTÉE (S3 indisponible) — token reste valide")
        await _json_response(send, 503, err_body)
    elif revoke_status == "invalid_prefix":
        await _json_response(send, 400, err_body)  # mauvaise entrée → 400, pas 404
    else:
        # not_found | ambiguous
        await _json_response(send, 404, err_body)


async def _api_purge_revoked_tokens(send, body):
    """POST /admin/api/tokens/purge — Purger les tokens révoqués (rétention).

    Body JSON optionnel : {"older_than_days": int (défaut 30), "dry_run": bool}.
    Réservé admin. Chaque token réellement purgé est audité (trace persistante
    dans audit-mcp.jsonl, indépendant de tokens.json → survit au purge)."""
    store = get_token_store()
    if not store:
        return await _json_response(send, 400, {"status": "error", "message": "S3 non configuré"})
    data = _json_object(body)

    older_than_days = data.get("older_than_days", 30)
    # bool est sous-classe de int → rejeter explicitement True/False.
    # Borne sup. : évite un OverflowError sur timedelta(days=...) (≈ DoS auto-infligé).
    if (isinstance(older_than_days, bool) or not isinstance(older_than_days, int)
            or older_than_days < 0 or older_than_days > 36500):
        return await _json_response(send, 400, {"status": "error",
                "message": "older_than_days doit être un entier entre 0 et 36500"})
    # dry_run booléen STRICT (dette task_a5346701, jumeau de la faille fermée en #69 sur
    # _api_purge_mission_bindings) : ne PAS coercer — bool([]) / bool(0) == False
    # transformerait une entrée invalide falsy en purge DESTRUCTIVE réelle (fail-open).
    dry_run = data.get("dry_run", False)
    if not isinstance(dry_run, bool):
        return await _json_response(send, 400, {"status": "error",
                "message": "dry_run doit être un booléen (true/false)"})

    result = await store.apurge_revoked(older_than_days, dry_run=dry_run)

    if not dry_run and result.get("status") == "ok":
        # Audit basé sur ce qui a RÉELLEMENT été purgé (pas sur un dry-run préalable
        # qui pourrait diverger). Jamais de secret dans le détail.
        for c in result.get("purged", []):
            log_audit("token_purge", "deleted",
                      detail=f"hash={c.get('hash_prefix')} client={c.get('client_name')} "
                             f"revoked_at={c.get('revoked_at')}")
        log_audit("token_purge", "ok",
                  detail=f"count={result.get('count', 0)} older_than_days={older_than_days}")
    elif not dry_run and result.get("status") == "storage_unavailable":
        log_audit("token_purge", "error",
                  detail=f"purge NON persistée (S3) older_than_days={older_than_days}")
        # Normaliser en status=error : un échec destructif ne doit jamais s'afficher
        # comme un succès (cohérent avec _api_revoke_token ; CLI/SPA rendent une erreur).
        return await _json_response(send, 503, {"status": "error",
                "message": result.get("message", "Purge non persistée — S3 indisponible")})

    await _json_response(send, 200, result)


async def _api_create_vault(send, body, token_info):
    """POST /admin/api/vaults — Créer un vault."""
    from ..vault.spaces import create_space
    data = _json_object(body)
    vault_id = _text(data, "vault_id").strip()
    description = _text(data, "description")
    if not vault_id:
        return await _json_response(send, 400, {"status": "error", "message": "vault_id requis"})
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        from ..reserved_metadata import target_error
        error = target_error(vault_id)
        if error:
            return await _json_response(send,403,error)
        from ..storage.postgres import request_facts
        request_facts.get()["creating"] = vault_id
    access_err = _check_vault_access(token_info, vault_id, creating=True)
    if access_err:
        return await _json_response(send, 403, access_err)
    vault_err = check_path_policy(vault_id, None, "write", tool_name="vault_create")
    if vault_err:
        return await _policy_error_response(send, vault_err)
    result = await create_space(vault_id, description)
    status = 201 if result.get("status") == "created" else 400
    await _json_response(send, status, result)


async def _api_update_vault(send, vault_id, body):
    """PUT /admin/api/vaults/{vault_id} — Modifier un vault."""
    from ..vault.spaces import update_space
    data = _json_object(body)
    description = _text(data, "description")
    result = await update_space(vault_id, description)
    status = 200 if result.get("status") != "error" else 400
    await _json_response(send, status, result)


async def _api_delete_vault(send, vault_id):
    """DELETE /admin/api/vaults/{vault_id} — Supprimer un vault."""
    from ..vault.spaces import delete_space
    result = await delete_space(vault_id)
    status = 200 if result.get("status") == "deleted" else 400
    await _json_response(send, status, result)


async def _api_list_secrets(send, vault_id, prefix=""):
    """
    GET /admin/api/vaults/{vault_id}/secrets[?prefix=<sous-dossier>]

    Liste les entrées d'un niveau : racine par défaut, ou contenu du sous-dossier
    `prefix` (#81). Les sous-dossiers ressortent avec un '/' final ; les clés sont
    relatives à `prefix`. Un préfixe invalide (validation `list_secrets`) → 400.
    """
    from ..vault.secrets import list_secrets
    result = await list_secrets(vault_id, prefix)
    status = 200 if result.get("status") == "ok" else 400
    await _json_response(send, status, result)


async def _api_read_secret(send, vault_id, secret_path):
    """GET /admin/api/vaults/{vault_id}/secrets/{path} — Lire un secret."""
    from ..vault.secrets import read_secret
    result = await read_secret(vault_id, secret_path)
    if result.get("status") == "ok":
        status = 200
    elif result.get("status") == "error" and result.get("error_type") == "not_found":
        status = 404
    else:
        # Fail-close : une panne OpenBao ou une réponse ambiguë ne doit jamais
        # être présentée comme une absence exploitable par un migrateur.
        status = 503
    await _json_response(send, status, result)


async def _api_write_secret(send, vault_id, body):
    """POST /admin/api/vaults/{vault_id}/secrets — Écrire un secret."""
    from ..vault.secrets import write_secret
    try:
        data = json.loads(body) if body else {}
    except (json.JSONDecodeError, ValueError, TypeError):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide"})
    if not isinstance(data, dict):
        return await _json_response(send, 400, {"status": "error", "message": "JSON objet requis"})
    raw_path = data.get("path", "")
    if not isinstance(raw_path, str):
        return await _json_response(send, 400, {"status": "error", "message": "path doit être une chaîne"})
    path = raw_path.strip()
    secret_data = data.get("data", {})
    secret_type = data.get("type", "custom")
    tags = data.get("tags", "")
    create_only = data.get("create_only", False)
    if not path:
        return await _json_response(send, 400, {"status": "error", "message": "path requis"})
    if not isinstance(secret_data, dict) or not secret_data:
        return await _json_response(send, 400, {"status": "error", "message": "data requis"})
    if not isinstance(secret_type, str) or not isinstance(tags, str):
        return await _json_response(send, 400, {"status": "error", "message": "type ou tags invalide"})
    if not isinstance(create_only, bool):
        return await _json_response(send, 400, {"status": "error", "message": "create_only doit être booléen"})
    result = await write_secret(
        vault_id,
        path,
        secret_data,
        secret_type,
        tags,
        create_only=create_only,
    )
    if result.get("status") == "ok":
        status = 200
    elif result.get("status") == "conflict":
        status = 409
    elif result.get("status") == "error" and result.get("error_type") == "backend":
        status = 503
    else:
        status = 400
    await _json_response(send, status, result)


async def _api_delete_secret(send, vault_id, secret_path):
    """DELETE /admin/api/vaults/{vault_id}/secrets/{path} — Supprimer un secret."""
    from ..vault.secrets import delete_secret
    result = await delete_secret(vault_id, secret_path)
    status = 200 if result.get("status") == "deleted" else 400
    await _json_response(send, status, result)


async def _api_list_vaults(send, allowed_vault_ids=None, owner_filter=None):
    """GET /admin/api/vaults — Liste des vaults avec métadonnées."""
    from ..vault.spaces import list_spaces, get_space_info

    result = await list_spaces(allowed_vault_ids, owner_filter=owner_filter)
    if result.get("status") != "ok":
        return await _json_response(send, 500, result)

    # Enrichir chaque vault avec ses métadonnées (secrets_count, dates)
    enriched = []
    for vault in result.get("vaults", []):
        vid = vault["vault_id"]
        from ..reserved_metadata import target_error
        if target_error(vid):
            continue
        try:
            # #81 : cardinalité seulement si l'identité peut LISTER ce vault
            # (moindre privilège, test silencieux — pas de faux « denied »).
            info = await get_space_info(vid, count=can_read_vault_content(vid))
            if getattr(get_settings(), "metadata_backend", "s3") == "postgres" and info.get("status") != "ok":
                return await _json_response(send,503,{"status":"error","error_type":"metadata_incomplete", "message":"Projection incomplète"})
            enriched.append({
                "vault_id": vid,
                "description": info.get("description", vault.get("description", "")),
                # None (absent) = inconnu / non autorisé → jamais un « 0 » trompeur ;
                # l'UI affiche « — » (backend indisponible ≠ vault vide).
                "root_entries_count": info.get("root_entries_count"),
                "secrets_count": info.get("secrets_count"),
                "created_at": info.get("created_at", ""),
                "created_by": info.get("created_by", ""),
                "updated_at": info.get("updated_at", ""),
            })
        except Exception:
            enriched.append({
                "vault_id": vid,
                "description": vault.get("description", ""),
                "root_entries_count": None,
                "secrets_count": None,
            })

    await _json_response(send, 200, {
        "status": "ok",
        "vaults": enriched,
        "count": len(enriched),
    })


async def _api_vault_detail(send, vault_id):
    """GET /admin/api/vaults/{vault_id} — Détail d'un vault."""
    from ..reserved_metadata import target_error
    reserved = target_error(vault_id, ssh=True)
    if reserved:
        return await _json_response(send, 403, reserved)
    from ..vault.spaces import get_space_info
    from ..vault.ssh_ca import list_ssh_roles

    # SÉCURITÉ #81 : la fiche vault NE divulgue PLUS le contenu (ni noms ni
    # cardinalité). count=False → get_space_info ne fait aucun `list`. La console
    # affiche le nombre d'entrées à partir du listing GET .../secrets, seul canal
    # soumis à check_policy("secret_list") + check_path_policy. Un token autorisé
    # sur vault_info mais interdit sur secret_list n'apprend donc rien du contenu.
    info = await get_space_info(vault_id, count=False)
    if info.get("status") == "error":
        return await _json_response(send, 404, info)

    # SSH CA : lister les rôles, si la policy l'autorise aussi par la route dédiée
    ssh_roles = []
    try:
        allowed = check_policy("ssh_ca_list_roles") is None
        ssh_result = await list_ssh_roles(vault_id) if allowed else {}
        if ssh_result.get("status") == "ok":
            ssh_roles = ssh_result.get("roles", [])
    except Exception:
        pass

    await _json_response(send, 200, {
        "status": "ok",
        "vault_id": vault_id,
        "description": info.get("description", ""),
        "created_at": info.get("created_at", ""),
        "created_by": info.get("created_by", ""),
        "updated_at": info.get("updated_at", ""),
        "updated_by": info.get("updated_by", ""),
        "ssh_ca_roles": ssh_roles,
        "has_ssh_ca": len(ssh_roles) > 0,
    })


async def _api_generate_password(send):
    """GET /admin/api/generate-password — Génère un mot de passe CSPRNG."""
    from ..vault.types import generate_password
    password = generate_password(length=24, uppercase=True, lowercase=True, digits=True, symbols=True)
    await _json_response(send, 200, {"status": "ok", "password": password, "length": len(password)})


async def _api_logs(send):
    """GET /admin/api/logs — Activité récente (ring buffer)."""
    logs = get_activity_log()
    await _json_response(send, 200, {"status": "ok", "count": len(logs), "logs": logs[-50:]})


async def _api_jwks_reload(send):
    """POST /admin/api/auth/jwks/reload — Force le rechargement du JWKS (issue #47).

    Propage une révocation urgente de kid sans attendre le TTL du cache.
    Admin only (gate en amont dans _handle_admin_routes).
    """
    from ..auth.mission_jwt import JWKSUnavailable, get_jwks_cache

    cache = get_jwks_cache()
    if cache is None:
        return await _json_response(send, 503, {
            "status": "error",
            "message": "JWKS non configuré (MISSION_JWKS_URL vide ou lifecycle non passé)",
        })
    try:
        # #148 : hors boucle. C'est le site le PLUS lent des trois — `force_reload`
        # remet le backoff à zéro et force le fetch, sans jamais bénéficier d'un
        # cache frais. Un opérateur qui propage une révocation urgente gelait donc
        # tout le service pendant l'appel, au moment précis où il le sollicite.
        # Toujours sous le verrou : `force_reload` fetch PAR DÉFINITION (il remet
        # le backoff à zéro), donc l'instantané frais ne l'exonère jamais.
        from ..async_offload import run_blocking
        async with cache.verrou_resolution:
            count = await run_blocking(cache.force_reload)
    except JWKSUnavailable as e:
        return await _json_response(send, 503, {
            "status": "error",
            "message": f"Rechargement JWKS échoué : {e.reason}",
        })
    return await _json_response(send, 200, {"status": "ok", "keys": count})


async def _api_audit(send, scope):
    """GET /admin/api/audit — Journal d'audit MCP avec filtres."""
    original_send = send
    async def no_store(message):
        if message.get("type") == "http.response.start":
            headers = [h for h in message.get("headers", []) if h[0] != b"cache-control"]
            message = {**message, "headers": [*headers, (b"cache-control", b"no-store")]}
        await original_send(message)
    send = no_store
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        from urllib.parse import parse_qs
        from ..storage.audit_service import query
        try:
            raw = scope.get("query_string", b"")
            if len(raw) > 4096:
                raise ValueError()
            params = parse_qs(raw.decode("utf-8"), strict_parsing=True, keep_blank_values=True)
            if any(len(values) != 1 for values in params.values()):
                raise ValueError()
            params = {key: values[0] for key, values in params.items()}
            if set(params)-{"limit", "cursor", "format", "client", "vault_id", "tool", "category", "status", "since"}:
                raise ValueError()
            export = params.pop("format", "json")
            if export not in {"json", "jsonl"}:
                raise ValueError()
            limit = int(params.pop("limit", "100"))
            cursor = params.pop("cursor", "")
            result = await query(limit=limit, cursor=cursor, filters=params)
        except (ValueError, UnicodeError):
            return await _json_response(send, 400, {"status": "error", "error_type": "invalid_request"})
        code = 200 if result["status"] == "ok" else {
            "access_denied": 403, "invalid_request": 400, "export_incomplete": 409}.get(result.get("error_type"), 503)
        if export == "jsonl" and code == 200:
            # Une page finie ; le dernier objet explicite compte/cursor/complete.
            payload = "".join(json.dumps({"record_type": "event", **entry}, ensure_ascii=False)+"\n" for entry in result["entries"])
            payload += json.dumps({"record_type": "page", **{key: value for key, value in result.items() if key != "entries"}})+"\n"
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"application/x-ndjson")]})
            return await send({"type": "http.response.body", "body": payload.encode("utf-8")})
        return await _json_response(send, code, result)
    from ..audit import get_audit_store

    store = get_audit_store()
    if not store:
        return await _json_response(send, 200, {"status": "ok", "entries": [], "count": 0})

    # Parser les query params
    from urllib.parse import parse_qsl
    params = dict(parse_qsl(scope.get("query_string", b"").decode("utf-8", "replace")))

    # SÉCURITÉ V3-12 : validation numérique du paramètre limit
    try:
        limit = max(1, min(int(params.get("limit", "100")), 1000))
    except (ValueError, TypeError):
        limit = 100

    try:
        entries = store.get_entries(
            limit=limit,
            client=params.get("client", ""),
            vault_id=params.get("vault_id", ""),
            tool=params.get("tool", ""),
            category=params.get("category", ""),
            status=params.get("status", ""),
            since=params.get("since", ""),
        )
    except ValueError:
        raise InvalidBody("`since` doit être une date ISO 8601") from None
    stats = store.get_stats()

    await _json_response(send, 200, {
        "status": "ok",
        "entries": entries,
        "count": len(entries),
        "total_in_buffer": stats["total"],
        "stats": stats,
    })


# =============================================================================
# Endpoints — Policies
# =============================================================================

async def _api_list_policies(send):
    """GET /admin/api/policies — Liste des policies."""
    from ..auth.policies import get_policy_store, PolicyStoreUnavailable
    store = get_policy_store()
    if not store:
        return await _json_response(send, 200, {"status": "ok", "policies": [], "message": "S3 non configuré"})
    try:
        policies = (await store.alist_all() if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else store.list_all())
    except PolicyStoreUnavailable as e:
        return await _json_response(send, 503, {"status": "error", "error_type": "policy_store_unavailable",
                "message": f"Policy Store indisponible ({e})"})
    await _json_response(send, 200, {"status": "ok", "policies": policies, "count": len(policies)})


async def _api_create_policy(send, body):
    """POST /admin/api/policies — Créer une policy."""
    from ..auth.context import get_current_client_name
    from ..auth.policies import get_policy_store
    store = get_policy_store()
    if not store:
        return await _json_response(send, 400, {"status": "error", "message": "S3 non configuré"})

    # issue #86 Lot 3 (round 2 diff review) : JSON invalide, top-level non-objet,
    # et policy_id non-str (crash `.strip()`) laissaient remonter une exception
    # brute (500) au lieu d'un refus propre (400).
    try:
        data = json.loads(body) if body else {}
    except (json.JSONDecodeError, ValueError):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide"})
    if not isinstance(data, dict):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide (objet attendu)"})

    policy_id = data.get("policy_id", "")
    if not isinstance(policy_id, str):
        return await _json_response(send, 400, {"status": "error", "message": "policy_id doit être une chaîne"})
    policy_id = policy_id.strip()
    if not policy_id:
        return await _json_response(send, 400, {"status": "error", "message": "policy_id requis"})
    # `null` n'est pas « champ absent » : absent ouvre le domaine historique (#211).
    if "pki_rules" in data and data["pki_rules"] is None:
        return await _json_response(send, 400, {"status": "error", "message": "pki_rules doit être une liste"})

    result = await store.acreate(
        policy_id=policy_id,
        description=data.get("description", ""),
        allowed_tools=data.get("allowed_tools", []),
        denied_tools=data.get("denied_tools", []),
        path_rules=data.get("path_rules", []),
        pki_rules=data.get("pki_rules"),
        created_by=get_current_client_name(),
    )
    if result.get("status") == "created":
        status_code = 201
        log_audit("policy_create", "created", detail=f"policy={policy_id}")
    elif result.get("error_type") == "policy_store_unavailable":
        status_code = 503
    else:
        status_code = 400
    await _json_response(send, status_code, result)


async def _api_get_policy(send, policy_id):
    """GET /admin/api/policies/{policy_id} — Détail d'une policy."""
    from ..auth.policies import get_policy_store, PolicyStoreUnavailable
    store = get_policy_store()
    if not store:
        return await _json_response(send, 400, {"status": "error", "message": "S3 non configuré"})

    try:
        policy = await store.aget(policy_id) if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else store.get(policy_id)
    except PolicyStoreUnavailable as e:
        return await _json_response(send, 503, {"status": "error", "error_type": "policy_store_unavailable",
                "message": f"Policy Store indisponible ({e})"})
    if not policy:
        return await _json_response(send, 404, {"status": "error", "message": f"Policy '{policy_id}' non trouvée"})

    await _json_response(send, 200, {"status": "ok", **policy})


async def _api_delete_policy(send, policy_id):
    """DELETE /admin/api/policies/{policy_id} — Supprimer une policy."""
    from ..auth.policies import get_policy_store
    store = get_policy_store()
    if not store:
        return await _json_response(send, 400, {"status": "error", "message": "S3 non configuré"})

    result = await store.adelete(policy_id)
    if isinstance(result,dict):
        return await _json_response(send,409 if result.get("error_type")=="policy_in_use" else 503,result)
    if result is True:
        log_audit("policy_delete", "deleted", detail=f"policy={policy_id}")
        await _json_response(send, 200, {"status": "deleted", "policy_id": policy_id})
    elif result in ("storage_error", "policy_store_unavailable"):
        log_audit("policy_delete", "error", detail=f"policy={policy_id} NON PERSISTÉE (Policy Store indisponible)")
        await _json_response(send, 503, {"status": "error", "error_type": "policy_store_unavailable",
                "message": "Suppression non persistée (Policy Store indisponible)"})
    else:
        await _json_response(send, 404, {"status": "error", "message": f"Policy '{policy_id}' non trouvée"})


# =============================================================================
# Endpoints — Mission Bindings (octroi périmètre vault mission JWT, #69)
# =============================================================================

def _binding_decision_id() -> str:
    """decision_id local (uuid4) pour tracer une mutation d'octroi dans l'audit."""
    import uuid
    return uuid.uuid4().hex


async def _api_list_mission_bindings(send):
    """GET /admin/api/mission-bindings — Liste des bindings de cette instance."""
    from ..auth.mission_bindings import (
        MissionBindingStoreUnavailable,
        get_mission_binding_store,
    )
    store = get_mission_binding_store()
    if not store:
        return await _json_response(send, 200, {"status": "ok", "bindings": [],
                                                "message": "Mission Binding Store non configuré"})
    try:
        bindings = (await store.alist_all() if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else store.list_all())
    except MissionBindingStoreUnavailable as e:
        return await _json_response(send, 503, {"status": "error",
                "message": f"Mission Binding Store indisponible ({e})"})
    await _json_response(send, 200, {"status": "ok", "bindings": bindings, "count": len(bindings)})


async def _api_create_mission_binding(send, body):
    """POST /admin/api/mission-bindings — Créer/octroyer un périmètre à un tenant.

    Body JSON : {tenant_id, allowed_resources:[...], permissions:['read'|'read','write'],
                 policy_id?, expires_at?, enabled?}. Réservé admin. Le store valide en
    profondeur (permissions strictes, vault_id, unicité, intégrité policy_id)."""
    from ..auth.context import get_current_client_name
    from ..auth.mission_bindings import get_mission_binding_store
    store = get_mission_binding_store()
    if not store:
        return await _json_response(send, 400, {"status": "error",
                "message": "Mission Binding Store non configuré"})

    try:
        data = json.loads(body) if body else {}
    except (json.JSONDecodeError, ValueError):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide"})
    if not isinstance(data, dict):
        return await _json_response(send, 400, {"status": "error", "message": "JSON invalide (objet attendu)"})

    # tenant_id/policy_id passés TELS QUELS : le store valide le format (non-str
    # compris) et refuse proprement. issue #86 Lot 3 (round 2 diff review) :
    # l'ancien `data.get("policy_id", "") or ""` blanchissait silencieusement
    # toute valeur falsy (ex. `false`) en "" — un binding SANS policy était créé
    # alors qu'une référence (même malformée) avait été fournie.
    result = await store.acreate(
        tenant_id=data.get("tenant_id", ""),
        allowed_resources=data.get("allowed_resources", []),
        permissions=data.get("permissions", []),
        policy_id=data.get("policy_id", ""),
        expires_at=data.get("expires_at"),
        # enabled : passé brut (défaut True si absent) — le store exige un booléen STRICT et
        # renvoie 400 si non-bool. Ne PAS coercer ici (bool("false") == True).
        enabled=data.get("enabled", True),
        created_by=get_current_client_name(),
    )
    if result.get("status") == "created":
        did = _binding_decision_id()
        log_audit("mission_binding_create", "created",
                  detail=f"decision_id={did} tenant={result.get('tenant_id')} "
                         f"vaults={len(result.get('allowed_resources', []))} "
                         f"permissions={','.join(result.get('permissions', []))} "
                         f"policy_id={result.get('policy_id', '')}")
        return await _json_response(send, 201, result)
    if result.get("error_type") in ("storage_unavailable", "policy_store_unavailable"):
        # issue #86 Lot 3 : policy_store_unavailable ajouté — le PolicyStore référencé
        # par policy_id peut désormais être indisponible (panne/corruption détectée).
        return await _json_response(send, 503, result)
    return await _json_response(send, 400, result)


async def _api_get_mission_binding(send, tenant_id):
    """GET /admin/api/mission-bindings/{tenant_id} — Détail d'un binding."""
    from ..auth.mission_bindings import (
        MissionBindingStoreUnavailable,
        get_mission_binding_store,
    )
    store = get_mission_binding_store()
    if not store:
        return await _json_response(send, 400, {"status": "error",
                "message": "Mission Binding Store non configuré"})
    try:
        binding = await store.aget(tenant_id) if getattr(get_settings(), "metadata_backend", "s3") == "postgres" else store.get(tenant_id)
    except MissionBindingStoreUnavailable as e:
        return await _json_response(send, 503, {"status": "error",
                "message": f"Mission Binding Store indisponible ({e})"})
    if not binding:
        return await _json_response(send, 404, {"status": "error",
                "message": f"Binding pour tenant '{tenant_id}' non trouvé"})
    await _json_response(send, 200, {"status": "ok", **binding})


async def _api_delete_mission_binding(send, tenant_id):
    """DELETE /admin/api/mission-bindings/{tenant_id} — Révoquer un octroi."""
    from ..auth.mission_bindings import get_mission_binding_store
    store = get_mission_binding_store()
    if not store:
        return await _json_response(send, 400, {"status": "error",
                "message": "Mission Binding Store non configuré"})
    result = await store.adelete(tenant_id)
    if isinstance(result,dict):
        return await _json_response(send,503,result)
    if result is True:
        did = _binding_decision_id()
        log_audit("mission_binding_delete", "deleted",
                  detail=f"decision_id={did} tenant={tenant_id}")
        return await _json_response(send, 200, {"status": "deleted", "tenant_id": tenant_id})
    if result == "storage_error":
        log_audit("mission_binding_delete", "error",
                  detail=f"tenant={tenant_id} NON PERSISTÉE (S3 indisponible)")
        return await _json_response(send, 503, {"status": "error",
                "message": "Suppression non persistée (S3 indisponible)"})
    if result == "storage_unavailable":
        return await _json_response(send, 503, {"status": "error",
                "message": "Mission Binding Store indisponible — suppression non tentée"})
    return await _json_response(send, 404, {"status": "error",
            "message": f"Binding pour tenant '{tenant_id}' non trouvé"})


async def _api_purge_mission_bindings(send, body):
    """POST /admin/api/mission-bindings/purge — Purger les bindings expirés (rétention).

    Body JSON optionnel : {"older_than_days": int (défaut 30), "dry_run": bool}. Réservé admin.
    Chaque binding réellement purgé est audité (trace persistante indépendante du fichier)."""
    from ..auth.mission_bindings import get_mission_binding_store
    store = get_mission_binding_store()
    if not store:
        return await _json_response(send, 400, {"status": "error",
                "message": "Mission Binding Store non configuré"})
    data = _json_object(body)

    older_than_days = data.get("older_than_days", 30)
    if (isinstance(older_than_days, bool) or not isinstance(older_than_days, int)
            or older_than_days < 0 or older_than_days > 36500):
        return await _json_response(send, 400, {"status": "error",
                "message": "older_than_days doit être un entier entre 0 et 36500"})
    # dry_run booléen STRICT (red team #69) : ne PAS coercer — bool([]) / bool(0) == False
    # transformerait une entrée invalide falsy en purge DESTRUCTIVE réelle (fail-open).
    dry_run = data.get("dry_run", False)
    if not isinstance(dry_run, bool):
        return await _json_response(send, 400, {"status": "error",
                "message": "dry_run doit être un booléen (true/false)"})

    result = await store.apurge(older_than_days, dry_run=dry_run)

    if not dry_run and result.get("status") == "ok":
        did = _binding_decision_id()
        for c in result.get("purged", []):
            log_audit("mission_binding_purge", "deleted",
                      detail=f"decision_id={did} tenant={c.get('tenant_id')} "
                             f"expires_at={c.get('expires_at')}")
        log_audit("mission_binding_purge", "ok",
                  detail=f"decision_id={did} count={result.get('count', 0)} "
                         f"older_than_days={older_than_days}")
    elif not dry_run and result.get("error_type") == "storage_unavailable":
        log_audit("mission_binding_purge", "error",
                  detail=f"purge NON persistée (S3) older_than_days={older_than_days}")
        return await _json_response(send, 503, {"status": "error",
                "message": result.get("message", "Purge non persistée — S3 indisponible")})

    await _json_response(send, 200, result)


# =============================================================================
# Endpoints — SSH CA
# =============================================================================

async def _api_ssh_setup(send, vault_id, body):
    """POST /admin/api/vaults/{vault_id}/ssh/setup — Configurer SSH CA + rôle."""
    from ..vault.ssh_ca import setup_ssh_ca_generic
    data = _json_object(body)
    role_name = _text(data, "role_name").strip()
    if not role_name:
        return await _json_response(send, 400, {"status": "error", "message": "role_name requis"})
    # setup_ssh_ca_generic() applique le garde de réservation opérateur JIT en
    # interne (round 4 : cette route appelait auparavant le garde puis la
    # primitive brute séparément — deux points à maintenir en synchronisation
    # au lieu d'un seul point d'application structurel).
    result = await setup_ssh_ca_generic(
        vault_id=vault_id,
        role_name=role_name,
        allowed_users=_text(data, "allowed_users", "*"),
        default_user=_text(data, "default_user", "ubuntu"),
        ttl=_text(data, "ttl", "30m"),
        max_ttl=_text(data, "max_ttl"),
    )
    await _json_response(send, _generic_ssh_http_status(result), result)


def _operator_ssh_http_status(result: dict) -> int:
    if result.get("status") == "ok":
        return 200
    if result.get("error_type") in {"policy_store_unavailable", "configuration_error"}:
        return 503
    if result.get("error_type") == "invalid_request":
        return 400
    return 403


def _generic_ssh_http_status(result: dict) -> int:
    """Mapping HTTP pour les routes SSH génériques (setup/sign).

    Préserve le comportement historique (400) pour les erreurs backend
    génériques (ex. "OpenBao non connecté", role_name invalide) — seuls les
    deux error_type introduits par le garde de réservation opérateur JIT
    (round 1-4, cf. ssh_operator.check_not_reserved_for_operator) obtiennent
    un code dédié. Ne pas réutiliser _operator_ssh_http_status() ici : son
    défaut à 403 changerait silencieusement le contrat REST existant pour
    toute erreur backend générique sans error_type.
    """
    if result.get("status") == "ok":
        return 200
    if result.get("error_type") == "configuration_error":
        return 503
    if result.get("error_type") == "reserved_for_operator_jit":
        return 403
    return 400


async def _api_ssh_operator_access(send, body):
    """POST /admin/api/ssh/operator-access — demande JIT au contrat fermé."""
    from ..ssh_operator import request_operator_ssh_access
    try:
        data = json.loads(body) if body else {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_request",
            "message": "JSON invalide",
        })
    expected = {"profile_id", "public_key", "reason"}
    if not isinstance(data, dict) or set(data) != expected:
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_request",
            "message": "Champs requis exacts : profile_id, public_key, reason",
        })
    result = await request_operator_ssh_access(
        data["profile_id"], data["public_key"], data["reason"]
    )
    await _json_response(send, _operator_ssh_http_status(result), result)


async def _api_ssh_sign(send, vault_id, body):
    """POST /admin/api/vaults/{vault_id}/ssh/sign — Signer une clé publique SSH."""
    from ..vault.ssh_ca import sign_ssh_key_generic
    data = _json_object(body)
    public_key = _text(data, "public_key").strip()
    role_name = _text(data, "role_name").strip()
    if not public_key:
        return await _json_response(send, 400, {"status": "error", "message": "public_key requis"})
    if not role_name:
        return await _json_response(send, 400, {"status": "error", "message": "role_name requis"})
    # Cf. _api_ssh_setup() : garde de réservation appliqué DANS la primitive
    # générique, pas dupliqué ici.
    result = await sign_ssh_key_generic(
        vault_id=vault_id,
        role_name=role_name,
        public_key=public_key,
        ttl=_text(data, "ttl"),
    )
    await _json_response(send, _generic_ssh_http_status(result), result)


async def _api_ssh_ca_key(send, vault_id):
    """GET /admin/api/vaults/{vault_id}/ssh/ca-key — Récupérer la clé publique CA."""
    from ..vault.ssh_ca import get_ca_public_key
    result = await get_ca_public_key(vault_id)
    status = 200 if result.get("status") == "ok" else 400
    await _json_response(send, status, result)


async def _api_ssh_roles(send, vault_id):
    """GET /admin/api/vaults/{vault_id}/ssh/roles — Lister les rôles SSH."""
    from ..vault.ssh_ca import list_ssh_roles
    result = await list_ssh_roles(vault_id)
    status = 200 if result.get("status") == "ok" else 400
    await _json_response(send, status, result)


async def _api_ssh_role_info(send, vault_id, role_name):
    """GET /admin/api/vaults/{vault_id}/ssh/roles/{role_name} — Détail d'un rôle."""
    from ..vault.ssh_ca import get_ssh_role_info
    result = await get_ssh_role_info(vault_id, role_name)
    status = 200 if result.get("status") == "ok" else 400
    await _json_response(send, status, result)


# =============================================================================
# Helpers
# =============================================================================

def _extract_admin_token(scope) -> str:
    """Extrait le Bearer token depuis les headers."""
    return bearer_token(scope)


def _is_admin(token: str) -> bool:
    """Vérifie si le token est admin (bootstrap key ou token admin S3)."""
    if not token:
        return False
    settings = get_settings()
    # Comparaison constant-time contre timing attacks
    if same_secret(token, settings.admin_bootstrap_key):
        return True
    store = get_token_store()
    if store:
        h = hashlib.sha256(token.encode()).hexdigest()
        info = store.get_by_hash(h)
        if info and "admin" in info.get("permissions", []) and not info.get("revoked"):
            return True
    return False


def _get_token_info(token: str) -> dict | None:
    """Retourne les infos du token (permissions, allowed_resources) ou None si invalide."""
    if not token:
        return None
    settings = get_settings()
    # Bootstrap key = admin total (comparaison constant-time contre timing attacks)
    if same_secret(token, settings.admin_bootstrap_key):
        return {
            "client_name": "admin",
            "permissions": ["read", "write", "admin"],
            "allowed_resources": [],
            "auth_type": "bootstrap",
        }
    # Token S3
    store = get_token_store()
    if store:
        h = hashlib.sha256(token.encode()).hexdigest()
        info = store.get_by_hash(h)
        if info and not info.get("revoked"):
            return {
                "client_name": info.get("client_name", "unknown"),
                "permissions": info.get("permissions", ["read"]),
                "allowed_resources": info.get("allowed_resources", []),
                "policy_id": info.get("policy_id", ""),
                # Métadonnée non secrète nécessaire aux clients qui doivent
                # attester qu'un token temporaire est réellement expirant.
                "expires_at": info.get("expires_at"),
                "auth_type": "token",
            }
    return None


def _check_vault_access(token_info: dict, vault_id: str, *, creating: bool = False) -> dict | None:
    """
    Vérifie que le token a accès au vault spécifié.

    SÉCURITÉ : applique les mêmes contrôles que check_access() dans context.py :
    1. Admin → accès total
    2. allowed_resources non vide → vault_id doit y figurer
    3. allowed_resources vide → owner-based isolation (created_by == client_name)

    Returns:
        None si OK, dict {"status": "error", ...} si refusé
    """
    if getattr(get_settings(), "metadata_backend", "s3") == "postgres":
        from ..auth.context import check_access
        return check_access(vault_id, creating=creating)
    perms = token_info.get("permissions", [])

    from ..reserved_metadata import target_error
    reserved = target_error(vault_id)
    if reserved:
        return reserved
    # Admin → accès total
    if "admin" in perms:
        return None

    # SÉCURITÉ (round 3, PR #97/issue #96, 2026-07-22) : cette fonction
    # dupliquait la logique de check_access() (auth/context.py) SANS jamais
    # valider vault_id — check_vault_owner() (vault/spaces.py) ci-dessous
    # traite un vault_id non canonique (ex. slash final) comme un vault
    # absent et AUTORISE, alors que le vault existe et appartient à
    # quelqu'un d'autre. Voir check_access() pour l'explication complète.
    if not is_valid_vault_id(vault_id):
        return {"status": "error", "message": f"Identifiant de coffre invalide : '{vault_id}'"}

    # Liste explicite de vaults autorisés.
    # Typage défensif (cohérent avec auth.context.check_access, #47) : un
    # allowed_resources non-liste (token S3 mal formé) est traité comme vide —
    # jamais comme un motif (le test d'appartenance sur une str deviendrait un
    # test de sous-chaîne → accès non prévu).
    allowed = token_info.get("allowed_resources", [])
    if not isinstance(allowed, list):
        allowed = []
    if allowed:
        if vault_id not in allowed:
            return {"status": "error", "message": f"Accès refusé à '{vault_id}'"}
        return None

    # Owner-based isolation (allowed_resources vide).
    client_name = token_info.get("client_name", "")
    if not client_name:
        # Identité incomplète (ni périmètre, ni propriétaire) → REFUS (fail-close).
        return {"status": "error", "message": f"Accès refusé à '{vault_id}' (identité incomplète)"}
    from ..vault.spaces import check_vault_owner
    if not check_vault_owner(vault_id, client_name, creating=creating):
        return {"status": "error", "message": f"Accès refusé à '{vault_id}' (vous n'en êtes pas le propriétaire)"}

    return None


class BodyTooLarge(ValueError):
    """Corps au-delà de _MAX_BODY_SIZE (413)."""


class ClientDisconnected(Exception):
    """Requête abandonnée par l'appelant avant la fin de son corps : rien n'est exécuté."""


class InvalidBody(ValueError):
    """Corps JSON illisible ou champ de mauvais type (400)."""


async def _read_body(receive) -> bytes:
    """
    Lit le body complet d'une requête ASGI.

    SÉCURITÉ : limite la taille à _MAX_BODY_SIZE (10 MB) pour
    prévenir les attaques OOM (Out Of Memory).
    """
    body = bytearray()
    while True:
        message = await receive()
        if message.get("type") == "http.disconnect":
            raise ClientDisconnected()
        body += message.get("body", b"")
        if len(body) > _MAX_BODY_SIZE:
            raise BodyTooLarge(f"Corps trop volumineux (>{_MAX_BODY_SIZE // (1024*1024)} MB)")
        if not message.get("more_body", False):
            break
    return bytes(body)


def _json_object(body) -> dict:
    """Corps JSON, qui doit être un objet. Vide = {}. Jamais de valeur par défaut sur un
    corps illisible : `/pki/ca/rotate` lançait une rotation sur un JSON tronqué."""
    try:
        data = json.loads(body) if body else {}
    except ValueError:  # JSON ou encodage
        raise InvalidBody("Corps JSON illisible") from None
    if not isinstance(data, dict):
        raise InvalidBody("Corps JSON attendu : un objet")
    return data


def _text(data: dict, name: str, default: str = "", *, null_is_absent: bool = False) -> str:
    """`null` est refusé : confondu avec l'absence, `allowed_users: null` ouvrait le rôle
    SSH à tous les utilisateurs (`*`)."""
    value = data.get(name, default)
    if value is None and null_is_absent:
        return default
    if not isinstance(value, str):
        raise InvalidBody(f"`{name}` doit être une chaîne")
    return value


async def _json_response(send, status, data):
    """
    Envoie une réponse JSON.

    SÉCURITÉ : aucun Access-Control-Allow-Origin, donc aucune lecture depuis une
    autre origine ; `no-store`, car une réponse peut contenir un secret ou un jeton.
    """
    if isinstance(data,dict) and data.get("error_type") in {"storage_unavailable", "outcome_unknown", "metadata_incomplete", "backend_unavailable"}:
        status = 503
    trace = rest_trace.get()
    if trace is not None:
        trace["code"] = status
        trace["failed"] = isinstance(data, dict) and data.get("status") == "error"
    body = json.dumps(data, default=str).encode()
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"),
        ],
    })
    await send({"type": "http.response.body", "body": body})


# =============================================================================
# PKI Certificate Authority — Endpoints
# =============================================================================

async def _api_pki_status(send):
    """GET /admin/api/pki/status — État de la PKI."""
    from ..vault.pki_ca import get_pki_status
    result = await get_pki_status()
    code = 200 if result.get("status") in ("ok", "not_initialized") else 500
    await _json_response(send, code, result)


async def _api_pki_setup(send, body):
    """Configurer la PKI. Le mode est explicite et ACME actif exige des domaines."""
    from ..vault.pki_ca import setup_pki_ca
    data = _json_object(body)

    if not isinstance(data.get("lab_mode"), bool):
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input",
            "message": "`lab_mode` est requis et doit être un booléen. false = "
                       "enrôlement ACME sur invitation (new-account-required) ; "
                       "true = enrôlement LIBRE (bancs uniquement). Aucun défaut "
                       "n'est appliqué : installer une AC ne se devine pas.",
        })
    lab_mode = data["lab_mode"]

    acme = data.get("acme")
    if "acme" in data and not isinstance(acme, bool):
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input",
            "message": "`acme` doit être un booléen.",
        })

    raw_domains = data.get("allowed_domains")
    if isinstance(raw_domains, str):
        allowed_domains = [d.strip() for d in raw_domains.split(",") if d.strip()]
    elif isinstance(raw_domains, list):
        allowed_domains = [str(d).strip() for d in raw_domains if str(d).strip()]
    else:
        allowed_domains = []
    if not allowed_domains and acme is not False:
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input",
            "message": "`allowed_domains` est requis et ne peut pas être vide : "
                       "la liste ÉCRASE les domaines du rôle ACME en place.",
        })

    leaf_ttl = data.get("leaf_ttl", "720h")
    # Durées des autorités (#206) : absentes = plafonds existants conservés.
    options = {k: data[k] for k in ("root_ttl", "int_ttl") if data.get(k) is not None}
    if any(v is not None and not isinstance(v, str) for v in options.values()):
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input",
            "message": "`root_ttl` et `int_ttl` sont des chaînes (ex. 219000h, 8760h).",
        })
    if acme is not None:
        options["acme"] = acme
    result = await setup_pki_ca(lab_mode, allowed_domains, leaf_ttl, **options)
    await _json_response(send, 200 if result.get("status") == "ok" else 500, result)


async def _api_pki_issue(send, body):
    """POST /admin/api/pki/issue — Émettre un certificat manuel (admin).

    La réponse contient la clé privée (one-shot). Pas d'audit de la clé.
    """
    from ..vault.pki_ca import issue_certificate
    data = _json_object(body)
    # `null` accepté ici comme avant : aucun de ces défauts n'élargit un droit.
    common_name = _text(data, "common_name", null_is_absent=True).strip()
    ttl = (_text(data, "ttl", null_is_absent=True) or "720h").strip()
    alt_names = _text(data, "alt_names", null_is_absent=True).strip()
    ip_sans = _text(data, "ip_sans", null_is_absent=True).strip()
    if not common_name:
        return await _json_response(send, 400, {"status": "error", "message": "common_name requis"})
    result = await issue_certificate(common_name, ttl, alt_names, ip_sans)
    code = 200 if result.get("status") == "ok" else (
        400 if result.get("error_type") in ("invalid_input", "domain_not_allowed") else 500
    )
    await _json_response(send, code, result)


_CERTS_PAGE_MAX = 1000


async def _api_pki_list_certs(send, scope=None):
    """GET /admin/api/pki/certs?limit=&offset= — Inventaire paginé des certificats émis.

    Défaut inchangé (200, 0). `limit` 1..1000, `offset` ≥ 0, entiers décimaux ;
    toute autre valeur est refusée en 400 plutôt que remplacée par un défaut.
    """
    from urllib.parse import parse_qs
    from ..vault.pki_ca import list_issued_certs
    query = parse_qs((scope or {}).get("query_string", b"").decode("latin-1"), keep_blank_values=True)
    values = {}
    for name, default, low, high in (("limit", 200, 1, _CERTS_PAGE_MAX), ("offset", 0, 0, None)):
        raw = query.get(name)
        if raw is None:
            values[name] = default
            continue
        if len(raw) != 1 or not raw[0].isascii() or not raw[0].isdigit() or len(raw[0]) > 9:
            return await _json_response(send, 400, {
                "status": "error", "error_type": "invalid_input",
                "message": f"`{name}` doit être un entier décimal unique.",
            })
        value = int(raw[0])
        if value < low or (high is not None and value > high):
            borne = f"{low}..{high}" if high is not None else f"≥ {low}"
            return await _json_response(send, 400, {
                "status": "error", "error_type": "invalid_input",
                "message": f"`{name}` hors bornes ({borne}).",
            })
        values[name] = value
    result = await list_issued_certs(limit=values["limit"], offset=values["offset"])
    await _json_response(send, 200, result)


_SIGN_CSR_REFUS = {"csr_rejected", "feature_disabled", "invalid_input"}


async def _api_pki_sign_csr(send, body):
    """POST /admin/api/pki/sign-csr — Signer une CSR (admin), parité MCP `pki_sign_csr`.

    Corps : {"csr": "<PEM CERTIFICATE REQUEST>", "usage": "server|client|peer"}
    (`usage` facultatif, défaut server, #229). Toutes les validations (un seul
    SAN DNS sous un domaine de PKI_CSR_DOMAIN, clé, durée…) restent dans `sign_csr`. Journal
    local : usage, nom DNS et serial, jamais la CSR, le certificat ni la chaîne.
    """
    from ..vault.pki_ca import sign_csr
    try:
        data = json.loads(body) if body else None
    except (json.JSONDecodeError, UnicodeDecodeError):
        data = None
    csr = data.get("csr") if isinstance(data, dict) else None
    if not isinstance(csr, str) or not csr.strip():
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input",
            "message": 'Corps JSON attendu : {"csr": "<PEM>"}.',
        })
    usage = data.get("usage", "server")
    if not isinstance(usage, str) or usage not in ("server", "client", "peer"):
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input",
            "message": "`usage` : server, client ou peer.",
        })
    result = await sign_csr(csr, usage)
    ok = result.get("status") == "ok"
    log_audit("pki_sign_csr", "ok" if ok else "error",
              detail=f"usage={usage} dns={str(result.get('dns_name', ''))[:64]} "
                     f"serial={str(result.get('serial_number', ''))[:64]} "
                     f"error_type={'' if ok else result.get('error_type', '')}")
    code = 200 if ok else (400 if result.get("error_type") in _SIGN_CSR_REFUS else 500)
    await _json_response(send, code, result)


async def _api_pki_revoke_cert(send, serial):
    """POST /admin/api/pki/certs/{serial}/revoke — Révoquer un certificat (admin)."""
    from ..vault.pki_ca import revoke_cert
    result = await revoke_cert(serial)
    msg = result.get("message", "")
    code = 200 if result.get("status") == "ok" else (400 if "invalide" in msg else 500)
    await _json_response(send, code, result)


async def _api_pki_rotate(send, body):
    """POST /admin/api/pki/ca/rotate — Rotation de la CA intermédiaire (admin)."""
    from ..vault.pki_ca import rotate_intermediate
    data = _json_object(body)
    int_ttl = data.get("int_ttl")
    if int_ttl is not None and not isinstance(int_ttl, str):
        return await _json_response(send, 400, {
            "status": "error", "error_type": "invalid_input",
            "message": "`int_ttl` est une chaîne (ex. 8760h).",
        })
    keep_old_issuer = data.get("keep_old_issuer", True)
    if not isinstance(keep_old_issuer, bool):
        raise InvalidBody("`keep_old_issuer` doit être un booléen")
    result = await rotate_intermediate(
        keep_old_issuer=keep_old_issuer,
        overlap_ttl=_text(data, "overlap_ttl", "48h"),
        int_ttl=int_ttl,
    )
    await _json_response(send, 200 if result.get("status") == "ok" else 500, result)


async def _api_pki_list_roles(send):
    """GET /admin/api/pki/roles — Lister les rôles d'émission PKI."""
    from ..vault.pki_ca import list_pki_roles
    result = await list_pki_roles()
    await _json_response(send, 200, result)


async def _api_pki_role_info(send, role_name: str):
    """GET /admin/api/pki/roles/{role_name} — Détails d'un rôle PKI."""
    from ..vault.pki_ca import get_pki_role_info
    result = await get_pki_role_info(role_name)
    await _json_response(send, 200 if result.get("status") == "ok" else 404, result)
