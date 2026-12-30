# -*- coding: utf-8 -*-
"""
PkiMiddleware ASGI — Proxy non-authentifié pour les endpoints PKI/ACME.

Intercepte AVANT le middleware d'auth MCP (couche la plus externe dans create_app).
Ces routes sont délibérément non-authentifiées : c'est le standard PKI/ACME.

SÉCURITÉ :
  - Les endpoints ACME utilisent JWS (RFC 8555) pour l'authentification des clients.
    Il n'y a PAS de CSRF car l'API ACME n'est pas appelée par des navigateurs avec
    des cookies/sessions. La protection réseau est assurée par le WAF en amont.
  - Les paths ACME sont validés anti-traversal (pas de /../..) avant forwarding.
  - Les query strings sont validés avant forwarding.
  - follow_redirects=False : pas de SSRF via redirections OpenBao.

Routes interceptées :
    /acme/*        → proxy vers OpenBao /v1/_sys_pki_int/acme/*
    /v1/_sys_pki_int/roles/<role>/acme/<endpoint-client> → chemin natif inchangé
    /pki/ca/root.pem  → OpenBao /v1/_sys_pki_root/ca/pem
    /pki/ca/chain.pem → OpenBao /v1/_sys_pki_int/ca_chain
    /pki/ca/crl.pem   → une CRL par autorité intermédiaire, la courante d'abord
"""

import asyncio
import json
import logging
import re

import httpx

from .config import get_settings
from .vault.pki_ca import (_INT_MOUNT as _PKI_INT_MOUNT, _ROOT_MOUNT as _PKI_ROOT_MOUNT,
                           TLS_CONTEXT, is_reserved_csr_role)

logger = logging.getLogger("mcp-vault.pki-middleware")

# Headers de réponse ACME à propager vers le client
_ACME_RESPONSE_HEADERS = frozenset({
    "content-type",
    "replay-nonce",
    "location",
    "link",
    "retry-after",
    "cache-control",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
})

# Validation anti-injection de path : caractères autorisés dans les segments ACME
# Pas de ../ ni // ni caractères de contrôle, ni `%` : aucun chemin ACME n'en contient, et
# OpenBao décode `%2e%2e` après notre contrôle
_SAFE_ACME_SUFFIX = re.compile(r'^(/[a-zA-Z0-9/_\-\.~]*)?$')

# Validation des query strings : caractères URL-safe seulement, pas de traversal
_SAFE_QUERY_STRING = re.compile(r'^[a-zA-Z0-9=&%+\-_.~!*\'(,):@/?#\[\]]*$')

# Endpoints CLIENTS ACME d'OpenBao 2.5.1, jamais l'API opérateur new-eab/eab.
# Un seul segment de rôle ; aucun encodage, slash ou caractère de contrôle.
_ROLE_ACME_PATH = re.compile(
    rf'/v1/{_PKI_INT_MOUNT}/roles/[a-zA-Z0-9_][a-zA-Z0-9_.-]*/acme/'
    r'(?:directory|new-nonce|new-account|new-order|orders|revoke-cert|key-change'
    r'|account/[a-zA-Z0-9_-]+|authorization/[a-zA-Z0-9_-]+'
    r'|challenge/[a-zA-Z0-9_-]+/(?:dns-01|http-01|tls-alpn-01)'
    r'|order/[a-zA-Z0-9_-]+(?:/(?:finalize|cert))?)'
)


# Une requête ACME signée pèse quelques Kio. Au-delà, un anonyme remplirait la mémoire.
_MAX_BODY_BYTES = 64 * 1024


class PkiMiddleware:
    """
    Couche extérieure de la pile standard — proxy ACME + distribution CA.
    En mode metadata operator retention-only, une garde HTTP dédiée l'enveloppe.

    Monté après AdminMiddleware dans create_app() (couche la plus externe).
    Les requêtes /acme/* et /pki/ca/* ne traversent JAMAIS AuthMiddleware.
    """

    def __init__(self, app):
        self.app = app
        self._crl_read = None  # lecture des listes en cours, partagée

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path = scope.get("path", "")
        method = scope.get("method", "GET")
        ca_file = path in ("/pki/ca/root.pem", "/pki/ca/chain.pem", "/pki/ca/crl.pem")
        acme = (path == "/acme" or path.startswith("/acme/") or path == f"/v1/{_PKI_INT_MOUNT}/acme"
                or path.startswith(f"/v1/{_PKI_INT_MOUNT}/acme/") or _ROLE_ACME_PATH.fullmatch(path))
        if (ca_file and method not in ("GET", "HEAD")) or (acme and method not in ("GET", "HEAD", "POST")):
            return await self._error(send, 405, "Method not allowed")

        if path.startswith("/acme/") or path in ("/acme", "/acme/"):
            return await self._proxy_acme(scope, receive, send, path)

        # URL longue générée par OpenBao dans les réponses ACME directory
        # (ex: {base}/v1/_sys_pki_int/acme/new-nonce) — proxy direct vers OpenBao
        if path.startswith(f"/v1/{_PKI_INT_MOUNT}/acme/") or path == f"/v1/{_PKI_INT_MOUNT}/acme":
            return await self._proxy_acme_long(scope, receive, send, path, generic=True)

        if _ROLE_ACME_PATH.fullmatch(path):
            # #229 : les rôles de signature de CSR ne sont JAMAIS servis par la
            # façade publique, quelle que soit la configuration d'OpenBao.
            role = path.split("/roles/", 1)[1].split("/", 1)[0]
            if is_reserved_csr_role(role):
                logger.warning("⚠️ PkiMiddleware : ACME refusé pour le rôle réservé %s", role)
                return await self._error(send, 403, "ACME not available for this role")
            return await self._proxy_acme_long(scope, receive, send, path)

        if ca_file:
            return await self._proxy_pki_ca(scope, receive, send, path)

        return await self.app(scope, receive, send)

    async def _generic_directory_safe(self) -> bool:
        """Répertoire générique : refusé si son rôle par défaut est réservé ou
        non borné à un rôle, ou si la configuration est illisible (#229)."""
        from .vault.pki_ca import acme_generic_directory_safe
        try:
            return await acme_generic_directory_safe()
        except Exception as e:
            logger.warning("⚠️ PkiMiddleware : contrôle ACME en échec (%s)", type(e).__name__)
            return False

    async def _proxy_acme(self, scope, receive, send, path: str) -> None:
        settings = get_settings()
        acme_suffix = path[len("/acme"):]  # /directory, /new-nonce, ...

        # SÉCURITÉ CRITIQUE : validation anti-traversal du path ACME
        if ".." in acme_suffix or "//" in acme_suffix or not _SAFE_ACME_SUFFIX.fullmatch(acme_suffix):
            logger.warning(f"⚠️ PkiMiddleware : path ACME rejeté (traversal) : {acme_suffix!r}")
            return await self._error(send, 400, "Invalid ACME path")

        target = f"{settings.openbao_addr}/v1/{_PKI_INT_MOUNT}/acme{acme_suffix}"

        # SÉCURITÉ CRITIQUE : validation de la query string
        query_bytes = scope.get("query_string", b"")
        if query_bytes:
            query_str = query_bytes.decode(errors="replace")
            if ".." in query_str or not _SAFE_QUERY_STRING.fullmatch(query_str):
                logger.warning(f"⚠️ PkiMiddleware : query string ACME rejetée : {query_str!r}")
                return await self._error(send, 400, "Invalid query parameters")
            target += f"?{query_str}"

        # #229 : contrôle du rôle du répertoire générique APRÈS la validation du
        # chemin (un chemin piégé reste un 400) et AVANT toute transmission.
        if not await self._generic_directory_safe():
            return await self._error(send, 403, "ACME directory not available")
        await self._proxy_request(scope, receive, send, target)

    async def _proxy_acme_long(self, scope, receive, send, path: str, generic: bool = False) -> None:
        """Proxy du chemin natif ACME, générique ou lié à un rôle."""
        settings = get_settings()
        prefix = f"/v1/{_PKI_INT_MOUNT}"
        acme_suffix = path[len(prefix):]  # /acme/new-nonce, /acme/directory, etc.

        if ".." in acme_suffix or "//" in acme_suffix or not _SAFE_ACME_SUFFIX.fullmatch(acme_suffix):
            logger.warning(f"⚠️ PkiMiddleware (long path) : path ACME rejeté : {acme_suffix!r}")
            return await self._error(send, 400, "Invalid ACME path")

        target = f"{settings.openbao_addr}/v1/{_PKI_INT_MOUNT}{acme_suffix}"
        query = scope.get("query_string", b"")
        if query:
            query_str = query.decode(errors="replace")
            if ".." in query_str or not _SAFE_QUERY_STRING.fullmatch(query_str):
                return await self._error(send, 400, "Invalid query parameters")
            target += f"?{query_str}"

        if generic and not await self._generic_directory_safe():
            return await self._error(send, 403, "ACME directory not available")
        await self._proxy_request(scope, receive, send, target)

    async def _proxy_pki_ca(self, scope, receive, send, path: str) -> None:
        settings = get_settings()
        if path == "/pki/ca/crl.pem":
            return await self._published_crls(send)
        # Whitelist stricte — les paths /pki/ca/* sont fixes, pas d'injection possible
        path_map = {
            "/pki/ca/root.pem":  f"{settings.openbao_addr}/v1/{_PKI_ROOT_MOUNT}/ca/pem",
            "/pki/ca/chain.pem": f"{settings.openbao_addr}/v1/{_PKI_INT_MOUNT}/ca_chain",
        }
        target = path_map.get(path)
        if not target:
            return await self._error(send, 404, "Not found")
        await self._proxy_request(scope, receive, send, target)

    async def _published_crls(self, send) -> None:
        from .vault.pki_ca import read_published_crls
        # Une seule lecture à la fois pour tous les appelants anonymes. Ce n'est pas un cache :
        # la demande suivante relit. `shield` : un client qui part n'interrompt pas les autres.
        if self._crl_read is None or self._crl_read.done():
            self._crl_read = asyncio.create_task(read_published_crls())
        try:
            body = "".join(pem.strip() + "\n" for pem in await asyncio.shield(self._crl_read)).encode()
        except httpx.HTTPStatusError as e:
            # Inventaire refusé : PKI non configurée, pas une panne. Une liste manquante, si.
            if e.request.method == "LIST" and e.response.status_code in (403, 404):
                return await self._error(send, e.response.status_code, "PKI not available")
            logger.error("❌ PkiMiddleware : CRL illisible (HTTP %s)", e.response.status_code)
            return await self._error(send, 502, "PKI backend unavailable")
        except Exception as e:
            logger.error("❌ PkiMiddleware : CRL illisible (%s)", type(e).__name__)
            return await self._error(send, 502, "PKI backend unavailable")
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"content-type", b"application/x-pem-file"),
            (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def _proxy_request(self, scope, receive, send, target: str) -> None:
        method = scope.get("method", "GET")

        body = bytearray()
        more = True
        while more:
            event = await receive()
            if event.get("type") == "http.disconnect":
                return None  # requête interrompue : rien n'est transmis à OpenBao
            body += event.get("body", b"")
            if len(body) > _MAX_BODY_BYTES:
                return await self._error(send, 413, "Request body too large")
            more = event.get("more_body", False)

        req_headers = {}
        for name_b, value_b in scope.get("headers", []):
            name = name_b.decode().lower()
            if name in ("content-type", "accept", "user-agent"):
                req_headers[name] = value_b.decode()

        try:
            async with httpx.AsyncClient(timeout=30.0, verify=TLS_CONTEXT) as http_client:
                resp = await http_client.request(
                    method=method,
                    url=target,
                    content=bytes(body),
                    headers=req_headers,
                    follow_redirects=False,  # SÉCURITÉ : pas de SSRF via redirections
                )
        except (httpx.InvalidURL, httpx.UnsupportedProtocol) as e:
            # #160 : une URL que NOTRE client refuse est un défaut de la requête
            # entrante, pas une panne d'OpenBao — qui n'a jamais été contacté.
            # L'ancien `except Exception` unique répondait « PKI backend
            # unavailable » et journalisait « connexion OpenBao échouée » : un
            # appelant NON AUTHENTIFIÉ pouvait donc faire émettre à notre service
            # une fausse panne de tiers, et toute supervision branchée sur ce
            # signal devenait un générateur d'alarme déclenchable de l'extérieur.
            # Même faute que #86/#152/#154 : ne jamais présenter un fait sur
            # l'appelant comme une indisponibilité d'un tiers.
            logger.warning("⚠️ PkiMiddleware : requête invalide (%s) — %s",
                           type(e).__name__, e)
            return await self._error(send, 400, "Invalid ACME request")
        except Exception as e:
            logger.error(f"❌ PkiMiddleware : connexion OpenBao échouée ({target}) : {e}")
            return await self._error(send, 502, "PKI backend unavailable")

        resp_headers = []
        for name, value in resp.headers.items():
            if name.lower() in _ACME_RESPONSE_HEADERS:
                resp_headers.append((name.lower().encode(), value.encode()))

        content = resp.content
        resp_headers.append((b"content-length", str(len(content)).encode()))

        await send({
            "type": "http.response.start",
            "status": resp.status_code,
            "headers": resp_headers,
        })
        await send({"type": "http.response.body", "body": content})

    async def _error(self, send, status: int, message: str) -> None:
        # MOYEN : json.dumps évite les injections JSON via message
        body = json.dumps({"status": "error", "message": message}).encode()
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        })
        await send({"type": "http.response.body", "body": body})
