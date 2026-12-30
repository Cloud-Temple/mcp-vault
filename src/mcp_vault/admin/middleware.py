# -*- coding: utf-8 -*-
"""
AdminMiddleware ASGI — Console d'administration web (/admin).

Intercepte les routes /admin, /admin/static/*, /admin/api/*
AVANT l'auth MCP (l'admin gère sa propre auth Bearer ; l'autorisation dépend
ensuite de la route : lecture, `write` ou `admin`).
"""

import hashlib
import json
import mimetypes
from pathlib import Path

# Posés par l'application ET par le WAF (waf/Caddyfile, même CSP) : la console
# reste protégée si l'image est exposée derrière une autre façade. Aucun
# 'unsafe-inline' : la page ne contient ni code ni style en ligne, contrat
# vérifié par tests/js/console_socle_contract.test.js.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_SECURITY_HEADERS = [
    (b"content-security-policy", CONTENT_SECURITY_POLICY.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
]


class AdminMiddleware:
    """
    Middleware ASGI outermost — sert la console admin et l'API REST.

    Routes interceptées :
        GET  /admin             → SPA HTML (admin.html)
        GET  /admin/static/*    → Fichiers statiques (CSS, JS, images)
        *    /admin/api/*       → API REST admin (délègue à api.py)
        Tout le reste           → Passe au middleware suivant (MCP)
    """

    def __init__(self, app, mcp_instance=None):
        self.app = app
        self.mcp = mcp_instance
        self.static_dir = (Path(__file__).parent.parent / "static").resolve()
        self._files = {}  # chemin → (mtime_ns, taille, contenu, ETag)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path = scope.get("path", "")
        method = scope.get("method", "GET")

        # --- CORS preflight ---
        if method == "OPTIONS" and path.startswith("/admin/api/"):
            return await self._cors_response(send)

        # --- SPA HTML ---
        if path in ("/admin", "/admin/"):
            return await self._serve_file(scope, send, self.static_dir / "admin.html",
                                          "text/html; charset=utf-8")

        # --- Fichiers statiques (sécurisé contre LFI/path traversal) ---
        if path.startswith("/admin/static/"):
            rel = path[len("/admin/static/"):]
            # Bloquer les traversées de répertoire ET les chemins absolus
            if ".." in rel or rel.startswith("/") or not rel:
                return await self._error(send, 403, "Forbidden")
            # Résoudre le chemin et vérifier qu'il reste dans static_dir
            try:
                resolved = (self.static_dir / rel).resolve()
            except (OSError, ValueError):
                return await self._error(send, 404, "Not found")
            if not resolved.is_relative_to(self.static_dir):
                return await self._error(send, 403, "Forbidden")
            return await self._serve_file(scope, send, resolved)

        # --- API REST admin ---
        if path.startswith("/admin/api/"):
            from .api import handle_admin_api
            return await handle_admin_api(scope, receive, send, self.mcp)

        # --- Tout le reste → middleware suivant ---
        return await self.app(scope, receive, send)

    def _load(self, filepath):
        """Contenu et ETag d'un fichier, relus seulement s'il a changé sur disque."""
        stat = filepath.stat()
        cached = self._files.get(filepath)
        if cached and cached[:2] == (stat.st_mtime_ns, stat.st_size):
            return cached[2:]
        body = filepath.read_bytes()
        etag = f'"{hashlib.sha256(body).hexdigest()[:32]}"'.encode()
        self._files[filepath] = (stat.st_mtime_ns, stat.st_size, body, etag)
        return body, etag

    async def _serve_file(self, scope, send, filepath, content_type=None):
        """Sert un fichier de static/. `no-cache` + ETag : le navigateur revalide
        à chaque visite et ne retélécharge que ce qui a changé."""
        try:
            found = filepath.is_file()
        except (OSError, ValueError):  # nom trop long, octet nul
            found = False
        if not found:
            return await self._error(send, 404, "Not found")
        if content_type is None:
            content_type = mimetypes.guess_type(filepath.name)[0] or "application/octet-stream"
        body, etag = self._load(filepath)
        headers = [(b"cache-control", b"no-cache"), (b"etag", etag), *_SECURITY_HEADERS]
        known = b",".join(v for k, v in scope.get("headers", []) if k == b"if-none-match")
        # Le WAF compresse : il peut affaiblir l'ETag (W/) sans changer le contenu.
        if etag in [tag.strip().removeprefix(b"W/") for tag in known.split(b",")]:
            await send({"type": "http.response.start", "status": 304, "headers": headers})
            return await send({"type": "http.response.body", "body": b""})
        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", content_type.encode()),
                (b"content-length", str(len(body)).encode()),
                *headers,
            ],
        })
        await send({"type": "http.response.body", "body": body})

    async def _cors_response(self, send):
        """Répond aux preflight OPTIONS SANS autoriser d'origine tierce : la console
        est servie par le même hôte (même règle que waf/Caddyfile)."""
        await send({
            "type": "http.response.start",
            "status": 204,
            "headers": [
                (b"access-control-allow-methods", b"GET, POST, PUT, DELETE, OPTIONS"),
                (b"access-control-allow-headers", b"Authorization, Content-Type"),
                (b"access-control-max-age", b"3600"),
            ],
        })
        await send({"type": "http.response.body", "body": b""})

    async def _error(self, send, status, message):
        """Retourne une erreur JSON."""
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


class RetentionOnlyMiddleware:
    """Close all HTTP surfaces except the fixed retention POSTs when enabled."""

    def __init__(self, app, settings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if (
            scope.get("type") != "http"
            or self.settings.metadata_operator_mode != "retention-only"
        ):
            return await self.app(scope, receive, send)

        from ..storage.operator import retention_only_scope_allowed

        if not retention_only_scope_allowed(scope):
            body = json.dumps(
                {"status": "error", "message": "Action opérateur refusée"}
            ).encode()
            await send({
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            })
            await send({"type": "http.response.body", "body": body})
            return

        return await self.app(scope, receive, send)
