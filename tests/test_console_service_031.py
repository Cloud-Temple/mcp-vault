"""Service de la console /admin (v0.31.0) : en-têtes, cache et confinement des fichiers.

La vraie AdminMiddleware répond, sur les vrais fichiers de static/ ; le middleware
suivant échoue s'il est atteint.
"""
import asyncio

import pytest

from mcp_vault.admin.middleware import AdminMiddleware


async def _hors_console(scope, receive, send):
    raise AssertionError(f"requête sortie de la console : {scope['path']}")


@pytest.fixture
def console():
    app = AdminMiddleware(_hors_console)

    def appeler(path, method="GET", headers=()):
        recu = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            recu.append(message)

        asyncio.run(app({"type": "http", "path": path, "method": method,
                         "headers": list(headers), "query_string": b""}, receive, send))
        corps = b"".join(m.get("body", b"") for m in recu)
        return recu[0]["status"], dict(recu[0]["headers"]), corps

    appeler.app = app
    return appeler


@pytest.mark.parametrize("path", ["/admin", "/admin/static/js/app.js", "/admin/static/css/admin.css",
                                  "/admin/static/img/logo-cloudtemple.svg"])
def test_fichier_servi_avec_les_en_tetes_de_securite(console, path):
    status, headers, corps = console(path)
    assert status == 200 and corps
    csp = headers[b"content-security-policy"].decode()
    assert "unsafe" not in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert headers[b"x-content-type-options"] == b"nosniff"
    assert headers[b"x-frame-options"] == b"DENY"


def test_etag_evite_le_retelechargement_et_suit_le_contenu(console, tmp_path):
    (tmp_path / "a.js").write_text("un")
    console.app.static_dir = tmp_path
    status, headers, corps = console("/admin/static/a.js")
    etag = headers[b"etag"]
    assert (status, corps) == (200, b"un")
    for valeur in (etag, b"W/" + etag, b'"autre", ' + etag):
        status, headers, corps = console("/admin/static/a.js", headers=[(b"if-none-match", valeur)])
        assert (status, corps) == (304, b""), valeur
        assert b"content-security-policy" in headers
    (tmp_path / "a.js").write_text("deux!")
    status, _, corps = console("/admin/static/a.js", headers=[(b"if-none-match", etag)])
    assert (status, corps) == (200, b"deux!"), "ancien contenu servi après modification"


@pytest.mark.parametrize("rel", ["../config.py", "js/../../config.py", "/etc/passwd", "", "js", "absent.js",
                                 "a\x00.js", "x" * 5000])
def test_rien_hors_de_static(console, rel):
    status, _, corps = console("/admin/static/" + rel)
    assert status in (403, 404)
    assert b"class Settings" not in corps and b"root:" not in corps


def test_lien_symbolique_sortant_refuse(console, tmp_path):
    racine = tmp_path / "static"
    voisin = tmp_path / "static-prive"       # préfixe commun : piège de startswith()
    racine.mkdir(), voisin.mkdir()
    (voisin / "cle").write_text("SECRET")
    (racine / "lien").symlink_to(voisin / "cle")
    console.app.static_dir = racine.resolve()
    status, _, corps = console("/admin/static/lien")
    assert status == 403 and b"SECRET" not in corps


def test_preflight_n_autorise_aucune_origine(console):
    status, headers, _ = console("/admin/api/tokens", method="OPTIONS",
                                 headers=[(b"origin", b"https://ailleurs.example")])
    assert status == 204
    assert b"access-control-allow-origin" not in headers
