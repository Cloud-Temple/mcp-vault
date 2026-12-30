"""Entrées hostiles et journal d'audit (v0.31.0), à travers les vrais middlewares.

Le journal est un vrai AuditStore sur disque ; seules les primitives OpenBao sont simulées.
"""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from mcp_vault import audit
from mcp_vault.admin import api
from mcp_vault.auth.middleware import AuthMiddleware
from mcp_vault.auth.token_store import TokenStore

AMORCE = "Cle-De-Test-Locale-2026-Assez-Longue-Pour-Les-Tests!!"
ADMIN = {"client_name": "admin", "auth_type": "bootstrap", "permissions": ["read", "write", "admin"],
         "allowed_resources": []}


@pytest.fixture
def journal(tmp_path, monkeypatch):
    magasin = audit.AuditStore(tmp_path / "audit.jsonl")
    monkeypatch.setattr(audit, "_audit_store", magasin)
    return magasin


async def requete(app, methode, chemin, corps=b"", entetes=(), query=b""):
    recu = []
    messages = [{"type": "http.request", "body": corps, "more_body": False}]

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        recu.append(message)

    await app({"type": "http", "method": methode, "path": chemin, "query_string": query,
               "headers": list(entetes), "client": ("192.0.2.1", 1)}, receive, send)
    texte = b"".join(m.get("body", b"") for m in recu)
    return recu[0]["status"], (json.loads(texte) if texte else {})


@pytest.fixture
def rest(journal):
    async def appeler(methode, chemin, corps=b"", **options):
        if not isinstance(corps, bytes):
            corps = json.dumps(corps).encode()
        with patch.object(api, "_get_token_info", return_value=dict(ADMIN)):
            return await requete(lambda s, r, e: api.handle_admin_api(s, r, e, MagicMock()),
                                 methode, chemin, corps, **options)
    return appeler


@pytest.mark.parametrize("surface", ["mcp", "admin"])
async def test_authorization_non_ascii_est_un_401(journal, surface, monkeypatch):
    entetes = [(b"authorization", b"Bearer \xff\xe9\x80")]
    if surface == "admin":
        app = lambda s, r, e: api.handle_admin_api(s, r, e, MagicMock())  # noqa: E731
        chemin = "/admin/api/vaults"
    else:
        app, chemin = AuthMiddleware(AsyncMock(side_effect=AssertionError("outil atteint"))), "/mcp"
    status, _ = await requete(app, "GET" if surface == "admin" else "POST", chemin, entetes=entetes)
    assert status == 401


@pytest.mark.parametrize("methode, chemin", [
    ("POST", "/admin/api/vaults"), ("PUT", "/admin/api/vaults/web"),
    ("POST", "/admin/api/vaults/web/secrets"), ("POST", "/admin/api/vaults/web/ssh/setup"),
    ("POST", "/admin/api/vaults/web/ssh/sign"), ("POST", "/admin/api/policies"),
    ("POST", "/admin/api/tokens"), ("POST", "/admin/api/pki/setup"), ("POST", "/admin/api/pki/issue"),
    ("POST", "/admin/api/pki/sign-csr"), ("POST", "/admin/api/pki/ca/rotate"),
])
@pytest.mark.parametrize("corps", [b'{"keep_old', b"[1]", b"\xff"])
async def test_corps_illisible_est_un_400_sans_effet(rest, methode, chemin, corps):
    """`/pki/ca/rotate` lançait une rotation d'autorité sur un JSON tronqué."""
    effet = AsyncMock(side_effect=AssertionError("effet déclenché"))
    with patch("mcp_vault.vault.pki_ca.rotate_intermediate", effet), \
            patch("mcp_vault.auth.token_store.get_token_store", return_value=MagicMock()):
        status, _ = await rest(methode, chemin, corps)
    assert status == 400


@pytest.mark.parametrize("chemin, corps", [
    ("/admin/api/vaults", {"vault_id": 1}), ("/admin/api/vaults/web/secrets", {"path": 3, "data": {"a": "b"}}),
    ("/admin/api/vaults/web/ssh/setup", {"role_name": ["x"]}), ("/admin/api/pki/issue", {"common_name": {}}),
])
async def test_champ_de_mauvais_type_est_un_400(rest, chemin, corps):
    status, _ = await rest("POST", chemin, corps)
    assert status == 400


@pytest.mark.parametrize("chemin, corps, champs, primitive", [
    ("/admin/api/vaults/web/ssh/setup", {"role_name": "ops"}, ("role_name", "allowed_users", "default_user", "ttl"),
     "mcp_vault.vault.ssh_ca.setup_ssh_ca_generic"),
    ("/admin/api/vaults/web/ssh/sign", {"role_name": "ops", "public_key": "ssh-ed25519 A"},
     ("role_name", "public_key", "ttl"), "mcp_vault.vault.ssh_ca.sign_ssh_key_generic"),
    ("/admin/api/vaults", {"vault_id": "web"}, ("vault_id", "description"), "mcp_vault.vault.spaces.create_space"),
    ("/admin/api/pki/ca/rotate", {}, ("overlap_ttl",), "mcp_vault.vault.pki_ca.rotate_intermediate"),
])
async def test_null_n_est_pas_une_absence(rest, chemin, corps, champs, primitive):
    """`allowed_users: null` devenait `*` : le rôle SSH s'ouvrait à tous, root compris."""
    with patch(primitive, AsyncMock(return_value={"status": "ok"})) as action:
        for champ in champs:
            assert (await rest("POST", chemin, {**corps, champ: None}))[0] == 400, champ
        action.assert_not_called()
        await rest("POST", chemin, corps)
        action.assert_called_once()


async def test_corps_trop_gros_est_un_413(rest):
    status, _ = await rest("POST", "/admin/api/vaults", b'"' + b"x" * (api._MAX_BODY_SIZE + 1))
    assert status == 413


@pytest.mark.parametrize("nom", [123, "", None, "a\nb", "x" * 129, "\ud800", ["a"]])
def test_nom_de_client_invalide_refuse_avant_ecriture(nom):
    """Un `client_name` non textuel était écrit, puis rendait TOUS les jetons illisibles."""
    magasin = TokenStore(SimpleNamespace(s3_endpoint_url="x", s3_access_key_id="x", s3_secret_access_key="x",
                                         s3_bucket_name="x", s3_region_name="x"))
    magasin._save = MagicMock(return_value=True)
    magasin._maybe_refresh = MagicMock()
    assert magasin.create(nom, ["read"])["status"] == "error"
    magasin._save.assert_not_called()
    assert "raw_token" in magasin.create("agent-1", ["read"], email="")


# ── Journal ──

@pytest.mark.parametrize("methode, chemin, corps, primitive, outil", [
    ("POST", "/admin/api/vaults", {"vault_id": "web"}, "mcp_vault.vault.spaces.create_space", "vault_create"),
    ("DELETE", "/admin/api/vaults/web", b"", "mcp_vault.vault.spaces.delete_space", "vault_delete"),
    ("POST", "/admin/api/vaults/web/secrets", {"path": "a", "type": "custom", "data": {"k": "VALEUR-SECRETE"}},
     "mcp_vault.vault.secrets.write_secret", "secret_write"),
    ("GET", "/admin/api/vaults/web/secrets/a", b"", "mcp_vault.vault.secrets.read_secret", "secret_read"),
    ("POST", "/admin/api/pki/issue", {"common_name": "a.example.test"},
     "mcp_vault.vault.pki_ca.issue_certificate", "pki_issue_cert"),
    ("POST", "/admin/api/pki/ca/rotate", {}, "mcp_vault.vault.pki_ca.rotate_intermediate",
     "pki_ca_rotate_intermediate"),
])
@pytest.mark.parametrize("issue", ["ok", "error"])
async def test_chaque_action_rest_laisse_une_trace_et_une_seule(rest, journal, methode, chemin, corps,
                                                               primitive, outil, issue):
    reussite = {"vault_create": "created", "vault_delete": "deleted"}.get(outil, "ok")
    resultat = {"status": reussite if issue == "ok" else "error", "message": "m", "private_key": "CLE-PRIVEE", "data": {"k": "VALEUR-SECRETE"}}
    with patch(primitive, AsyncMock(return_value=resultat)):
        await rest(methode, chemin, corps)
    lignes = [e for e in journal._buffer if e["tool"] == outil]
    assert len(lignes) == 1, [e["tool"] for e in journal._buffer]
    assert lignes[0]["client"] == "admin" and (lignes[0]["status"] == "error") == (issue == "error")
    if "/web" in chemin:
        assert lignes[0]["vault_id"] == "web"
    disque = journal._jsonl_path.read_text()
    assert "VALEUR-SECRETE" not in disque and "CLE-PRIVEE" not in disque


@pytest.mark.parametrize("erreur", [ConnectionError, asyncio.CancelledError])
async def test_action_tracee_meme_si_la_reponse_ne_part_pas(journal, erreur):
    """Le client coupe après la suppression : l'effet a eu lieu, le journal doit le dire."""
    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(_message):
        raise erreur()

    with patch.object(api, "_get_token_info", return_value=dict(ADMIN)), \
            patch("mcp_vault.vault.spaces.delete_space", AsyncMock(return_value={"status": "deleted"})) as action, \
            pytest.raises(erreur):
        await api.handle_admin_api({"type": "http", "method": "DELETE", "path": "/admin/api/vaults/web",
                                    "query_string": b"", "headers": [], "client": ("192.0.2.1", 1)},
                                   receive, send, MagicMock())
    action.assert_called_once()
    assert [(e["tool"], e["vault_id"], e["client"]) for e in journal._buffer] == [("vault_delete", "web", "admin")]


async def test_creation_de_jeton_une_seule_trace_succes_comme_echec(rest, journal):
    magasin = MagicMock()
    for resultat in ({"raw_token": "JETON-BRUT", "hash": "h"},
                     {"status": "error", "error_type": "storage_unavailable", "message": "m"}):
        journal._buffer.clear()
        magasin.acreate = AsyncMock(return_value=resultat)
        with patch.object(api, "get_token_store", return_value=magasin):
            await rest("POST", "/admin/api/tokens", {"client_name": "agent", "permissions": ["read"]})
        assert [e["tool"] for e in journal._buffer] == ["token_create"]
    assert "JETON-BRUT" not in journal._jsonl_path.read_text()


async def test_un_anonyme_ne_vide_pas_le_journal(journal, capsys):
    """5000 refus chassaient tout l'historique du tampon et remplissaient le disque."""
    audit.log_audit("vault_delete", "deleted", vault_id="temoin", client_name="alice")
    app = AuthMiddleware(AsyncMock(side_effect=AssertionError("outil atteint")))
    for _ in range(300):
        assert (await requete(app, "POST", "/mcp"))[0] == 401
        assert (await requete(lambda s, r, e: api.handle_admin_api(s, r, e, None), "GET", "/admin/api/vaults"))[0] == 401
    assert journal._buffer[0]["vault_id"] == "temoin"
    refus = [e for e in journal._buffer if e["tool"] == "bearer_auth"]
    assert 1 <= len(refus) <= 4, f"{len(refus)} lignes pour 600 refus"
    assert len(journal._jsonl_path.read_text().splitlines()) == len(journal._buffer)
    assert len(capsys.readouterr().err.splitlines()) <= 6


def test_surrogate_n_empeche_pas_l_ecriture(journal):
    audit.log_audit("ssh_request_operator_access", "ok", detail="motif \ud800 fin", client_name="op")
    assert journal._write_errors == 0
    assert "motif" in json.loads(journal._jsonl_path.read_text())["detail"]


async def test_filtres_du_journal_decodes(rest, journal):
    audit.log_audit("vault_info", "ok", client_name="a@b")
    audit.log_audit("vault_info", "ok", client_name="autre")
    _, corps = await rest("GET", "/admin/api/audit", query=b"client=a%40b&since=2020-01-01T00%3A00%3A00.000Z")
    assert [e["client"] for e in corps["entries"]] == ["a@b"]
    _, corps = await rest("GET", "/admin/api/audit", query=b"since=2999-01-01T00%3A00%3A00Z")
    assert corps["entries"] == []


def test_rechargement_du_journal_par_la_fin(journal, monkeypatch):
    monkeypatch.setattr(audit.AuditStore, "BUFFER_SIZE", 10)
    for i in range(40):
        journal.log("vault_info", "ok", detail=str(i), client_name="é")
    relu = audit.AuditStore(journal._jsonl_path)
    relu.load_recent()
    assert [e["detail"] for e in relu._buffer] == [str(i) for i in range(30, 40)]


@pytest.mark.parametrize("fin", ["\n", ""])
def test_un_gros_journal_n_est_pas_lu_en_entier(journal, monkeypatch, fin):
    """Journal d'avant la rotation : plusieurs Gio possibles, relus à chaque démarrage."""
    lignes = [json.dumps({"tool": "vault_info", "status": "ok", "detail": f"{i} " + "é" * 200}) for i in range(20000)]
    journal._jsonl_path.write_text("\n".join(lignes) + fin, encoding="utf-8")
    taille, lus = journal._jsonl_path.stat().st_size, []

    class Compteur:
        def __init__(self, fichier):
            self._f = fichier

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self._f.close()

        def __getattr__(self, nom):
            return getattr(self._f, nom)

        def read(self, *args):
            bloc = self._f.read(*args)
            lus.append(len(bloc))
            return bloc

        def __iter__(self):
            for ligne in self._f:
                lus.append(len(ligne.encode()) if isinstance(ligne, str) else len(ligne))
                yield ligne

    monkeypatch.setattr(audit, "open", lambda *a, **o: Compteur(open(*a, **o)), raising=False)
    journal.load_recent()
    attendues = [str(i) for i in range(20000 - journal.BUFFER_SIZE, 20000)]
    assert [e["detail"].split()[0] for e in journal._buffer] == attendues
    assert 0 < sum(lus) < taille / 2, f"{sum(lus)} octets lus sur {taille}"


def test_rotation_du_journal_sans_perte(journal, monkeypatch):
    monkeypatch.setattr(audit.AuditStore, "MAX_FILE_BYTES", 2000)
    for i in range(40):
        journal.log("vault_info", "ok", detail=str(i), client_name="a")
    fichiers = sorted(journal._jsonl_path.parent.glob("audit.jsonl*"))
    assert 2 < len(fichiers) <= 1 + audit.AuditStore.MAX_ARCHIVES and journal._write_errors == 0
    details = [json.loads(ligne)["detail"] for f in fichiers for ligne in f.read_text().splitlines()]
    assert sorted(details, key=int) == [str(i) for i in range(40)]
    relu = audit.AuditStore(journal._jsonl_path)
    relu.load_recent()
    assert relu._buffer[-1]["detail"] == "39" and len(relu._buffer) > 1


def test_refus_omis_comptes_puis_ecrits(journal, monkeypatch):
    horloge = [1000.0]
    monkeypatch.setattr(audit.time, "monotonic", lambda: horloge[0])
    for _ in range(51):
        audit.log_anonymous_refusal("bearer_auth", "missing_token")
    audit.log_anonymous_refusal("bearer_auth", "invalid_token")
    assert [e["detail"] for e in journal._buffer] == ["reason=missing_token", "reason=invalid_token"]
    horloge[0] += 61
    audit.log_audit("vault_info", "ok", client_name="alice")  # n'importe quelle activité suffit
    assert [e["detail"] for e in journal._buffer][2:] == ["reason=missing_token refus supplémentaires=50", ""]


@pytest.mark.parametrize("corps", [{"keep_old_issuer": "false"}, {"overlap_ttl": 48}, {"int_ttl": 1}])
async def test_rotation_d_autorite_types_stricts(rest, corps):
    with patch("mcp_vault.vault.pki_ca.rotate_intermediate", AsyncMock()) as rotation:
        assert (await rest("POST", "/admin/api/pki/ca/rotate", corps))[0] == 400
    rotation.assert_not_called()


async def test_requete_interrompue_sans_effet(journal):
    messages = [{"type": "http.request", "body": b'{"vault_id": "web"}', "more_body": True},
                {"type": "http.disconnect"}]
    recu = []

    async def receive():
        return messages.pop(0)

    async def send(message):
        recu.append(message)

    with patch.object(api, "_get_token_info", return_value=dict(ADMIN)), \
            patch("mcp_vault.vault.spaces.create_space", AsyncMock()) as creation:
        await api.handle_admin_api({"type": "http", "method": "POST", "path": "/admin/api/vaults",
                                    "query_string": b"", "headers": []}, receive, send, MagicMock())
    creation.assert_not_called()
    assert recu == []


# ── Signature de CSR (#231) ──

async def test_signature_mcp_journalise_le_numero_de_serie(journal):
    from mcp_vault import server
    from mcp_vault.auth.context import current_token_info
    signe = {"status": "ok", "certificate": "PEM-FEUILLE", "ca_chain": "PEM-CHAINE",
             "dns_name": "a.example.test", "serial_number": "12:34:ab"}
    marque = current_token_info.set(dict(ADMIN))
    try:
        with patch("mcp_vault.vault.pki_ca.sign_csr", AsyncMock(return_value=signe)):
            await server.pki_sign_csr(csr="x", usage="peer")
    finally:
        current_token_info.reset(marque)
    detail = journal._buffer[-1]["detail"]
    assert "usage=peer" in detail and "serial=12:34:ab" in detail and "PEM" not in detail


@pytest.mark.parametrize("outils", [[], ["pki_*"], ["vault_list"]])
def test_refus_de_signature_non_nommee_journalise(journal, outils):
    from mcp_vault.auth import context
    magasin = MagicMock()
    magasin.get.return_value = {"allowed_tools": outils}
    marque = context.current_token_info.set({"client_name": "agent", "auth_type": "token", "policy_id": "p",
                                             "permissions": ["read", "write"], "allowed_resources": ["web"]})
    try:
        with patch("mcp_vault.auth.policies.get_policy_store", return_value=magasin), \
                patch.object(context, "check_policy", return_value=None):
            assert context.check_pki_sign_permission("server")["error_type"] == "permission_denied"
    finally:
        context.current_token_info.reset(marque)
    assert [(e["tool"], e["status"], e["client"]) for e in journal._buffer] == [("pki_sign_csr", "denied", "agent")]


# ── Journal d'accès (#80) ──

async def test_un_chemin_ne_forge_pas_de_ligne_dans_le_journal_d_acces(capsys):
    from mcp_vault.auth import middleware

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    # Chemin tel qu'uvicorn le livre après décodage de %0d%0a, %C2%85 et %E2%80%A8.
    chemin = "/mcp\r\nFAUX\x85FAUX\u2028" + "a" * 5000
    await requete(middleware.LoggingMiddleware(app), "GET", chemin)
    lignes = capsys.readouterr().err.splitlines()
    assert len(lignes) == 1 and "404" in lignes[0] and len(lignes[0]) < 600
    entree = middleware.get_activity_log()[-1]
    assert len(entree["path"].splitlines()) == 1 and entree["path"].startswith("/mcp")
