"""OpenBao lent (v0.31.0) : le service continue de répondre, sans ouvrir de course.

Temps mesuré par un témoin qui bat toutes les 5 ms sur la même boucle.
"""
import asyncio
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from mcp_vault import server
from mcp_vault.pki_middleware import PkiMiddleware
from mcp_vault.vault import pki_ca, usage
from tests.conftest import auth_context
from tests.test_isolation_coffres_031 import ROLE, coffres, identite  # noqa: F401
from tests.test_pki_sign_csr_openbao import bao  # noqa: F401


async def gel_maximal(travail):
    """Résultat de `travail` et plus long silence de la boucle pendant ce temps."""
    pire, fini = 0.0, asyncio.Event()

    async def temoin():
        nonlocal pire
        dernier = time.perf_counter()
        while not fini.is_set():
            await asyncio.sleep(0.005)
            maintenant = time.perf_counter()
            pire, dernier = max(pire, maintenant - dernier), maintenant

    battement = asyncio.create_task(temoin())
    await asyncio.sleep(0.02)
    try:
        resultat = await travail
    finally:
        fini.set()
        await battement                       # compte aussi le dernier silence
    return resultat, pire


async def test_generation_de_cle_ssh_hors_de_la_boucle(coffres):  # noqa: F811
    """Mesuré : 0,3 à 1,5 s de service gelé, sonde de santé comprise."""
    ecrire = type(coffres).write

    def generation_lente(self, path, *a, **k):
        if path.endswith("/config/ca"):
            time.sleep(0.4)
        return ecrire(self, path, *a, **k)

    with identite("alice"), patch.object(type(coffres), "write", generation_lente):
        await server.vault_create(vault_id="web")
        resultat, gel = await gel_maximal(server.ssh_ca_setup(vault_id="web", **ROLE))
    assert resultat["status"] == "ok" and gel < 0.2, f"boucle gelée {gel:.2f} s"


@pytest.mark.parametrize("cible", ["web", "ssh-ca-web"])
async def test_coffre_non_supprimable_pendant_la_generation_de_cle(coffres, cible, monkeypatch):  # noqa: F811
    """Sinon le coffre, recréé par Bob, recevrait la CA et le rôle demandés par Alice. Le
    montage SSH ne doit pas non plus pouvoir être supprimé comme s'il était un coffre."""
    monkeypatch.setattr(usage, "DELETE_WAIT_SECONDS", 0.2)
    ecrire = type(coffres).write
    en_cours, suite = threading.Event(), threading.Event()

    def generation(self, path, *a, **k):
        if path.endswith("/config/ca"):
            en_cours.set()
            suite.wait(5)
        return ecrire(self, path, *a, **k)

    async def alice():
        with identite("alice"):
            return await server.ssh_ca_setup(vault_id="web", **ROLE)

    async def suppression():
        while not en_cours.is_set():
            await asyncio.sleep(0.01)
        try:
            with identite("adm", "read", "write", "admin"):
                return await server.vault_delete(vault_id=cible, confirm=True)
        finally:
            suite.set()

    with identite("alice"):
        await server.vault_create(vault_id="web")
    with patch.object(type(coffres), "write", generation):
        configure, refuse = await asyncio.wait_for(asyncio.gather(alice(), suppression()), 20)
    assert configure["status"] == "ok" and refuse["status"] == "error"
    assert {"web", "ssh-ca-web"} <= coffres.montages()
    with identite("adm", "read", "write", "admin"):
        assert (await server.vault_delete(vault_id="web", confirm=True))["status"] == "deleted"


async def test_annulation_garde_le_coffre_occupe_jusqu_a_la_fin_du_thread(coffres, monkeypatch):  # noqa: F811
    """L'appelant annule ; le thread, lui, écrit encore."""
    monkeypatch.setattr(usage, "DELETE_WAIT_SECONDS", 0.05)
    ecrire = type(coffres).write
    en_cours, suite = threading.Event(), threading.Event()

    def generation(self, path, *a, **k):
        if path.endswith("/config/ca"):
            en_cours.set()
            suite.wait(5)
        return ecrire(self, path, *a, **k)

    with identite("alice"):
        await server.vault_create(vault_id="web")
        with patch.object(type(coffres), "write", generation):
            tache = asyncio.create_task(server.ssh_ca_setup(vault_id="web", **ROLE))
            while not en_cours.is_set():
                await asyncio.sleep(0.01)
            tache.cancel()
            await asyncio.sleep(0.05)
            with pytest.raises(usage.VaultBusy):
                async with usage.deleting("web"):
                    pass
            suite.set()
            with pytest.raises(asyncio.CancelledError):
                await tache
    async with usage.deleting("web"):
        with pytest.raises(usage.VaultBusy), usage.in_use("web"):
            pass
        with usage.in_use("autre"):
            pass
    assert not usage._usages and not usage._deletions


async def test_wrap_en_attente_ne_livre_pas_le_secret_du_proprietaire_suivant(coffres, monkeypatch):  # noqa: F811
    """Le wrap attend un thread ; pendant ce temps le coffre ne peut pas changer de mains."""
    from mcp_vault.vault import wrapping
    monkeypatch.setattr(usage, "DELETE_WAIT_SECONDS", 0.1)
    monkeypatch.setattr(wrapping, "get_wrap_registry", lambda: None)
    en_cours, suite = threading.Event(), threading.Event()
    recu = []

    def travail(vault_id, *a, **k):
        en_cours.set()
        suite.wait(5)
        recu.append(vault_id)
        return {"status": "ok"}

    monkeypatch.setattr(wrapping, "_wrap_secret_blocking", travail)
    with identite("alice"):
        await server.vault_create(vault_id="web")
        tache = asyncio.create_task(wrapping.wrap_secret("web", "cle", "m", "op"))
        while not en_cours.is_set():
            await asyncio.sleep(0.01)
    with identite("adm", "read", "write", "admin"):
        refuse = await server.vault_delete(vault_id="web", confirm=True)
    suite.set()
    assert refuse["error_type"] == "vault_busy" and (await tache)["status"] == "ok" and recu == ["web"]


async def test_inventaire_pki_borne():
    client = MagicMock()
    client.list.return_value = {"data": {"keys": [f"{i:x}" for i in range(3000)]}}
    client.read.return_value = {"data": {}}
    with patch.object(pki_ca, "_get_hvac_client", return_value=client), \
            patch.object(pki_ca, "is_pki_initialized", return_value=True):
        lues = []

        async def temoin():
            while True:
                lues.append(client.read.call_count)
                await asyncio.sleep(0)

        tache = asyncio.create_task(temoin())
        resultat = await pki_ca.list_issued_certs(limit=10**9, offset=-5)
        tache.cancel()
        assert len(resultat["certs"]) == 1000 and resultat["total"] == 3000
        assert client.read.call_count == 1000
        # Les autres requêtes passent pendant l'inventaire : jamais plus de 25 lectures d'affilée.
        assert max(b - a for a, b in zip(lues, lues[1:])) <= 25
        assert (await pki_ca.list_issued_certs(limit=2, offset=1))["certs"][0]["serial"] == "1"


async def test_coffre_recree_pendant_une_lecture(coffres):  # noqa: F811
    """Alice est autorisée, sa lecture attend ; son coffre est supprimé puis recréé pour Bob.
    Elle ne doit jamais recevoir le secret de Bob."""
    with identite("alice"):
        await server.vault_create(vault_id="web")
        ecrit = await server.secret_write(vault_id="web", path="cle", data={"valeur": "ALICE"})
        assert ecrit["status"] == "ok", ecrit
    kv = type(coffres.secrets.kv.v2)
    lire, en_lecture, suite = kv.read_secret_version, threading.Event(), threading.Event()

    def lecture_lente(self, path, *a, **k):
        if path == "cle":
            en_lecture.set()
            suite.wait(1.0)
        return lire(self, path, *a, **k)

    async def alice():
        with identite("alice"):
            return await server.secret_read(vault_id="web", path="cle")

    async def remplacement():
        while not en_lecture.is_set():
            await asyncio.sleep(0.01)
        with identite("adm", "read", "write", "admin"):
            await server.vault_delete(vault_id="web", confirm=True)
        with identite("bob"):
            await server.vault_create(vault_id="web")
            await server.secret_write(vault_id="web", path="cle", data={"valeur": "BOB"})
        suite.set()

    with patch.object(kv, "read_secret_version", lecture_lente):
        lu, _ = await asyncio.wait_for(asyncio.gather(alice(), remplacement()), 15)
    assert "BOB" not in str(lu)


@pytest.mark.parametrize("methode, chemin, corps, attendu", [
    ("POST", "/acme/new-order", [b"x" * 70_000], 413), ("DELETE", "/acme/new-order", [b""], 405),
    ("POST", "/pki/ca/root.pem", [b""], 405), ("GET", "/acme/%2e%2e/%2e%2e/sys/mounts", [b""], 400),
    ("POST", "/acme/new-order", [b"debut", None], None)])
async def test_facade_pki_bornee(methode, chemin, corps, attendu):
    """Façade publique : corps borné, requête interrompue non transmise, méthodes fermées."""
    messages = [{"type": "http.disconnect"} if c is None else
                {"type": "http.request", "body": c, "more_body": corps[-1] is None} for c in corps]
    recu = []

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        recu.append(message)

    async def hors(*_):
        raise AssertionError("requête sortie de la façade")

    transmis = MagicMock(side_effect=AssertionError("transmis à OpenBao"))
    facade = PkiMiddleware(hors)
    with patch("httpx.AsyncClient.request", transmis), patch("httpx.AsyncClient.send", transmis), \
            patch.object(PkiMiddleware, "_generic_directory_safe", return_value=True):
        await facade({"type": "http", "method": methode, "path": chemin, "query_string": b"",
                      "headers": []}, receive, send)
    transmis.assert_not_called()
    assert (recu[0]["status"] if recu else None) == attendu
