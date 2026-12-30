"""Isolation des coffres (v0.31.0), contre un OpenBao RÉEL et par les outils MCP.

Les droits passent par les vrais outils de `server.py` (policy, accès, écriture) ; seules
les pannes d'OpenBao sont provoquées, au point exact où elles se produiraient.
"""
from unittest.mock import patch

import pytest

from mcp_vault import server
from mcp_vault.vault import spaces
from tests.conftest import auth_context
from tests.test_pki_sign_csr_openbao import bao, pki  # noqa: F401 — OpenBao réel partagé

CLE_SSH = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBvFPYMvkL0BlR0u4rXYzoFb3kXjOZyP3gH1c0Rk0l5m demo"
ROLE = {"role_name": "ops", "allowed_users": "ops", "default_user": "ops"}


def identite(nom, *permissions):
    return auth_context({"client_name": nom, "auth_type": "token", "allowed_resources": [],
                         "permissions": list(permissions or ("read", "write"))})


def admin():
    return identite("adm", "read", "write", "admin")


@pytest.fixture
def coffres(bao):  # noqa: F811
    client = bao.client

    def montages():
        return {m.rstrip("/") for m in client.sys.list_mounted_secrets_engines()["data"]}

    depart = montages()
    with patch("mcp_vault.vault.spaces.get_hvac_client", return_value=client), \
            patch("mcp_vault.vault.secrets.get_hvac_client", return_value=client), \
            patch("mcp_vault.vault.ssh_ca.get_hvac_client", return_value=client):
        client.montages = montages
        yield client
    for nom in montages() - depart:
        client.sys.disable_secrets_engine(path=nom)


def proprietaire(client, coffre):
    return client.secrets.kv.v2.read_secret_version(
        path="_vault_meta", mount_point=coffre)["data"]["data"].get("created_by")


async def test_pas_de_ca_ssh_sur_un_coffre_inexistant(coffres):
    """Eve préparait une CA sur un nom libre ; le futur propriétaire en héritait."""
    with identite("eve"):
        resultat = await server.ssh_ca_setup(vault_id="futur-bastion", **ROLE)
    assert resultat["status"] == "error"
    assert "ssh-ca-futur-bastion" not in coffres.montages()
    with admin():
        assert (await server.ssh_ca_setup(vault_id="futur-bastion", **ROLE))["status"] == "error"
    assert "ssh-ca-futur-bastion" not in coffres.montages(), "même un admin crée une CA sans coffre"


async def test_creation_refusee_si_une_ca_orpheline_attend(coffres):
    coffres.sys.enable_secrets_engine(backend_type="ssh", path="ssh-ca-bastion")
    with identite("bob"):
        resultat = await server.vault_create(vault_id="bastion")
    assert resultat["status"] == "error" and "bastion" not in coffres.montages()


async def test_ca_orpheline_ne_signe_plus(coffres):
    """CA créée avant la v0.31.0 sans coffre : un jeton portant ce nom la faisait signer."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    cle = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    porteur = {"client_name": "eve", "auth_type": "token", "permissions": ["read", "write"],
               "allowed_resources": ["bastion"]}
    signer = {"vault_id": "bastion", "role_name": "ops", "public_key": cle}
    with admin():
        assert (await server.vault_create(vault_id="bastion"))["status"] == "created"
        assert (await server.ssh_ca_setup(vault_id="bastion", **ROLE))["status"] == "ok"
    with auth_context(porteur):
        assert (await server.ssh_sign_key(**signer))["status"] == "ok", "témoin : le coffre existe"
        coffres.sys.disable_secrets_engine(path="bastion")
        resultat = await server.ssh_sign_key(**signer)
    assert resultat["status"] == "error" and "signed_key" not in resultat


async def test_nom_reserve_aux_ca_ssh_refuse(coffres):
    """Le coffre `ssh-ca-bob` occupait la CA de `bob`, puis disparaissait avec lui."""
    with identite("eve"):
        resultat = await server.vault_create(vault_id="ssh-ca-bob")
    assert resultat["status"] == "error" and "ssh-ca-bob" not in coffres.montages()


async def test_parcours_normal_inchange(coffres):
    with identite("alice"):
        assert (await server.vault_create(vault_id="web"))["status"] == "created"
        assert (await server.vault_info(vault_id="web"))["status"] == "ok"
        assert (await server.ssh_ca_setup(vault_id="web", **ROLE))["status"] == "ok"
        assert (await server.vault_update(vault_id="web", description="x"))["status"] == "updated"
    with identite("eve"):
        assert (await server.vault_info(vault_id="web"))["status"] == "error"
        assert (await server.vault_create(vault_id="web"))["status"] == "error"
    assert proprietaire(coffres, "web") == "alice"
    with admin():
        assert (await server.vault_delete(vault_id="web", confirm=True))["status"] == "deleted"
    assert not {"web", "ssh-ca-web"} & coffres.montages()


async def test_suppression_refusee_si_la_ca_ssh_reste(coffres):
    """Sinon le prochain coffre du même nom hérite de la CA et signe pour ses serveurs."""
    with identite("alice"):
        await server.vault_create(vault_id="web")
        await server.ssh_ca_setup(vault_id="web", **ROLE)
    demonter = coffres.sys.disable_secrets_engine

    def panne(path):
        if path == "ssh-ca-web":
            raise ConnectionError("panne provoquée")
        return demonter(path=path)

    with patch.object(type(coffres.sys), "disable_secrets_engine", lambda _self, path: panne(path)), admin():
        resultat = await server.vault_delete(vault_id="web", confirm=True)
    assert resultat["status"] == "error"
    assert {"web", "ssh-ca-web"} <= coffres.montages(), "coffre supprimé alors que sa CA survit"


async def test_creation_sans_proprietaire_enregistre_annulee(coffres):
    """Avant : `created`, puis accès refusé à son propre créateur, et nom bloqué."""
    kv = type(coffres.secrets.kv.v2)
    with patch.object(kv, "create_or_update_secret", side_effect=ConnectionError("panne")), \
            patch("asyncio.sleep", return_value=None), identite("alice"):
        resultat = await server.vault_create(vault_id="web")
    assert resultat["status"] == "error" and "web" not in coffres.montages()
    with identite("alice"):
        assert (await server.vault_create(vault_id="web"))["status"] == "created"


async def test_mise_a_jour_pendant_une_panne_ne_vole_pas_la_propriete(coffres):
    with identite("alice"):
        await server.vault_create(vault_id="web")
    kv = type(coffres.secrets.kv.v2)
    with patch.object(kv, "read_secret_version", side_effect=ConnectionError("panne")), admin():
        resultat = await server.vault_update(vault_id="web", description="nouvelle")
    assert resultat["status"] == "error"
    assert proprietaire(coffres, "web") == "alice"


async def test_mise_a_jour_sans_metadonnees_n_attribue_pas_le_coffre(coffres):
    with identite("alice"):
        await server.vault_create(vault_id="web")
    coffres.secrets.kv.v2.delete_metadata_and_all_versions(path="_vault_meta", mount_point="web")
    with admin():
        await server.vault_update(vault_id="web", description="nouvelle")
    assert proprietaire(coffres, "web") != "adm", "l'admin est devenu propriétaire en silence"


@pytest.mark.parametrize("nom", ["x/../_sys_pki_root", "/_sys_pki_int", "_sys_pki_root", "../_sys_pki_int"])
async def test_la_pki_survit_a_vault_delete(coffres, pki, nom):  # noqa: F811
    for montage in ("_sys_pki_root", "_sys_pki_int"):
        coffres.sys.enable_secrets_engine(backend_type="pki", path=montage)
    with admin():
        resultat = await server.vault_delete(vault_id=nom, confirm=True)
    assert resultat["status"] == "error"
    assert {"_sys_pki_root", "_sys_pki_int"} <= coffres.montages()


async def test_role_pki_ne_sonde_pas_les_coffres(coffres, pki):  # noqa: F811
    """`../../bob/data/web/banque` était lu avec le jeton root : existence révélée."""
    from tests.test_pki_sign_csr_openbao import _setup
    await _setup()
    with identite("bob"):
        await server.vault_create(vault_id="bob")
    coffres.secrets.kv.v2.create_or_update_secret(path="web/banque", secret={"a": "b"}, mount_point="bob")
    lus = []
    lire = type(coffres).read

    def espion(self, path, *a, **k):
        lus.append(path)
        return lire(self, path, *a, **k)

    with patch.object(type(coffres), "read", espion), identite("eve", "read"):
        present = await server.pki_ca_role_info(role_name="../../bob/data/web/banque")
        absent = await server.pki_ca_role_info(role_name="../../bob/data/web/rien")
        normal = await server.pki_ca_role_info(role_name="acme-servers")
    assert present["status"] == absent["status"] == "error" and present["message"] == absent["message"]
    assert not [p for p in lus if ".." in p]
    assert normal["status"] == "ok"


async def test_acces_reserve_au_proprietaire_sans_lecture_de_tous_les_coffres(coffres):
    with identite("alice"):
        await server.vault_create(vault_id="web")
    lister = type(coffres.sys).list_mounted_secrets_engines
    appels = []
    with patch.object(type(coffres.sys), "list_mounted_secrets_engines",
                      lambda self: appels.append(1) or lister(self)):
        assert spaces.check_vault_owner("web", "alice") is True
        assert spaces.check_vault_owner("web", "eve") is False
        assert not appels, "la table de tous les coffres est relue à chaque requête"
        assert spaces.check_vault_owner("absent", "eve") is False
