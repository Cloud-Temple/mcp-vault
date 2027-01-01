"""#211 — PKI multi-domaine : plusieurs domaines sous une autorité, un droit par domaine.

Deux étages : la configuration, les policies et les gardes sans réseau ; puis un
OpenBao RÉEL et `openssl` pour tout ce qui émet (fixtures de
tests/test_pki_sign_csr_openbao.py : échec, jamais skip, dans l'image de test).

Chaque refus vérifie que RIEN n'a été émis ni écrit, et chaque série a son témoin
positif : un refus général ferait sinon passer les tests de refus.
"""
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509

from mcp_vault import server
from mcp_vault.auth.policies import PolicyStore, _validate_and_normalize_policy
from mcp_vault.config import Settings, split_pki_csr_domains
from mcp_vault.vault import pki_ca
from tests.conftest import admin_auth_context, auth_context
from tests.test_pki_csr_usages_229 import _facade, _signataire_simule
from tests.test_pki_sign_csr_openbao import (  # noqa: F401 — `bao` et `pki` sont des fixtures
    _INT_MOUNT, _cert_count, _csr, _openssl_purpose, _root_pem, _setup, _sign, _token, bao, pki)

DBAAS, PROD, PARENT = "dbaas.example.test", "prod.example.test", "example.test"
TOUS = ["pki_sign_csr", "pki_sign_csr:client", "pki_sign_csr:peer"]
ROLES = {"server": "csr-servers", "client": "csr-clients", "peer": "csr-peers"}


def _regle(domain, *usages):
    return {"domain": domain, "usages": list(usages or ("server",))}


def _magasin(**policies):
    """Magasin réel ; chaque policy = pki_rules, ou None pour une policy d'avant #211."""
    store = PolicyStore(SimpleNamespace(s3_endpoint_url="http://localhost:0", s3_bucket_name="b"))
    store._save = MagicMock(return_value=True)
    store._maybe_refresh = MagicMock()
    for policy_id, regles in policies.items():
        cree = store.create(policy_id, allowed_tools=TOUS, pki_rules=regles)
        assert cree["status"] == "created", cree
    return store


async def _demander(store, policy_id, nom, usage="server"):
    """L'outil MCP réel, appelé par un jeton non-admin."""
    with patch("mcp_vault.auth.policies.get_policy_store", return_value=store), \
            auth_context(_token(policy_id)):
        return await server.pki_sign_csr(csr=_csr(nom)[0], usage=usage)


# ── 1. PKI_CSR_DOMAIN ───────────────────────────────────────────────────────

@pytest.mark.parametrize("valeur,domaines", [
    ("", []), ("  ", []), (DBAAS, [DBAAS]), (f" {DBAAS} ", [DBAAS]),
    (f"{DBAAS},{PROD}", [DBAAS, PROD]), (f" {PROD} , {DBAAS} ", [PROD, DBAAS])])
def test_configuration_acceptee_et_ordre_conserve(valeur, domaines):
    reglages = Settings(_env_file=None, pki_csr_domain=valeur)
    assert split_pki_csr_domains(reglages.pki_csr_domain) == domaines


@pytest.mark.parametrize("valeur", [
    "exemple", "*.example.test", "Example.test", "example.test.", "-a.example.test",
    f"{DBAAS},", f",{DBAAS}", f"{DBAAS},,{PROD}", ",", f"{DBAAS};{PROD}", f"{DBAAS} {PROD}",
    f"{DBAAS},*.{PROD}", f"{DBAAS},{PROD.upper()}", f"{DBAAS},{PROD}."])
def test_configuration_invalide_refusee_au_demarrage(valeur):
    with pytest.raises(ValueError, match="FQDN en minuscules, sans joker ni point final"):
        Settings(_env_file=None, pki_csr_domain=valeur)


def test_doublon_refuse_au_demarrage():
    with pytest.raises(ValueError, match="domaine en double"):
        Settings(_env_file=None, pki_csr_domain=f"{DBAAS},{PROD}, {DBAAS}")


def test_domaine_ajoute_borne_par_le_nom_de_role_mais_pas_le_domaine_historique():
    def domaine(taille):
        return ("a" * 50 + ".") * ((taille - 5) // 51) + "b" * ((taille - 5) % 51) + ".test"
    assert [len(domaine(n)) for n in (116, 117, 200)] == [116, 117, 200]
    Settings(_env_file=None, pki_csr_domain=domaine(200))  # valeur unique : comme avant
    Settings(_env_file=None, pki_csr_domain=f"{DBAAS},{domaine(116)}")
    with pytest.raises(ValueError, match="dépasse 116"):
        Settings(_env_file=None, pki_csr_domain=f"{DBAAS},{domaine(117)}")
    # La borne est celle que `pki_ca_role_info` sait relire.
    plus_long = max((f"{r}.{domaine(116)}" for r in ROLES.values()), key=len)
    assert pki_ca._PKI_ROLE_NAME.fullmatch(plus_long)
    assert not pki_ca._PKI_ROLE_NAME.fullmatch(plus_long + "a")


# ── 2. Validation de `pki_rules` ────────────────────────────────────────────

MAL_FORMEES = {
    "null": None, "objet": {}, "chaine": PROD, "faux": False,
    "regle non objet": [PROD],
    "sans domaine": [{"usages": ["server"]}],
    "sans usages": [{"domain": PROD}],
    "cle inconnue": [{**_regle(PROD), "autorite": "autre"}],
    "domaine non chaine": [_regle(1)],
    "domaine joker": [_regle("*.example.test")],
    "domaine majuscule": [_regle("Prod.example.test")],
    "domaine point final": [_regle(PROD + ".")],
    "domaine sans point": [_regle("prod")],
    "domaine trop long": [_regle("a." * 125 + "test")],
    "usage inconnu": [_regle(PROD, "ca")],
    "usage joker": [_regle(PROD, "*")],
    "usage non chaine": [{"domain": PROD, "usages": [["server"]]}],
    "usages chaine": [{"domain": PROD, "usages": "server"}],
    "usages vides": [{"domain": PROD, "usages": []}],
    "usage en double": [_regle(PROD, "server", "server")],
    "domaine en double": [_regle(PROD), _regle(PROD, "client")],
    "trop de regles": [_regle(f"d{i}.example.test") for i in range(101)],
}


def _policy(**champs):
    return {"policy_id": "p", "allowed_tools": TOUS, "denied_tools": [], "path_rules": [], **champs}


@pytest.mark.parametrize("cas", sorted(MAL_FORMEES))
def test_pki_rules_mal_formees_refusees_a_l_ecriture_et_au_chargement(cas):
    regles = MAL_FORMEES[cas]
    if regles is not None:  # à l'écriture Python, None = argument omis
        store = _magasin()
        assert store.create("p", allowed_tools=TOUS, pki_rules=regles)["status"] == "error"
        assert store.count() == 0 and not store._save.called

    from mcp_vault.storage.postgres import MetadataUnavailable
    from mcp_vault.storage.stores import view
    with pytest.raises(MetadataUnavailable):
        view("policy", [{"payload": _policy(pki_rules=regles)}])

    store = PolicyStore(SimpleNamespace(s3_endpoint_url="http://localhost:0", s3_bucket_name="b"))
    corps = json.dumps({"policies": [_policy(pki_rules=regles)]}).encode()
    store._get_s3_data = lambda: SimpleNamespace(
        get_object=lambda **_: {"Body": SimpleNamespace(read=lambda: corps)})
    store.load()
    assert store.available is False, "policy illisible servie"


@pytest.mark.parametrize("regles", [[], [_regle(PROD, "server", "peer")],
                                    [_regle(f"d{i}.example.test") for i in range(100)]])
def test_pki_rules_conservees_par_les_deux_magasins(regles):
    from mcp_vault.storage.stores import view
    assert _magasin(p=regles).get("p")["pki_rules"] == regles
    assert view("policy", [{"payload": _policy(pki_rules=regles)}]).get("p")["pki_rules"] == regles


def test_champ_absent_reste_absent():
    """Absent et vide n'ont pas le même sens : la normalisation ne doit pas les confondre."""
    assert "pki_rules" not in _validate_and_normalize_policy(_policy())
    cree = _magasin().create("p", allowed_tools=TOUS)
    assert cree["status"] == "created" and "pki_rules" not in cree


def test_postgresql_ecrit_le_champ_tel_quel():
    """Dernier maillon avant la base : le JSON transmis à PostgreSQL porte `pki_rules`."""
    pytest.importorskip("psycopg")
    from mcp_vault.storage import stores
    conn = MagicMock()
    policy = _validate_and_normalize_policy(_policy(pki_rules=[_regle(PROD)]))
    with patch.object(stores, "get_settings", return_value=SimpleNamespace(metadata_instance_id="i")):
        stores.persist(conn, "policy", [], {"p": policy})
    ecrits = [v.obj for appel in conn.execute.call_args_list if len(appel.args) > 1
              for v in appel.args[1] if hasattr(v, "obj")]
    assert [e["pki_rules"] for e in ecrits] == [[_regle(PROD)]], conn.execute.call_args_list


# ── 3. Surfaces : outils MCP et API admin ───────────────────────────────────

async def test_outils_mcp_par_le_protocole():
    """`tools/call` réel : un champ filtré par le schéma ou l'outil se verrait ici."""
    from mcp import Client
    store = _magasin()
    with patch("mcp_vault.auth.policies.get_policy_store", return_value=store), admin_auth_context():
        async with Client(server.mcp) as client:
            for policy_id, extra in (("avec", {"pki_rules": [_regle(PROD, "peer")]}),
                                     ("vide", {"pki_rules": []}), ("sans", {})):
                reponse = await client.call_tool(
                    "policy_create", {"policy_id": policy_id, "allowed_tools": TOUS, **extra})
                assert reponse.is_error is False, reponse
            refus = await client.call_tool("policy_create", {
                "policy_id": "refusee", "pki_rules": [_regle(PROD, "ca")]})
            assert "usages invalides" in str(refus)
        lues = {p: await server.policy_get(p) for p in ("avec", "vide", "sans", "refusee")}
    assert lues["avec"]["pki_rules"] == [_regle(PROD, "peer")]
    assert lues["vide"]["pki_rules"] == []
    assert lues["sans"]["status"] == "ok" and "pki_rules" not in lues["sans"]
    assert lues["refusee"]["status"] == "error"


async def test_api_admin_de_policies():
    from mcp_vault.admin import api
    store = _magasin()

    async def appeler(method, path, corps=None):
        evenements = []

        async def receive():
            return {"type": "http.request", "body": json.dumps(corps).encode(), "more_body": False}

        async def send(evenement):
            evenements.append(evenement)

        scope = {"type": "http", "method": method, "path": path, "query_string": b"",
                 "headers": [(b"authorization", b"Bearer t")]}
        with patch.object(api, "_get_token_info", return_value={
                "client_name": "admin", "permissions": ["admin"], "allowed_resources": []}), \
                patch("mcp_vault.auth.policies.get_policy_store", return_value=store):
            await api.handle_admin_api(scope, receive, send, None)
        return evenements[0]["status"], json.loads(evenements[1]["body"])

    base = {"allowed_tools": TOUS}
    code, cree = await appeler("POST", "/admin/api/policies", {
        **base, "policy_id": "avec", "pki_rules": [_regle(PROD)]})
    assert (code, cree["pki_rules"]) == (201, [_regle(PROD)])
    code, lue = await appeler("GET", "/admin/api/policies/avec")
    assert (code, lue["pki_rules"]) == (200, [_regle(PROD)])
    code, sans = await appeler("POST", "/admin/api/policies", {**base, "policy_id": "sans"})
    assert code == 201 and "pki_rules" not in sans
    # null pris pour « absent » ouvrirait le domaine historique.
    for regles in (None, {}, [_regle(PROD, "ca")]):
        code, _ = await appeler("POST", "/admin/api/policies", {
            **base, "policy_id": "refusee", "pki_rules": regles})
        assert code == 400, regles
    assert store.get("refusee") is None


# ── 4. Garde de domaine, avant toute écriture OpenBao ───────────────────────

@pytest.fixture
def faux_openbao():
    """OpenBao simulé : on observe les appels, l'émission réelle est testée plus bas."""
    from unittest.mock import AsyncMock
    from cryptography.x509.oid import ExtendedKeyUsageOID
    client, ecritures = _signataire_simule([ExtendedKeyUsageOID.SERVER_AUTH])
    reglages = SimpleNamespace(pki_csr_domain=f"{DBAAS},{PROD}", pki_csr_ttl="2160h")
    with patch.object(pki_ca, "get_settings", return_value=reglages), \
            patch.object(pki_ca, "is_pki_initialized", return_value=True), \
            patch.object(pki_ca, "_get_hvac_client", return_value=client), \
            patch("mcp_vault.s3_sync.upload_to_s3", AsyncMock(return_value=True)):
        yield SimpleNamespace(client=client, ecritures=ecritures, reglages=reglages)


async def test_refus_de_domaine_sans_aucun_appel_openbao_et_audite(faux_openbao):
    store = _magasin(ancienne=None)
    journal = []
    with patch("mcp_vault.audit.log_audit", side_effect=lambda *a, **k: journal.append((a, k))):
        refus = await _demander(store, "ancienne", f"n1.{PROD}")
    assert refus["error_type"] == "permission_denied", refus
    assert faux_openbao.ecritures == [] and not faux_openbao.client.read.called
    # L'appelant n'apprend le nom d'aucun domaine ; l'audit, lui, dit lequel.
    assert DBAAS not in str(refus) and PROD not in str(refus)
    assert [a[:2] for a, _ in journal] == [("pki_sign_csr", "denied")], journal
    assert PROD in journal[0][1]["detail"] and "usage=server" in journal[0][1]["detail"]
    # Témoin : la même policy signe toujours pour le domaine historique.
    assert (await _demander(store, "ancienne", f"n1.{DBAAS}"))["status"] == "ok"


async def test_nom_hors_de_tout_domaine_le_refus_n_enumere_pas_les_domaines(faux_openbao):
    refus = await _demander(_magasin(ancienne=None), "ancienne", "n1.ailleurs.test")
    assert refus["error_type"] == "csr_rejected" and faux_openbao.ecritures == []
    assert DBAAS not in str(refus) and PROD not in str(refus)


async def test_mono_domaine_message_et_ecritures_inchanges(faux_openbao):
    faux_openbao.reglages.pki_csr_domain = DBAAS
    store = _magasin(ancienne=None)
    refus = await _demander(store, "ancienne", f"n1.{PROD}")
    assert refus == {"status": "error", "error_type": "csr_rejected",
                     "message": f"CSR refusée : n1.{PROD} n'est pas un sous-domaine de {DBAAS}"}
    refus = await _demander(store, "ancienne", DBAAS)
    assert refus["message"] == f"CSR refusée : {DBAAS} n'est pas un sous-domaine de {DBAAS}"
    assert (await _demander(store, "ancienne", f"n1.{DBAAS}"))["status"] == "ok"
    seul = faux_openbao.client.write.call_args_list[0]
    # Ajouter un domaine ne change rien à ce qui est écrit pour le premier.
    faux_openbao.client.write.reset_mock()
    faux_openbao.reglages.pki_csr_domain = f"{DBAAS},{PROD}"
    assert (await _demander(store, "ancienne", f"n1.{DBAAS}"))["status"] == "ok"
    assert faux_openbao.client.write.call_args_list[0] == seul
    assert seul.args == (f"{_INT_MOUNT}/roles/csr-servers",)


async def test_regles_illisibles_servies_par_le_magasin_refusees(faux_openbao):
    """Défense en profondeur : même si un magasin laissait passer une policy corrompue."""
    for cas, regles in MAL_FORMEES.items():
        store = _magasin(p=[_regle(DBAAS)])
        store._policies["p"]["pki_rules"] = regles
        refus = await _demander(store, "p", f"n1.{DBAAS}")
        assert refus.get("error_type") == "permission_denied", (cas, refus)
    assert faux_openbao.ecritures == []


async def test_magasin_indisponible_entre_les_deux_gardes(faux_openbao):
    from mcp_vault.auth.context import check_pki_domain_permission
    store = _magasin(p=[_regle(DBAAS)])
    store._available = False
    for magasin in (store, None):
        with patch("mcp_vault.auth.policies.get_policy_store", return_value=magasin), \
                auth_context(_token("p")):
            assert check_pki_domain_permission(DBAAS, "server")["error_type"] == "policy_store_unavailable"
    with auth_context(None):
        assert check_pki_domain_permission(DBAAS, "server")["error_type"] == "unauthenticated"


async def test_pki_rules_n_enleve_aucune_garde_existante(faux_openbao):
    """Une règle sur le domaine ne remplace ni l'outil nommé, ni l'usage qualifié, ni un refus."""
    regles = [_regle(DBAAS, "server", "client", "peer")]
    store = _magasin()
    for policy_id, autorises, refuses in (
            ("vide", [], []), ("joker", ["pki_*"], []), ("sans-client", ["pki_sign_csr"], []),
            ("refus", TOUS, ["pki_sign_csr"]), ("refus-client", TOUS, ["pki_sign_csr:client"])):
        assert store.create(policy_id, allowed_tools=autorises, denied_tools=refuses,
                            pki_rules=regles)["status"] == "created"
    nom = f"n1.{DBAAS}"
    for policy_id, usage in (("vide", "server"), ("joker", "server"), ("sans-client", "client"),
                             ("refus", "server"), ("refus-client", "client")):
        refus = await _demander(store, policy_id, nom, usage)
        assert refus["error_type"] == "permission_denied", (policy_id, refus)
    assert faux_openbao.ecritures == []
    assert (await _demander(store, "sans-client", nom))["status"] == "ok"


# ── 5. Façade ACME : les rôles des domaines ajoutés sont réservés aussi ─────

NOUVEAUX_ROLES = [f"{role}.{PROD}" for role in ROLES.values()]


@pytest.mark.parametrize("role", NOUVEAUX_ROLES + ["csr-servers.retire.example.test"])
def test_facade_acme_refuse_les_roles_des_domaines_ajoutes(role):
    """Y compris celui d'un domaine retiré de la configuration : le rôle existe encore."""
    chemin = f"/v1/_sys_pki_int/roles/{role}/acme/new-order"
    assert _facade(chemin, "POST")[:2] == (403, 0)
    config = {"data": {"enabled": True, "default_directory_policy": f"role:{role}"}}
    assert _facade("/acme/new-order", "POST", config)[:2] == (403, 0)


def test_facade_acme_ne_reserve_pas_un_nom_seulement_voisin():
    for role in ("csr-servers-partenaire", "partenaire.csr-servers"):
        assert _facade(f"/v1/_sys_pki_int/roles/{role}/acme/new-order", "POST")[:2] == (200, 1), role


@pytest.mark.parametrize("role", NOUVEAUX_ROLES)
async def test_signature_refusee_si_acme_autorise_un_nouveau_role(faux_openbao, role):
    faux_openbao.client.read.return_value = {"data": {"enabled": True, "allowed_roles": ["acme-servers", role]}}
    with admin_auth_context():
        resultat = await server.pki_sign_csr(csr=_csr(f"n1.{DBAAS}")[0])
    assert resultat["error_type"] == "unsafe_configuration" and faux_openbao.ecritures == []


# ── 6. OpenBao réel ─────────────────────────────────────────────────────────

def _roles_csr(client):
    return {r for r in client.list(f"{_INT_MOUNT}/roles")["data"]["keys"] if r.startswith("csr-")}


async def _matrice(pki, store, attendus):
    """Joue (policy, nom, usage) → émis ? ; un refus n'émet rien et n'écrit aucun rôle."""
    client, ecarts = pki.bao.client, {}
    for (policy_id, nom, usage), autorise in attendus.items():
        certs, roles = _cert_count(client), _roles_csr(client)
        resultat = await _demander(store, policy_id, nom, usage)
        obtenu = resultat.get("status") == "ok" and resultat.get("dns_name") == nom
        emis = _cert_count(client) - certs
        if obtenu != autorise or emis != int(autorise) or (
                not autorise and ("certificate" in resultat or _roles_csr(client) != roles)):
            ecarts[(policy_id, nom, usage)] = (resultat, emis)
    assert not ecarts, ecarts


async def test_droits_par_domaine_et_par_usage(pki):
    await _setup()
    pki.settings.pki_csr_domain = f"{DBAAS},{PROD}"
    store = _magasin(ancienne=None, aucun=[], prod=[_regle(PROD, "server", "client")],
                     deux=[_regle(DBAAS, "peer"), _regle(PROD)], ailleurs=[_regle("autre.test")])
    d, p = f"n1.{DBAAS}", f"n1.{PROD}"
    await _matrice(pki, store, {
        # Un jeton existant ne gagne rien sur un domaine ajouté, et ne perd rien.
        ("ancienne", p, "server"): False, ("ancienne", p, "client"): False, ("ancienne", p, "peer"): False,
        ("ancienne", d, "server"): True, ("ancienne", d, "client"): True, ("ancienne", d, "peer"): True,
        ("aucun", d, "server"): False, ("aucun", p, "server"): False,
        ("prod", p, "server"): True, ("prod", p, "client"): True,
        ("prod", p, "peer"): False, ("prod", d, "server"): False,
        # Les usages ne se mélangent pas d'une règle à l'autre.
        ("deux", d, "peer"): True, ("deux", d, "server"): False,
        ("deux", p, "server"): True, ("deux", p, "peer"): False,
        ("ailleurs", d, "server"): False, ("ailleurs", p, "server"): False,
    })


@pytest.mark.parametrize("configuration", [f"{PARENT},{PROD}", f"{PROD},{PARENT}"])
async def test_domaines_emboites_dans_les_deux_sens(pki, configuration):
    """Le domaine configuré le plus précis décide, quel que soit l'ordre de configuration."""
    await _setup()
    pki.settings.pki_csr_domain = configuration
    store = _magasin(parent=[_regle(PARENT)], enfant=[_regle(PROD)], ancienne=None)
    parent_historique = configuration.startswith(PARENT)
    attendus = {}
    for nom, enfant in ((f"n1.{PROD}", True), (f"a.b.{PROD}", True), (f"n1.{PARENT}", False),
                        # Fin de texte trompeuse : relève du parent, pas de l'enfant.
                        (f"faux-{PROD}", False), (f"n1.faux-{PROD}", False)):
        attendus[("enfant", nom, "server")] = enfant
        attendus[("parent", nom, "server")] = not enfant
        attendus[("ancienne", nom, "server")] = enfant != parent_historique
    # Le nom même du domaine configuré n'est signé par personne, parent compris.
    attendus.update({(p, PROD, "server"): False for p in ("parent", "enfant", "ancienne")})
    await _matrice(pki, store, attendus)


async def test_suffixe_trompeur_hors_de_tout_domaine(pki):
    await _setup()
    pki.settings.pki_csr_domain = f"{DBAAS},{PROD}"
    noms = [f"faux-{PROD}", f"n1.faux-{PROD}", f"{PROD}.ailleurs.test"]
    await _matrice(pki, _magasin(prod=[_regle(PROD)]), {("prod", nom, "server"): False for nom in noms})
    for nom in noms:  # l'admin n'y a pas droit non plus : ce n'est pas une affaire de policy
        assert (await _sign(_csr(nom)[0]))["error_type"] == "csr_rejected", nom


async def test_admin_signe_pour_tous_les_domaines_certificats_verifies_par_openssl(pki, tmp_path):
    await _setup(root_ttl="219000h", int_ttl="8760h")
    pki.settings.pki_csr_domain = f"{DBAAS},{PROD}"
    client, racine = pki.bao.client, await _root_pem()
    assert not _roles_csr(client)
    for domaine in (DBAAS, PROD):
        for usage, (serveur, client_tls) in {"server": (True, False), "client": (False, True),
                                             "peer": (True, True)}.items():
            resultat = await server.pki_sign_csr(csr=_csr(f"n1.{domaine}")[0], usage=usage)
            assert resultat["status"] == "ok", resultat
            cert = x509.load_pem_x509_certificate(resultat["certificate"].encode())
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            assert san.get_values_for_type(x509.DNSName) == [f"n1.{domaine}"]
            assert _openssl_purpose(tmp_path, racine, resultat, "sslserver") is serveur, (domaine, usage)
            assert _openssl_purpose(tmp_path, racine, resultat, "sslclient") is client_tls, (domaine, usage)
            nom_role = ROLES[usage] + ("" if domaine == DBAAS else f".{PROD}")
            role = await pki_ca.get_pki_role_info(nom_role)
            assert role["status"] == "ok" and role["allowed_domains"] == [domaine], role
            assert (role["server_flag"], role["client_flag"]) == (serveur, client_tls)
    assert _roles_csr(client) == {*ROLES.values(), *NOUVEAUX_ROLES}


@pytest.mark.parametrize("usage", sorted(ROLES))
async def test_openbao_refuse_seul_un_domaine_hors_role(pki, usage):
    """Gardes Python neutralisées : la comparaison des domaines se trompe et rattache tout
    nom à PROD, que la policy accorde. Il ne reste que le rôle OpenBao pour refuser."""
    await _setup()
    pki.settings.pki_csr_domain = f"{DBAAS},{PROD}"
    client, store = pki.bao.client, _magasin(prod=[_regle(PROD, "server", "client", "peer")])
    with patch.object(pki_ca, "_parent_domain", return_value=PROD):
        assert (await _demander(store, "prod", f"n1.{PROD}", usage))["status"] == "ok"  # témoin
        avant = _cert_count(client)
        for nom in (f"n1.{DBAAS}", f"faux-{PROD}", f"n1.faux-{PROD}", f"n1.{PARENT}"):
            refus = await _demander(store, "prod", nom, usage)
            assert refus["message"] == "CSR refusée : nom refusé par la politique du rôle", (nom, refus)
    assert _cert_count(client) == avant


async def test_ajout_d_un_domaine_a_une_instance_existante(pki, tmp_path):
    """Mise à jour : nouveaux rôles créés, rôles et certificats existants intacts."""
    from mcp_vault.vault.pki_ca import list_issued_certs
    await _setup(root_ttl="219000h", int_ttl="8760h")
    client, racine = pki.bao.client, await _root_pem()
    pki.settings.pki_csr_domain = DBAAS
    anciens = {u: await _sign(_csr(f"n1.{DBAAS}")[0], u) for u in ROLES}
    assert all(a["status"] == "ok" for a in anciens.values()), anciens
    roles = {r: client.read(f"{_INT_MOUNT}/roles/{r}")["data"] for r in ROLES.values()}
    chaine = await pki_ca._read_pem_url(f"{_INT_MOUNT}/ca_chain")

    pki.settings.pki_csr_domain = f"{DBAAS},{PROD}"
    for usage in ROLES:
        assert (await _sign(_csr(f"n2.{PROD}")[0], usage))["status"] == "ok"
    assert (await _sign(_csr(f"n2.{DBAAS}")[0]))["status"] == "ok"

    assert _roles_csr(client) == {*ROLES.values(), *NOUVEAUX_ROLES}
    assert {r: client.read(f"{_INT_MOUNT}/roles/{r}")["data"] for r in ROLES.values()} == roles
    assert await _root_pem() == racine
    assert await pki_ca._read_pem_url(f"{_INT_MOUNT}/ca_chain") == chaine
    inventaire = {c["serial"]: c for c in (await list_issued_certs(limit=100))["certs"]}
    for usage, ancien in anciens.items():
        assert inventaire[ancien["serial_number"]]["revoked"] is False
        relu = client.read(f"{_INT_MOUNT}/cert/{ancien['serial_number']}")["data"]["certificate"]
        assert relu.strip() == ancien["certificate"].strip()
        assert _openssl_purpose(tmp_path, racine, ancien, "sslclient" if usage == "client" else "sslserver")


async def test_setup_refuse_un_role_ajoute_autorise_par_acme(pki):
    await _setup()
    pki.settings.pki_csr_domain = f"{DBAAS},{PROD}"
    client = pki.bao.client
    assert (await _sign(_csr(f"n1.{PROD}")[0]))["status"] == "ok"
    client.write(f"{_INT_MOUNT}/config/acme", enabled=True, default_directory_policy="role:acme-servers",
                 allowed_roles=["acme-servers", f"csr-servers.{PROD}"])
    refus = await pki_ca.setup_pki_ca(lab_mode=True, allowed_domains=["example.test"], acme=True)
    assert refus["status"] == "error", refus
    assert (await _sign(_csr(f"n1.{PROD}")[0]))["error_type"] == "unsafe_configuration"


async def test_statut_annonce_tous_les_domaines(pki):
    await _setup(acme=False)
    for valeur, premier, tous in ((DBAAS, DBAAS, [DBAAS]), (f"{DBAAS},{PROD}", DBAAS, [DBAAS, PROD]),
                                  ("", None, [])):
        pki.settings.pki_csr_domain = valeur
        statut = await pki_ca.get_pki_status()
        assert (statut["csr_domain"], statut["csr_domains"]) == (premier, tous)
