"""#229 — `pki_sign_csr(csr, usage=server|client|peer)` : droits, ACME, EKU, contrat.

Sans OpenBao (le banc réel est dans tests/test_pki_sign_csr_openbao.py). Chaque
refus vérifie aussi qu'AUCUN appel métier n'a eu lieu, et chaque série a son
témoin positif : un refus général ferait sinon passer les tests de refus.
"""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tests.conftest import auth_context

from mcp_vault.auth.context import check_pki_sign_permission
from mcp_vault.pki_middleware import PkiMiddleware
from mcp_vault.vault import pki_ca

DOMAIN = "dbaas.example.test"


# ── Droits : matrice des policies ───────────────────────────────────────────

POLICIES = {
    "serveur-seul": (["pki_sign_csr"], []),
    "client": (["pki_sign_csr", "pki_sign_csr:client"], []),
    "pair": (["pki_sign_csr", "pki_sign_csr:peer"], []),
    "client-refuse-exact": (["pki_sign_csr", "pki_sign_csr:client"], ["pki_sign_csr:client"]),
    "client-refuse-motif": (["pki_sign_csr", "pki_sign_csr:client"], ["pki_sign_csr:*"]),
    "joker-qualifie": (["pki_sign_csr", "pki_sign_csr:*"], []),
    "joker-pki": (["pki_*"], []),
    "qualifie-sans-base": (["pki_sign_csr:client"], []),
    "tout-permis": ([], []),
}

# (policy, usage) → autorisé ? ; tout ce qui n'est pas listé ici est refusé.
AUTORISE = {("serveur-seul", "server"), ("client", "server"), ("client", "client"),
            ("pair", "server"), ("pair", "peer"), ("client-refuse-exact", "server"),
            # `pki_sign_csr:*` en refus vise les usages qualifiés, pas l'outil de base.
            ("client-refuse-motif", "server"), ("joker-qualifie", "server")}


def _store_s3():
    from mcp_vault.auth.policies import PolicyStore
    store = PolicyStore(SimpleNamespace(s3_endpoint_url="http://localhost:0", s3_bucket_name="b"))
    store._save = MagicMock(return_value=True)
    store._maybe_refresh = MagicMock()
    store._available = True
    for pid, (allowed, denied) in POLICIES.items():
        created = store.create(pid, allowed_tools=allowed, denied_tools=denied)
        assert created.get("status") == "created", (pid, created)
    return store


def _jeton(policy_id, permissions=("write",)):
    return {"client_name": "dbaas-control", "permissions": list(permissions),
            "allowed_resources": [], "policy_id": policy_id, "auth_type": "token"}


def _decision(store, policy_id, usage):
    with patch("mcp_vault.auth.policies.get_policy_store", return_value=store), \
            auth_context(_jeton(policy_id)):
        return check_pki_sign_permission(usage)


@pytest.mark.parametrize("usage", ["server", "client", "peer"])
@pytest.mark.parametrize("policy_id", sorted(POLICIES))
def test_matrice_des_droits_par_usage_s3(policy_id, usage):
    resultat = _decision(_store_s3(), policy_id, usage)
    if (policy_id, usage) in AUTORISE:
        assert resultat is None, (policy_id, usage, resultat)
    else:
        assert resultat is not None and resultat["status"] == "error", (policy_id, usage, resultat)


def test_admin_tous_usages_et_usage_inconnu_refuse():
    with auth_context(_jeton("", permissions=("admin",))):
        assert [check_pki_sign_permission(u) for u in ("server", "client", "peer")] == [None] * 3
        assert check_pki_sign_permission("ca")["error_type"] == "invalid_input"


def test_matrice_des_droits_par_le_chemin_postgresql():
    """Même décision à travers le magasin PostgreSQL (vue de requête réelle),
    avec des policies normalisées comme en base."""
    from mcp_vault.auth.policies import _validate_and_normalize_policy
    from mcp_vault.storage.postgres import request_facts
    from mcp_vault.storage.stores import PGStore, view
    rows = [{"payload": _validate_and_normalize_policy({
        "policy_id": pid, "allowed_tools": a, "denied_tools": d, "path_rules": []})}
        for pid, (a, d) in POLICIES.items()]
    jeton = request_facts.set({"policy": view("policy", rows)})
    try:
        store = PGStore("policy")
        ecarts = {}
        for policy_id in POLICIES:
            for usage in ("server", "client", "peer"):
                autorise = _decision(store, policy_id, usage) is None
                if autorise != ((policy_id, usage) in AUTORISE):
                    ecarts[(policy_id, usage)] = autorise
        assert not ecarts, ecarts
    finally:
        request_facts.reset(jeton)


def test_refus_qualifie_journalise_sous_le_nom_de_base():
    journal = []
    with patch("mcp_vault.audit.log_audit", side_effect=lambda *a, **k: journal.append((a, k))):
        resultat = _decision(_store_s3(), "serveur-seul", "client")
    assert resultat["error_type"] == "permission_denied"
    assert journal, "le refus n'a pas été journalisé"
    noms = [a[0] for a, _ in journal]
    assert noms == ["pki_sign_csr"], noms
    assert "usage=client" in journal[0][1]["detail"]


def test_policies_acceptent_les_entrees_qualifiees_connues_seulement():
    store = _store_s3()
    assert store.create("ok-pair", allowed_tools=["pki_sign_csr:peer"]).get("status") == "created"
    refus = store.create("mort", allowed_tools=["pki_sign_csr:ca"])
    assert refus.get("status") != "created", refus


def test_les_entrees_qualifiees_ne_sont_pas_des_outils_mcp():
    from mcp_vault.storage.audit_contract import TOOLS
    from mcp_vault.tool_catalog import MCP_TOOL_NAMES, QUALIFIED_POLICY_ENTRIES
    assert QUALIFIED_POLICY_ENTRIES == {"pki_sign_csr:client", "pki_sign_csr:peer"}
    assert not QUALIFIED_POLICY_ENTRIES & MCP_TOOL_NAMES
    assert not QUALIFIED_POLICY_ENTRIES & TOOLS
    assert len(MCP_TOOL_NAMES) == 41


# ── Rôle serveur : écriture OpenBao identique à main (non-régression) ────────

def test_role_serveur_ecrit_a_l_identique():
    client = MagicMock()
    pki_ca._ensure_csr_role(client, DOMAIN, "2160h")
    (chemin,), champs = client.write.call_args
    assert chemin == "_sys_pki_int/roles/csr-servers"
    assert champs == {
        "server_flag": True, "client_flag": False, "allow_any_name": False,
        "allow_localhost": False, "allow_ip_sans": False, "allowed_uri_sans": "",
        "allowed_other_sans": "", "allowed_domains": [DOMAIN], "allow_bare_domains": False,
        "allow_subdomains": True, "allow_glob_domains": False,
        "allow_wildcard_certificates": False, "enforce_hostnames": True, "key_type": "ec",
        "key_bits": 256, "ttl": "2160h", "max_ttl": "2160h", "no_store": False,
        "require_cn": False,
    }


@pytest.mark.parametrize("usage,role,server,client_flag", [
    ("client", "csr-clients", False, True), ("peer", "csr-peers", True, True)])
def test_roles_client_et_pair_ne_different_que_par_l_usage(usage, role, server, client_flag):
    serveur, autre = MagicMock(), MagicMock()
    pki_ca._ensure_csr_role(serveur, DOMAIN, "2160h")
    nom, s, c = pki_ca._CSR_USAGES[usage]
    pki_ca._ensure_csr_role(autre, DOMAIN, "2160h", nom, s, c)
    attendu = dict(serveur.write.call_args.kwargs, server_flag=server, client_flag=client_flag)
    assert autre.write.call_args.args == (f"_sys_pki_int/roles/{role}",)
    assert autre.write.call_args.kwargs == attendu


# ── Contrôle de l'EKU du certificat rendu ───────────────────────────────────

def _autorite():
    cle_racine = ec.generate_private_key(ec.SECP256R1())
    cle_int = ec.generate_private_key(ec.SECP256R1())
    maintenant = datetime.now(timezone.utc)
    def nom(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    racine = (x509.CertificateBuilder().subject_name(nom("racine")).issuer_name(nom("racine"))
              .public_key(cle_racine.public_key()).serial_number(1)
              .not_valid_before(maintenant - timedelta(days=1)).not_valid_after(maintenant + timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
              .sign(cle_racine, hashes.SHA256()))
    inter = (x509.CertificateBuilder().subject_name(nom("intermediaire")).issuer_name(nom("racine"))
             .public_key(cle_int.public_key()).serial_number(2)
             .not_valid_before(maintenant - timedelta(days=1)).not_valid_after(maintenant + timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .sign(cle_racine, hashes.SHA256()))
    return cle_int, inter, racine


def _csr(nom):
    cle = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(nom)]), critical=False)
           .sign(cle, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode(), csr


def _signataire_simule(ekus):
    """Faux OpenBao : signe la CSR reçue avec l'EKU IMPOSÉ par le test."""
    cle_int, inter, racine = _autorite()
    client = MagicMock()
    client.read.return_value = None          # config/acme absente : rien d'exposé
    ecritures = []

    def write(chemin, **champs):
        ecritures.append(chemin)
        if "/sign/" not in chemin:
            return {}
        csr = x509.load_pem_x509_csr(champs["csr"].encode())
        maintenant = datetime.now(timezone.utc)
        constructeur = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(inter.subject)
                        .public_key(csr.public_key()).serial_number(x509.random_serial_number())
                        .not_valid_before(maintenant - timedelta(minutes=1))
                        .not_valid_after(maintenant + timedelta(hours=2200))
                        .add_extension(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value,
                                       critical=False))
        if ekus is not None:
            constructeur = constructeur.add_extension(x509.ExtendedKeyUsage(list(ekus)), critical=False)
        cert = constructeur.sign(cle_int, hashes.SHA256())
        def pem(c):
            return c.public_bytes(serialization.Encoding.PEM).decode()
        return {"data": {"certificate": pem(cert), "ca_chain": [pem(inter), pem(racine)],
                         "serial_number": "aa:bb"}}
    client.write.side_effect = write
    return client, ecritures


def _signer(usage, ekus):
    client, ecritures = _signataire_simule(ekus)
    reglages = SimpleNamespace(pki_csr_domain=DOMAIN, pki_csr_ttl="2160h")
    pem, _ = _csr(f"n1.{DOMAIN}")
    with patch.object(pki_ca, "get_settings", return_value=reglages), \
            patch.object(pki_ca, "is_pki_initialized", return_value=True), \
            patch.object(pki_ca, "_get_hvac_client", return_value=client), \
            patch("mcp_vault.s3_sync.upload_to_s3", AsyncMock(return_value=True)):
        return asyncio.run(pki_ca.sign_csr(pem, usage)), ecritures


SA, CA_ = ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH


@pytest.mark.parametrize("usage,ekus", [
    ("server", [SA]), ("client", [CA_]), ("peer", [SA, CA_])])
def test_eku_conforme_remis_avec_l_usage(usage, ekus):
    resultat, ecritures = _signer(usage, ekus)
    assert resultat["status"] == "ok" and resultat["usage"] == usage, resultat
    role = pki_ca._CSR_USAGES[usage][0]
    assert ecritures == [f"_sys_pki_int/roles/{role}", f"_sys_pki_int/sign/{role}"]


@pytest.mark.parametrize("usage,ekus", [
    ("client", [SA]), ("client", [SA, CA_]), ("client", None),
    ("peer", [SA]), ("peer", [CA_]), ("server", [SA, CA_]), ("server", None)])
def test_eku_non_conforme_jamais_remis(usage, ekus):
    resultat, _ = _signer(usage, ekus)
    assert resultat["status"] == "error" and resultat["error_type"] == "backend_error", resultat
    assert "certificate" not in resultat


def test_usage_inconnu_refuse_avant_tout_appel_openbao():
    for usage in ("ca", "", None, 1, "Client"):
        client, ecritures = _signataire_simule([SA])
        with patch.object(pki_ca, "_get_hvac_client", return_value=client):
            resultat = asyncio.run(pki_ca.sign_csr(_csr(f"n1.{DOMAIN}")[0], usage))
        assert resultat["error_type"] == "invalid_input", (usage, resultat)
        assert ecritures == [] and not client.read.called


@pytest.mark.parametrize("roles", [["csr-clients"], ["csr-peers"], ["acme-servers", "csr-peers"]])
def test_signature_refusee_si_acme_autorise_un_role_reserve(roles):
    for usage in ("server", "client", "peer"):
        client, ecritures = _signataire_simule([SA])
        client.read.return_value = {"data": {"enabled": True, "allowed_roles": roles}}
        reglages = SimpleNamespace(pki_csr_domain=DOMAIN, pki_csr_ttl="2160h")
        with patch.object(pki_ca, "get_settings", return_value=reglages), \
                patch.object(pki_ca, "is_pki_initialized", return_value=True), \
                patch.object(pki_ca, "_get_hvac_client", return_value=client):
            resultat = asyncio.run(pki_ca.sign_csr(_csr(f"n1.{DOMAIN}")[0], usage))
        assert resultat["error_type"] == "unsafe_configuration", (usage, resultat)
        assert ecritures == []


# ── Façade ACME publique ────────────────────────────────────────────────────

ORDER = "084788ef-6553-41ba-9583-6c123f205161"
ENDPOINTS = [("directory", "GET"), ("new-nonce", "HEAD"), ("new-account", "POST"),
             ("new-order", "POST"), ("orders", "POST"), (f"order/{ORDER}", "POST"),
             (f"order/{ORDER}/finalize", "POST"), (f"order/{ORDER}/cert", "POST"),
             (f"authorization/{ORDER}", "POST"), (f"challenge/{ORDER}/http-01", "POST"),
             (f"account/{ORDER}", "POST"), ("revoke-cert", "POST"), ("key-change", "POST")]


def _facade(path, method="GET", config=None, lecture_impossible=False):
    """Requête à travers la vraie PkiMiddleware ; compte séparément les lectures
    de config/acme et les TRANSMISSIONS de la requête ACME."""
    transmissions, evenements = [], []
    hvac = MagicMock()
    if lecture_impossible:
        hvac.read.side_effect = RuntimeError("panne")
    else:
        hvac.read.return_value = config

    def backend(request):
        transmissions.append(str(request.url))
        return httpx.Response(200, content=b"{}", headers={"Content-Type": "application/json"})

    original = httpx.AsyncClient

    async def interne(scope, receive, send):
        raise AssertionError("l'application interne ne doit pas être atteinte")

    async def receive():
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def send(event):
        evenements.append(event)

    scope = {"type": "http", "path": path, "method": method, "query_string": b"", "headers": []}
    with patch("mcp_vault.pki_middleware.httpx.AsyncClient",
               side_effect=lambda **k: original(transport=httpx.MockTransport(backend), **k)), \
            patch("mcp_vault.pki_middleware.get_settings",
                  return_value=MagicMock(openbao_addr="http://127.0.0.1:8200")), \
            patch.object(pki_ca, "_get_hvac_client", return_value=hvac):
        asyncio.run(PkiMiddleware(interne)(scope, receive, send))
    statut = next(e["status"] for e in evenements if e["type"] == "http.response.start")
    return statut, len(transmissions), hvac.read.call_count


@pytest.mark.parametrize("suffixe,method", ENDPOINTS)
@pytest.mark.parametrize("role", sorted(pki_ca.RESERVED_CSR_ROLES))
def test_chemins_acme_des_roles_reserves_refuses_sans_transmission(role, suffixe, method):
    statut, transmis, _ = _facade(f"/v1/_sys_pki_int/roles/{role}/acme/{suffixe}", method)
    assert (statut, transmis) == (403, 0)


@pytest.mark.parametrize("suffixe,method", ENDPOINTS)
def test_temoin_role_acme_ordinaire_transmis(suffixe, method):
    statut, transmis, _ = _facade(f"/v1/_sys_pki_int/roles/acme-servers/acme/{suffixe}", method)
    assert (statut, transmis) == (200, 1)


GENERIQUES = ["/acme/directory", "/acme/new-order", "/v1/_sys_pki_int/acme/directory",
              "/v1/_sys_pki_int/acme/new-order"]


@pytest.mark.parametrize("chemin", GENERIQUES)
@pytest.mark.parametrize("politique", ["role:csr-peers", "role:csr-clients", "role:csr-servers",
                                       "sign-verbatim", "role:", None])
def test_repertoire_generique_refuse_si_role_par_defaut_reserve_ou_non_borne(chemin, politique):
    config = {"data": {"enabled": True, "default_directory_policy": politique}}
    statut, transmis, lectures = _facade(chemin, "POST", config)
    assert (statut, transmis) == (403, 0) and lectures == 1


@pytest.mark.parametrize("chemin", GENERIQUES)
@pytest.mark.parametrize("roles_autorises", [["acme-servers", "csr-peers"], ["*"]])
def test_repertoire_generique_sur_transmis_meme_avec_un_role_reserve_autorise(chemin, roles_autorises):
    config = {"data": {"enabled": True, "default_directory_policy": "role:acme-servers",
                       "allowed_roles": roles_autorises}}
    statut, transmis, _ = _facade(chemin, "POST", config)
    assert (statut, transmis) == (200, 1)


@pytest.mark.parametrize("chemin", GENERIQUES)
def test_repertoire_generique_ferme_par_defaut(chemin):
    assert _facade(chemin, "POST", lecture_impossible=True)[:2] == (403, 0)
    assert _facade(chemin, "POST", None)[:2] == (403, 0)
    assert _facade(chemin, "POST", {"data": {"default_directory_policy": "forbid"}})[:2] == (200, 1)


# ── Contrat MCP réel (tools/list, tools/call) ───────────────────────────────

async def test_contrat_mcp_de_l_option_usage():
    from mcp import Client
    from mcp_vault import server
    vus = []

    async def signer(csr, usage="server"):
        vus.append(usage)
        return {"status": "ok", "usage": usage}

    with patch("mcp_vault.auth.context.check_pki_sign_permission", return_value=None), \
            patch("mcp_vault.vault.pki_ca.sign_csr", side_effect=signer):
        schema = {t.name: (t.input_schema or {}) for t in await server.mcp.list_tools()}["pki_sign_csr"]
        async with Client(server.mcp) as client:
            ok = await client.call_tool("pki_sign_csr", {"csr": "PEM"})
            assert ok.is_error is False
            ok = await client.call_tool("pki_sign_csr", {"csr": "PEM", "usage": "peer"})
            assert ok.is_error is False
            for invalide in ("ca", 1, None):
                refus = await client.call_tool("pki_sign_csr", {"csr": "PEM", "usage": invalide})
                assert refus.is_error is True, (invalide, refus)
    assert vus == ["server", "peer"], "le corps a tourné sur un usage invalide, ou pas du tout"
    assert schema["required"] == ["csr"], schema
    usage = schema["properties"]["usage"]
    assert usage.get("default") == "server" and usage.get("enum") == ["server", "client", "peer"], usage
