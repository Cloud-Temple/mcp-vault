"""Révocation après rotation et durée maximale SSH (v0.31.0), contre un OpenBao RÉEL.

La liste est lue par la façade publique, comme le fait un service. OpenSSL, client
indépendant de notre code, dit si le certificat est accepté.
"""
import asyncio
import subprocess
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.serialization.ssh import load_ssh_public_identity

from mcp_vault import server
from mcp_vault.pki_middleware import PkiMiddleware
from mcp_vault.vault import pki_ca
from tests.test_isolation_coffres_031 import ROLE, coffres, identite  # noqa: F401
from tests.test_pki_sign_csr_openbao import _setup, bao, pki  # noqa: F401

INT = "_sys_pki_int"


# ── Révocation ──────────────────────────────────────────────────────────────

async def _liste_publiee(attendu=200):
    async def dehors(scope, receive, send):
        raise AssertionError("la requête a quitté la façade PKI")
    transport = httpx.ASGITransport(app=PkiMiddleware(dehors))
    async with httpx.AsyncClient(transport=transport, base_url="http://facade") as client:
        with patch("mcp_vault.pki_middleware.get_settings", pki_ca.get_settings):
            reponse = await client.get("/pki/ca/crl.pem")
    assert reponse.status_code == attendu, reponse.text
    return reponse


async def _emettre(client, nom):
    serie = (await pki_ca.issue_certificate(nom, ttl="24h"))["serial_number"]
    emetteur = client.read(f"{INT}/config/issuers")["data"]["default"]
    chaine = client.read(f"{INT}/issuer/{emetteur}")["data"]["ca_chain"]
    return serie, client.read(f"{INT}/cert/{serie}")["data"]["certificate"], "\n".join(chaine), emetteur


def _openssl(dossier, certificat, chaine, liste):
    fichiers = {"cert.pem": certificat, "ca.pem": chaine, "crl.pem": liste}
    for nom, contenu in fichiers.items():
        (dossier / nom).write_text(contenu)
    sortie = subprocess.run(["openssl", "verify", "-crl_check", "-CAfile", "ca.pem", "-CRLfile", "crl.pem", "cert.pem"],
                            cwd=dossier, capture_output=True, text=True)
    return sortie.returncode, sortie.stdout + sortie.stderr


@pytest.mark.parametrize("garder", [True, False])
async def test_revocation_effective_apres_rotation(pki, tmp_path, garder):  # noqa: F811
    client = pki.bao.client
    await _setup()
    revoque, autre = await _emettre(client, "a.example.test"), await _emettre(client, "b.example.test")
    rotation = await pki_ca.rotate_intermediate(keep_old_issuer=garder)
    assert rotation["status"] == "ok" and rotation["keep_old_issuer"] is garder, rotation
    recent = await _emettre(client, "c.example.test")
    assert recent[3] != revoque[3], "la rotation n'a pas changé d'autorité"

    resultat = await pki_ca.revoke_cert(revoque[0])
    assert resultat["status"] == "ok" and resultat["crl_updated"] is True, resultat
    liste = (await _liste_publiee()).text

    code, detail = _openssl(tmp_path, revoque[1], revoque[2], liste)
    assert code != 0 and "certificate revoked" in detail, detail
    for valide in (autre, recent):
        code, detail = _openssl(tmp_path, valide[1], valide[2], liste)
        assert code == 0, detail


async def test_un_lecteur_de_la_premiere_liste_voit_l_autorite_courante(pki):  # noqa: F811
    """Contrat historique : `openssl crl`, entre autres, ne lit que le premier bloc."""
    await _setup()
    await pki_ca.rotate_intermediate()
    reponse = await _liste_publiee()
    assert reponse.headers["content-type"] == "application/x-pem-file"
    courante = x509.load_pem_x509_certificate((await pki_ca._read_pem_url(f"{INT}/ca/pem")).encode())
    assert x509.load_pem_x509_crl(reponse.content).is_signature_valid(courante.public_key())


async def test_autorite_retiree_n_emet_plus(pki):  # noqa: F811
    client = pki.bao.client
    await _setup()
    ancienne = (await _emettre(client, "a.example.test"))[3]
    demande = {"common_name": "x.example.test", "key_type": "rsa", "key_bits": 2048, "ttl": "1h"}
    client.write(f"{INT}/issuer/{ancienne}/issue/manual-servers", **demande)  # témoin : elle émettait
    await pki_ca.rotate_intermediate(keep_old_issuer=False)
    with pytest.raises(Exception, match="requested usage issuing"):
        client.write(f"{INT}/issuer/{ancienne}/issue/manual-servers", **demande)


async def test_retrait_echoue_est_annonce(pki):  # noqa: F811
    client = pki.bao.client
    await _setup()
    requete = client.adapter.request

    def panne(methode, url, **options):
        if methode == "patch":
            raise RuntimeError("panne")
        return requete(methode, url, **options)

    with patch.object(client.adapter, "request", panne):
        resultat = await pki_ca.rotate_intermediate(keep_old_issuer=False)
    assert resultat["status"] == "ok" and resultat["keep_old_issuer"] is True and resultat["message"]


async def test_retrait_ne_change_que_l_emission(pki):  # noqa: F811
    """Un POST remettrait les autres réglages de l'autorité à leur valeur par défaut."""
    client = pki.bao.client
    await _setup()
    ancienne = client.read(f"{INT}/config/issuers")["data"]["default"]
    client.adapter.request("patch", f"/v1/{INT}/issuer/{ancienne}", json={"issuer_name": "historique"},
                           headers={"Content-Type": "application/merge-patch+json"})
    avant = client.read(f"{INT}/issuer/{ancienne}")["data"]
    await pki_ca.rotate_intermediate(keep_old_issuer=False)
    apres = client.read(f"{INT}/issuer/{ancienne}")["data"]
    assert {c for c in avant if avant[c] != apres[c]} == {"usage"}


async def test_autorite_supprimee_avant_la_v031(pki, tmp_path):  # noqa: F811
    """La révocation non publiée est dite ; réimporter le certificat d'autorité la publie."""
    client = pki.bao.client
    await _setup()
    serie, certificat, chaine, ancienne = await _emettre(client, "a.example.test")
    autorite = client.read(f"{INT}/issuer/{ancienne}")["data"]["certificate"]
    await pki_ca.rotate_intermediate()
    client.delete(f"{INT}/issuer/{ancienne}")
    resultat = await pki_ca.revoke_cert(serie)
    assert resultat["status"] == "ok" and resultat["crl_updated"] is False and resultat["message"], resultat

    client.write(f"{INT}/issuers/import/cert", pem_bundle=autorite)
    assert (await pki_ca.revoke_cert(serie))["crl_updated"] is True
    code, detail = _openssl(tmp_path, certificat, chaine, (await _liste_publiee()).text)
    assert code != 0 and "certificate revoked" in detail, detail


async def test_deux_autorites_de_meme_cle_ne_se_confondent_pas(pki):  # noqa: F811
    """Même clé, noms différents : l'identifiant de clé seul désigne la mauvaise liste."""
    client = pki.bao.client
    await _setup()
    serie, certificat, _, _ = await _emettre(client, "a.example.test")
    vrai = x509.load_pem_x509_certificate(certificat.encode())
    cle = rsa.generate_private_key(65537, 2048)
    maintenant = datetime.now(timezone.utc)

    def liste(nom, *numeros):
        aki = vrai.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        constructeur = (x509.CertificateRevocationListBuilder().issuer_name(nom).last_update(maintenant)
                        .next_update(maintenant + timedelta(days=1)).add_extension(aki.value, critical=False))
        for numero in numeros:
            constructeur = constructeur.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(numero).revocation_date(maintenant).build())
        return constructeur.sign(cle, hashes.SHA256()).public_bytes(Encoding.PEM).decode()

    autre_nom = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "autre")])
    for listes, attendu in (([liste(autre_nom), liste(vrai.issuer, vrai.serial_number)], True),
                            ([liste(autre_nom, vrai.serial_number), liste(vrai.issuer)], False)):
        with patch.object(pki_ca, "read_published_crls", AsyncMock(return_value=listes)):
            assert await pki_ca._revocation_is_published(client, serie) is attendu


async def test_ancienne_autorite_expiree_ne_coupe_pas_la_liste(pki):  # noqa: F811
    client = pki.bao.client
    await _setup()
    csr = client.write(f"{INT}/intermediate/generate/internal", common_name="courte", ttl="3s")["data"]["csr"]
    signe = client.write("_sys_pki_root/issuer/mcp-vault-root/sign-intermediate", csr=csr, format="pem_bundle", ttl="3s")
    client.write(f"{INT}/intermediate/set-signed", certificate=signe["data"]["certificate"])
    await asyncio.sleep(4)
    serie, *_ = await _emettre(client, "a.example.test")
    assert (await pki_ca.revoke_cert(serie))["crl_updated"] is True
    await _liste_publiee()


@pytest.mark.parametrize("panne", [500, 404, httpx.ConnectError("panne")])
async def test_liste_incomplete_jamais_publiee(pki, panne):  # noqa: F811
    """Une ancienne liste illisible, omise en silence, rendrait valides ses certificats révoqués.

    404 : autorité disparue entre l'inventaire et la lecture, à ne pas dire « pas de PKI »."""
    client = pki.bao.client
    await _setup()
    ancienne = client.read(f"{INT}/config/issuers")["data"]["default"]
    await pki_ca.rotate_intermediate()
    envoyer, touchees = httpx.AsyncHTTPTransport.handle_async_request, []

    async def transport(self, requete):
        if ancienne in requete.url.path:
            touchees.append(requete.url.path)
            if isinstance(panne, int):
                return httpx.Response(panne, request=requete)
            raise panne
        return await envoyer(self, requete)

    with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", transport):
        await _liste_publiee(attendu=502)
    assert len(touchees) == 1


async def test_lecture_anonyme_bornee(pki):  # noqa: F811
    """Chaque rotation ajoute une liste : un anonyme ne doit pas en tirer un coût démultiplié."""
    client = pki.bao.client
    await _setup()
    chaine = client.read("_sys_pki_root/issuer/mcp-vault-root")["data"]["certificate"]
    for i in range(8):
        csr = client.write(f"{INT}/intermediate/generate/internal", common_name=f"a{i}", key_type="ec", key_bits=256)
        signe = client.write("_sys_pki_root/issuer/mcp-vault-root/sign-intermediate", csr=csr["data"]["csr"], ttl="1h")
        client.write(f"{INT}/intermediate/set-signed", certificate=signe["data"]["certificate"] + "\n" + chaine)
    client.read(f"{INT}/crl/rotate")
    ouvertes = []

    async def relais(lecture, ecriture):
        """Compte les connexions réelles vers OpenBao ; assez lent pour qu'elles se chevauchent."""
        ouvertes.append(1)
        hote, port = pki.bao.addr.removeprefix("http://").split(":")
        vers = await asyncio.open_connection(hote, int(port))

        async def copier(source, but, pause):
            while morceau := await source.read(65536):
                await asyncio.sleep(pause)
                but.write(morceau)
            but.close()
        await asyncio.gather(copier(lecture, vers[1], 0.05), copier(vers[0], ecriture, 0))

    serveur = await asyncio.start_server(relais, "127.0.0.1", 0)
    pki.settings.openbao_addr = f"http://127.0.0.1:{serveur.sockets[0].getsockname()[1]}"
    with patch("ssl.create_default_context", side_effect=AssertionError("certificats racine relus")), \
            patch("ssl.SSLContext.load_verify_locations", side_effect=AssertionError("certificats racine relus")):
        reponse = await _liste_publiee()
    serveur.close()
    assert reponse.text.count("BEGIN X509 CRL") == 9
    assert 1 < len(ouvertes) <= 4, "une connexion par liste"


async def test_pki_absente_n_est_pas_une_panne(pki):  # noqa: F811
    await _liste_publiee(attendu=403)


# ── Durée maximale SSH ──────────────────────────────────────────────────────

@pytest.fixture
def cle():
    return Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


def _role_ancien(client, **reglage):
    client.write("ssh-ca-web/roles/ancien", key_type="ca", allowed_users="ops", default_user="ops",
                 allow_user_certificates=True, **reglage)


def _minutes(resultat):
    assert resultat["status"] == "ok", resultat
    certificat = load_ssh_public_identity(resultat["signed_key"].strip().encode())
    return (certificat.valid_before - certificat.valid_after) // 60


async def _signer(cle, role="ops", **duree):
    return await server.ssh_sign_key(vault_id="web", role_name=role, public_key=cle, **duree)


async def test_la_duree_du_role_est_une_limite(coffres, cle):  # noqa: F811
    with identite("alice"):
        await server.vault_create(vault_id="web")
        await server.ssh_ca_setup(vault_id="web", ttl="30m", **ROLE)
        assert _minutes(await _signer(cle, ttl="30m")) == 30
        for trop in ("31m", "700h", "1h30m", "2592000"):
            refus = await _signer(cle, ttl=trop)
            assert refus["status"] == "error" and "signed_key" not in refus, (trop, refus)
            assert refus["error_type"] == "ttl_exceeds_role_max", refus


async def test_max_ttl_autorise_plus_que_la_duree_du_role(coffres, cle):  # noqa: F811
    with identite("alice"):
        await server.vault_create(vault_id="web")
        await server.ssh_ca_setup(vault_id="web", ttl="30m", max_ttl="8h", **ROLE)
        assert _minutes(await _signer(cle, ttl="8h")) == 480
        assert (await _signer(cle, ttl="9h"))["error_type"] == "ttl_exceeds_role_max"
        refus = await server.ssh_ca_setup(vault_id="web", ttl="2h", max_ttl="1h", **ROLE)
        assert refus["error_type"] == "invalid_request"


@pytest.mark.parametrize("reglage, attendu", [({"ttl": "15m"}, 15), ({"ttl": "2h"}, 30), ({}, 30)])
async def test_role_anterieur_limite_sans_reconfiguration(coffres, cle, reglage, attendu):  # noqa: F811
    """Rôle écrit par une version antérieure : pas de `max_ttl`, donc aucun plafond OpenBao."""
    with identite("alice"):
        await server.vault_create(vault_id="web")
        await server.ssh_ca_setup(vault_id="web", ttl="30m", **ROLE)
        _role_ancien(coffres, **reglage)
        assert _minutes(await _signer(cle, "ancien")) == attendu, "durée omise : 30 min au plus"
        refus = await _signer(cle, "ancien", ttl="700h")
        assert refus["error_type"] == "ttl_exceeds_role_max" and "signed_key" not in refus


@pytest.mark.parametrize("antidatage", ["30s", "120s", "1s"])
async def test_limite_a_la_seconde_quel_que_soit_l_antidatage(coffres, cle, antidatage):  # noqa: F811
    with identite("alice"):
        await server.vault_create(vault_id="web")
        await server.ssh_ca_setup(vault_id="web", ttl="30m", **ROLE)
        _role_ancien(coffres, ttl="30m", not_before_duration=antidatage)
        assert (await _signer(cle, "ancien", ttl="1800"))["status"] == "ok"
        for trop in ("1802", "1830", "1920"):
            assert (await _signer(cle, "ancien", ttl=trop))["error_type"] == "ttl_exceeds_role_max", trop


async def test_duree_vide_n_ouvre_pas_un_role_d_un_mois(coffres, cle):  # noqa: F811
    with identite("alice"):
        await server.vault_create(vault_id="web")
        assert (await server.ssh_ca_setup(vault_id="web", ttl="", **ROLE))["status"] == "ok"
        assert _minutes(await _signer(cle, ttl="")) == 30
        assert (await _signer(cle, ttl="700h"))["error_type"] == "ttl_exceeds_role_max"
