"""Révocation après rotation et durée maximale SSH (v0.31.0), contre un OpenBao RÉEL.

La liste est lue par la façade publique, comme le fait un service. OpenSSL, client
indépendant de notre code, dit si le certificat est accepté.
"""
import asyncio
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from cryptography.hazmat.primitives.serialization.ssh import load_ssh_public_identity

from mcp_vault import server
from mcp_vault.pki_middleware import PkiMiddleware
from mcp_vault.vault import pki_ca
from tests.test_isolation_coffres_031 import ROLE, coffres, identite  # noqa: F401
from tests.test_pki_sign_csr_openbao import _setup, bao, pki  # noqa: F401

INT = "_sys_pki_int"


# ── Révocation ──────────────────────────────────────────────────────────────

@asynccontextmanager
async def _facade():
    async def dehors(scope, receive, send):
        raise AssertionError("la requête a quitté la façade PKI")
    transport = httpx.ASGITransport(app=PkiMiddleware(dehors))
    async with httpx.AsyncClient(transport=transport, base_url="http://facade", timeout=30) as client:
        with patch("mcp_vault.pki_middleware.get_settings", pki_ca.get_settings):
            yield client


async def _liste_publiee(attendu=200):
    async with _facade() as client:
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


async def test_revocation_effective_apres_plusieurs_rotations(pki, tmp_path):  # noqa: F811
    """À partir de la deuxième rotation, toutes nos autorités portent le même nom."""
    client = pki.bao.client
    await _setup()
    emis = [await _emettre(client, "a.example.test")]
    for _ in range(3):
        await pki_ca.rotate_intermediate()
        emis.append(await _emettre(client, "a.example.test"))
    noms = [x509.load_pem_x509_certificate(certificat.encode()).issuer for _, certificat, _, _ in emis]
    assert noms[1] == noms[2] == noms[3], "le cas testé n'est plus celui-là"
    for rang, (serie, certificat, chaine, _) in enumerate(emis):
        code, detail = _openssl(tmp_path, certificat, chaine, (await _liste_publiee()).text)
        assert code == 0, (rang, detail)
        assert (await pki_ca.revoke_cert(serie))["crl_updated"] is True, rang
        code, detail = _openssl(tmp_path, certificat, chaine, (await _liste_publiee()).text)
        assert code != 0 and "certificate revoked" in detail, (rang, detail)


async def test_liste_sans_identifiant_de_cle(pki, tmp_path):  # noqa: F811
    """L'extension est facultative : absente d'un côté, un client s'en tient au nom et à la signature."""
    client = pki.bao.client
    await _setup()
    await _emettre(client, "a.example.test")  # crée le rôle d'émission
    cle, maintenant = ec.generate_private_key(ec.SECP256R1()), datetime.now(timezone.utc)
    autorite = _autorite("sans identifiant", cle, b"identifiant")
    prive = cle.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    ref = client.write(f"{INT}/issuers/import/bundle", pem_bundle=prive + autorite)["data"]["imported_issuers"][0]
    emis = client.write(f"{INT}/issuer/{ref}/issue/manual-servers", common_name="x.example.test",
                        key_type="rsa", key_bits=2048, ttl="1h")["data"]
    certificat = x509.load_pem_x509_certificate(emis["certificate"].encode())
    liste = (x509.CertificateRevocationListBuilder().issuer_name(certificat.issuer).last_update(maintenant)
             .next_update(maintenant + timedelta(days=1))
             .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(certificat.serial_number)
                                      .revocation_date(maintenant).build())
             .sign(cle, hashes.SHA256()).public_bytes(Encoding.PEM).decode())
    assert "certificate revoked" in _openssl(tmp_path, emis["certificate"], autorite, liste)[1]
    with patch.object(pki_ca, "read_published_crls", AsyncMock(return_value=[liste])):
        assert await pki_ca._revocation_is_published(client, emis["serial_number"]) is True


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


def _autorite(nom, cle, identifiant):
    maintenant = datetime.now(timezone.utc)
    sujet = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, nom)])
    usages = dict.fromkeys(("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                            "key_agreement", "encipher_only", "decipher_only"), False)
    certificat = (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(cle.public_key())
                  .serial_number(x509.random_serial_number()).not_valid_before(maintenant - timedelta(hours=1))
                  .not_valid_after(maintenant + timedelta(days=30))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                  .add_extension(x509.KeyUsage(key_cert_sign=True, crl_sign=True, **usages), critical=True)
                  .add_extension(x509.SubjectKeyIdentifier(identifiant), critical=False).sign(cle, hashes.SHA256()))
    return certificat.public_bytes(Encoding.PEM).decode()


@pytest.mark.parametrize("meme_nom, meme_cle, meme_id", [
    (False, True, True), (True, False, True), (True, True, False)])
@pytest.mark.parametrize("supprimee", [False, True])
async def test_crl_updated_dit_la_meme_chose_qu_openssl(pki, tmp_path, meme_nom, meme_cle, meme_id, supprimee):  # noqa: F811
    """Autorités importées qui ne diffèrent que par leur nom, leur clé ou leur identifiant de clé."""
    client = pki.bao.client
    await _setup()
    await _emettre(client, "a.example.test")  # crée le rôle d'émission
    cles = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    refs, certificats = [], []
    for i, nom in enumerate(("jumelle", "jumelle" if meme_nom else "autre")):
        cle = cles[0 if meme_cle else i]
        certificats.append(_autorite(nom, cle, b"identifiant-%d" % (0 if meme_id else i)))
        prive = cle.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
        importe = client.write(f"{INT}/issuers/import/bundle", pem_bundle=prive + certificats[i])
        refs += importe["data"]["imported_issuers"]
    assert len(refs) == 2
    emis = client.write(f"{INT}/issuer/{refs[0]}/issue/manual-servers", common_name="x.example.test",
                        key_type="rsa", key_bits=2048, ttl="1h")["data"]
    if supprimee:
        client.delete(f"{INT}/issuer/{refs[0]}")
    resultat = await pki_ca.revoke_cert(emis["serial_number"])
    assert resultat["status"] == "ok", resultat
    # Liste par liste : entre deux autorités de même nom et même identifiant, OpenSSL prend la
    # première venue et refuse alors le certificat pour « signature invalide ».
    fin = "-----END X509 CRL-----\n"
    listes = [liste + fin for liste in (await _liste_publiee()).text.split(fin) if liste.strip()]
    revoque = ["certificate revoked" in _openssl(tmp_path, emis["certificate"], certificats[0], liste)[1]
               for liste in listes]
    if supprimee or not (meme_nom and meme_cle):
        assert revoque.count(True) == (not supprimee), revoque
    # Sinon OpenBao ne tient qu'une liste pour les deux, à l'identifiant de l'une ou de l'autre.
    assert resultat["crl_updated"] is any(revoque), resultat


@pytest.mark.parametrize("signee_par_l_autorite", [True, False])
async def test_une_liste_mal_signee_ne_compte_pas(pki, signee_par_l_autorite):  # noqa: F811
    client = pki.bao.client
    await _setup()
    serie, certificat, _, _ = await _emettre(client, "a.example.test")
    vrai, maintenant = x509.load_pem_x509_certificate(certificat.encode()), datetime.now(timezone.utc)
    if signee_par_l_autorite:
        assert (await pki_ca.revoke_cert(serie))["crl_updated"] is True
        listes = await pki_ca.read_published_crls()
    else:
        liste = (x509.CertificateRevocationListBuilder().issuer_name(vrai.issuer).last_update(maintenant)
                 .next_update(maintenant + timedelta(days=1))
                 .add_extension(vrai.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value, False)
                 .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(vrai.serial_number)
                                          .revocation_date(maintenant).build())
                 .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()))
        listes = [liste.public_bytes(Encoding.PEM).decode()]
    with patch.object(pki_ca, "read_published_crls", AsyncMock(return_value=listes)):
        assert await pki_ca._revocation_is_published(client, serie) is signee_par_l_autorite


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
async def test_liste_incomplete_jamais_publiee(pki, panne, caplog):  # noqa: F811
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
    cause = f"HTTP {panne}" if isinstance(panne, int) else "ConnectError"
    assert cause in caplog.text, "la cause doit figurer au journal"


@pytest.fixture
async def neuf_autorites(pki):  # noqa: F811
    """Neuf listes à publier, et un relais TCP qui compte les connexions réelles vers OpenBao."""
    client = pki.bao.client
    await _setup()
    chaine = client.read("_sys_pki_root/issuer/mcp-vault-root")["data"]["certificate"]
    for i in range(8):
        csr = client.write(f"{INT}/intermediate/generate/internal", common_name=f"a{i}", key_type="ec", key_bits=256)
        signe = client.write("_sys_pki_root/issuer/mcp-vault-root/sign-intermediate", csr=csr["data"]["csr"], ttl="1h")
        client.write(f"{INT}/intermediate/set-signed", certificate=signe["data"]["certificate"] + "\n" + chaine)
    client.read(f"{INT}/crl/rotate")
    etat = SimpleNamespace(attente=0.05, ouvertes=0, maximum=0, requetes=0)

    async def relais(lecture, ecriture):
        etat.ouvertes += 1
        etat.maximum = max(etat.maximum, etat.ouvertes)
        hote, port = pki.bao.addr.removeprefix("http://").split(":")
        vers = await asyncio.open_connection(hote, int(port))

        async def copier(source, but, requete):
            while morceau := await source.read(65536):
                if requete:
                    etat.requetes += 1
                    await asyncio.sleep(etat.attente)
                but.write(morceau)
            but.close()
        await asyncio.gather(copier(lecture, vers[1], True), copier(vers[0], ecriture, False))
        etat.ouvertes -= 1

    serveur = await asyncio.start_server(relais, "127.0.0.1", 0)
    pki.settings.openbao_addr = f"http://127.0.0.1:{serveur.sockets[0].getsockname()[1]}"
    yield etat
    serveur.close()


async def test_lectures_anonymes_simultanees_mutualisees(neuf_autorites):
    """Chaque rotation ajoute une liste : un anonyme ne doit pas en tirer un coût démultiplié."""
    with patch("ssl.create_default_context", side_effect=AssertionError("certificats racine relus")), \
            patch("ssl.SSLContext.load_verify_locations", side_effect=AssertionError("certificats racine relus")):
        async with _facade() as client:
            reponses = await asyncio.gather(*(client.get("/pki/ca/crl.pem") for _ in range(20)))
    assert [r.text.count("BEGIN X509 CRL") for r in reponses] == [9] * 20
    assert 1 < neuf_autorites.maximum <= 4, "la borne ne vaut que par requête"
    assert neuf_autorites.requetes == 10, "un inventaire et neuf listes pour les vingt appels"


async def test_un_client_parti_n_interrompt_pas_les_autres(neuf_autorites):
    async with _facade() as client:
        premier = asyncio.create_task(client.get("/pki/ca/crl.pem"))
        await asyncio.sleep(0.03)
        second = asyncio.create_task(client.get("/pki/ca/crl.pem"))
        await asyncio.sleep(0.01)
        premier.cancel()
        assert (await second).text.count("BEGIN X509 CRL") == 9
        assert (await client.get("/pki/ca/crl.pem")).status_code == 200, "la façade doit relire ensuite"
    assert neuf_autorites.requetes == 20


async def test_un_echec_n_abandonne_aucune_lecture(neuf_autorites, monkeypatch):
    """Des lectures survivantes s'ajouteraient à celles de la demande suivante."""
    lire, en_cours, commencees = pki_ca._read_pem_url, 0, 0

    async def lecture(chemin, http_client=None):
        nonlocal en_cours, commencees
        en_cours, commencees = en_cours + 1, commencees + 1
        try:
            if commencees == 1:
                await asyncio.sleep(0.02)
                raise httpx.ConnectError("panne")
            return await lire(chemin, http_client)
        finally:
            en_cours -= 1

    monkeypatch.setattr(pki_ca, "_read_pem_url", lecture)
    await _liste_publiee(attendu=502)
    assert commencees == 9 and en_cours == 0, "lectures encore actives après la réponse"


async def test_openbao_lent_mais_dans_les_delais(neuf_autorites, monkeypatch):
    """Neuf listes, quatre à la fois : attendre son tour n'est pas une panne d'OpenBao.

    Connexions non réutilisées (relais réseau) : sinon httpx relance son délai à chaque
    connexion libérée et l'attente cumulée ne se voit pas."""
    neuf_autorites.attente = 0.6
    creer = httpx.AsyncClient.__init__

    def delai_reduit(self, *args, timeout, limits, **options):  # 10 s ramenées à 1 s
        creer(self, *args, timeout=httpx.Timeout(1.0, pool=httpx.Timeout(timeout).pool and 1.0),
              limits=httpx.Limits(max_connections=limits.max_connections, max_keepalive_connections=0), **options)
    monkeypatch.setattr(httpx.AsyncClient, "__init__", delai_reduit)
    assert len(await pki_ca.read_published_crls()) == 9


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
