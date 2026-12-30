"""Clés d'ouverture (v0.31.0) : ne jamais écraser celles d'un coffre existant, ne jamais
ouvrir un coffre dont les clés ne sont pas sauvegardées.

Un vrai stockage objet en mémoire derrière un vrai client boto3 (HTTP local) : les codes
d'erreur viennent de botocore, pas d'une doublure.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import boto3
import pytest
from botocore.config import Config

from mcp_vault import lifecycle, s3_sync
from mcp_vault.openbao import lifecycle as ouverture

CLE = "_init/init_keys.json.enc"
AMORCE = "Cle-De-Test-Locale-2026-Assez-Longue-Pour-PBKDF2!!"


@pytest.fixture
def s3(_stockage):
    _stockage.__dict__.update(objets={}, get=None, put=None, puts=0, sonde=None,
                              conditionnel=True, accuse_perdu=0)
    return _stockage


@pytest.fixture(scope="module")
def _stockage():
    etat = SimpleNamespace(objets={}, get=None, put=None, puts=0, sonde=None, conditionnel=True,
                           accuse_perdu=0)

    class Serveur(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"                  # répond au « 100-continue » de boto3

        def log_message(self, *_):
            pass

        def rendre(self, code, corps=b"", **entetes):
            self.send_response(code)
            for nom, valeur in entetes.items():
                self.send_header(nom, valeur)
            self.send_header("Content-Length", str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)

        def cle(self):
            return self.path.split("?")[0].split("/", 2)[2]

        def do_GET(self):
            if etat.get:
                return self.rendre(*etat.get)
            if self.cle() not in etat.objets:
                return self.rendre(404, b"<Error><Code>NoSuchKey</Code></Error>")
            self.rendre(200, etat.objets[self.cle()], ETag='"x"')

        def do_PUT(self):
            corps = self.rfile.read(int(self.headers["Content-Length"]))
            conditionnel = self.headers.get("If-None-Match") == "*"
            if self.cle() != CLE:                      # sonde d'écriture
                if etat.sonde:
                    return self.rendre(*etat.sonde)
            else:
                etat.puts += 1
                if etat.put:
                    return self.rendre(*etat.put)
            if conditionnel and etat.conditionnel == "rejete":
                return self.rendre(501, b"<Error><Code>NotImplemented</Code></Error>")
            if conditionnel and etat.conditionnel is True and self.cle() in etat.objets:
                return self.rendre(412, b"<Error><Code>PreconditionFailed</Code></Error>")
            etat.objets[self.cle()] = corps
            if self.cle() == CLE and etat.accuse_perdu:
                etat.accuse_perdu -= 1                 # écrit, mais l'appelant voit une panne
                return self.rendre(503)
            self.rendre(200, ETag='"x"')

    serveur = ThreadingHTTPServer(("127.0.0.1", 0), Serveur)
    threading.Thread(target=serveur.serve_forever, args=(0.01,), daemon=True).start()
    etat.client = boto3.client(
        "s3", endpoint_url=f"http://127.0.0.1:{serveur.server_port}", region_name="fr1",
        aws_access_key_id="x", aws_secret_access_key="x",
        config=Config(s3={"addressing_style": "path"}, retries={"total_max_attempts": 1},
                      request_checksum_calculation="when_required"))
    yield etat
    serveur.shutdown()


@pytest.fixture
def coffre_vierge(s3, tmp_path, monkeypatch):
    reglages = SimpleNamespace(
        openbao_addr="http://127.0.0.1:1", openbao_shares=1, openbao_threshold=1,
        openbao_data_dir=str(tmp_path), admin_bootstrap_key=AMORCE, s3_bucket_name="b",
        vault_s3_prefix="_storage", metadata_backend="s3", s3_conditional_writes=True)
    bao = MagicMock()
    bao.sys.is_initialized.return_value = False
    bao.sys.initialize.return_value = {"root_token": "RACINE", "keys": ["CLE-OUVERTURE"]}
    monkeypatch.setattr(ouverture, "get_settings", lambda: reglages)
    monkeypatch.setattr(ouverture, "_in_memory_keys", None)
    monkeypatch.setattr(ouverture.hvac, "Client", lambda **_: bao)
    monkeypatch.setattr("mcp_vault.s3_client.get_s3_data_client", lambda: s3.client)
    # Dérivation raccourcie ici seulement ; la vraie est couverte par les tests de crypto.
    monkeypatch.setattr("mcp_vault.openbao.crypto._PBKDF2_ITERATIONS", 1000)
    monkeypatch.setattr("asyncio.sleep", _immediat)
    monkeypatch.setattr("time.sleep", lambda *_: None)
    bao.reglages = reglages
    return bao


async def _immediat(*_):
    return None


async def _initialiser():
    """Résultat de l'initialisation, qu'elle réponde ou lève."""
    try:
        return await ouverture.initialize_vault()
    except Exception as erreur:
        return {"status": "refus", "message": str(erreur)}


async def test_les_cles_d_une_autre_instance_ne_sont_jamais_ecrasees(s3, coffre_vierge):
    s3.objets[CLE] = b"CLES-DE-L-INSTANCE-A"
    resultat = await _initialiser()
    assert s3.objets[CLE] == b"CLES-DE-L-INSTANCE-A", "l'instance A ne pourra plus se rouvrir"
    assert resultat["status"] not in ("initialized", "already_initialized")
    coffre_vierge.sys.initialize.assert_not_called()


@pytest.mark.parametrize("reponse", [(503, b""), (404, b""), (404, b"<html>404 nginx</html>"),
                                     (403, b"<Error><Code>AccessDenied</Code></Error>")])
async def test_presence_des_cles_indeterminee_refuse_l_initialisation(s3, coffre_vierge, reponse):
    s3.get = reponse
    resultat = await _initialiser()
    assert resultat["status"] not in ("initialized", "already_initialized")
    coffre_vierge.sys.initialize.assert_not_called()
    assert s3.puts == 0


async def test_cles_non_sauvegardees_le_coffre_ne_s_ouvre_pas(s3, coffre_vierge):
    s3.put = (503, b"")
    resultat = await _initialiser()
    assert s3.puts > 1, "une seule tentative d'écriture"
    assert resultat["status"] not in ("initialized", "already_initialized"), \
        "le service accepterait des secrets définitivement perdus au redémarrage"
    assert "RACINE" not in str(resultat) and "CLE-OUVERTURE" not in str(resultat)
    assert not ouverture._in_memory_keys, "les clés en mémoire permettraient l'ouverture"


@pytest.mark.parametrize("panne", ["ecriture", "ignore", "rejete"])
async def test_stockage_inapte_refuse_avant_de_creer_une_cle(s3, coffre_vierge, panne):
    """Sans écriture conditionnelle, deux premiers démarrages s'écrasent mutuellement."""
    if panne == "ecriture":
        s3.sonde = (503, b"")
    else:
        s3.conditionnel = panne
    resultat = await _initialiser()
    assert resultat["status"] not in ("initialized", "already_initialized")
    coffre_vierge.sys.initialize.assert_not_called()
    if panne != "ecriture":                            # choix explicite de l'exploitant
        coffre_vierge.reglages.s3_conditional_writes = False
        assert (await ouverture.initialize_vault())["status"] == "initialized"


async def test_course_entre_deux_premiers_demarrages(s3, coffre_vierge):
    """L'autre instance dépose ses clés entre notre contrôle et notre écriture."""
    def initialiser(**_):
        s3.objets[CLE] = b"CLES-DE-L-INSTANCE-A"
        return {"root_token": "RACINE", "keys": ["CLE-OUVERTURE"]}
    coffre_vierge.sys.initialize.side_effect = initialiser
    resultat = await _initialiser()
    assert resultat["status"] not in ("initialized", "already_initialized")
    assert s3.objets[CLE] == b"CLES-DE-L-INSTANCE-A" and not ouverture._in_memory_keys


async def test_accuse_perdu_reconnu_par_relecture(s3, coffre_vierge):
    """Écriture réussie mais réponse perdue : l'essai suivant voit un 412, pas un conflit."""
    s3.accuse_perdu = 1
    assert (await ouverture.initialize_vault())["status"] == "initialized"
    assert ouverture._download_encrypted_keys_from_s3()["keys"] == ["CLE-OUVERTURE"]


async def test_volume_restaure_demarre_malgre_les_cles_presentes(s3, coffre_vierge):
    s3.objets[CLE] = b"CLES-DE-CE-COFFRE"
    coffre_vierge.sys.is_initialized.return_value = True
    assert (await ouverture.initialize_vault())["status"] == "already_initialized"


@pytest.mark.parametrize("conditionnel", [True, False])
@pytest.mark.parametrize("memes_cles", [True, False])
def test_migration_legacy_n_ecrase_pas_d_autres_cles(s3, coffre_vierge, tmp_path, memes_cles, conditionnel):
    """Y compris sur un stockage déclaré sans écriture conditionnelle."""
    import json
    coffre_vierge.reglages.s3_conditional_writes = conditionnel
    legacy = {"root_token": "R", "keys": ["K"]}
    ouverture._upload_encrypted_keys_to_s3(legacy if memes_cles else {"root_token": "X", "keys": ["AUTRE"]})
    avant, fichier = s3.objets[CLE], tmp_path / "init_keys.json"
    fichier.write_text(json.dumps(legacy))
    if memes_cles:
        assert ouverture._check_and_migrate_legacy_keys()["keys"] == ["K"]
    else:
        with pytest.raises(ouverture.UnsealKeysUnrecoverable):
            ouverture._check_and_migrate_legacy_keys()
    assert s3.objets[CLE] == avant and fichier.exists() is not memes_cles


@pytest.mark.parametrize("obstacle", ["panne", "indechiffrable"])
def test_migration_legacy_garde_le_fichier_sans_preuve(s3, coffre_vierge, tmp_path, obstacle):
    coffre_vierge.reglages.s3_conditional_writes = False
    s3.objets[CLE] = b"CLES-D-UNE-AUTRE-INSTANCE"
    fichier = tmp_path / "init_keys.json"
    fichier.write_text('{"root_token": "R", "keys": ["K"]}')
    if obstacle == "panne":
        s3.get = (503, b"")
        assert ouverture._check_and_migrate_legacy_keys()["keys"] == ["K"]
    else:
        with pytest.raises(ouverture.UnsealKeysUnrecoverable):
            ouverture._check_and_migrate_legacy_keys()
    assert s3.objets[CLE] == b"CLES-D-UNE-AUTRE-INSTANCE" and fichier.exists()


def test_migration_legacy_nominale(s3, coffre_vierge, tmp_path):
    fichier = tmp_path / "init_keys.json"
    fichier.write_text('{"root_token": "R", "keys": ["K"]}')
    assert ouverture._check_and_migrate_legacy_keys()["keys"] == ["K"]
    assert ouverture._download_encrypted_keys_from_s3()["keys"] == ["K"] and not fichier.exists()


async def test_premier_demarrage_normal(s3, coffre_vierge):
    assert (await ouverture.initialize_vault())["status"] == "initialized"
    relu = ouverture._download_encrypted_keys_from_s3()
    assert relu["keys"] == ["CLE-OUVERTURE"] and relu["root_token"] == "RACINE"


@pytest.mark.parametrize("reponse", [(404, b""), (404, b"<html>404 nginx</html>")])
async def test_404_d_un_intermediaire_n_est_pas_une_absence(s3, coffre_vierge, tmp_path, monkeypatch, reponse):
    """Un proxy qui répond 404 faisait démarrer un coffre vide par-dessus la sauvegarde."""
    s3.get = reponse
    monkeypatch.setattr(s3_sync, "get_settings", ouverture.get_settings)
    monkeypatch.setattr(s3_sync, "get_s3_data_client", lambda: s3.client)
    assert await s3_sync.download_from_s3() is s3_sync.RestoreResult.FAILED
    s3.get = None
    assert await s3_sync.download_from_s3() is s3_sync.RestoreResult.CONFIRMED_ABSENT


def test_volume_neuf_ext4_n_est_pas_un_coffre(tmp_path):
    (tmp_path / "lost+found").mkdir()
    assert lifecycle._check_local_data_status(tmp_path) is False, "restauration S3 sautée"
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "_migration").write_bytes(b"x")
    assert lifecycle._check_local_data_status(tmp_path) is True
