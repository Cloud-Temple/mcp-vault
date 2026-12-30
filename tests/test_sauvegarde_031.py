"""Sauvegarde S3 (v0.31.0) : jamais un état incohérent à la place d'un état sain.

Le dernier test sauvegarde un VRAI OpenBao pendant qu'on y écrit, restaure l'archive
ailleurs, l'ouvre et relit chaque secret.
"""
import logging
import os
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace

import hvac
import pytest

from mcp_vault import s3_sync
from mcp_vault.technical_logs import TechnicalLogHandler
from tests.test_premier_demarrage_031 import _stockage, s3  # noqa: F401 — stockage objet local

CLE = "_storage/openbao-data.tar.gz"


@pytest.fixture
def depot(s3, tmp_path, monkeypatch):  # noqa: F811
    donnees = tmp_path / "file"
    (donnees / "core").mkdir(parents=True)
    (donnees / "core" / "_keyring").write_bytes(b"v1")
    reglages = SimpleNamespace(openbao_data_dir=str(donnees), s3_bucket_name="b", vault_s3_prefix="_storage")
    monkeypatch.setattr(s3_sync, "get_settings", lambda: reglages)
    monkeypatch.setattr(s3_sync, "get_s3_data_client", lambda: s3.client)
    monkeypatch.setattr(s3_sync, "_s3_key", lambda: CLE)
    s3_sync._reset_sync_state_for_tests()
    yield SimpleNamespace(donnees=donnees, objets=s3.objets, reglages=reglages)
    s3_sync._reset_sync_state_for_tests()


def _perturber(monkeypatch, depot, fois):
    """Modifie un fichier pendant les `fois` premières lectures."""
    lire, restant = s3_sync._snapshot_and_archive, [fois]

    def lecture(data_dir):
        archive = lire(data_dir)
        if restant[0]:
            restant[0] -= 1
            (depot.donnees / "core" / "_keyring").write_bytes(os.urandom(8))
        return archive
    monkeypatch.setattr(s3_sync, "_snapshot_and_archive", lecture)


async def test_une_perturbation_puis_sauvegarde_coherente(depot, monkeypatch):
    _perturber(monkeypatch, depot, 1)
    assert await s3_sync.upload_to_s3() is True
    attendu = (depot.donnees / "core" / "_keyring").read_bytes()
    shutil.rmtree(depot.donnees)
    assert await s3_sync.download_from_s3() is s3_sync.RestoreResult.RESTORED
    assert (depot.donnees / "core" / "_keyring").read_bytes() == attendu


async def test_etat_instable_ne_remplace_jamais_la_sauvegarde(depot, monkeypatch):
    assert await s3_sync.upload_to_s3() is True
    saine = depot.objets[CLE]
    _perturber(monkeypatch, depot, 10**6)
    (depot.donnees / "core" / "_nouveau").write_bytes(b"x")
    assert await s3_sync.upload_to_s3(skip_if_unchanged=True) is False
    assert await s3_sync.upload_to_s3() is False
    assert depot.objets == {CLE: saine}
    assert s3_sync.get_backup_status()["confirmed"] is False
    monkeypatch.setattr(s3_sync, "_UNCERTAIN_COPY_AFTER", -1)
    assert await s3_sync.upload_to_s3() is False
    assert depot.objets[CLE] == saine and set(depot.objets) == {CLE, CLE + ".unconfirmed"}


async def test_sans_changement_rien_n_est_relu(depot, monkeypatch):
    assert await s3_sync.upload_to_s3() is True
    lire = s3_sync._snapshot_and_archive
    monkeypatch.setattr(s3_sync, "_snapshot_and_archive", lambda *_: pytest.fail("contenus relus"))
    assert await s3_sync.upload_to_s3(skip_if_unchanged=True) is True
    assert s3_sync.get_backup_status()["confirmed"] is True

    # Même taille et même date : le changement doit tout de même être vu.
    lectures = []
    monkeypatch.setattr(s3_sync, "_snapshot_and_archive", lambda d: lectures.append(1) or lire(d))
    fichier = depot.donnees / "core" / "_keyring"
    date = fichier.stat().st_mtime_ns
    fichier.write_bytes(b"v2")
    os.utime(fichier, ns=(date, date))
    avant = depot.objets[CLE]
    assert await s3_sync.upload_to_s3(skip_if_unchanged=True) is True
    assert lectures and depot.objets[CLE] != avant
    # Sauvegarde forcée (PKI, arrêt) : toujours envoyée.
    lectures.clear()
    assert await s3_sync.upload_to_s3() is True and lectures


def test_journal_technique_en_panne_n_interrompt_pas_l_appelant(tmp_path, capsys):
    dossier = tmp_path / "logs"
    dossier.mkdir(mode=0o700)
    journal = logging.getLogger("mcp_vault.essai_031")
    handler = TechnicalLogHandler(dossier, clock=lambda: datetime.now(timezone.utc))
    journal.addHandler(handler)
    try:
        dossier.rmdir()                                   # écriture désormais impossible
        journal.warning("event_test")
    finally:
        journal.removeHandler(handler)
    assert "FileNotFoundError" in capsys.readouterr().err


# ── OpenBao réel ──

def _ouvrir(donnees, travail, cle=None):
    binaire = shutil.which("bao")
    if not binaire:
        if os.environ.get("MCP_VAULT_TEST_BAO_REQUIRED") == "1":
            pytest.fail("binaire bao requis")
        pytest.skip("binaire bao absent")
    with socket.socket() as prise:
        prise.bind(("127.0.0.1", 0))
        port = prise.getsockname()[1]
    config = travail / f"{port}.hcl"
    config.write_text(f'''storage "file" {{ path = "{donnees}" }}
listener "tcp" {{ address = "127.0.0.1:{port}"
  tls_disable = true }}
disable_mlock = true
''')
    processus = subprocess.Popen([binaire, "server", f"-config={config}"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = hvac.Client(url=f"http://127.0.0.1:{port}")
    for _ in range(100):
        try:
            initialise = client.sys.is_initialized()
            break
        except Exception:
            time.sleep(0.1)
    if not initialise:
        cle = client.sys.initialize(secret_shares=1, secret_threshold=1)
    client.sys.submit_unseal_key(cle["keys"][0])
    client.token = cle["root_token"]
    return processus, client, cle


async def test_sauvegarde_d_un_openbao_en_activite_restaurable(depot, tmp_path):
    shutil.rmtree(depot.donnees)
    depot.donnees.mkdir()
    processus, client, cle = _ouvrir(depot.donnees, tmp_path)
    ecrits, stop = [], threading.Event()
    try:
        client.sys.enable_secrets_engine("kv", path="web", options={"version": "2"})
        time.sleep(1)                                      # mise à niveau KV v2

        def ecrire(i):
            client.secrets.kv.v2.create_or_update_secret(path=f"s{i}", secret={"v": str(i)}, mount_point="web")
            ecrits.append(i)

        for i in range(200):
            ecrire(i)

        def activite():
            while not stop.is_set():
                ecrire(len(ecrits))
                time.sleep(0.25)
        fil = threading.Thread(target=activite)
        fil.start()
        time.sleep(0.5)
        garantis = len(ecrits)
        assert await s3_sync.upload_to_s3() is True
        stop.set()
        fil.join()
        assert len(ecrits) > garantis, "aucune écriture pendant la sauvegarde : test sans objet"
    finally:
        stop.set()
        processus.kill()
        processus.wait()

    depot.reglages.openbao_data_dir = str(tmp_path / "restaure")
    assert await s3_sync.download_from_s3() is s3_sync.RestoreResult.RESTORED
    processus, client, _ = _ouvrir(tmp_path / "restaure", tmp_path, cle)
    try:
        for i in range(garantis):
            lu = client.secrets.kv.v2.read_secret_version(path=f"s{i}", mount_point="web")
            assert lu["data"]["data"] == {"v": str(i)}
    finally:
        processus.kill()
        processus.wait()
