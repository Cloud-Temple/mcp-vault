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
from pathlib import Path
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
    """Modifie un fichier juste après les `fois` premières lectures."""
    lire, restant = s3_sync._read_changed, [fois]

    def lecture(*args):
        lire(*args)
        if restant[0]:
            restant[0] -= 1
            (depot.donnees / "core" / "_keyring").write_bytes(os.urandom(8))
    monkeypatch.setattr(s3_sync, "_read_changed", lecture)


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
    monkeypatch.setattr(s3_sync, "_SNAPSHOT_BUDGET", 0.2)
    _perturber(monkeypatch, depot, 10**6)
    (depot.donnees / "core" / "_nouveau").write_bytes(b"x")
    assert await s3_sync.upload_to_s3(skip_if_unchanged=True) is False
    assert await s3_sync.upload_to_s3() is False
    assert depot.objets == {CLE: saine}
    assert s3_sync.get_backup_status()["confirmed"] is False
    monkeypatch.setattr(s3_sync, "_UNCERTAIN_COPY_AFTER", -1)
    assert await s3_sync.upload_to_s3() is False
    assert depot.objets[CLE] == saine and set(depot.objets) == {CLE, CLE + ".unconfirmed"}


async def test_stockage_lent_et_actif_est_sauvegarde(depot, monkeypatch):
    """Lire tout le stockage dure plus longtemps que l'intervalle entre deux écritures.

    L'écrivain pose `donnee` puis `index` : tout état réel vérifie index ≤ donnee ≤ index + 1.
    """
    for i in range(100):
        (depot.donnees / f"s{i:03}").write_bytes(b"x")
    # Lus en premier et en dernier (ordre imposé ici) : à des instants éloignés.
    parcourir = s3_sync._scan
    monkeypatch.setattr(s3_sync, "_scan", lambda d: dict(sorted(parcourir(d).items())))
    index, donnee = depot.donnees / "a_index", depot.donnees / "z_donnee"
    index.write_text("0"), donnee.write_text("0")

    ouvrir = Path.open

    def disque_lent(self, mode="r", *args, **kwargs):
        if mode == "rb":
            time.sleep(0.008)                              # 0,8 s pour une lecture complète
        return ouvrir(self, mode, *args, **kwargs)
    monkeypatch.setattr(Path, "open", disque_lent)

    ecrits, stop = [0], threading.Event()

    def activite():
        while not stop.wait(0.25):
            ecrits[0] += 1
            for fichier in (donnee, index):
                provisoire = fichier.with_suffix(".tmp")
                with ouvrir(provisoire, "w") as f:
                    f.write(str(ecrits[0]))
                provisoire.replace(fichier)
    fil = threading.Thread(target=activite)
    fil.start()
    try:
        assert await s3_sync.upload_to_s3() is True
    finally:
        stop.set()
        fil.join()
    assert ecrits[0] >= 2, "aucune écriture pendant la lecture : test sans objet"

    shutil.rmtree(depot.donnees)
    assert await s3_sync.download_from_s3() is s3_sync.RestoreResult.RESTORED
    lu_index, lu_donnee = int(index.read_text()), int(donnee.read_text())
    assert lu_index <= lu_donnee <= lu_index + 1
    assert len(list(depot.donnees.glob("s*"))) == 100


async def test_sans_changement_rien_n_est_relu(depot, monkeypatch):
    assert await s3_sync.upload_to_s3() is True
    lire = s3_sync._read_changed
    monkeypatch.setattr(s3_sync, "_read_changed", lambda *_: pytest.fail("contenus relus"))
    assert await s3_sync.upload_to_s3(skip_if_unchanged=True) is True
    assert s3_sync.get_backup_status()["confirmed"] is True

    # Même taille et même date : le changement doit tout de même être vu.
    lectures = []
    monkeypatch.setattr(s3_sync, "_read_changed", lambda *a: lectures.append(1) or lire(*a))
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


async def test_sauvegarde_d_un_openbao_en_activite_restaurable(depot, tmp_path, monkeypatch):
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
        lire, passages = s3_sync._read_changed, []

        def lecture(*args):
            lire(*args)
            passages.append(1)
            if len(passages) == 1:
                # La deuxième écriture constatée a forcément commencé après cette lecture.
                vise, limite = len(ecrits) + 2, time.monotonic() + 20
                while len(ecrits) < vise and time.monotonic() < limite:
                    time.sleep(0.01)
        monkeypatch.setattr(s3_sync, "_read_changed", lecture)
        fil = threading.Thread(target=activite)
        fil.start()
        garantis = len(ecrits)
        assert await s3_sync.upload_to_s3() is True
        stop.set()
        fil.join()
        assert len(ecrits) >= garantis + 2, "aucune écriture pendant la sauvegarde : test sans objet"
        assert len(passages) >= 2, "un état modifié pendant la lecture a été accepté"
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
