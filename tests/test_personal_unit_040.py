"""Coffres personnels : ce qui se vérifie sans base. Le reste est dans test_personal_pg_040.py."""
import re
from pathlib import Path

import pytest

from mcp_vault.config import Settings
from mcp_vault.personal import codes


def test_empreinte_identique_a_celle_du_client():
    # Même vecteur que client/core/tests/crypto.rs : deux programmes, une seule empreinte.
    assert codes.fingerprint("EnV1NZtmuZ+tRo3Z1MmIo1fh3BlNv/WrukDyDmypXig=") == "XOJ7-6GNZ-TOE5-NLPE-K7CL"


def test_code_recopie_a_la_main():
    code = codes.new_code()
    assert re.fullmatch(r"([A-Z2-7]{5}-){5}[A-Z2-7]", code)
    assert codes.code_hash(code) == codes.code_hash(code.lower().replace("-", " ").replace("o", "0").replace("i", "1"))
    assert codes.code_hash(code) != codes.code_hash(codes.new_code())
    assert codes.normalize(code[:-1]) == codes.normalize(code + "A") == codes.normalize(None) == ""


def test_refuse_sans_postgresql():
    with pytest.raises(ValueError, match="METADATA_BACKEND=postgres"):
        Settings(personal_vaults_enabled=True, metadata_backend="s3", _env_file=None)


def test_schema_livre_dans_le_paquet():
    # Lu à l'initialisation par l'exploitant : absent de l'image, la fonction serait inutilisable.
    import mcp_vault.personal as package
    assert "CREATE TABLE vault_personal.meta" in (Path(package.__file__).parent / "schema.sql").read_text(encoding="utf-8")


def test_un_coffre_admis_peut_toujours_changer_de_cle():
    """Le plafond de versions doit tenir dans le corps accepté pour changer de clé."""
    import json
    import uuid
    from mcp_vault.personal import api, store
    entry = len(json.dumps({str(uuid.uuid4()): "A" * 80})) - 2 + 2   # séparateurs les plus larges
    assert store.MAX_ITEMS <= store.MAX_VERSIONS and store.MAX_VERSIONS * entry + 4096 <= api.MAX_REKEY_BODY
