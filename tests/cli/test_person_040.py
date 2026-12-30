"""Commandes `person` : ce que la CLI envoie, et ce qu'elle refuse avant d'envoyer.

Le serveur réel est couvert par test_personal_pg_040.py ; ici, un faux HTTP observe les demandes.
"""
import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from click.testing import CliRunner

from scripts.cli.commands import cli

ID = "0b7e9a52-6a0f-4f0e-9d1c-2f6f0a4c1b11"


@pytest.fixture
def server(monkeypatch):
    calls, answers = [], {}

    def request(method, url, json=None, headers=None, timeout=None):
        calls.append((method, urlsplit(url).path.removeprefix("/admin/api/personal/"), json))
        assert headers["Authorization"] == "Bearer jeton"
        return httpx.Response(200, json={"status": "ok", **answers.get(calls[-1][1], {})})
    monkeypatch.setattr(httpx, "request", request)

    def run(*args, answer=None, **kw):
        answers.update(answer or {})
        return CliRunner().invoke(cli, ["--url", "https://vault.exemple.test", "--token", "jeton", "person", *args], **kw)
    run.calls = calls
    return run


def test_invitation_rend_un_lien_exact(server):
    result = server("invite", ID, answer={f"people/{ID}/invitation": {
        "code": "ABCDE-F", "escrow_fingerprint": "XOJ7-6GNZ", "expires_at": "2026-12-31"}})
    assert result.exit_code == 0, result.output
    link = urlsplit(result.stdout.strip().splitlines()[0])
    assert (link.scheme, link.netloc) == ("mcpvault", "rejoindre")
    assert parse_qs(link.query) == {"serveur": ["https://vault.exemple.test"], "code": ["ABCDE-F"], "sequestre": ["XOJ7-6GNZ"]}


def test_ceremonie_substituee_signalee(server, tmp_path):
    key = {"escrow_public": "x", "fingerprint": "BONNE", "threshold": 3, "shares": 5}
    file = tmp_path / "cle-publique.json"
    file.write_text(json.dumps(key))
    result = server("org-create", "Exemple", "--ceremony", str(file), answer={"orgs": {"org_id": ID, "escrow_fingerprint": "AUTRE"}})
    assert result.exit_code == 1 and "n'invitez personne" in result.output
    assert server.calls == [("POST", "orgs", {"name": "Exemple", "escrow_public": "x", "threshold": 3, "shares": 5})]
    file.write_text('{"part": 1}')
    assert server("org-create", "Exemple", "--ceremony", str(file)).exit_code == 1
    assert len(server.calls) == 1, "un mauvais fichier ne doit rien envoyer"


@pytest.mark.parametrize("name", ["suspend", "close"])
def test_action_grave_confirmee(server, name):
    answer = {f"people/{ID}/{name}": {"person_status": "x", "confirmed": False}}
    assert server(name, ID, input="n\n").exit_code == 1
    assert server.calls == []
    result = server(name, ID, "--yes", answer=answer)
    assert result.exit_code == 0 and "en attente" in result.output, result.output
    assert server.calls == [("POST", f"people/{ID}/{name}", None)]


@pytest.mark.parametrize("bad", ["../orgs", ID + "/close", "x", ""])
def test_identifiant_forge_jamais_envoye(server, bad):
    assert server("suspend", bad, "--yes").exit_code == 2
    assert server.calls == []


def test_nom_hostile_reste_du_texte(server):
    result = server("list", answer={"people": {"people": [{
        "principal_id": ID, "display_name": "[red]Nom[/red]", "email": "", "status": "active", "devices": 0, "last_seen_at": None}]}},
        env={"COLUMNS": "200"})
    assert result.exit_code == 0 and "[red]Nom[/red]" in result.output, result.output
