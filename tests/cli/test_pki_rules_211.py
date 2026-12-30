"""#211 — `policy create --pki-rules` : ce qui part au serveur, et ce qui est annoncé."""
import json

import pytest

from .test_pki_parite_217 import STATUT, _invoquer

REGLES = [{"domain": "prod.example.test", "usages": ["server", "client"]}]
CREEE = {"status": "created", "policy_id": "p", "allowed_tools": [], "denied_tools": [], "path_rules": []}


@pytest.mark.parametrize("regles", [REGLES, []])
def test_regles_envoyees_telles_quelles(regles):
    resultat, appel = _invoquer(["policy", "create", "p", "--pki-rules", json.dumps(regles)],
                                {**CREEE, "pki_rules": regles})
    assert resultat.exit_code == 0, resultat.output
    assert appel.call_args.args[1]["pki_rules"] == regles


def test_option_omise_le_champ_n_est_pas_envoye():
    resultat, appel = _invoquer(["policy", "create", "p"], CREEE)
    assert resultat.exit_code == 0, resultat.output
    assert "pki_rules" not in appel.call_args.args[1]


@pytest.mark.parametrize("valeur", ["", "{", "{}", "null", "\"prod.example.test\""])
def test_valeur_invalide_rien_n_est_envoye(valeur):
    """`--pki-rules ""` (variable shell vide) ne doit pas devenir « domaine historique »."""
    resultat, appel = _invoquer(["policy", "create", "p", "--pki-rules", valeur], CREEE)
    assert resultat.exit_code == 1, resultat.output
    appel.assert_not_awaited()


def test_serveur_ancien_qui_ignore_les_regles_n_est_pas_un_succes():
    resultat, _ = _invoquer(["policy", "create", "p", "--pki-rules", json.dumps(REGLES)], CREEE)
    assert resultat.exit_code == 1
    assert "SANS ses pki_rules" in resultat.output


@pytest.mark.parametrize("extra,attendu", [
    ({"pki_rules": REGLES}, "server, client"), ({"pki_rules": []}, "aucun domaine"),
    ({}, "premier domaine de l'instance")])
def test_policy_get_distingue_absent_vide_et_regles(extra, attendu):
    resultat, _ = _invoquer(["policy", "get", "p"], {**CREEE, "status": "ok", **extra})
    assert resultat.exit_code == 0 and attendu in resultat.output, resultat.output


def test_statut_liste_tous_les_domaines(capsys):
    from cli.display import show_pki_result
    show_pki_result({**STATUT, "csr_domains": ["dbaas.example.test", "prod.example.test"]})
    sortie = capsys.readouterr().out
    assert "prod.example.test" in sortie and "dbaas.example.test" in sortie
