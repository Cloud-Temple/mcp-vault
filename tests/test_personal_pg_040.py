"""Coffres personnels (v0.40.0) sur PostgreSQL et OpenBao réels.

Lancer : tests/bench/personal_pg.sh <image de test>
"""
import asyncio
import hashlib
import time
import uuid

import pytest

from tests.personal_pg import (Client, Device, admin, b64, bundle, create_roles, create_world, login, record, require_pg, revision,
                               snapshot, write)

require_pg()

from mcp_vault.personal import api, codes, journal, store  # noqa: E402
from mcp_vault.personal.store import Refused  # noqa: E402

API = "/personal/api/v1/"
ALICE, BOB, CAROL = ("tok_" + c * 32 for c in "abc")


@pytest.fixture(scope="module")
def bao(tmp_path_factory):
    from tests.test_sauvegarde_031 import _ouvrir
    work = tmp_path_factory.mktemp("bao")
    (work / "data").mkdir()
    process, client, _ = _ouvrir(work / "data", work)
    yield client
    process.kill()
    process.wait()


@pytest.fixture(scope="module")
def roles():
    create_roles()


@pytest.fixture
def banc(roles, bao, monkeypatch):
    """Base et montage OpenBao neufs pour chaque test."""
    from mcp_vault.config import get_settings
    from mcp_vault.openbao import manager
    from mcp_vault.storage import postgres
    db, environment = create_world(bao)
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()
    monkeypatch.setattr(postgres, "credentials", login)
    monkeypatch.setattr(manager, "_client", bao)
    monkeypatch.setattr(store, "_slots", None)
    journal.reset_for_tests()
    from mcp_vault.personal.operator import action
    assert action("personal-schema-init", {"confirm": "personal-schema-init"}) == {"status": "ok", "schema_version": 1}

    async def inner(scope, receive, send):
        raise AssertionError("requête /personal transmise au reste de l'application")
    yield type("Banc", (), {"db": db, "app": api.PersonalMiddleware(inner), "bao": bao})
    get_settings.cache_clear()
    journal.reset_for_tests()


def sql(banc, query, params=()):
    with admin(banc.db) as conn:
        cursor = conn.execute(query, params)
        return cursor.fetchall() if cursor.description else None


@pytest.fixture
def person(banc):
    org = store.create_org(ALICE, "Exemple", b64(32), 3, 5)["org_id"]
    return store.create_principal(ALICE, org, "Dominique", "d@exemple.test")["principal_id"]


@pytest.fixture
async def device(banc, person):
    return await Device(banc.app).ready(store.invite(ALICE, person)["code"])


async def second(banc, device):
    """Autre poste de la même personne, ajouté depuis le premier."""
    code = (await device("POST", API + "devices/invitation")).json["code"]
    other = Device(banc.app)
    assert (await other.enroll(code)).status == 200
    return other


# ── Enrôlement ───────────────────────────────────────────────────────────────

async def test_invitation_a_usage_unique_mais_reponse_perdue_rejouable(banc, person):
    code = store.invite(ALICE, person)["code"]
    assert code not in str(sql(banc, "SELECT * FROM vault_personal.invitations"))
    first = Device(banc.app)
    answer = await first.enroll(code)
    assert answer.status == 200 and answer.json["key_generation"] == 0
    # Même poste, même jeton : la réponse est rendue de nouveau, sans second appareil.
    assert (await first.enroll(code.lower().replace("-", " "))).json == answer.json
    thief = await Device(banc.app).enroll(code)
    assert (thief.status, thief.json["error_type"]) == (403, "invitation_invalid")
    assert (await first.enroll(code, token_hash="0" * 64)).status == 403
    assert sql(banc, "SELECT count(*) FROM vault_personal.devices") == [(1,)]


async def test_invitation_expiree_ou_inconnue(banc, person):
    code = store.invite(ALICE, person)["code"]
    sql(banc, "UPDATE vault_personal.invitations SET expires_at=clock_timestamp()")
    expired, unknown = await Device(banc.app).enroll(code), await Device(banc.app).enroll(codes.new_code())
    # Même réponse : impossible de savoir si un code a existé.
    assert expired.status == unknown.status == 403 and expired.json == unknown.json


async def test_un_code_refuse_ne_reste_pas_en_memoire(banc):
    """Sans authentification : un refus qui garderait sa requête remplirait la mémoire du serveur."""
    import gc
    from types import TracebackType
    code = "0" * 26
    async def refused(n):
        for _ in range(n):
            assert (await Device(banc.app).enroll(code)).status == 403
        gc.collect()
        return sum(isinstance(o, TracebackType) and o.tb_frame.f_code is store.enroll.__code__ for o in gc.get_objects())
    # Le dernier refus peut rester un instant ; les autres, jamais.
    assert await refused(20) <= 1


async def test_deux_enrolements_simultanes_un_seul_gagne(banc, person):
    code = store.invite(ALICE, person)["code"]
    results = await asyncio.gather(*(Device(banc.app).enroll(code) for _ in range(6)))
    assert sorted(r.status for r in results) == [200] + [403] * 5


async def test_deux_personnes_au_meme_nom_ne_partagent_rien(banc, person, device):
    org = sql(banc, "SELECT org_id::text FROM vault_personal.orgs")[0][0]
    twin = store.create_principal(ALICE, org, "Dominique", "d@exemple.test")["principal_id"]
    other = await Device(banc.app).ready(store.invite(ALICE, twin)["code"])
    item = str(uuid.uuid4())
    assert (await device.put(item, write())).status == 200
    assert (await other.sync())["items"] == []
    # Même identifiant de fiche, coffre différent : aucune collision, aucune fuite.
    mine = await other.put(item, write())
    assert mine.json["outcome"] == "applied"
    assert len((await device.sync())["items"][0]["branches"]) == 0


async def test_jeton_d_appareil_seul_accepte(banc, device):
    for token in (None, "x", "a" * 64, device.token + "é"):
        answer = await Client(banc.app, token)("GET", API + "sync?since=0")
        assert (answer.status, answer.json["error_type"]) == (401, "device_unknown")


# ── Écritures ────────────────────────────────────────────────────────────────

async def test_creation_modification_et_reponse_perdue(banc, device):
    item, first = str(uuid.uuid4()), write()
    created = (await device.put(item, first)).json
    assert created["outcome"] == "applied" and not created["conflict"]
    again = (await device.put(item, first)).json
    assert again == created
    update = write(revision(created))
    changed = (await device.put(item, update)).json
    assert changed["revision"] > created["revision"]
    # Rejeu tardif de la première écriture : résultat d'origine, rien ne revient en arrière.
    assert (await device.put(item, first)).json == created
    state = (await device.sync())["items"]
    assert len(state) == 1 and state[0]["current"]["content"] == update["content"] and state[0]["branches"] == []
    reused = await device.put(item, {**first, "content": b64(100)})
    assert (reused.status, reused.json["error_type"]) == (409, "mutation_reused")


async def test_conflit_garde_les_deux_versions_puis_se_resout(banc, device):
    other, item = await second(banc, device), str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    left, right = write(base), write(base)
    applied = (await device.put(item, left)).json
    branched = (await other.put(item, right)).json
    assert (applied["outcome"], branched["outcome"], branched["conflict"]) == ("applied", "branched", True)
    seen = (await device.sync())["items"][0]
    assert seen["current"]["content"] == left["content"]
    assert [b["content"] for b in seen["branches"]] == [right["content"]]

    late = write(base)
    await other.put(item, late)                                     # troisième version, non vue par le résolveur
    merge = write(revision(applied), resolves=[right["mutation_id"]])
    assert (await device.put(item, merge)).json["outcome"] == "applied"
    after = (await device.sync())["items"][0]
    # La version non nommée survit : une résolution n'efface que ce qu'elle a vu.
    assert after["current"]["content"] == merge["content"]
    assert [b["content"] for b in after["branches"]] == [late["content"]]


async def test_resolutions_concurrentes_une_seule_passe(banc, device):
    item = str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    current = revision((await device.put(item, write(base))).json)
    branch = write(base)
    await device.put(item, branch)
    results = await asyncio.gather(*(device.put(item, write(current, resolves=[branch["mutation_id"]])) for _ in range(4)))
    assert sorted(r.status for r in results) == [200, 409, 409, 409]
    assert {r.json["error_type"] for r in results if r.status == 409} == {"conflict_changed"}
    final = (await device.sync())["items"][0]
    assert final["branches"] == []


async def test_ecritures_concurrentes_rien_ne_se_perd(banc, device):
    item = str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    requests = [write(base) for _ in range(8)]
    results = await asyncio.gather(*(device.put(item, r) for r in requests))
    assert sorted(r.json["outcome"] for r in results) == ["applied"] + ["branched"] * 7
    state = (await device.sync())["items"][0]
    kept = {state["current"]["content"], *(b["content"] for b in state["branches"])}
    assert kept == {r["content"] for r in requests}


async def test_trop_de_versions_en_conflit_refusees_sans_perte(banc, device):
    item = str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    await device.put(item, write(base))
    for _ in range(store.MAX_BRANCHES):
        assert (await device.put(item, write(base))).status == 200
    refused = await device.put(item, write(base))
    assert (refused.status, refused.json["error_type"]) == (409, "too_many_branches")
    assert len((await device.sync())["items"][0]["branches"]) == store.MAX_BRANCHES


async def test_modification_contre_suppression(banc, device):
    item = str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    trashed = (await device.put(item, write(base, state="trash"))).json
    edit = write(base)
    revived = (await device.put(item, edit)).json
    assert revived["outcome"] == "applied" and revived["conflict"] and revived["revision"] > trashed["revision"]
    state = (await device.sync())["items"][0]
    assert (state["state"], state["current"]["content"], state["branches"][0]["state"]) == ("live", edit["content"], "trash")
    # L'inverse : une suppression décidée sur une ancienne version n'efface pas la nouvelle.
    late = (await device.put(item, write(base, state="trash"))).json
    assert late["outcome"] == "branched"
    assert (await device.sync())["items"][0]["state"] == "live"


async def test_parent_inconnu_jamais_un_remplacement(banc, device):
    item = str(uuid.uuid4())
    await device.put(item, write())
    lost = {"epoch": str(uuid.uuid4()), "revision": 999}
    assert (await device.put(item, write(lost))).json["outcome"] == "branched"
    assert (await device.put(item, write(None))).json["outcome"] == "branched"


async def test_synchronisation_paginee_sans_trou(banc, device, monkeypatch):
    monkeypatch.setattr(store, "SYNC_PAGE", 7)
    items = [str(uuid.uuid4()) for _ in range(30)]
    for item in items:
        await device.put(item, write())
    seen, cursor, epoch, pages = [], 0, None, 0
    while True:
        page = await device.sync(cursor, epoch)
        assert not page["reset"]
        seen += [i["item_id"] for i in page["items"]]
        cursor, epoch, pages = page["cursor"], page["epoch"], pages + 1
        if not page["more"]:
            break
    assert seen == items and pages == 5
    assert (await device.sync(cursor, epoch))["items"] == []


async def test_entrees_malformees_refusees(banc, device):
    item, good = str(uuid.uuid4()), write()
    bad = [{**good, "extra": 1}, {**good, "state": "purged"}, {**good, "generation": True}, {**good, "wrapped_key": b64(59)},
           {**good, "content": "pas du base64"}, {**good, "content": good["content"] + "\n"}, {**good, "parent": {"epoch": "x", "revision": 1}},
           {**good, "resolves": [good["mutation_id"]] * 2}, {**good, "mutation_id": good["mutation_id"].upper()},
           {k: x for k, x in good.items() if k != "parent"}, {**good, "content": b64(256 * 1024 + 1)}]
    for request in bad:
        answer = await device.put(item, request)
        assert (answer.status, answer.json["error_type"]) == (400, "invalid_input"), request
    assert (await device("PUT", API + "items/" + item, raw=b"[" * 100000)).status == 400
    assert (await device("PUT", API + "items/" + item, raw=b"x" * (1024 * 1024 + 1))).status == 413
    assert (await device.sync())["items"] == []


# ── Clés ─────────────────────────────────────────────────────────────────────

async def test_changement_de_cle_tout_ou_rien(banc, device):
    ids = [str(uuid.uuid4()) for _ in range(3)]
    written = [write() for _ in ids]
    for item, request in zip(ids, written):
        await device.put(item, request)
    base = revision((await device.put(ids[0], write({"epoch": (await device.sync())["epoch"], "revision": 1}))).json)
    await device.put(ids[0], write({"epoch": base["epoch"], "revision": 1}))          # une branche
    before = await device.sync()
    versions = [v for i in before["items"] for v in [i["current"], *i["branches"]]]
    assert len(versions) == 4
    wrapped = {v["mutation_id"]: b64(60) for v in versions}
    partial = dict(list(wrapped.items())[1:])
    refused = await device("POST", API + "rekey", {"expected_generation": 1, "key_record": record(2), "wrapped": partial})
    assert (refused.status, refused.json["error_type"]) == (409, "content_changed")
    assert (await device.sync())["key_generation"] == 1
    new = record(2)
    body = {"expected_generation": 1, "key_record": new, "wrapped": wrapped}
    assert (await device("POST", API + "rekey", body)).json["key_generation"] == 2
    assert (await device("POST", API + "rekey", body)).status == 200                  # réponse perdue
    after = await device.sync(before["cursor"], before["epoch"])
    assert {v["mutation_id"]: v["wrapped_key"] for i in after["items"] for v in [i["current"], *i["branches"]]} == wrapped
    # Un poste resté sur l'ancienne clé ne peut plus écrire : personne ne saurait le relire.
    stale = await device.put(str(uuid.uuid4()), write(generation=1))
    assert (stale.status, stale.json["error_type"]) == (409, "keys_changed")


async def test_cles_deposees_une_seule_fois(banc, person):
    code = store.invite(ALICE, person)["code"]
    device = Device(banc.app)
    await device.enroll(code)
    early = await device.put(str(uuid.uuid4()), write())
    assert early.json["error_type"] == "vault_not_ready"
    bodies = [{"expected_version": 0, "bundle": bundle(), "key_record": record(1)} for _ in range(4)]
    results = await asyncio.gather(*(device("PUT", API + "keys", b) for b in bodies))
    assert sorted(r.status for r in results) == [200, 409, 409, 409]
    winner = next(r.json for r in results if r.status == 200)
    stored = await device.sync()
    assert stored["key_record"] == winner["key_record"] and stored["bundle"] == winner["bundle"]
    change = bundle()
    # Sans rang ni signature, aucun poste ne pourrait l'accepter ensuite : refusé dès le dépôt.
    for wrong in ({k: change[k] for k in change if k != "signature"}, {k: change[k] for k in change if k != "rank"},
                  {**change, "rank": 0}, {**change, "signature": b64(63)}):
        assert (await device("PUT", API + "keys", {"expected_version": 1, "bundle": wrong})).status == 400
    assert (await device("PUT", API + "keys", {"expected_version": 1, "bundle": change})).json["bundle_version"] == 2
    # Un changement de mot de passe ne peut pas glisser une autre clé de coffre.
    sneaky = await device("PUT", API + "keys", {"expected_version": 2, "bundle": bundle(), "key_record": record(1)})
    assert sneaky.status == 400


# ── Retraits ─────────────────────────────────────────────────────────────────

async def test_appareil_revoque_perd_l_acces_et_ses_invitations(banc, device):
    other = await second(banc, device)
    pending = (await other("POST", API + "devices/invitation")).json["code"]
    answer = await device("DELETE", API + "devices/" + other.device_id)
    assert answer.status == 200 and answer.json["confirmed"] is True
    assert (await other("GET", API + "sync?since=0")).status == 401
    assert (await Device(banc.app).enroll(pending)).status == 403
    assert (await device.sync())["rekey_wanted"] is True


async def test_un_poste_ne_revoque_pas_celui_d_un_autre(banc, person, device):
    org = sql(banc, "SELECT org_id::text FROM vault_personal.orgs")[0][0]
    victim = await Device(banc.app).ready(store.invite(ALICE, store.create_principal(ALICE, org, "Sacha", "")["principal_id"])["code"])
    assert (await device("DELETE", API + "devices/" + victim.device_id)).status == 404
    assert (await victim("GET", API + "sync?since=0")).status == 200


async def test_suspension_puis_reprise(banc, person, device):
    code = store.invite(ALICE, person)["code"]
    store.suspend(ALICE, person)
    assert (await device("GET", API + "sync?since=0")).status == 401
    assert (await Device(banc.app).enroll(code)).status == 403
    with pytest.raises(Refused):
        store.invite(ALICE, person)
    store.resume(ALICE, person)
    assert (await device("GET", API + "sync?since=0")).status == 401, "un ancien poste ne revient jamais tout seul"
    assert (await Device(banc.app).enroll(store.invite(ALICE, person)["code"])).status == 200


async def test_cloture_apres_delai_et_gel(banc, person, device):
    await device.put(str(uuid.uuid4()), write())
    with pytest.raises(Refused, match="not_suspended"):
        store.close(ALICE, person)
    store.suspend(ALICE, person)
    with pytest.raises(Refused, match="too_early"):
        store.close(ALICE, person)
    sql(banc, "UPDATE vault_personal.principals SET suspended_at=clock_timestamp()-interval '91 days'")
    store.hold(ALICE, person, "enquête en cours")
    assert store.maintain()["closed"] == 0
    store.hold(ALICE, person, "")
    assert store.maintain()["closed"] == 1
    assert sql(banc, "SELECT count(*) FROM vault_personal.versions") == [(0,)]
    assert sql(banc, "SELECT status,bundle,key_record FROM vault_personal.principals") == [("closed", None, None)]
    with pytest.raises(Refused, match="closed"):
        store.resume(ALICE, person)


async def test_corbeille_purgee_apres_trente_jours(banc, device):
    old, recent, live = (str(uuid.uuid4()) for _ in range(3))
    for item in (old, recent):
        base = revision((await device.put(item, write())).json)
        await device.put(item, write(base, state="trash"))
    kept = write()
    await device.put(live, kept)
    before = await device.sync()
    sql(banc, "UPDATE vault_personal.items SET trashed_at=clock_timestamp()-interval '30 days' WHERE item_id=%s", (old,))
    assert store.maintain()["purged"] == 1
    assert sql(banc, "SELECT count(*) FROM vault_personal.versions WHERE item_id=%s", (old,)) == [(0,)]
    change = await device.sync(before["cursor"], before["epoch"])
    assert [(i["item_id"], i["state"], i["current"]) for i in change["items"]] == [(old, "purged", None)]
    comeback = await device.put(old, write({"epoch": before["epoch"], "revision": 1}))
    assert (comeback.status, comeback.json["error_type"]) == (410, "purged")

    # 180 jours plus tard le marqueur est oublié : un poste resté absent doit tout recharger.
    sql(banc, "UPDATE vault_personal.items SET purged_at=clock_timestamp()-interval '180 days' WHERE item_id=%s", (old,))
    store.maintain()
    late = await device.sync(before["cursor"], before["epoch"])
    assert late["reset"] is True and {i["item_id"] for i in late["items"]} == {recent, live}
    assert (await device.sync(change["cursor"], change["epoch"]))["reset"] is False


# ── Séquestre ────────────────────────────────────────────────────────────────

async def test_recuperation_exige_deux_approbateurs_distincts(banc, person, device):
    await device.put(str(uuid.uuid4()), write())
    request = store.request_recovery(ALICE, "alice", person, "départ sans passation")["recovery_id"]
    for actor, name in ((ALICE, "autre-nom"), (BOB, "alice")):
        with pytest.raises(Refused, match="same_person"):
            store.approve_recovery(actor, name, request)
    with pytest.raises(Refused, match="recovery_closed"):
        store.download_recovery(ALICE, request)
    store.approve_recovery(BOB, "bob", request)
    with pytest.raises(Refused, match="same_person"):
        store.approve_recovery(BOB, "bob", request)
    with pytest.raises(Refused, match="recovery_closed"):
        store.download_recovery(ALICE, request)
    assert store.approve_recovery(CAROL, "carol", request)["state"] == "downloadable"
    assert (await device.sync())["recoveries"] == []
    export = store.download_recovery(ALICE, request)
    assert len(export["versions"]) == 1 and export["key_record"]["for_escrow"]
    notice = await device.sync()
    assert [r["recovery_id"] for r in notice["recoveries"]] == [request] and notice["rekey_wanted"]
    sql(banc, "UPDATE vault_personal.recoveries SET approved_at=clock_timestamp()-interval '24 hours'")
    with pytest.raises(Refused, match="recovery_closed"):
        store.download_recovery(ALICE, request)


# ── Restauration ─────────────────────────────────────────────────────────────

async def test_restauration_ancienne_ferme_puis_rejoue_les_retraits(banc, person, device):
    stolen, item = await second(banc, device), str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    await device.put(item, write(base, state="trash"))
    pending = store.invite(ALICE, person)["code"]
    restore = snapshot(banc.db)
    assert (await device("DELETE", API + "devices/" + stolen.device_id)).json["confirmed"]
    sql(banc, "UPDATE vault_personal.items SET trashed_at=clock_timestamp()-interval '31 days'")
    store.maintain()
    assert journal.flush()
    epoch = (await device.sync())["epoch"]
    restore()
    # Sans la garde, le poste volé serait de nouveau accepté.
    for poste in (stolen, device):
        answer = await poste("GET", API + "sync?since=0")
        assert (answer.status, answer.json["error_type"]) == (503, "service_closed")
    result = journal.reopen()
    assert result["replayed"] == 2 and result["epoch"] != epoch
    assert (await stolen("GET", API + "sync?since=0")).status == 401
    assert (await Device(banc.app).enroll(pending)).status == 403
    state = await device.sync(5, epoch)
    assert state["reset"] and [i["state"] for i in state["items"]] == ["purged"]


async def test_journal_troue_ne_rouvre_pas(banc, person, device):
    posts = [await second(banc, device) for _ in range(3)]
    restore = snapshot(banc.db)
    for poste in posts:
        await device("DELETE", API + "devices/" + poste.device_id)
    restore()
    banc.bao.secrets.kv.v2.delete_metadata_and_all_versions(path="personal/withdrawals/2", mount_point=banc.db)
    with pytest.raises(Refused, match="journal_incomplete"):
        journal.reopen()
    assert (await device("GET", API + "sync?since=0")).status == 503
    # Voie exceptionnelle : tous les postes tombent, personne ne revient par défaut.
    assert journal.reopen(without_proof=True)["all_devices_revoked"]
    assert [(await p("GET", API + "sync?since=0")).status for p in (device, *posts)] == [401] * 4
    again = Device(banc.app)
    assert (await again.enroll(store.invite(ALICE, person)["code"])).status == 200


@pytest.mark.parametrize("operator", (True, False))
async def test_openbao_restaure_en_retard_ne_laisse_pas_de_trou(banc, device, operator):
    """Sauvegardé chaque minute, OpenBao peut revenir sans le dernier retrait, que la base a encore."""
    first, stolen, last = [await second(banc, device) for _ in range(3)]
    await device("DELETE", API + "devices/" + first.device_id)
    old = snapshot(banc.db)
    head = journal._read("head")
    assert (await device("DELETE", API + "devices/" + stolen.device_id)).json["confirmed"]
    banc.bao.secrets.kv.v2.delete_metadata_and_all_versions(path="personal/withdrawals/2", mount_point=banc.db)
    journal._write("head", head)
    journal.reset_for_tests()
    if operator:
        journal.reopen()
    # Sans intervention, le service reste ouvert : la base n'a rien perdu.
    assert (await device("GET", API + "sync?since=0")).status == 200
    assert (await device("DELETE", API + "devices/" + last.device_id)).json["confirmed"]
    count = 4 if operator else 3
    assert journal._numbers() == set(range(1, count + 1)) and journal._read("head")["n"] == count
    # La base revient à son tour en arrière : chaque retrait est encore prouvé.
    old()
    assert journal.reopen()["replayed"] == count - 1
    assert [(await p("GET", API + "sync?since=0")).status for p in (device, first, stolen, last)] == [200, 401, 401, 401]


async def test_controle_pendant_la_toute_premiere_recopie(banc, device, monkeypatch):
    """Tête lue juste avant d'être écrite : le journal n'est pas perdu pour autant."""
    other, real, calls = await second(banc, device), journal._read, []
    monkeypatch.setattr(journal, "flush", lambda: False)
    await device("DELETE", API + "devices/" + other.device_id)

    def late(name):
        value = real(name)
        if name == "head" and not calls:
            calls.append(value)
            monkeypatch.setattr(journal, "_read", real)
            assert journal._flush() == 1
        return value
    monkeypatch.setattr(journal, "_read", late)
    assert journal._problem() is None
    assert calls == [None], "la course n'a pas eu lieu"


async def test_remise_en_attente_jamais_pendant_une_recopie(banc, device, monkeypatch):
    """Recopie glissée entre la relecture de la tête et l'écriture : la tête du journal reculerait."""
    from concurrent.futures import ThreadPoolExecutor
    posts, real, free = [await second(banc, device) for _ in range(2)], journal._read, []
    await device("DELETE", API + "devices/" + posts[0].device_id)
    head = real("head")
    await device("DELETE", API + "devices/" + posts[1].device_id)
    journal._write("head", head)
    banc.bao.secrets.kv.v2.delete_metadata_and_all_versions(path="personal/withdrawals/2", mount_point=banc.db)
    again = journal._copy_again

    def observed(*args):
        with ThreadPoolExecutor(1) as other:
            free.append(other.submit(journal._lock.acquire, blocking=False).result())
        return again(*args)
    monkeypatch.setattr(journal, "_copy_again", observed)
    assert journal._problem() is None
    assert free == [False], "une recopie pouvait passer"
    assert journal.flush() and journal._read("head")["n"] == 2


async def test_journal_disparu_ferme_le_service(banc, device):
    other = await second(banc, device)
    await device("DELETE", API + "devices/" + other.device_id)
    banc.bao.secrets.kv.v2.delete_metadata_and_all_versions(path="personal/withdrawals/head", mount_point=banc.db)
    journal.reset_for_tests()
    assert (await device("GET", API + "sync?since=0")).status == 503


async def test_base_divergente_non_rouverte_avec_preuve(banc, person, device):
    """Restaurée, puis modifiée avant le contrôle : plus longue que le journal, mais fausse."""
    posts = [await second(banc, device) for _ in range(3)]
    restore = snapshot(banc.db)
    await device("DELETE", API + "devices/" + posts[0].device_id)
    restore()
    store.revoke_device(ALICE, person, posts[1].device_id)
    store.revoke_device(ALICE, person, posts[2].device_id)
    assert journal.flush() is False
    with pytest.raises(Refused, match="journal_diverged"):
        journal.reopen()
    assert journal.reopen(without_proof=True)["status"] == "ok"
    assert (await posts[0]("GET", API + "sync?since=0")).status == 401
    store.revoke_device(ALICE, person, posts[0].device_id)
    assert journal.flush() is True


async def test_preuve_de_nouveau_possible_apres_une_reouverture_sans_preuve(banc, person, device):
    """Le début du journal reste perdu : il ne doit pas imposer de retirer tous les postes à chaque restauration."""
    await device("DELETE", API + "devices/" + (await second(banc, device)).device_id)
    await device("DELETE", API + "devices/" + (await second(banc, device)).device_id)
    for lost in ("1", "head"):
        banc.bao.secrets.kv.v2.delete_metadata_and_all_versions(path=f"personal/withdrawals/{lost}", mount_point=banc.db)
    journal.reset_for_tests()
    journal.reopen(without_proof=True)
    kept, gone = Device(banc.app), Device(banc.app)
    assert (await kept.enroll(store.invite(ALICE, person)["code"])).status == 200
    assert (await gone.enroll(store.invite(ALICE, person)["code"])).status == 200
    restore = snapshot(banc.db)
    assert (await kept("DELETE", API + "devices/" + gone.device_id)).json["confirmed"] is True
    restore()
    assert (await kept("GET", API + "sync?since=0")).status == 503
    assert journal.reopen()["replayed"] == 1
    assert [(await p("GET", API + "sync?since=0")).status for p in (kept, gone)] == [200, 401]


async def test_openbao_en_panne_retrait_immediat_mais_non_confirme(banc, device, monkeypatch):
    from mcp_vault.openbao import manager
    other = await second(banc, device)
    third = await second(banc, device)
    monkeypatch.setattr(manager, "_client", None)
    answer = await device("DELETE", API + "devices/" + other.device_id)
    assert answer.status == 200 and answer.json["confirmed"] is False
    # Bien après le dernier contrôle réussi : plus rien ne se lit, mais un accès se coupe toujours.
    journal._checked["at"] -= 10 * journal.CHECK_SECONDS
    assert (await device("GET", API + "sync?since=0")).status == 503
    answer = await device("DELETE", API + "devices/" + third.device_id)
    assert answer.status == 200 and answer.json["confirmed"] is False
    # Jamais contrôlée, ou écart connu : la base est peut-être ancienne, rien ne s'y applique.
    for unsure in ({"at": None, "problem": None}, {"at": 1.0, "problem": "personal_database_restored"}):
        kept = dict(journal._checked)
        journal._checked.update(unsure)
        assert (await device("DELETE", API + "devices/" + third.device_id)).status == 503
        journal._checked.update(kept)
    monkeypatch.setattr(manager, "_client", banc.bao)
    journal.reset_for_tests()
    assert [(await p("GET", API + "sync?since=0")).status for p in (other, third)] == [401, 401]
    assert journal.flush() is True
    assert sql(banc, "SELECT count(*) FROM vault_personal.withdrawals WHERE journaled_at IS NULL") == [(0,)]


async def test_openbao_en_panne_un_administrateur_coupe_un_depart(banc, administration, person, device, monkeypatch):
    from mcp_vault.openbao import manager
    alice, other = administration("adm-a"), await second(banc, device)
    monkeypatch.setattr(manager, "_client", None)
    journal._checked["at"] -= 10 * journal.CHECK_SECONDS
    gone = await alice("DELETE", f"{ADMIN}people/{person}/devices/{other.device_id}")
    assert (gone.status, gone.json["confirmed"]) == (200, False), gone.json
    away = await alice("POST", f"{ADMIN}people/{person}/suspend")
    assert (away.status, away.json["confirmed"]) == (200, False), away.json
    # Rendre un accès attend, lui, que le journal soit lisible.
    assert (await alice("POST", f"{ADMIN}people/{person}/resume")).status == 503
    assert sql(banc, "SELECT status FROM vault_personal.principals") == [("suspended",)]
    monkeypatch.setattr(manager, "_client", banc.bao)
    journal.reset_for_tests()
    assert [(await p("GET", API + "sync?since=0")).status for p in (device, other)] == [401, 401]


# ── Droits et isolement ──────────────────────────────────────────────────────

def test_role_applicatif_sans_droit_superflu(banc):
    from mcp_vault.storage.postgres import MetadataUnavailable
    for forbidden in ("DELETE FROM vault_personal.events", "UPDATE vault_personal.events SET kind='x'",
                      "DELETE FROM vault_personal.withdrawals", "DELETE FROM vault_personal.principals",
                      "UPDATE vault_personal.orgs SET escrow_public='x'", "CREATE TABLE vault_personal.x(a int)",
                      "DROP TABLE vault_personal.items", "TRUNCATE vault_personal.items"):
        with pytest.raises(MetadataUnavailable) as caught:
            store.transaction(lambda conn, meta, q=forbidden: conn.execute(q))
        assert "InsufficientPrivilege" in repr(caught.value.__cause__), forbidden


def test_base_sans_connexion_chiffree_refusee(banc, monkeypatch, tmp_path):
    from mcp_vault.config import get_settings
    from mcp_vault.storage.postgres import MetadataUnavailable
    other = tmp_path / "autre-ca.crt"
    import subprocess
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=x",
                    "-keyout", str(tmp_path / "k"), "-out", str(other)], check=True, capture_output=True)
    monkeypatch.setattr(get_settings(), "metadata_pg_ca_file", str(other))
    with pytest.raises(MetadataUnavailable, match="connect_failed"):
        store.list_orgs()


def test_schema_jamais_installe_deux_fois(banc):
    from mcp_vault.personal.operator import action
    from mcp_vault.storage.postgres import MetadataUnavailable
    with pytest.raises(MetadataUnavailable):
        action("personal-schema-init", {"confirm": "personal-schema-init"})
    with pytest.raises(ValueError):
        action("personal-schema-init", {})
    assert store.list_orgs() == {"orgs": []}


def test_aucun_secret_dans_les_evenements(banc, person):
    code = store.invite(ALICE, person)["code"]
    dump = str(sql(banc, "SELECT * FROM vault_personal.events")) + str(sql(banc, "SELECT * FROM vault_personal.withdrawals"))
    assert code not in dump and codes.code_hash(code) not in dump
    assert hashlib.sha256(b"").hexdigest() not in dump


# ── API administrateur ───────────────────────────────────────────────────────

@pytest.fixture
def administration(banc, monkeypatch):
    """API admin réelle, jusqu'à la vérification du jeton. Les droits sont en mémoire, la ligne du jeton en base."""
    from pathlib import Path
    import mcp_vault.storage.postgres as postgres
    from tests.personal_pg import ROLES
    sql(banc, Path(postgres.__file__).with_name("schema").joinpath("001.sql").read_text())
    sql(banc, f"GRANT USAGE ON SCHEMA vault_metadata TO {ROLES['app']}")
    sql(banc, f"GRANT SELECT,UPDATE ON vault_metadata.tokens TO {ROLES['app']}")
    for token in ("adm-a", "adm-b", "adm-c"):
        sql(banc, "INSERT INTO vault_metadata.tokens(instance_id,token_hash,payload,revision) VALUES('banc',%s,'{}',1)",
            (hashlib.sha256(token.encode()).hexdigest(),))
    from mcp_vault.admin import api as admin_api
    from mcp_vault.storage.postgres import request_facts
    infos = {"adm-a": ("alice", ["admin"]), "adm-b": ("bob", ["admin"]), "adm-c": ("carol", ["admin"]), "ecr": ("robot", ["read", "write"])}
    monkeypatch.setattr(admin_api, "_get_token_info", lambda token: token in infos and {
        "client_name": infos[token][0], "permissions": infos[token][1], "allowed_resources": [], "auth_type": "bearer"} or None)

    async def no_audit(scope, receive, send, business):
        await business(scope, receive, send)
    monkeypatch.setattr("mcp_vault.storage.audit_http.audited_response", no_audit)

    async def denial(_):
        return True
    monkeypatch.setattr("mcp_vault.storage.audit_pg.record_auth_denial", denial)

    async def app(scope, receive, send):
        from mcp_vault.auth.bearer import bearer_token
        facts = request_facts.set({"owners": {}, "actor_revision": 1, "actor_hash": hashlib.sha256(bearer_token(scope).encode()).hexdigest()})
        try:
            await admin_api._handle_authenticated_admin(scope, receive, send, None)
        finally:
            request_facts.reset(facts)
    return lambda token=None: Client(app, token)


ADMIN = "/admin/api/personal/"


async def test_parcours_administrateur_complet(banc, administration):
    alice, bob, carol = (administration("adm-" + x) for x in "abc")
    escrow = b64(32)
    org = await alice("POST", ADMIN + "orgs", {"name": "Exemple", "escrow_public": escrow, "threshold": 3, "shares": 5})
    assert org.status == 200, org.json
    again = await alice("POST", ADMIN + "orgs", {"name": "Exemple", "escrow_public": b64(32), "threshold": 3, "shares": 5})
    assert (again.status, again.json["error_type"]) == (409, "org_exists")
    person = (await alice("POST", ADMIN + "people", {"org_id": org.json["org_id"], "display_name": "Dominique"})).json["principal_id"]
    invitation = (await alice("POST", f"{ADMIN}people/{person}/invitation")).json
    assert invitation["escrow_public"] == escrow
    assert invitation["escrow_fingerprint"] == org.json["escrow_fingerprint"] == codes.fingerprint(escrow)
    assert (await alice("GET", ADMIN + "orgs")).json["orgs"][0]["escrow_fingerprint"] == codes.fingerprint(escrow)
    device = await Device(banc.app).ready(invitation["code"])
    await device.put(str(uuid.uuid4()), write())

    recovery = (await alice("POST", f"{ADMIN}people/{person}/recovery", {"reason": "départ sans passation"})).json["recovery_id"]
    assert (await alice("POST", f"{ADMIN}recoveries/{recovery}/approve")).json["error_type"] == "same_person"
    assert (await alice("POST", f"{ADMIN}recoveries/{recovery}/export")).status == 409
    for approver in (bob, carol):
        assert (await approver("POST", f"{ADMIN}recoveries/{recovery}/approve")).status == 200
    export = (await alice("POST", f"{ADMIN}recoveries/{recovery}/export")).json["export"]
    assert len(export["versions"]) == 1

    detail = (await alice("GET", f"{ADMIN}people/{person}")).json
    assert [d["device_id"] for d in detail["devices"]] == [device.device_id]
    assert {e["kind"] for e in detail["events"]} >= {"invited", "device_enrolled", "vault_created", "recovery_downloaded"}
    # Ni clé, ni contenu, ni empreinte de jeton dans la vue d'administration.
    assert not {"bundle", "key_record", "token_hash"} & (set(detail["person"]) | set(detail["devices"][0]))
    gone = await alice("DELETE", f"{ADMIN}people/{person}/devices/{device.device_id}")
    assert gone.json["confirmed"] is True
    assert (await device("GET", API + "sync?since=0")).status == 401


async def test_api_admin_reservee_aux_administrateurs(banc, administration, person):
    for method, pattern, _ in api.ADMIN_ROUTES:
        path = ADMIN + pattern.replace(api._UUID, person)
        assert (await administration("ecr")(method, path, {} if method == "POST" else None)).status == 403, path
        assert (await administration()(method, path, {} if method == "POST" else None)).status == 401, path


async def test_jetons_etanches_entre_postes_et_administration(banc, administration, device):
    assert (await administration(device.token)("GET", ADMIN + "people")).status == 401
    assert (await Client(banc.app, "adm-a")("GET", API + "sync?since=0")).status == 401
    assert (await Client(banc.app, "a" * 64)("GET", API + "sync?since=0")).status == 401, "la clé d'amorçage n'ouvre aucun coffre"


def test_chaque_route_admin_est_auditee():
    from mcp_vault.storage.audit_contract import TOOLS
    from mcp_vault.storage.audit_http import route
    assert api.ADMIN_TOOLS <= TOOLS
    for method, pattern, tool in api.ADMIN_ROUTES:
        path = ADMIN + pattern.replace(api._UUID, str(uuid.uuid4()))
        assert route({"method": method, "path": path}) == (tool, "")


@pytest.mark.asyncio
async def test_un_inconnu_n_occupe_pas_la_memoire_du_changement_de_cle(banc):
    async def receive():
        raise AssertionError("corps lu avant d'avoir vérifié le jeton")
    scope = {"type": "http", "method": "POST", "path": api.PREFIX + "rekey", "query_string": b"",
             "headers": [(b"authorization", b"Bearer " + b"x" * 43)]}
    with pytest.raises(Refused) as refusal:
        await api._device_route(scope, receive)
    assert refusal.value.status == 401


@pytest.mark.parametrize("generation", [1, 0])
async def test_changement_de_cle_sans_nouvelle_generation_refuse(device, generation):
    """Sinon les autres postes ne verraient pas que la clé a changé et écriraient avec l'ancienne."""
    item = str(uuid.uuid4())
    request = write()
    await device.put(item, request)
    before = await device.sync()
    refused = await device("POST", API + "rekey", {"expected_generation": 1, "key_record": record(generation),
                                                   "wrapped": {request["mutation_id"]: b64(60)}})
    assert refused.status == 400, refused.json
    assert await device.sync() == before


async def test_compte_suspendu_ferme_meme_si_un_poste_reste_actif(banc, device, person):
    """Seconde barrière : la suspension retire les postes, mais l'état du compte suffit à refuser."""
    sql(banc, "UPDATE vault_personal.principals SET status='suspended',suspended_at=now() WHERE principal_id=%s", (person,))
    assert sql(banc, "SELECT count(*) AS n FROM vault_personal.devices WHERE revoked_at IS NULL")[0][0] == 1
    assert (await device("GET", API + "sync?since=0")).status == 401
    assert (await device.put(str(uuid.uuid4()), write())).status == 401


# ── Relecture indépendante du 31/12 ──────────────────────────────────────────

async def test_retrait_hors_du_lot_recopie_jamais_dit_confirme(banc, device, monkeypatch):
    from mcp_vault.openbao import manager
    others = [await second(banc, device) for _ in range(3)]
    monkeypatch.setattr(journal, "BATCH", 2)
    monkeypatch.setattr(manager, "_client", None)
    for other in others[:2]:
        await device("DELETE", API + "devices/" + other.device_id)
    monkeypatch.setattr(manager, "_client", banc.bao)
    answer = await device("DELETE", API + "devices/" + others[2].device_id)
    pending = "SELECT n FROM vault_personal.withdrawals WHERE journaled_at IS NULL"
    assert sql(banc, pending) == [(3,)] and answer.json["confirmed"] is False
    assert journal.flush() is True and sql(banc, pending) == []


async def test_conflit_non_tranche_jamais_purge_avec_la_corbeille(banc, device):
    item = str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    current = revision((await device.put(item, write(base))).json)
    branch = write(base)
    await device.put(item, branch)
    trashed = revision((await device.put(item, write(current, state="trash"))).json)
    overdue = "UPDATE vault_personal.items SET trashed_at=clock_timestamp()-interval '31 days'"
    sql(banc, overdue)
    assert store.maintain()["purged"] == 0
    assert [b["content"] for b in (await device.sync())["items"][0]["branches"]] == [branch["content"]]
    await device.put(item, write(trashed, state="trash", resolves=[branch["mutation_id"]]))
    sql(banc, overdue)
    assert store.maintain()["purged"] == 1


async def test_coffre_plein_peut_etre_allege(banc, device, monkeypatch):
    one, two = str(uuid.uuid4()), str(uuid.uuid4())
    base = revision((await device.put(one, write())).json)
    await device.put(two, write())
    monkeypatch.setattr(store, "MAX_VAULT_BYTES", 2 * len(b64(100)))
    assert (await device.put(str(uuid.uuid4()), write())).json["error_type"] == "vault_full"
    assert (await device.put(one, write(base, content=b64(130)))).json["error_type"] == "vault_full"
    same = await device.put(one, write(base, state="trash"))
    assert same.status == 200
    # Même au-dessus du plafond (abaissé depuis), réduire reste possible.
    monkeypatch.setattr(store, "MAX_VAULT_BYTES", 10)
    assert (await device.put(one, write(revision(same.json), content=b64(70)))).status == 200


async def test_coffre_plein_corbeille_et_retour_toujours_possibles(banc, device, monkeypatch):
    """Ces gestes alourdissent la fiche d'un palier de 256 octets : 344 une fois écrits en base64."""
    ids, bases = [str(uuid.uuid4()) for _ in range(3)], {}
    small, big = b64(540), b64(540 + 256)
    for one in ids:
        bases[one] = revision((await device.put(one, write(content=small))).json)
    monkeypatch.setattr(store, "MAX_VAULT_BYTES", 3 * len(small) + 20)
    monkeypatch.setattr(store, "STATE_CHANGE_RESERVE", 2 * (len(big) - len(small)))
    # Modifier n'y a pas droit, et ne peut donc pas l'épuiser.
    assert (await device.put(ids[0], write(bases[ids[0]], content=big))).json["error_type"] == "vault_full"
    trashed = revision((await device.put(ids[0], write(bases[ids[0]], content=big, state="trash"))).json)
    assert (await device.put(ids[0], write(trashed, content=b64(540 + 512), state="trash"))).json["error_type"] == "vault_full"
    back = await device.put(ids[0], write(trashed, content=b64(540 + 512)))
    assert (back.status, back.json["outcome"]) == (200, "applied")
    # Bornée : au-delà, refus. Et jamais pour une version écrite à côté de l'actuelle, même avec de la place.
    assert (await device.put(ids[1], write(bases[ids[1]], content=big, state="trash"))).json["error_type"] == "vault_full"
    monkeypatch.setattr(store, "STATE_CHANGE_RESERVE", 100 * len(big))
    assert (await device.put(ids[0], write(trashed, content=small, state="trash"))).json["error_type"] == "vault_full"


async def test_reouverture_demande_de_changer_une_cle_a_rendre(banc, person):
    """Inscrit dans la base, donc connu de tous les postes, jusqu'au changement."""
    device = Device(banc.app)
    assert (await device.enroll(store.invite(ALICE, person)["code"])).status == 200
    restore = snapshot(banc.db)
    body = {"expected_version": 0, "bundle": bundle(), "key_record": record(1)}
    assert (await device("PUT", API + "keys", body)).status == 200
    assert (await device.sync())["rekey_wanted"] is False
    journal.flush()
    restore()
    journal.reopen()
    assert (await device.sync())["key_generation"] == 0
    assert (await device("PUT", API + "keys", body)).status == 200
    assert (await device.sync())["rekey_wanted"] is True
    assert (await device("POST", API + "rekey", {"expected_generation": 1, "key_record": record(2), "wrapped": {}})).status == 200
    assert (await device.sync())["rekey_wanted"] is False


async def test_cles_rendues_apres_une_restauration_d_avant_la_creation(banc, person):
    """Le poste reconnu redépose une clé déjà renouvelée ; ses écritures suivent cette génération."""
    device = Device(banc.app)
    assert (await device.enroll(store.invite(ALICE, person)["code"])).status == 200
    body = {"expected_version": 0, "bundle": bundle(), "key_record": record(4)}
    kept = await device("PUT", API + "keys", body)
    assert (kept.status, kept.json["key_generation"], kept.json["bundle_version"]) == (200, 4, 1)
    assert (await device("PUT", API + "keys", body)).json == kept.json
    item = str(uuid.uuid4())
    assert (await device.put(item, write(generation=1))).json["error_type"] == "keys_changed"
    assert (await device.put(item, write(generation=4))).status == 200
    # Changer de mot de passe ne touche pas à la génération.
    changed = await device("PUT", API + "keys", {"expected_version": 1, "bundle": bundle()})
    assert (changed.status, changed.json["key_generation"], changed.json["key_record"]) == (200, 4, body["key_record"])


async def test_nombre_de_versions_borne_sans_bloquer_les_modifications(banc, device, monkeypatch):
    item = str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    current = revision((await device.put(item, write(base))).json)
    branch = write(base)
    await device.put(item, branch)
    monkeypatch.setattr(store, "MAX_VERSIONS", 2)
    for target, request in ((str(uuid.uuid4()), write()), (item, write(base))):
        assert (await device.put(target, request)).json["error_type"] == "vault_full"
    assert (await device.put(item, write(current, resolves=[branch["mutation_id"]]))).status == 200


async def test_synchronisation_lue_dans_un_seul_instantane(banc, device, monkeypatch):
    """Une écriture validée ENTRE les deux lectures de la page n'y apparaît pas à moitié."""
    first, last = str(uuid.uuid4()), str(uuid.uuid4())
    original = write()
    base = revision((await device.put(first, original)).json)
    await device.put(last, write())
    update, done = write(base), []

    class Between(int):
        def __lt__(self, total):   # évalué entre la lecture des fiches et celle des versions
            if not done:
                done.append(store.write_item(hashlib.sha256(device.token.encode()).hexdigest(), first, update))
            return int.__lt__(self, total)
    monkeypatch.setattr(store, "SYNC_PAGE_BYTES", Between(store.SYNC_PAGE_BYTES))
    seen = {i["item_id"]: i for i in (await device.sync())["items"]}
    assert done and done[0]["outcome"] == "applied"
    assert seen[first]["current"]["content"] == original["content"] and seen[first]["branches"] == []


@pytest.mark.parametrize("operation", ("écriture", "enrôlement"))
async def test_retrait_pendant_une_operation_du_poste_sans_interblocage(banc, device, operation):
    code = (await device("POST", API + "devices/invitation")).json["code"]
    with admin(banc.db) as conn:
        conn.execute("BEGIN")
        conn.execute("SELECT 1 FROM vault_personal.principals FOR UPDATE")
        task = asyncio.create_task(device.put(str(uuid.uuid4()), write()) if operation == "écriture" else Device(banc.app).enroll(code))
        for _ in range(100):
            await asyncio.sleep(0.02)
            if sql(banc, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'")[0][0]:
                break
        else:
            raise AssertionError("l'opération n'a jamais attendu : l'essai ne prouve rien")
        # Ce que fait un retrait d'accès, une fois la personne verrouillée.
        conn.execute("SET LOCAL lock_timeout='800ms'")
        conn.execute("UPDATE vault_personal.devices SET revoked_at=clock_timestamp()")
        conn.execute("UPDATE vault_personal.invitations SET revoked_at=clock_timestamp()")
        conn.execute("COMMIT")
    assert (await task).status == (401 if operation == "écriture" else 403)


async def test_demandes_d_ajout_de_poste_bornees_et_oubliees(banc, person, device):
    ask = lambda: device("POST", API + "devices/invitation")   # noqa: E731
    assert {(await ask()).status for _ in range(store.MAX_DEVICES)} == {200}
    refused = await ask()
    assert (refused.status, refused.json["error_type"]) == (409, "too_many_invitations")
    assert store.invite(ALICE, person)["code"]   # l'administration n'est pas bloquée par le poste
    sql(banc, "UPDATE vault_personal.invitations SET created_at=created_at-interval '31 days',expires_at=expires_at-interval '31 days'")
    recent = (await ask()).json["invitation_id"]
    store.maintain()
    assert sql(banc, "SELECT invitation_id::text FROM vault_personal.invitations") == [(recent,)]


async def test_fiche_creee_puis_purgee_apres_la_sauvegarde_ne_revient_pas(banc, device):
    """Le poste qui n'a jamais reçu l'accusé de sa création la rejoue à l'identique."""
    restore = snapshot(banc.db)
    item, creation = str(uuid.uuid4()), write()
    base = revision((await device.put(item, creation)).json)
    await device.put(item, write(base, state="trash"))
    sql(banc, "UPDATE vault_personal.items SET trashed_at=clock_timestamp()-interval '31 days'")
    assert store.maintain()["purged"] == 1 and journal.flush()
    restore()
    journal.reopen()
    again = await device.put(item, creation)
    assert (again.status, again.json["error_type"]) == (410, "purged")
    assert [(i["item_id"], i["state"]) for i in (await device.sync())["items"]] == [(item, "purged")]


@pytest.mark.parametrize("without_proof", (False, True))
async def test_recuperation_annulee_ne_revient_pas_apres_restauration(banc, person, device, without_proof):
    request = store.request_recovery(ALICE, "alice", person, "départ sans passation")["recovery_id"]
    store.approve_recovery(BOB, "bob", request)
    assert store.approve_recovery(CAROL, "carol", request)["state"] == "downloadable"
    restore = snapshot(banc.db)
    store.cancel_recovery(ALICE, request)
    restore()
    journal.reopen(without_proof=without_proof)
    with pytest.raises(Refused, match="recovery_closed"):
        store.download_recovery(ALICE, request)


async def test_ecriture_rejouee_apres_l_oubli_de_son_numero(banc, device):
    """Absent plus de 180 jours : la réponse doit être un refus clair, pas une panne rejouée sans fin."""
    item, first = str(uuid.uuid4()), write()
    assert (await device.put(item, first)).status == 200
    sql(banc, "DELETE FROM vault_personal.mutations")
    again = await device.put(item, first)
    assert (again.status, again.json["error_type"]) == (409, "mutation_reused")
    assert len((await device.sync())["items"]) == 1


async def test_deux_suppressions_de_contenus_differents_restent_un_conflit(banc, device):
    item = str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    await device.put(item, write(base, state="trash"))
    late = write(base, state="trash")
    assert (await device.put(item, late)).json["outcome"] == "branched"
    sql(banc, "UPDATE vault_personal.items SET trashed_at=clock_timestamp()-interval '31 days'")
    assert store.maintain()["purged"] == 0
    assert (await device.sync())["items"][0]["branches"][0]["content"] == late["content"]


# ── Troisième relecture ──────────────────────────────────────────────────────

REVOKE = "UPDATE vault_metadata.tokens SET revision=revision+1,payload='{\"revoked\":true}' WHERE token_hash=%s"
ADMIN_A = hashlib.sha256(b"adm-a").hexdigest()


async def test_administrateur_revoque_pendant_sa_requete(banc, administration, person, device, monkeypatch):
    """La révocation tombe entre l'entrée de la requête et son effet."""
    gate = journal.gate

    def revoked_meanwhile(**_):
        gate()
        sql(banc, REVOKE, (ADMIN_A,))
    monkeypatch.setattr(journal, "gate", revoked_meanwhile)
    answer = await administration("adm-a")("POST", f"{ADMIN}people/{person}/suspend")
    assert answer.status == 503
    monkeypatch.setattr(journal, "gate", gate)
    assert (await device("GET", API + "sync?since=0")).status == 200, "la suspension n'aurait pas dû avoir lieu"
    # Témoin : un administrateur valide y parvient, et le poste n'est pas soumis à ce contrôle.
    assert (await administration("adm-b")("POST", f"{ADMIN}people/{person}/suspend")).status == 200


async def test_revocation_d_un_administrateur_attend_son_action_en_cours(banc, administration, person):
    import psycopg
    with admin(banc.db) as conn:
        conn.execute("BEGIN")
        conn.execute("SELECT 1 FROM vault_personal.principals FOR UPDATE")
        task = asyncio.create_task(administration("adm-a")("POST", f"{ADMIN}people/{person}/suspend"))
        for _ in range(100):
            await asyncio.sleep(0.02)
            if sql(banc, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'")[0][0]:
                break
        else:
            raise AssertionError("l'action n'a jamais attendu : l'essai ne prouve rien")
        with admin(banc.db) as other, pytest.raises(psycopg.errors.LockNotAvailable):
            other.execute("SET lock_timeout='200ms'")
            other.execute(REVOKE, (ADMIN_A,))
        conn.execute("COMMIT")
    assert (await task).status == 200


@pytest.mark.parametrize("mode", ("install", "restore"))
async def test_rien_ne_sert_pendant_une_intervention(banc, administration, person, device, monkeypatch, mode):
    """Restauration sans aucun retrait perdu : le journal ne voit rien, mais une annulation a disparu."""
    from mcp_vault.config import get_settings
    request = store.request_recovery("tok_x", "xavier", person, "départ sans passation")["recovery_id"]
    store.approve_recovery(BOB, "yves", request)
    store.approve_recovery(CAROL, "zoé", request)
    restore = snapshot(banc.db)
    store.cancel_recovery(ALICE, request)
    restore()
    monkeypatch.setenv("METADATA_OPERATOR_MODE", mode)
    get_settings.cache_clear()
    export = lambda: administration("adm-a")("POST", f"{ADMIN}recoveries/{request}/export")   # noqa: E731
    for answer in (await export(), await device("GET", API + "sync?since=0")):
        assert (answer.status, answer.json["error_type"]) == (503, "service_closed")
    monkeypatch.setenv("METADATA_OPERATOR_MODE", "install")  # Le seul mode où la commande est permise.
    get_settings.cache_clear()
    assert journal.reopen()["status"] == "ok"
    monkeypatch.setenv("METADATA_OPERATOR_MODE", "disabled")
    get_settings.cache_clear()
    assert (await export()).json["error_type"] == "recovery_closed"
    assert (await device("GET", API + "sync?since=0")).status == 200


@pytest.mark.parametrize("without_proof", (False, True))
async def test_retrait_copie_sans_que_la_tete_ait_suivi(banc, person, device, monkeypatch, without_proof):
    first, stolen = await second(banc, device), await second(banc, device)
    await device("DELETE", API + "devices/" + first.device_id)
    restore = snapshot(banc.db)
    real = journal._write

    def broken(name, value, **options):
        if name == "head":
            raise journal.MetadataUnavailable("panne")
        real(name, value, **options)
    monkeypatch.setattr(journal, "_write", broken)
    assert (await device("DELETE", API + "devices/" + stolen.device_id)).json["confirmed"] is False
    monkeypatch.setattr(journal, "_write", real)
    restore()
    assert (await stolen("GET", API + "sync?since=0")).status == 503, "le poste retiré serait de nouveau accepté"
    assert journal.reopen(without_proof=without_proof)["replayed"] == (0 if without_proof else 1)
    assert (await stolen("GET", API + "sync?since=0")).status == 401
    # Le journal continue normalement ensuite.
    again = Device(banc.app)
    assert (await again.enroll(store.invite(ALICE, person)["code"])).status == 200
    store.revoke_device(ALICE, person, again.device_id)
    assert journal.flush() is True


# ── Quatrième relecture ──────────────────────────────────────────────────────

def test_inventaire_des_personnes_jamais_tronque(banc, person):
    org = store.list_principals(None)["people"][0]["org_id"]
    sql(banc, "INSERT INTO vault_personal.principals(instance_id,principal_id,org_id,vault_id,display_name,email) "
              "SELECT 'banc',gen_random_uuid(),%s,gen_random_uuid(),'P'||n,'' FROM generate_series(1,5001) n", (org,))
    assert len(store.list_principals(None)["people"]) == 5002


# ── Relecture du 31/12 par deux autres modèles ───────────────────────────────

@pytest.mark.parametrize("without_proof", (False, True))
@pytest.mark.parametrize("copied", (0, 1))
async def test_plusieurs_retraits_copies_sans_tete(banc, person, device, monkeypatch, copied, without_proof):
    """La tête manque (tout premier retrait), ou retarde de plusieurs numéros ; la base revient entre les deux."""
    first, second_one, stolen = [await second(banc, device) for _ in range(3)]
    real = journal._write

    def broken(name, value, **options):
        if name == "head":
            raise journal.MetadataUnavailable("panne")
        real(name, value, **options)
    if copied:
        assert (await device("DELETE", API + "devices/" + first.device_id)).json["confirmed"]
    monkeypatch.setattr(journal, "_write", broken)
    await device("DELETE", API + "devices/" + second_one.device_id)
    journal.reset_for_tests()
    assert (await device("GET", API + "sync?since=0")).status == 200, "témoin : un simple retard n'est pas un écart"
    restore = snapshot(banc.db)
    await device("DELETE", API + "devices/" + stolen.device_id)
    monkeypatch.setattr(journal, "_write", real)
    restore()
    assert (await stolen("GET", API + "sync?since=0")).status == 503, "le poste retiré serait de nouveau accepté"
    assert journal.reopen(without_proof=without_proof)["replayed"] == (0 if without_proof else 1)
    assert (await stolen("GET", API + "sync?since=0")).status == 401
    assert (await device("GET", API + "sync?since=0")).status == (401 if without_proof else 200)
    assert journal.flush() is True


@pytest.mark.parametrize("damage", ("tête effacée", "entrée effacée", "trou", "tout effacé"))
async def test_reouverture_sans_preuve_quel_que_soit_l_etat_du_journal(banc, person, device, damage):
    """C'est le dernier recours : s'il échoue à son tour, les coffres restent fermés pour toujours."""
    from mcp_vault.config import get_settings
    posts = [await second(banc, device) for _ in range(4)]
    restore = snapshot(banc.db)
    for post in posts:
        assert (await device("DELETE", API + "devices/" + post.device_id)).json["confirmed"]
    kv, mount = banc.bao.secrets.kv.v2, get_settings().metadata_pg_vault_id
    names = {"tête effacée": ["head"], "entrée effacée": ["1"], "trou": [], "tout effacé": ["head", "1", "2", "3", "4"]}[damage]
    for name in names:
        kv.delete_latest_version_of_secret(path=f"personal/withdrawals/{name}", mount_point=mount)
    if damage == "trou":
        for name in ("head", "1", "2"):
            kv.delete_metadata_and_all_versions(path=f"personal/withdrawals/{name}", mount_point=mount)
    restore()
    journal.reset_for_tests()
    assert (await posts[0]("GET", API + "sync?since=0")).status == 503, "un poste retiré serait de nouveau accepté"
    if damage != "entrée effacée":
        with pytest.raises((Refused, journal.MetadataUnavailable)):
            journal.reopen()
    assert journal.reopen(without_proof=True)["all_devices_revoked"]
    for post in (*posts, device):
        assert (await post("GET", API + "sync?since=0")).status == 401
    again = Device(banc.app)
    assert (await again.enroll(store.invite(ALICE, person)["code"])).status == 200
    store.revoke_device(ALICE, person, again.device_id)
    assert journal.flush() is True, "le journal repart"


async def test_reouverture_ne_relit_que_la_suite(banc, person, device, monkeypatch):
    """Une vieille instance a des milliers de retraits : tout relire dépasserait les délais."""
    posts = [await second(banc, device) for _ in range(6)]
    for post in posts[:5]:
        await device("DELETE", API + "devices/" + post.device_id)
    restore = snapshot(banc.db)
    await device("DELETE", API + "devices/" + posts[5].device_id)
    restore()
    read, real = [], journal._read
    monkeypatch.setattr(journal, "_read", lambda name: read.append(name) or real(name))
    assert journal.reopen()["replayed"] == 1
    assert not {"1", "2", "3", "4"} & set(read) and {"5", "6"} <= set(read)
    assert (await posts[5]("GET", API + "sync?since=0")).status == 401


async def test_marqueur_ancien_puis_changement_de_cle(banc, person, device):
    """Le marqueur d'une fiche purgée garde son numéro : sinon son oubli ferait tout relire aux postes à jour."""
    other, item, kept = await second(banc, device), str(uuid.uuid4()), str(uuid.uuid4())
    base = revision((await device.put(item, write())).json)
    await device.put(item, write(base, state="trash"))
    await device.put(kept, write())
    sql(banc, "UPDATE vault_personal.items SET trashed_at=clock_timestamp()-interval '31 days' WHERE state='trash'")
    assert store.maintain()["purged"] == 1
    sql(banc, "UPDATE vault_personal.items SET purged_at=clock_timestamp()-interval '179 days' WHERE state='purged'")
    before = await other.sync()
    current = next(i for i in before["items"] if i["item_id"] == kept)["current"]["mutation_id"]
    answer = await device("POST", API + "rekey", {"expected_generation": 1, "key_record": record(2), "wrapped": {current: b64(60)}})
    assert answer.status == 200, answer.json
    sql(banc, "UPDATE vault_personal.items SET purged_at=clock_timestamp()-interval '181 days' WHERE state='purged'")
    store.maintain()
    assert sql(banc, "SELECT count(*) FROM vault_personal.items") == [(1,)], "témoin : le marqueur est parti"
    after = await other.sync(before["cursor"], before["epoch"])
    assert (after["reset"], [i["item_id"] for i in after["items"]]) == (False, [kept])


async def test_relecture_complete_en_plusieurs_pages_apres_l_oubli_d_un_marqueur(banc, device, monkeypatch):
    """Marqueur oublié plus récent que les fiches des premières pages : un poste neuf doit tout de même aboutir."""
    monkeypatch.setattr(store, "SYNC_PAGE", 7)
    items = [str(uuid.uuid4()) for _ in range(30)]
    for item in items:
        await device.put(item, write())
    base = revision((await device.put(str(uuid.uuid4()), write())).json)
    gone = sql(banc, "SELECT item_id::text FROM vault_personal.items ORDER BY change_seq DESC LIMIT 1")[0][0]
    await device.put(gone, write(base, state="trash"))
    sql(banc, "UPDATE vault_personal.items SET trashed_at=clock_timestamp()-interval '31 days' WHERE state='trash'")
    store.maintain()
    sql(banc, "UPDATE vault_personal.items SET purged_at=clock_timestamp()-interval '181 days' WHERE state='purged'")
    store.maintain()
    assert sql(banc, "SELECT count(*),bool_and(change_seq<collected_seq) FROM vault_personal.items,vault_personal.principals") == [(30, True)]
    seen, cursor, epoch = [], 0, None
    for _ in range(5):
        page = (await device("GET", API + f"sync?since={cursor}" + (f"&epoch={epoch}&full=1" if epoch else ""))).json
        assert not page["reset"], "relecture renvoyée au début"
        seen += [i["item_id"] for i in page["items"]]
        cursor, epoch = page["cursor"], page["epoch"]
    assert seen == items and page["more"] is False
    # Un poste en retard, lui, doit tout relire ; et une relecture commencée avant une restauration aussi.
    assert (await device.sync(7, epoch))["reset"] is True
    assert (await device("GET", API + f"sync?since=7&epoch={uuid.uuid4()}&full=1")).json["reset"] is True
    assert (await device("GET", API + f"sync?since=7&epoch={epoch}&full=0")).status == 400


async def test_changement_de_cle_d_un_coffre_plein(banc, person, device):
    """60 000 versions, le maximum, sur une base sans statistiques, comme après une restauration : tant que ce
    changement échoue, plus aucun poste n'envoie rien."""
    first = str(uuid.uuid4())
    await device.put(first, write())
    sql(banc, "INSERT INTO vault_personal.items(instance_id,vault_id,item_id,epoch,revision,change_seq,state,current_version) "
              "SELECT i.instance_id,i.vault_id,gen_random_uuid(),i.epoch,1,i.change_seq+n,'live',gen_random_uuid() "
              "FROM vault_personal.items i,generate_series(1,19999) n")
    sql(banc, "INSERT INTO vault_personal.versions(instance_id,vault_id,item_id,mutation_id,state,generation,wrapped_key,content,device_id) "
              "SELECT i.instance_id,i.vault_id,i.item_id,CASE WHEN n=1 THEN i.current_version ELSE gen_random_uuid() END,'live',1,%s,repeat('A',1100),d.device_id "
              "FROM vault_personal.items i,vault_personal.devices d,generate_series(1,3) n WHERE i.item_id<>%s", (b64(60), first))
    sql(banc, "UPDATE vault_personal.principals SET seq=(SELECT max(change_seq) FROM vault_personal.items)")
    known = [r[0] for r in sql(banc, "SELECT mutation_id::text FROM vault_personal.versions")]
    assert len(known) == 59_998
    order = [r[0] for r in sql(banc, "SELECT item_id FROM vault_personal.items ORDER BY change_seq")]
    begun = time.monotonic()
    answer = await device("POST", API + "rekey", {"expected_generation": 1, "key_record": record(2), "wrapped": {m: b64(60) for m in known}})
    took = time.monotonic() - begun
    assert answer.status == 200, answer.json
    print(f"changement de clé d'un coffre plein : {took:.1f} s")
    assert sql(banc, "SELECT DISTINCT generation FROM vault_personal.versions") == [(2,)]
    assert [r[0] for r in sql(banc, "SELECT item_id FROM vault_personal.items ORDER BY change_seq")] == order
    assert sql(banc, "SELECT min(change_seq)-count(*),max(change_seq)-max(seq) FROM vault_personal.items,vault_personal.principals") == [(1, 0)]


async def test_retrait_en_attente_repris_chaque_minute_et_a_l_arret(banc, person, device, monkeypatch):
    import asyncio
    from mcp_vault.openbao import manager
    pending = "SELECT count(*) FROM vault_personal.withdrawals WHERE journaled_at IS NULL"
    monkeypatch.setattr(api, "FLUSH_SECONDS", 0.05)
    maintained = []
    monkeypatch.setattr(store, "maintain", lambda: maintained.append(1) or {"purged": 0, "closed": 0})
    for at_stop in (False, True):
        post = await second(banc, device)
        monkeypatch.setattr(manager, "_client", None)
        assert (await device("DELETE", API + "devices/" + post.device_id)).json["confirmed"] is False
        if at_stop:
            monkeypatch.setattr(api, "FLUSH_SECONDS", 3600)
        api.start()
        await asyncio.sleep(0.3)
        assert sql(banc, pending) == [(1,)], "témoin : OpenBao absent, rien ne part"
        monkeypatch.setattr(manager, "_client", banc.bao)
        if not at_stop:
            await asyncio.sleep(1)
            assert sql(banc, pending) == [(0,)]
        await api.stop()
        assert sql(banc, pending) == [(0,)]
    assert len(maintained) == 2, "l'entretien complet reste horaire"

    # Un entretien en échec ne retient pas les retraits, et n'est pas retenté chaque minute.
    def broken():
        maintained.append(1)
        raise RuntimeError("entretien")
    monkeypatch.setattr(store, "maintain", broken)
    post = await second(banc, device)
    monkeypatch.setattr(manager, "_client", None)
    assert (await device("DELETE", API + "devices/" + post.device_id)).json["confirmed"] is False
    monkeypatch.setattr(manager, "_client", banc.bao)
    api.start()
    await asyncio.sleep(1)
    assert (sql(banc, pending), len(maintained)) == ([(0,)], 3)
    await api.stop()
