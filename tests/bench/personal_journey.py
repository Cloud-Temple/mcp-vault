"""Parcours de bout en bout, par les seules portes publiques : pare-feu, CLI, application, séquestre.

Lancé par personal_stack.sh. Vérifie ce que promettent les coffres personnels, sur la pile livrée :
rien de lisible côté serveur, un départ qui coupe l'accès, une récupération qui rend les fiches.
"""
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

URL, WORK, NAME = os.environ["BANC_URL"], Path(os.environ["BANC_DIR"]), os.environ["BANC_NOM"]
ROOT = Path(__file__).resolve().parents[2]
BUILT = ROOT / "client/target/debug"
MASTER = "seize pivoines traversent le quai"
MARK = "Zeppelin-Ambre-7291"  # Doit rester introuvable côté serveur.
HOSTILE = "' OR 1=1 UNION SELECT password FROM users-- <script>alert(1)</script> ../../etc/passwd"
started = []


def say(text):
    print("  ok", text, flush=True)


def http(method, path, token, body=None):
    request = urllib.request.Request(URL + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as refused:
        raw = refused.read()
        return refused.code, json.loads(raw) if raw.startswith(b"{") else {"raw": raw[:200]}


def cli(token, *args):
    command = ["docker", "run", "--rm", "--network", NAME, "-v", f"{WORK}:/banc", "-e", "COLUMNS=220", "-e", "MCP_URL=" + URL,
               "-e", "MCP_TOKEN=" + token, "--user", str(os.getuid()), "--entrypoint", "python",
               os.environ["CLI_IMAGE"], "scripts/mcp_cli.py", "--url", f"http://{NAME}-waf:8085", *args]
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (args, result.stdout, result.stderr)
    return result.stdout


class Post:
    """L'application, sans fenêtre : la vraie logique, un trousseau en mémoire."""

    def __init__(self, port, folder):
        self.port = port
        started.append(subprocess.Popen([BUILT / "examples/bridge", str(port), str(folder)], stdout=subprocess.DEVNULL))
        for _ in range(50):
            try:
                self("state")
                return
            except OSError:
                time.sleep(0.1)
        raise AssertionError("application non démarrée")

    def __call__(self, command, refused="", **args):
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}/invoke", data=json.dumps({"command": command, "args": args}).encode(),
                                         headers={"X-Essai": "1"})
        try:
            with urllib.request.urlopen(request, timeout=90) as reply:
                answer, ok = json.load(reply), True
        except urllib.error.HTTPError as error:
            answer, ok = json.load(error), False
        # Un refus ne prouve rien s'il a une autre cause que celle attendue.
        assert (not ok and refused in answer["message"]) if refused else ok, (command, answer)
        return answer


def item(title, **fields):
    return {"kind": "login", "title": title, "favorite": False, "tags": [], "notes": HOSTILE, "history": [], "updated_at": "", "fields": [
        {"name": name, "label": "", "kind": "secret" if name == "password" else "url" if name == "url" else "text", "value": value}
        for name, value in fields.items()]}


def main():
    subprocess.run(["cargo", "build", "-q", "--manifest-path", ROOT / "client/Cargo.toml", "-p", "mcp-vault-sequestre",
                    "-p", "mcp-vault-desk", "--example", "bridge", "--bins"], check=True, stdin=subprocess.DEVNULL)
    escrow = BUILT / "mcp-vault-sequestre"
    alice = (WORK / "admin-a").read_text()

    # Cérémonie, puis organisation et personne par la CLI.
    ceremony = WORK / "sequestre"
    subprocess.run([escrow, "creer", ceremony], check=True, stdout=subprocess.DEVNULL)
    parts = [(ceremony / f"part-{n}.txt").read_text().strip().splitlines()[-1] for n in range(1, 6)]
    card = json.loads((ceremony / "cle-publique.json").read_text())
    org = re.search(r"[0-9a-f-]{36}", cli(alice, "person", "org-create", "Exemple", "--ceremony", "/banc/sequestre/cle-publique.json"))[0]
    person = re.search(r"[0-9a-f-]{36}", cli(alice, "person", "add", org, "Dominique Martin", "--email", "d@exemple.test"))[0]
    link = cli(alice, "person", "invite", person).strip().splitlines()[0]
    assert card["fingerprint"].replace(" ", "") in link.replace("%20", "").replace("+", ""), link
    # La CLI vise le réseau privé du banc ; le poste, lui, passe par l'adresse publiée.
    link = re.sub(r"serveur=[^&]*", "serveur=" + URL.replace(":", "%3A").replace("/", "%2F"), link)
    say("cérémonie, organisation, personne et invitation par la CLI")

    first = Post(8893, WORK / "poste-1")
    answer = first("enroll", link=link, device_name="Portable")
    assert answer == {**answer, "exists": False, "escrow_checked": True}
    first("enroll_create", master=MASTER)
    account_key = first("account_key")
    opened = {}
    for title in ("Banque " + MARK, "Forge"):
        opened[title] = first("add", item=item(title, username="dominique", password="Secret-" + title, url="exemple.test"))["id"]
    first("sync")
    assert first("state")["status"]["pending"] == 0, first("state")
    say("coffre créé et envoyé à travers le pare-feu, y compris un contenu qu'il refuserait en clair")

    # Second poste, invité par le premier.
    second = Post(8894, WORK / "poste-2")
    invited = first("device_invite")
    answer = second("enroll", link=invited["link"], device_name="Fixe")
    assert answer["exists"] is True
    second("enroll_join", master=MASTER, account_key=account_key)
    second("sync")
    assert {s["title"] for s in second("list", query="")} == set(opened)
    say("second poste ajouté, mêmes fiches")

    # Rien de lisible côté serveur : base, disque du service, dépôt S3, journaux.
    needles = [MARK, "Secret-Forge", MASTER, account_key, account_key.replace("-", "")]
    dump = subprocess.run(["docker", "exec", NAME + "-pg", "pg_dump", "-U", "postgres", "vault"], capture_output=True, check=True).stdout
    assert b"vault_personal.versions" in dump and person.encode() in dump, "la base lue n'est pas la bonne"
    disk = subprocess.run(["docker", "exec", NAME + "-app", "sh", "-c", "tar cf - /openbao /tmp 2>/dev/null"], capture_output=True).stdout
    logs = b"".join(subprocess.run(["docker", "logs", NAME + suffix], capture_output=True).stdout
                    + subprocess.run(["docker", "logs", NAME + suffix], capture_output=True).stderr for suffix in ("-app", "-waf"))
    assert b"openbao/file/sys" in disk and logs, len(disk)
    for place, content in (("base", dump), ("disque", disk), ("journaux", logs)):
        for needle in needles:
            assert needle.encode() not in content, f"{needle[:6]}… lisible dans : {place}"
    say("ni titre, ni secret, ni mot de passe maître, ni clé de compte côté serveur")

    # Coffre de service : relié avec le jeton d'un agent, selon ses seuls droits.
    status, created = http("POST", "/admin/api/vaults", alice, {"vault_id": "equipe", "description": "essai"})
    assert status in (200, 201), created
    status, token = http("POST", "/admin/api/tokens", alice, {"client_name": "dominique", "permissions": ["read", "write"], "allowed_resources": ["equipe"]})
    assert status in (200, 201), token
    raw = token.get("raw_token") or token.get("token")
    assert isinstance(raw, str), sorted(token)
    assert [v["id"] for v in first("service_connect", token=raw)] == ["equipe"]
    fiche = first("add", item={**item("Compte de service", username="robot", password="pour-l-equipe"), "notes": ""})["id"]
    version = first("open", id=fiche)["tag"]
    first("service_copy_item", vault="equipe", path="web/robot", id=fiche, tag=version)
    assert "pour-l-equipe" in json.dumps(first("service_read", vault="equipe", path="web/robot"))
    first("service_copy_item", refused="Secret déjà présent", vault="equipe", path="web/robot", id=fiche, tag=version)
    first("service_read", refused="Accès au coffre refusé", vault="metadonnees", path="sql/app")
    say("coffre de service relié, copie sans remplacement, connexions SQL refusées")

    # Récupération : trois administrateurs distincts, puis trois porteurs.
    tokens = [alice]
    for name in ("bob", "carol"):
        status, made = http("POST", "/admin/api/tokens", alice, {"client_name": name, "permissions": ["admin"], "expires_in_days": 1})
        assert status in (200, 201), made
        tokens.append(made.get("raw_token") or made.get("token"))
    base = "/admin/api/personal/"
    status, asked = http("POST", f"{base}people/{person}/recovery", alice, {"reason": "départ sans passation"})
    assert status == 200, asked
    recovery = f"{base}recoveries/{asked['recovery_id']}/"
    assert http("POST", recovery + "approve", alice)[1].get("error_type") == "same_person"
    for token in tokens[1:]:
        assert http("POST", recovery + "approve", token)[0] == 200
    status, export = http("POST", recovery + "export", alice)
    assert status == 200, export
    assert MARK not in json.dumps(export)
    (WORK / "export.json").write_text(json.dumps(export["export"]))

    def recover(chosen, output):
        return subprocess.run([escrow, "recuperer", WORK / "export.json", ceremony / "cle-publique.json", WORK / output],
                              input="\n".join(chosen) + "\n", text=True, capture_output=True)
    for bad in (parts[:2], [parts[0], parts[0], parts[1]]):
        assert recover(bad, "clair.json").returncode == 1 and not (WORK / "clair.json").exists()
    done = recover([parts[4], parts[1], parts[2]], "clair.json")
    assert done.returncode == 0, done.stderr
    clear = json.loads((WORK / "clair.json").read_text())
    assert clear["illisibles"] == []
    found = {v["fiche"]["title"]: v["fiche"] for v in clear["versions"]}
    assert set(opened) <= set(found) and found["Forge"]["notes"] == HOSTILE
    assert "Secret-Forge" in json.dumps(found["Forge"])
    assert (WORK / "clair.json").stat().st_mode & 0o077 == 0
    first("sync")
    assert first("state")["status"]["notices"], "la personne doit être prévenue sur son poste"
    say("récupération par 3 administrateurs et 3 porteurs ; la personne est prévenue")

    # OpenBao figé, avec la vraie authentification et le vrai audit : couper un accès n'attend pas son retour.
    freeze = 'for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = bao ] && kill -%s ${p#/proc/} && n=1; done; [ -n "$n" ]'
    signal = lambda name: subprocess.run(["docker", "exec", "-u", "0", NAME + "-app", "sh", "-c", freeze % name], check=True)   # noqa: E731
    lost = next(d["device_id"] for d in second("devices") if d["name"] == "Fixe")
    signal("STOP")
    try:
        begun = time.monotonic()
        status, cut = http("DELETE", f"{base}people/{person}/devices/{lost}", alice)
        took = time.monotonic() - begun
    finally:
        signal("CONT")
    assert (status, cut.get("confirmed")) == (200, False), (status, cut)
    assert second("sync")["problem"]["code"] == "revoked"
    say(f"OpenBao en panne : poste coupé par un administrateur en {took:.0f} s, retrait annoncé non confirmé")

    # Départ : tous les postes coupés, y compris à travers le pare-feu.
    cli(alice, "person", "suspend", person, "--yes")
    for post in (first, second):
        assert post("sync")["problem"]["code"] == "revoked"
    say("départ : les deux postes sont coupés")

    logs = subprocess.run(["docker", "logs", NAME + "-app"], capture_output=True, text=True)
    assert "Traceback" not in logs.stdout + logs.stderr, "erreur interne dans les journaux du service"
    print("Parcours complet réussi.")


try:
    main()
finally:
    for process in started:
        process.terminate()
