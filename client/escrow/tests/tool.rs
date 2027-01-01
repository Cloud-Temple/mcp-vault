//! L'outil tel que les porteurs le lancent : un programme, des fichiers, des parts saisies.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use mcp_vault_core::crypto::{Identity, ItemContext, Owner, VaultKey, decode, encode, random};
use mcp_vault_core::shares;
use serde_json::{Value, json};
use uuid::Uuid;

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mcpv-sequestre-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn at(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().into()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], typed: &[String]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-vault-sequestre"))
        .args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // L'outil peut s'arrêter avant d'avoir tout lu.
    let _ = child.stdin.take().unwrap().write_all((typed.join("\n") + "\n").as_bytes());
    child.wait_with_output().unwrap()
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

fn parts(folder: &str, count: usize) -> Vec<String> {
    let read = |n| std::fs::read_to_string(Path::new(folder).join(format!("part-{n}.txt"))).unwrap();
    (1..=count).map(|n| read(n).lines().find(|l| l.starts_with("MVSP1")).unwrap().to_owned()).collect()
}

fn json_of(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn un_argument_de_travers_ne_cree_rien() {
    let folder = Folder::new();
    let target = folder.at("ceremonie");
    for wrong in [vec!["--seuil=4"], vec!["--seul", "4"], vec!["--seuil"], vec!["--seuil", "4", "--seuil", "3"], vec!["4"], vec!["--seuil", "1"], vec!["--porteurs", "17"]] {
        let output = run(&[&["creer", target.as_str()], wrong.as_slice()].concat(), &[]);
        assert!(!output.status.success() && !Path::new(&target).exists(), "{wrong:?} : {}", said(&output));
    }
    let output = run(&["creer", &target, "--porteurs", "7", "--seuil", "2"], &[]);
    assert!(output.status.success() && said(&output).contains("Seuil : 2 porteurs sur 7"), "{}", said(&output));
    let card = json_of(&format!("{target}/cle-publique.json"));
    assert_eq!((&card["threshold"], &card["shares"]), (&json!(2), &json!(7)));
    // Y compris les parts du milieu de la liste.
    let all = parts(&target, 7);
    for pair in all.windows(2) {
        assert!(run(&["verifier", &format!("{target}/cle-publique.json")], pair).status.success());
    }
}

#[test]
fn chaque_mauvaise_part_dit_pourquoi() {
    let folder = Folder::new();
    let (ours, theirs) = (folder.at("a"), folder.at("b"));
    assert!(run(&["creer", &ours], &[]).status.success() && run(&["creer", &theirs], &[]).status.success());
    let (good, other, card) = (parts(&ours, 5), parts(&theirs, 5), format!("{ours}/cle-publique.json"));
    let mut typo = good[1].clone();
    let last = if typo.pop() == Some('A') { 'B' } else { 'A' };
    typo.push(last);
    for (typed, why) in [
        (vec![good[0].clone(), other[1].clone(), good[2].clone()], "Part d'une autre clé"),
        (vec![good[0].clone(), typo, good[2].clone()], "Part mal recopiée"),
        (vec![good[0].clone(), good[0].clone(), good[2].clone()], "Part déjà saisie"),
        (vec![good[0].clone(), good[1].clone()], "parts insuffisantes"),
    ] {
        let output = run(&["verifier", &card], &typed);
        assert!(!output.status.success() && said(&output).contains(why), "{why} : {}", said(&output));
    }
    assert!(run(&["verifier", &card], &good[2..]).status.success());
    // Seuil possible, mais pas celui des parts : redemander la part n'aboutirait jamais.
    let mut other_count = json_of(&card);
    other_count["threshold"] = json!(4);
    let path = folder.at("carte-4.json");
    std::fs::write(&path, other_count.to_string()).unwrap();
    assert!(said(&run(&["verifier", &path], &good)).contains("fichier modifié ou abîmé"));
    // Un seuil faux dans la carte serait affiché à tous les salariés.
    let mut wrong = json_of(&card);
    for (threshold, shares) in [(2, 5), (6, 5), (0, 5)] {
        (wrong["threshold"], wrong["shares"]) = (json!(threshold), json!(shares));
        let path = folder.at(&format!("carte-{threshold}.json"));
        std::fs::write(&path, wrong.to_string()).unwrap();
        assert!(!run(&["verifier", &path], &good).status.success(), "{threshold} sur {shares}");
    }
}

#[test]
fn recuperation_d_un_export() {
    let folder = Folder::new();
    let dir = folder.at("ceremonie");
    assert!(run(&["creer", &dir], &[]).status.success());
    let (all, card) = (parts(&dir, 5), format!("{dir}/cle-publique.json"));
    let public: [u8; 32] = decode(json_of(&card)["escrow_public"].as_str().unwrap()).unwrap().try_into().unwrap();
    let owner = Owner { org_id: Uuid::new_v4(), principal_id: Uuid::new_v4(), vault_id: Uuid::new_v4() };
    let (identity, key) = (Identity::generate().unwrap(), VaultKey::generate(4).unwrap());
    let record = key.publish(&identity, &owner, &public).unwrap();
    let parent = (Uuid::new_v4(), 7);
    let version = |content: &str, state: &str| {
        let at = ItemContext { vault: owner.vault_id, item: Uuid::new_v4(), mutation: Uuid::new_v4(), parent: Some(parent), trashed: state != "live" };
        let sealed = key.seal_item(&at, content.as_bytes()).unwrap();
        json!({"item_id": at.item, "mutation_id": at.mutation, "parent_epoch": parent.0, "parent_revision": parent.1, "state": state,
               "generation": sealed.generation, "wrapped_key": sealed.wrapped_key, "content": sealed.content, "created_at": "2026-12-31"})
    };
    // Un contenu fait pour remplir la mémoire du poste isolé : cent fois sa taille une fois lu.
    let bomb = format!("[{}]", vec![r#"{"":0}"#; 1_000_000].join(","));
    let mut moved = version(r#"{"title":"Déplacée"}"#, "live");
    moved["item_id"] = json!(Uuid::new_v4());
    let versions = [version(r#"{"title":"Banque"}"#, "live"), version(&bomb, "live"), version(r#"{"title":"Jetée"}"#, "trash"),
                    version(r#"{"title":"État inventé"}"#, "<b>vu</b>"), moved];
    let export = json!({"format": "mcp-vault-recovery-1", "org": {"org_id": owner.org_id, "escrow_public": encode(&public)},
        "principal": {"principal_id": owner.principal_id, "display_name": "Dominique"}, "vault_id": owner.vault_id,
        "recovery_id": Uuid::new_v4(), "key_record": record, "versions": versions});
    let (source, output) = (folder.at("export.json"), folder.at("sortie.json"));
    std::fs::write(&source, export.to_string()).unwrap();

    let done = run(&["recuperer", &source, &card, &output], &all[1..4]);
    assert!(done.status.success(), "{}", said(&done));
    let report = json_of(&output);
    let titles: Vec<_> = report["versions"].as_array().unwrap().iter().map(|v| (v["fiche"]["title"].as_str().unwrap(), v["etat"].as_str().unwrap())).collect();
    assert_eq!(titles, [("Banque", "live"), ("Jetée", "trash")]);
    assert_eq!(report["illisibles"].as_array().unwrap().len(), 3);
    assert_eq!((&report["personne"], &report["recovery_id"]), (&export["principal"], &export["recovery_id"]));
    let digest = report["export_sha256"].as_str().unwrap();
    assert!(digest.len() == 64 && said(&done).contains(digest) && said(&done).contains("un serveur compromis"));
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&output).unwrap().permissions()) & 0o777, 0o600);

    // Jamais par-dessus un fichier existant, ni avec les parts d'une autre clé. Refusé avant toute saisie.
    let twice = run(&["recuperer", &source, &card, &output], &[]);
    assert!(!twice.status.success() && said(&twice).contains("existe déjà"), "{}", said(&twice));
    // Dossier de sortie absent : aucune part n'a été lue.
    let nowhere = run(&["recuperer", &source, &card, &folder.at("absent/clair.json")], &[]);
    assert!(!nowhere.status.success() && !said(&nowhere).contains("parts"), "{}", said(&nowhere));
    // Parts refusées : le fichier préparé ne reste pas.
    let unused = folder.at("inutile.json");
    assert!(!run(&["recuperer", &source, &card, &unused], &all[..1]).status.success() && !Path::new(&unused).exists());
    // Export abîmé en fin de liste : rien n'est demandé aux porteurs, rien n'est écrit en clair.
    let mut broken = export.clone();
    broken["versions"][4]["item_id"] = json!("x");
    let (bad, partial) = (folder.at("abime.json"), folder.at("partiel.json"));
    std::fs::write(&bad, broken.to_string()).unwrap();
    let refused = run(&["recuperer", &bad, &card, &partial], &[]);
    assert!(said(&refused).contains("Export incomplet") && !Path::new(&partial).exists(), "{}", said(&refused));
    let other = shares::split(&random().unwrap(), 3, 5).unwrap();
    let foreign: Vec<String> = other.iter().take(3).map(|p| p.to_string()).collect();
    assert!(!run(&["recuperer", &source, &card, &folder.at("rien.json")], &foreign).status.success());
    assert!(!Path::new(&folder.at("rien.json")).exists());
}
