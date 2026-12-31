//! Clé de récupération d'une organisation : création, vérification, récupération.
//!
//! À lancer sur un poste isolé. N'ouvre aucune connexion réseau. Procédure : client/README.md.

use std::fs::OpenOptions;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use mcp_vault_core::crypto::{ItemContext, KeyRecord, Owner, SealedItem, VaultKey, decode, encode, fingerprint, public_key, random};
use mcp_vault_core::shares;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

const USAGE: &str = "\
Clé de récupération des coffres personnels MCP Vault. À lancer sur un poste isolé.

  mcp-vault-sequestre creer DOSSIER [--seuil 3] [--porteurs 5]
      Crée la clé, une part par porteur, et cle-publique.json à remettre à l'administrateur.
  mcp-vault-sequestre verifier cle-publique.json
      Vérifie que les parts saisies reconstituent bien la clé. N'affiche rien d'autre.
  mcp-vault-sequestre recuperer export.json cle-publique.json SORTIE.json
      Déchiffre l'export d'un coffre avec les parts saisies.
";

/// Un coffre plein (64 Mio, 60 000 versions), avec de la marge.
const MAX_EXPORT: u64 = 256 * 1024 * 1024;

type Result<T> = std::result::Result<T, String>;

/// Crée un fichier lisible par le seul propriétaire ; refuse d'en remplacer un.
fn write_new(path: &Path, content: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| format!("{} : {e}", path.display()))?;
    file.write_all(content).and_then(|()| file.sync_all()).map_err(|e| format!("{} : {e}", path.display()))
}

fn read_json(path: &str) -> Result<Value> {
    let mut text = Zeroizing::new(Vec::new());
    std::fs::File::open(path).and_then(|f| f.take(MAX_EXPORT + 1).read_to_end(&mut text)).map_err(|e| format!("{path} : {e}"))?;
    if text.len() as u64 > MAX_EXPORT {
        return Err(format!("{path} : plus grand que l'export d'un coffre plein"));
    }
    mcp_vault_core::json::parse(&text).ok_or_else(|| format!("{path} : JSON illisible ou démesuré"))
}

fn number(args: &[String], name: &str, default: u8) -> Result<u8> {
    match args.iter().position(|a| a == name) {
        None => Ok(default),
        Some(i) => args.get(i + 1).and_then(|v| v.parse().ok()).ok_or(format!("{name} : nombre attendu")),
    }
}

fn create(folder: &str, args: &[String]) -> Result<()> {
    let (threshold, count) = (number(args, "--seuil", 3)?, number(args, "--porteurs", 5)?);
    let private = Zeroizing::new(random::<32>().map_err(|e| e.to_string())?);
    let public = public_key(&private).map_err(|e| e.to_string())?;
    let parts = shares::split(&private, threshold, count).map_err(|_| "Il faut un seuil de 2 au moins, et 16 porteurs au plus")?;
    // Vérifié avant d'écrire : le début et la fin de la liste, qui couvrent toutes les parts.
    let needed = usize::from(threshold);
    for chosen in [&parts[..needed], &parts[parts.len() - needed..]] {
        shares::combine(chosen, &public).map_err(|e| format!("vérification échouée, rien n'a été écrit : {e}"))?;
    }
    let folder = PathBuf::from(folder);
    std::fs::create_dir_all(&folder).map_err(|e| format!("{} : {e}", folder.display()))?;
    let print = fingerprint(&public);
    for (i, part) in parts.iter().enumerate() {
        let text = Zeroizing::new(format!(
            "Part {} sur {count} de la clé de récupération {print}\nIl faut {threshold} parts. Ne pas photographier, ne pas envoyer.\n\n{}\n",
            i + 1,
            part.as_str()
        ));
        write_new(&folder.join(format!("part-{}.txt", i + 1)), text.as_bytes())?;
    }
    let card = json!({"escrow_public": encode(&public), "fingerprint": print, "threshold": threshold, "shares": count});
    write_new(&folder.join("cle-publique.json"), format!("{card:#}\n").as_bytes())?;
    println!("Empreinte : {print}");
    println!("Remettre une part à chaque porteur, sur un support distinct, puis effacer ce dossier.");
    println!("Seul cle-publique.json est destiné à l'administrateur.");
    Ok(())
}

fn public_of(path: &str) -> Result<[u8; 32]> {
    let card = read_json(path)?;
    let public: [u8; 32] = card["escrow_public"].as_str().and_then(|t| decode(t).ok()).and_then(|b| b.try_into().ok()).ok_or(format!("{path} : clé publique absente"))?;
    if card["fingerprint"] != fingerprint(&public) {
        return Err(format!("{path} : l'empreinte ne correspond pas à la clé"));
    }
    Ok(public)
}

/// Saisie masquée des parts, jusqu'au nombre nécessaire.
fn ask(public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    eprintln!("Clé de récupération {}", fingerprint(public));
    let interactive = std::io::stdin().is_terminal();
    let mut lines = std::io::stdin().lock().lines();
    let mut parts: Vec<Zeroizing<String>> = Vec::new();
    let mut needed = 2;
    while parts.len() < needed {
        let line = if interactive {
            rpassword::prompt_password(format!("Part {} : ", parts.len() + 1)).map_err(|e| e.to_string())?
        } else {
            lines.next().ok_or("parts insuffisantes")?.map_err(|e| e.to_string())?
        };
        let line = Zeroizing::new(line);
        match shares::check(&line) {
            Ok(threshold) => {
                needed = threshold.into();
                parts.push(line);
            }
            Err(_) if interactive => eprintln!("Part mal recopiée, recommencer."),
            Err(_) => return Err("part mal recopiée".into()),
        }
    }
    shares::combine(&parts, public).map_err(|_| "Ces parts ne reconstituent pas cette clé (part en double, ou d'une autre organisation)".into())
}

fn recover(export: &str, card: &str, output: &str) -> Result<()> {
    let public = public_of(card)?;
    let export = read_json(export)?;
    if export["format"] != "mcp-vault-recovery-1" {
        return Err("Export non reconnu".into());
    }
    if export["org"]["escrow_public"] != encode(&public) {
        return Err("Cet export dépend d'une autre clé de récupération".into());
    }
    let id = |value: &Value| value.as_str().and_then(|t| Uuid::parse_str(t).ok()).ok_or("Export incomplet");
    let owner = Owner { org_id: id(&export["org"]["org_id"])?, principal_id: id(&export["principal"]["principal_id"])?, vault_id: id(&export["vault_id"])? };
    let record: KeyRecord = serde_json::from_value(export["key_record"].clone()).map_err(|_| "Export incomplet")?;
    let private = ask(&public)?;
    let key = VaultKey::open_with_escrow(&record, &private, &owner).map_err(|e| format!("Clé du coffre : {e}"))?;
    let (mut out, mut unreadable) = (Vec::new(), Vec::new());
    for version in export["versions"].as_array().ok_or("Export incomplet")? {
        let text = |name: &str| version[name].as_str().unwrap_or_default().to_owned();
        let at = ItemContext {
            vault: owner.vault_id,
            item: id(&version["item_id"])?,
            mutation: id(&version["mutation_id"])?,
            parent: version["parent_epoch"].as_str().and_then(|e| Uuid::parse_str(e).ok()).zip(version["parent_revision"].as_u64()),
            trashed: version["state"] != "live",
        };
        let sealed = SealedItem {
            generation: version["generation"].as_u64().and_then(|g| g.try_into().ok()).unwrap_or(0),
            wrapped_key: text("wrapped_key"),
            content: text("content"),
        };
        match key.open_item(&at, &sealed).ok().and_then(|plain| serde_json::from_slice::<Value>(&plain).ok()) {
            Some(item) => out.push(json!({"item_id": at.item, "etat": text("state"), "ecrit_le": text("created_at"), "fiche": item})),
            None => unreadable.push(at.item),
        }
    }
    let report = json!({"personne": export["principal"], "recovery_id": export["recovery_id"], "versions": out, "illisibles": unreadable});
    write_new(Path::new(output), Zeroizing::new(format!("{report:#}\n")).as_bytes())?;
    println!("{} versions déchiffrées, {} illisibles, dans {output}", out.len(), unreadable.len());
    println!("Fichier EN CLAIR : n'en garder que les fiches professionnelles nécessaires, puis l'effacer le jour même.");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        ["creer", folder, ..] if !folder.starts_with("--") => create(folder, &args[2..]),
        ["verifier", card] => public_of(card).and_then(|p| ask(&p)).map(|_| println!("Parts valides.")),
        ["recuperer", export, card, output] => recover(export, card, output),
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("Erreur : {message}");
            ExitCode::FAILURE
        }
    }
}
