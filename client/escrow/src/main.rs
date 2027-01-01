//! Clé de récupération d'une organisation : création, vérification, récupération.
//!
//! À lancer sur un poste isolé. N'ouvre aucune connexion réseau. Procédure : client/README.md.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use mcp_vault_core::crypto::{CryptoError, ItemContext, KeyRecord, Owner, SealedItem, VaultKey, decode, encode, fingerprint, public_key, random};
use mcp_vault_core::{json, shares};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const USAGE: &str = "\
Clé de récupération des coffres personnels MCP Vault. À lancer sur un poste isolé.

  mcp-vault-sequestre creer DOSSIER [--seuil 3] [--porteurs 5]
      Crée la clé, une part par porteur, et cle-publique.json à remettre à l'administrateur.
  mcp-vault-sequestre verifier cle-publique.json
      Vérifie que les parts saisies reconstituent bien la clé. N'affiche rien d'autre.
  mcp-vault-sequestre recuperer export.json cle-publique.json SORTIE.json
      Déchiffre l'export d'un coffre avec les parts saisies. Rien n'y prouve qui a écrit les fiches :
      un serveur compromis pourrait en fabriquer, en retirer ou en rendre d'anciennes.
";

/// Un coffre plein (64 Mio, 60 000 versions), avec de la marge.
const MAX_EXPORT: u64 = 256 * 1024 * 1024;

type Result<T> = std::result::Result<T, String>;

/// Crée un fichier, lisible par le seul propriétaire sous Unix ; refuse d'en remplacer un.
fn create_new(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).map_err(|e| format!("{} : {e}", path.display()))
}

fn write_new(path: &Path, content: &[u8]) -> Result<()> {
    let mut file = create_new(path)?;
    file.write_all(content).and_then(|()| file.sync_all()).map_err(|e| format!("{} : {e}", path.display()))
}

/// Rend aussi l'empreinte SHA-256 du fichier.
fn read_json(path: &str) -> Result<(Value, String)> {
    let mut text = Zeroizing::new(Vec::new());
    File::open(path).and_then(|f| f.take(MAX_EXPORT + 1).read_to_end(&mut text)).map_err(|e| format!("{path} : {e}"))?;
    if text.len() as u64 > MAX_EXPORT {
        return Err(format!("{path} : plus grand que l'export d'un coffre plein"));
    }
    let value = json::parse(&text).ok_or_else(|| format!("{path} : JSON illisible ou démesuré"))?;
    Ok((value, Sha256::digest(&text).iter().map(|b| format!("{b:02x}")).collect()))
}

/// Seuil et nombre de porteurs. Un mot de travers est refusé : ignoré, il créerait sans le dire une
/// clé au mauvais seuil, qui ne se change plus une fois l'organisation créée.
fn quorum(args: &[String]) -> Result<(u8, u8)> {
    let (mut threshold, mut count) = (None, None);
    for pair in args.chunks(2) {
        let slot = match pair[0].as_str() {
            "--seuil" => &mut threshold,
            "--porteurs" => &mut count,
            other => return Err(format!("{other} : option inconnue")),
        };
        let number = pair.get(1).and_then(|v| v.parse().ok()).ok_or(format!("{} : nombre attendu", pair[0]))?;
        if slot.replace(number).is_some() {
            return Err(format!("{} : donné deux fois", pair[0]));
        }
    }
    Ok((threshold.unwrap_or(3), count.unwrap_or(5)))
}

fn create(folder: &str, args: &[String]) -> Result<()> {
    let (threshold, count) = quorum(args)?;
    let private = Zeroizing::new(random::<32>().map_err(|e| e.to_string())?);
    let public = public_key(&private).map_err(|e| e.to_string())?;
    let parts = shares::split(&private, threshold, count).map_err(|_| "Il faut un seuil de 2 au moins, et 16 porteurs au plus")?;
    // Vérifié avant d'écrire : chaque part sert au moins une fois.
    for chosen in parts.windows(threshold.into()) {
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
    println!("Seuil : {threshold} porteurs sur {count}. Il ne se change plus ensuite.");
    println!("Remettre une part à chaque porteur, sur un support distinct, puis effacer ce dossier.");
    println!("Seul cle-publique.json est destiné à l'administrateur.");
    Ok(())
}

/// Clé publique et seuil.
fn public_of(path: &str) -> Result<([u8; 32], u8)> {
    let (card, _) = read_json(path)?;
    let public: [u8; 32] = card["escrow_public"].as_str().and_then(|t| decode(t).ok()).and_then(|b| b.try_into().ok()).ok_or(format!("{path} : clé publique absente"))?;
    if card["fingerprint"] != fingerprint(&public) {
        return Err(format!("{path} : l'empreinte ne correspond pas à la clé"));
    }
    let small = |name: &str| card[name].as_u64().and_then(|n| u8::try_from(n).ok()).ok_or(format!("{path} : {name} absent"));
    let (threshold, count) = (small("threshold")?, small("shares")?);
    if threshold < 2 || count < threshold || count > 16 {
        return Err(format!("{path} : seuil de {threshold} sur {count} impossible"));
    }
    Ok((public, threshold))
}

/// Saisie masquée des parts, jusqu'au nombre nécessaire.
fn ask((public, needed): (&[u8; 32], u8)) -> Result<Zeroizing<[u8; 32]>> {
    eprintln!("Clé de récupération {} : {needed} parts à saisir", fingerprint(public));
    let interactive = std::io::stdin().is_terminal();
    let mut lines = std::io::stdin().lock().lines();
    let mut parts: Vec<Zeroizing<String>> = Vec::new();
    while parts.len() < needed.into() {
        let line = if interactive {
            rpassword::prompt_password(format!("Part {} : ", parts.len() + 1)).map_err(|e| e.to_string())?
        } else {
            lines.next().ok_or("parts insuffisantes")?.map_err(|e| e.to_string())?
        };
        let line = Zeroizing::new(line);
        // Une part de travers se redemande seule : les autres porteurs n'ont pas à recommencer.
        let problem = match shares::check(&line, public) {
            // Aucune saisie n'y changerait rien : c'est le fichier qui ment.
            Ok(threshold) if threshold != needed => return Err("cle-publique.json n'annonce pas le seuil de ces parts : fichier modifié ou abîmé".into()),
            Ok(_) if parts.contains(&line) => "Part déjà saisie",
            Ok(_) => {
                parts.push(line);
                continue;
            }
            Err(CryptoError::Parameters) => "Part d'une autre clé de récupération",
            Err(_) => "Part mal recopiée",
        };
        if !interactive {
            return Err(problem.into());
        }
        eprintln!("{problem}. Recommencer cette part.");
    }
    shares::combine(&parts, public).map_err(|_| "Ces parts ne reconstituent pas cette clé".into())
}

fn recover(export: &str, card: &str, output: &str) -> Result<()> {
    let (public, needed) = public_of(card)?;
    let (export, digest) = read_json(export)?;
    if export["format"] != "mcp-vault-recovery-1" {
        return Err("Export non reconnu".into());
    }
    if export["org"]["escrow_public"] != encode(&public) {
        return Err("Cet export dépend d'une autre clé de récupération".into());
    }
    let id = |value: &Value| value.as_str().and_then(|t| Uuid::parse_str(t).ok()).ok_or("Export incomplet");
    let owner = Owner { org_id: id(&export["org"]["org_id"])?, principal_id: id(&export["principal"]["principal_id"])?, vault_id: id(&export["vault_id"])? };
    let record: KeyRecord = serde_json::from_value(export["key_record"].clone()).map_err(|_| "Export incomplet")?;
    let versions = export["versions"].as_array().ok_or("Export incomplet")?;
    let sealed = versions.iter().map(|v| Ok((id(&v["item_id"])?, id(&v["mutation_id"])?, v))).collect::<std::result::Result<Vec<_>, &str>>()?;
    let path = Path::new(output);
    if path.exists() {
        return Err(format!("{output} : existe déjà, rien n'est remplacé"));
    }
    // Tout ce qui peut être refusé l'est avant de demander leurs parts aux porteurs, dossier de sortie compris.
    // Retiré aussitôt : une saisie interrompue ne doit pas laisser un fichier vide, qui gênerait la suivante.
    drop(create_new(path)?);
    std::fs::remove_file(path).map_err(|e| format!("{output} : {e}"))?;
    let private = ask((&public, needed))?;
    let key = VaultKey::open_with_escrow(&record, &private, &owner).map_err(|e| format!("Clé du coffre : {e}"))?;
    let done = write_plain(create_new(path)?, output, &key, &owner, &sealed, &json!({"personne": export["principal"], "recovery_id": export["recovery_id"], "export_sha256": digest}));
    let (count, unreadable) = done.map_err(|problem| match std::fs::remove_file(path) {
        Ok(()) => format!("{problem}. Le fichier commencé a été retiré"),
        Err(e) => format!("{problem}. {output} contient des fiches EN CLAIR et n'a pas pu être retiré ({e}) : l'effacer"),
    })?;
    println!("{count} versions déchiffrées, {unreadable} illisibles, dans {output}");
    println!("Empreinte SHA-256 de l'export : {digest}");
    println!("À comparer à celle du fichier reçu de l'administrateur. Rien ne prouve qui a écrit ces fiches, ni qu'elles y sont");
    println!("toutes : un serveur compromis pourrait en fabriquer, en retirer ou en rendre d'anciennes.");
    println!("Fichier EN CLAIR : n'en garder que les fiches professionnelles nécessaires, puis l'effacer le jour même.");
    Ok(())
}

/// Écrit fiche par fiche : gardées ensemble, celles d'un coffre fait pour cela satureraient la mémoire.
/// Rend le nombre de versions lues et illisibles.
fn write_plain(file: File, output: &str, key: &VaultKey, owner: &Owner, versions: &[(Uuid, Uuid, &Value)], head: &Value) -> Result<(usize, usize)> {
    let failed = |e: std::io::Error| format!("{output} : {e}");
    let mut file = BufWriter::new(file);
    let head = head.to_string();
    write!(file, "{},\n\"versions\": [", head.strip_suffix('}').unwrap_or(&head)).map_err(failed)?;
    let (mut count, mut unreadable) = (0, Vec::new());
    for &(item, mutation, version) in versions {
        let text = |name: &str| version[name].as_str().unwrap_or_default().to_owned();
        let at = ItemContext {
            vault: owner.vault_id,
            item,
            mutation,
            parent: version["parent_epoch"].as_str().and_then(|e| Uuid::parse_str(e).ok()).zip(version["parent_revision"].as_u64()),
            trashed: version["state"] != "live",
        };
        let sealed = SealedItem {
            generation: version["generation"].as_u64().and_then(|g| g.try_into().ok()).unwrap_or(0),
            wrapped_key: text("wrapped_key"),
            content: text("content"),
        };
        let known = ["live", "trash"].contains(&text("state").as_str());
        match key.open_item(&at, &sealed).ok().filter(|_| known).and_then(|plain| json::parse(&plain)) {
            Some(item) => {
                let item = json!({"item_id": at.item, "etat": text("state"), "ecrit_le": text("created_at"), "fiche": item});
                let text = Zeroizing::new(format!("{}\n{item:#}", if count == 0 { "" } else { "," }));
                file.write_all(text.as_bytes()).map_err(failed)?;
                count += 1;
            }
            None => unreadable.push(at.item),
        }
    }
    writeln!(file, "],\n\"illisibles\": {}}}", json!(unreadable)).map_err(failed)?;
    file.into_inner().map_err(|e| failed(e.into_error()))?.sync_all().map_err(failed)?;
    Ok((count, unreadable.len()))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        ["creer", folder, ..] if !folder.starts_with("--") => create(folder, &args[2..]),
        ["verifier", card] => public_of(card).and_then(|(public, needed)| ask((&public, needed))).map(|_| println!("Parts valides.")),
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
