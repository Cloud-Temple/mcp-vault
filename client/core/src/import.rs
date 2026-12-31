//! Import depuis 1Password (.1pux ou CSV), Bitwarden (JSON ou CSV) et les navigateurs (CSV).
//!
//! Tout se passe sur le poste. Ce qui n'est pas reconnu est compté et signalé, jamais ignoré
//! en silence. Les pièces jointes ne sont pas reprises.

use std::io::{Cursor, Read};

use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{Field, Item, fold};

pub const MAX_FILE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Default, Serialize)]
pub struct Imported {
    #[serde(skip)]
    pub items: Vec<Item>,
    /// Lignes ou fiches non reprises, avec leur titre quand il est connu.
    pub skipped: Vec<String>,
    pub attachments: usize,
}

pub fn read(bytes: &[u8]) -> Result<Imported> {
    if bytes.len() as u64 > MAX_FILE {
        return Err(Error::invalid("Fichier trop volumineux (64 Mio au plus)"));
    }
    if bytes.starts_with(b"PK") {
        return one_password(bytes);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::invalid("Fichier non reconnu : texte UTF-8 ou .1pux attendu"))?;
    let text = text.trim_start_matches('\u{feff}');
    if text.trim_start().starts_with('{') { bitwarden(text) } else { table(text) }
}

fn add(item: &mut Item, name: &str, kind: &str, label: &str, value: &str) {
    if !value.trim().is_empty() {
        item.fields.push(Field { label: label.into(), ..Field::new(name, kind, value) });
    }
}

fn str_of<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_default()
}

/// Une fiche sans titre prend le nom du site, pour rester trouvable.
fn finish(out: &mut Imported, mut item: Item) {
    if item.title.trim().is_empty() {
        item.title = item.host().unwrap_or_else(|| "Sans titre".into());
    }
    if item.fields.is_empty() && item.notes.trim().is_empty() {
        out.skipped.push(item.title);
    } else {
        out.items.push(item);
    }
}

fn table(text: &str) -> Result<Imported> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
    let headers: Vec<String> = reader.headers().map_err(|_| Error::invalid("CSV illisible"))?.iter().map(|h| fold(h.trim())).collect();
    let column = |names: &[&str]| headers.iter().position(|h| names.contains(&h.as_str()));
    let title = column(&["title", "name", "titre", "nom"]);
    let url = column(&["url", "urls", "login_uri", "website", "site", "web site"]);
    let username = column(&["username", "login_username", "user", "login", "identifiant", "utilisateur"]);
    let password = column(&["password", "login_password", "mot de passe"]);
    let notes = column(&["notes", "note", "extra", "notesplain"]);
    let totp = column(&["totp", "login_totp", "otpauth", "one-time password", "otp"]);
    let tags = column(&["tags", "folder", "grouping", "etiquettes"]);
    if password.is_none() && notes.is_none() {
        return Err(Error::invalid("CSV non reconnu : aucune colonne de mot de passe ou de note"));
    }
    let known = [title, url, username, password, notes, totp, tags];
    let mut out = Imported::default();
    for (line, record) in reader.records().enumerate() {
        let Ok(record) = record else {
            out.skipped.push(format!("ligne {}", line + 2));
            continue;
        };
        let cell = |index: Option<usize>| index.and_then(|i| record.get(i)).unwrap_or_default();
        let mut item = Item { title: cell(title).trim().into(), ..Default::default() };
        add(&mut item, "username", "text", "", cell(username));
        add(&mut item, "password", "secret", "", cell(password));
        // Bitwarden et 1Password mettent plusieurs adresses dans la même colonne.
        for address in cell(url).split([',', '\n']) {
            add(&mut item, "url", "url", "", address.trim());
        }
        add(&mut item, "totp", "totp", "", cell(totp));
        for (i, value) in record.iter().enumerate().filter(|(i, _)| !known.contains(&Some(*i))) {
            let label = headers.get(i).map_or("", String::as_str);
            // Colonnes de service de Bitwarden, 1Password et Firefox, sans valeur pour la personne.
            if !["favorite", "archived", "reprompt", "type", "httprealm", "formactionorigin", "guid", "timecreated", "timelastused", "timepasswordchanged"].contains(&label) {
                add(&mut item, "", "secret", label, value);
            }
        }
        item.notes = Zeroizing::new(cell(notes).to_owned());
        item.tags = cell(tags).split([',', ';']).map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()).collect();
        item.favorite = column(&["favorite", "fav"]).is_some_and(|i| matches!(record.get(i), Some("1" | "true")));
        item.kind = if item.fields.is_empty() { "note" } else { "login" }.into();
        finish(&mut out, item);
    }
    Ok(out)
}

fn bitwarden(text: &str) -> Result<Imported> {
    let root: Value = serde_json::from_str(text).map_err(|_| Error::invalid("JSON illisible"))?;
    if root["encrypted"] == true {
        return Err(Error::invalid("Export Bitwarden chiffré : refaire l'export au format JSON non chiffré"));
    }
    let entries = root["items"].as_array().ok_or_else(|| Error::invalid("JSON non reconnu : export Bitwarden attendu"))?;
    let folders = root["folders"].as_array().cloned().unwrap_or_default();
    let mut out = Imported::default();
    for entry in entries {
        let mut item = Item {
            title: str_of(entry, "name").into(),
            favorite: entry["favorite"] == true,
            notes: Zeroizing::new(str_of(entry, "notes").into()),
            tags: folders.iter().filter(|f| f["id"] == entry["folderId"] && f["id"].is_string()).map(|f| str_of(f, "name").to_owned()).collect(),
            ..Default::default()
        };
        item.kind = match entry["type"].as_u64() {
            Some(1) => {
                let login = &entry["login"];
                add(&mut item, "username", "text", "", str_of(login, "username"));
                add(&mut item, "password", "secret", "", str_of(login, "password"));
                for uri in login["uris"].as_array().into_iter().flatten() {
                    add(&mut item, "url", "url", "", str_of(uri, "uri"));
                }
                add(&mut item, "totp", "totp", "", str_of(login, "totp"));
                "login"
            }
            Some(3) => {
                let card = &entry["card"];
                add(&mut item, "holder", "text", "", str_of(card, "cardholderName"));
                add(&mut item, "number", "secret", "", str_of(card, "number"));
                let (month, year) = (str_of(card, "expMonth"), str_of(card, "expYear"));
                if !month.is_empty() || !year.is_empty() {
                    add(&mut item, "expiry", "text", "", &format!("{month:0>2}/{year}"));
                }
                add(&mut item, "cvv", "secret", "", str_of(card, "code"));
                "card"
            }
            Some(5) => {
                add(&mut item, "private_key", "secret", "", str_of(&entry["sshKey"], "privateKey"));
                add(&mut item, "public_key", "text", "", str_of(&entry["sshKey"], "publicKey"));
                "key"
            }
            _ => {
                for (name, value) in entry["identity"].as_object().into_iter().flatten() {
                    add(&mut item, "", "text", name, value.as_str().unwrap_or_default());
                }
                "note"
            }
        }
        .into();
        for field in entry["fields"].as_array().into_iter().flatten() {
            // Type 0 : texte. Masqué, booléen ou inconnu : traité comme secret.
            let kind = if field["type"] == 0 { "text" } else { "secret" };
            add(&mut item, "", kind, str_of(field, "name"), str_of(field, "value"));
        }
        out.attachments += entry["attachments"].as_array().map_or(0, Vec::len);
        finish(&mut out, item);
    }
    Ok(out)
}

fn one_password(bytes: &[u8]) -> Result<Imported> {
    let bad = || Error::invalid("Archive 1Password illisible");
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| bad())?;
    let mut data = Zeroizing::new(String::new());
    // Taille lue bornée : une archive piégée pourrait en annoncer peu et en produire beaucoup.
    let file = archive.by_name("export.data").map_err(|_| bad())?;
    file.take(MAX_FILE + 1).read_to_string(&mut data).map_err(|_| bad())?;
    if data.len() as u64 > MAX_FILE {
        return Err(Error::invalid("Archive trop volumineuse (64 Mio au plus)"));
    }
    let root: Value = serde_json::from_str(&data).map_err(|_| bad())?;
    let mut out = Imported::default();
    let accounts = root["accounts"].as_array().ok_or_else(bad)?;
    for vault in accounts.iter().flat_map(|a| a["vaults"].as_array().into_iter().flatten()) {
        for entry in vault["items"].as_array().into_iter().flatten() {
            finish(&mut out, one_password_item(entry));
            let files = entry["details"]["sections"].as_array().into_iter().flatten();
            out.attachments += usize::from(entry["details"]["documentAttributes"].is_object())
                + files.flat_map(|s| s["fields"].as_array().into_iter().flatten()).filter(|f| f["value"]["file"].is_object()).count();
        }
    }
    Ok(out)
}

fn one_password_item(entry: &Value) -> Item {
    let (overview, details) = (&entry["overview"], &entry["details"]);
    let mut item = Item {
        title: str_of(overview, "title").into(),
        favorite: entry["favIndex"].as_u64().unwrap_or(0) > 0,
        notes: Zeroizing::new(str_of(details, "notesPlain").into()),
        tags: overview["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(str::to_owned)).collect(),
        kind: match str_of(entry, "categoryUuid") {
            "002" => "card",
            "003" => "note",
            "112" | "114" => "key",
            _ => "login",
        }
        .into(),
        ..Default::default()
    };
    for field in details["loginFields"].as_array().into_iter().flatten() {
        match str_of(field, "designation") {
            "username" => add(&mut item, "username", "text", "", str_of(field, "value")),
            "password" => add(&mut item, "password", "secret", "", str_of(field, "value")),
            _ => {}
        }
    }
    add(&mut item, "password", "secret", "", str_of(details, "password"));
    let urls = overview["urls"].as_array().filter(|u| !u.is_empty());
    match urls {
        Some(urls) => urls.iter().for_each(|u| add(&mut item, "url", "url", "", str_of(u, "url"))),
        None => add(&mut item, "url", "url", "", str_of(overview, "url")),
    }
    for section in details["sections"].as_array().into_iter().flatten() {
        for field in section["fields"].as_array().into_iter().flatten() {
            let Some((kind, value)) = field["value"].as_object().and_then(|v| v.iter().next()) else { continue };
            let label = str_of(field, "title");
            let shown = match value {
                Value::String(text) => text.clone(),
                Value::Number(number) if kind == "monthYear" => {
                    let number = number.as_u64().unwrap_or(0);
                    format!("{:02}/{}", number % 100, number / 100)
                }
                Value::Number(number) if kind == "date" => number
                    .as_i64()
                    .and_then(|n| time::OffsetDateTime::from_unix_timestamp(n).ok())
                    .map_or_else(|| number.to_string(), |d| d.date().to_string()),
                Value::Object(object) if kind == "email" => str_of(&Value::Object(object.clone()), "email_address").into(),
                Value::Object(object) if kind == "sshKey" => str_of(&Value::Object(object.clone()), "privateKey").into(),
                Value::Object(object) if kind == "address" => {
                    object.values().filter_map(Value::as_str).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ")
                }
                Value::Object(_) | Value::Null => continue,
                other => other.to_string(),
            };
            let (name, shape) = match (kind.as_str(), str_of(field, "id")) {
                ("totp", _) => ("totp", "totp"),
                ("url", _) => ("", "url"),
                ("creditCardNumber", _) => ("number", "secret"),
                ("sshKey", _) => ("private_key", "secret"),
                (_, "cardholder") => ("holder", "text"),
                (_, "cvv") => ("cvv", "secret"),
                ("monthYear", "expiry") => ("expiry", "text"),
                ("string" | "email" | "phone" | "date" | "monthYear" | "address" | "menu" | "gender" | "creditCardType", _) => ("", "text"),
                _ => ("", "secret"),
            };
            add(&mut item, name, shape, if name.is_empty() { label } else { "" }, &shown);
        }
    }
    item
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn csv_de_chrome_et_de_bitwarden() {
        let chrome = "\u{feff}name,url,username,password,note\nExemple,https://ex.fr,moi,\"a,\"\"b\"\"\",\n,https://www.sans-titre.fr/x,moi,p,\nVide,,,,\n";
        let out = read(chrome.as_bytes()).unwrap();
        assert_eq!(out.items.len(), 2);
        assert_eq!(out.items[0].field("password"), Some("a,\"b\""));
        assert_eq!(out.items[1].title, "sans-titre.fr");
        assert_eq!(out.skipped, ["Vide"]);
        let bitwarden = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nPro,1,login,Banque,n,code: 12,0,\"https://a.fr,https://b.fr\",u,p,GEZDGNBV\n";
        let item = &read(bitwarden.as_bytes()).unwrap().items[0];
        assert_eq!((item.favorite, item.tags.as_slice(), item.field("totp")), (true, ["Pro".to_owned()].as_slice(), Some("GEZDGNBV")));
        assert_eq!(item.fields.iter().filter(|f| f.name == "url").count(), 2);
        let free = item.fields.iter().find(|f| f.label == "fields").unwrap();
        assert!(free.is_secret(), "un champ inconnu est masqué");
        assert!(read(b"a,b\n1,2\n").is_err());
    }

    #[test]
    fn json_de_bitwarden() {
        let text = r#"{"encrypted":false,"folders":[{"id":"f","name":"Perso"}],"items":[
          {"type":1,"name":"Site","folderId":"f","login":{"username":"u","password":"p","uris":[{"uri":"https://a.fr"}],"totp":"GEZDGNBV"},"fields":[{"name":"PIN","value":"12","type":1}]},
          {"type":2,"name":"Note","notes":"texte","folderId":null},
          {"type":3,"name":"Carte","card":{"cardholderName":"D","number":"4111111111111111","expMonth":"3","expYear":"2030","code":"123"}}]}"#;
        let out = read(text.as_bytes()).unwrap();
        assert_eq!(out.items.iter().map(|i| i.kind.as_str()).collect::<Vec<_>>(), ["login", "note", "card"]);
        assert_eq!(out.items[0].tags, ["Perso"]);
        assert!(out.items[1].tags.is_empty());
        assert_eq!((out.items[2].field("expiry"), out.items[2].subtitle()), (Some("03/2030"), "•••• 1111".into()));
        assert!(read(br#"{"encrypted":true,"items":[]}"#).is_err());
    }

    #[test]
    fn archive_1password() {
        let data = r#"{"accounts":[{"vaults":[{"items":[
          {"favIndex":1,"categoryUuid":"001","overview":{"title":"Site","url":"https://a.fr","urls":[{"url":"https://a.fr"},{"url":"https://b.fr"}],"tags":["Pro"]},
           "details":{"loginFields":[{"designation":"username","value":"u"},{"designation":"password","value":"p"}],"notesPlain":"n",
            "sections":[{"fields":[{"title":"code","id":"x","value":{"totp":"otpauth://totp/a?secret=GEZDGNBV"}},{"title":"PIN","id":"y","value":{"concealed":"12"}},{"title":"scan","id":"z","value":{"file":{"fileName":"a"}}}]}]}},
          {"categoryUuid":"002","overview":{"title":"Carte"},"details":{"sections":[{"fields":[{"id":"ccnum","value":{"creditCardNumber":"4111111111111111"}},{"id":"expiry","value":{"monthYear":203003}},{"id":"cvv","value":{"concealed":"123"}}]}]}}]}]}]}"#;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(data.as_bytes()).unwrap();
        let out = read(&zip.finish().unwrap().into_inner()).unwrap();
        let (site, card) = (&out.items[0], &out.items[1]);
        assert_eq!((site.field("username"), site.field("password"), site.favorite), (Some("u"), Some("p"), true));
        assert!(site.field("totp").is_some() && site.fields.iter().any(|f| f.label == "PIN" && f.is_secret()));
        assert_eq!((card.field("expiry"), card.field("cvv"), card.kind.as_str()), (Some("03/2030"), Some("123"), "card"));
        assert_eq!(out.attachments, 1, "les pièces jointes non reprises sont annoncées");
        assert!(read(b"PK\x03\x04pas une archive").is_err());
    }
}
