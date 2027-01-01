//! Import depuis 1Password (.1pux ou CSV), Bitwarden (JSON ou CSV) et les navigateurs (CSV).
//!
//! Tout se passe sur le poste. Ce qui n'est pas reconnu est compté et signalé, jamais ignoré
//! en silence. Les pièces jointes ne sont pas reprises.

use std::collections::HashMap;
use std::io::{Cursor, Read};

use serde::Serialize;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{Field, Former, HISTORY, Item, fold};

pub const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Un coffre n'en admet pas davantage (`store.MAX_ITEMS`).
pub(crate) const MAX_ITEMS: usize = 20_000;
/// Champs, étiquettes ou colonnes d'une fiche.
pub const MAX_PARTS: usize = 1000;
/// Un nom de dossier ou de colonne est écrit une fois dans le fichier et recopié dans chaque
/// fiche : c'est le contenu développé qu'il faut borner, pas seulement le fichier.
const MAX_WEIGHT: usize = 2 * MAX_FILE as usize;

#[derive(Debug, Default, Serialize)]
pub struct Imported {
    #[serde(skip)]
    pub items: Vec<Item>,
    /// Lignes ou fiches non reprises, avec leur titre quand il est connu.
    pub skipped: Vec<String>,
    pub attachments: usize,
    /// Clés d'accès (passkeys), types inconnus et anciens mots de passe au-delà de vingt.
    pub omitted: usize,
    #[serde(skip)]
    weight: usize,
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
    // Un de trop est gardé : `finish` refuse alors le fichier, rien n'est écarté en silence.
    // Un mot de passe fait seulement d'espaces en est un : la valeur est reprise telle quelle.
    if !value.is_empty() && item.fields.len() <= MAX_PARTS {
        item.fields.push(Field { label: label.into(), ..Field::new(name, kind, value) });
    }
}

/// Anciens mots de passe, le plus récent d'abord. Dates remises au format du coffre, qui les compare.
fn history<'a>(out: &mut Imported, item: &mut Item, old: impl Iterator<Item = (&'a str, Option<time::OffsetDateTime>)>) {
    let mut all: Vec<_> = old.filter(|(value, _)| !value.is_empty()).collect();
    all.sort_by_key(|(_, until)| std::cmp::Reverse(*until));
    out.omitted += all.len().saturating_sub(HISTORY);
    item.history = all.into_iter().take(HISTORY).map(|(value, until)| Former { value: Zeroizing::new(value.into()), until: written(until) }).collect();
}

/// Cette application n'a pas d'archive : une étiquette garde la distinction.
fn mark_archived(item: &mut Item, archived: bool) {
    if archived {
        item.tags.push("Archivé".into());
    }
}

fn written(date: Option<time::OffsetDateTime>) -> String {
    date.and_then(|d| d.to_offset(time::UtcOffset::UTC).format(&Rfc3339).ok()).unwrap_or_default()
}

fn list<'a>(value: &'a Value, name: &str) -> impl Iterator<Item = &'a Value> {
    value[name].as_array().into_iter().flatten()
}

fn str_of<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_default()
}

fn too_much() -> Error {
    Error::invalid(format!("Trop de contenu pour un seul import ({MAX_ITEMS} fiches au plus) : l'exporter en plusieurs fois"))
}

/// Une fiche sans titre prend le nom du site, pour rester trouvable.
fn finish(out: &mut Imported, mut item: Item) -> Result<()> {
    if item.fields.len() > MAX_PARTS || item.tags.len() > MAX_PARTS {
        return Err(Error::invalid(format!("Fichier refusé : une fiche compte plus de {MAX_PARTS} champs ou étiquettes")));
    }
    out.weight += item.title.len() + item.notes.len() + item.tags.iter().map(String::len).sum::<usize>();
    out.weight += item.history.iter().map(|h| h.value.len()).sum::<usize>();
    out.weight += item.fields.iter().map(|f| f.label.len() + f.value.len()).sum::<usize>();
    if out.weight > MAX_WEIGHT || out.items.len() + out.skipped.len() >= MAX_ITEMS {
        return Err(too_much());
    }
    if item.title.trim().is_empty() {
        item.title = item.host().unwrap_or_else(|| "Sans titre".into());
    }
    if item.fields.is_empty() && item.notes.trim().is_empty() && item.history.is_empty() {
        out.skipped.push(item.title);
    } else {
        out.items.push(item);
    }
    Ok(())
}

fn table(text: &str) -> Result<Imported> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
    let headers = reader.headers().map_err(|_| Error::invalid("CSV illisible"))?;
    let wide = || Error::invalid(format!("CSV refusé : plus de {MAX_PARTS} colonnes"));
    if headers.len() > MAX_PARTS {
        return Err(wide());
    }
    let headers: Vec<String> = headers.iter().map(|h| fold(h.trim())).collect();
    let column = |names: &[&str]| headers.iter().position(|h| names.contains(&h.as_str()));
    let title = column(&["title", "name", "titre", "nom"]);
    let url = column(&["url", "urls", "login_uri", "website", "site", "web site"]);
    // Seules ces colonnes réunissent plusieurs adresses ; ailleurs, une virgule fait partie de l'adresse.
    let several = url.is_some_and(|i| ["urls", "login_uri"].contains(&headers[i].as_str()));
    let archived = column(&["archived"]);
    let username = column(&["username", "login_username", "user", "login", "identifiant", "utilisateur"]);
    let password = column(&["password", "login_password", "mot de passe"]);
    let notes = column(&["notes", "note", "extra", "notesplain"]);
    let totp = column(&["totp", "login_totp", "otpauth", "one-time password", "otp"]);
    let tags = column(&["tags", "folder", "grouping", "etiquettes"]);
    // Un dossier porte un seul nom, virgule comprise ; les autres colonnes sont des listes.
    let single = tags.is_some_and(|i| ["folder", "grouping"].contains(&headers[i].as_str()));
    let favorite = column(&["favorite", "fav"]);
    if password.is_none() && notes.is_none() {
        return Err(Error::invalid("CSV non reconnu : aucune colonne de mot de passe ou de note"));
    }
    let kind = column(&["type"]);
    let known = [title, url, username, password, notes, totp, tags];
    let mut out = Imported::default();
    for (line, record) in reader.records().enumerate() {
        let Ok(record) = record else {
            finish(&mut out, Item { title: format!("ligne {}", line + 2), ..Default::default() })?;
            continue;
        };
        if record.len() > MAX_PARTS {
            return Err(wide());
        }
        let cell = |index: Option<usize>| index.and_then(|i| record.get(i)).unwrap_or_default();
        let mut item = Item { title: cell(title).trim().into(), ..Default::default() };
        add(&mut item, "username", "text", "", cell(username));
        add(&mut item, "password", "secret", "", cell(password));
        for address in cell(url).split(|c| c == '\n' || (several && c == ',')).take(MAX_PARTS + 1) {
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
        item.tags = cell(tags).split(|c| !single && [',', ';'].contains(&c)).map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()).take(MAX_PARTS + 1).collect();
        item.favorite = favorite.is_some_and(|i| matches!(record.get(i), Some("1" | "true")));
        mark_archived(&mut item, matches!(cell(archived), "1" | "true"));
        item.kind = match cell(kind) {
            stated @ ("login" | "note") => stated,
            _ if item.fields.is_empty() => "note",
            _ => "login",
        }
        .into();
        finish(&mut out, item)?;
    }
    Ok(out)
}

fn bitwarden(text: &str) -> Result<Imported> {
    let read = crate::json::parse(text.as_bytes()).map(crate::json::Secret);
    let root = &read.as_ref().ok_or_else(|| Error::invalid("JSON illisible, ou trop de contenu pour un seul import"))?.0;
    if root["encrypted"] == true {
        return Err(Error::invalid("Export Bitwarden chiffré : refaire l'export au format JSON non chiffré"));
    }
    let entries = root["items"].as_array().ok_or_else(|| Error::invalid("JSON non reconnu : export Bitwarden attendu"))?;
    // Un export d'organisation range ses fiches dans des collections, une personne dans des dossiers.
    let folders: HashMap<&str, &str> =
        list(root, "folders").chain(list(root, "collections")).filter_map(|f| Some((f["id"].as_str()?, f["name"].as_str()?))).collect();
    let mut out = Imported::default();
    for entry in entries {
        // Un nom écrit une fois peut être cité mille fois par fiche : pesé avant d'être recopié.
        let cited = std::iter::once(&entry["folderId"]).chain(list(entry, "collectionIds"));
        let tags: Vec<&str> = cited.filter_map(|id| folders.get(id.as_str()?).copied()).take(MAX_PARTS + 1).collect();
        if out.weight + tags.iter().map(|t| t.len()).sum::<usize>() > MAX_WEIGHT {
            return Err(too_much());
        }
        let mut item = Item {
            title: str_of(entry, "name").into(),
            favorite: entry["favorite"] == true,
            notes: Zeroizing::new(str_of(entry, "notes").into()),
            tags: tags.into_iter().map(str::to_owned).collect(),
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
                out.omitted += list(login, "fido2Credentials").count();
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
                add(&mut item, "", "text", "Marque", str_of(card, "brand"));
                "card"
            }
            Some(5) => {
                add(&mut item, "private_key", "secret", "", str_of(&entry["sshKey"], "privateKey"));
                add(&mut item, "public_key", "text", "", str_of(&entry["sshKey"], "publicKey"));
                "key"
            }
            Some(4) => {
                out.omitted += bitwarden_identity(&mut item, &entry["identity"]);
                "identity"
            }
            kind => {
                // 2 : note. Un type plus récent garde ses notes et ses champs libres.
                out.omitted += usize::from(kind != Some(2));
                "note"
            }
        }
        .into();
        for field in entry["fields"].as_array().into_iter().flatten() {
            // Type 0 : texte. Masqué, booléen ou inconnu : traité comme secret.
            let kind = if field["type"] == 0 { "text" } else { "secret" };
            // Type 3 : renvoi à un autre champ de la fiche, sans valeur propre.
            out.omitted += usize::from(field["type"] == 3 || !(field["value"].is_string() || field["value"].is_null()));
            add(&mut item, "", kind, str_of(field, "name"), str_of(field, "value"));
        }
        out.attachments += entry["attachments"].as_array().map_or(0, Vec::len);
        mark_archived(&mut item, entry["archivedDate"].is_string());
        let old = list(entry, "passwordHistory");
        history(&mut out, &mut item, old.map(|h| (str_of(h, "password"), time::OffsetDateTime::parse(str_of(h, "lastUsedDate"), &Rfc3339).ok())));
        finish(&mut out, item)?;
    }
    Ok(out)
}

/// Rend le nombre de valeurs qui n'ont pas pu être reprises.
fn bitwarden_identity(item: &mut Item, identity: &Value) -> usize {
    const NAMES: [(&str, &str, &str, &str); 11] = [
        ("title", "", "text", "Civilité"),
        ("firstName", "first_name", "text", ""),
        ("middleName", "", "text", "Deuxième prénom"),
        ("lastName", "last_name", "text", ""),
        ("email", "email", "text", ""),
        ("phone", "phone", "text", ""),
        ("company", "company", "text", ""),
        ("username", "username", "text", ""),
        ("ssn", "ssn", "secret", ""),
        ("passportNumber", "passport_number", "secret", ""),
        ("licenseNumber", "license_number", "secret", ""),
    ];
    const ADDRESS: [&str; 7] = ["address1", "address2", "address3", "postalCode", "city", "state", "country"];
    for (from, name, kind, label) in NAMES {
        add(item, name, kind, label, str_of(identity, from));
    }
    let town = format!("{} {}", str_of(identity, "postalCode"), str_of(identity, "city"));
    let lines = [str_of(identity, "address1"), str_of(identity, "address2"), str_of(identity, "address3"), town.trim(), str_of(identity, "state"), str_of(identity, "country")];
    add(item, "address", "text", "", &lines.into_iter().filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n"));
    // Présent, mais ni texte ni vide : annoncé comme les champs libres.
    let odd = |v: &&Value| !(v.is_string() || v.is_null());
    let lost = identity.as_object().map_or(0, |o| o.values().filter(odd).count());
    // Un champ ajouté depuis par Bitwarden : gardé sous son nom, masqué faute de savoir ce qu'il contient.
    for (name, value) in identity.as_object().into_iter().flatten() {
        if !ADDRESS.contains(&name.as_str()) && !NAMES.iter().any(|(from, ..)| from == name) {
            add(item, "", "secret", name, value.as_str().unwrap_or_default());
        }
    }
    lost
}

/// Catégories de 1Password. Une catégorie inconnue devient un identifiant : tous ses champs sont gardés.
fn category(code: &str) -> &'static str {
    match code {
        "002" => "card",
        "003" | "006" => "note",
        "004" => "identity",
        "100" => "software",
        "101" => "bank",
        "102" => "database",
        "103" | "104" => "driver",
        "105" | "107" => "membership",
        "106" => "passport",
        "108" | "113" => "medical",
        "109" => "wifi",
        "110" => "server",
        "111" => "email",
        "112" => "api",
        "114" => "key",
        "115" => "crypto",
        _ => "login",
    }
}

/// Formes de 1Password affichables ; toute autre est masquée.
const SHOWN: [&str; 9] = ["string", "email", "phone", "date", "monthYear", "address", "menu", "gender", "creditCardType"];

/// Champs de 1Password qui ont leur équivalent : nom et forme. Les autres gardent leur libellé.
fn equivalent(kind: &str, id: &str) -> Option<(&'static str, &'static str)> {
    Some(match (kind, id) {
        ("card", "cardholder") => ("holder", "text"),
        ("card", "cvv") => ("cvv", "secret"),
        ("card" | "membership", "pin") | ("bank", "telephonePin") => ("pin", "secret"),
        ("card", "expiry") | ("membership" | "driver" | "passport", "expiry_date") | ("api" | "driver", "expires") => ("expiry", "text"),
        ("identity", "firstname") => ("first_name", "text"),
        ("identity", "lastname") => ("last_name", "text"),
        ("identity" | "driver" | "passport", "birthdate") => ("birthdate", "text"),
        ("identity", "company") => ("company", "text"),
        // Réponse à une question secrète : elle ouvre un compte autant qu'un mot de passe.
        ("identity", "remindera") => ("", "secret"),
        ("identity", "jobtitle") => ("job", "text"),
        ("identity" | "driver", "address") => ("address", "text"),
        ("identity", "defphone" | "cellphone") | ("bank", "branchPhone") => ("phone", "text"),
        ("identity", "email") | ("software", "reg_email") => ("email", "text"),
        ("identity" | "server" | "database" | "api", "username") | ("email", "pop_username") => ("username", "text"),
        ("server" | "database", "password") | ("email", "pop_password") | ("wifi", "wireless_password") => ("password", "secret"),
        ("server", "url") | ("database", "hostname") => ("host", "text"),
        ("api", "hostname") => ("url", "url"),
        ("database", "database_type") => ("engine", "text"),
        ("database", "port") => ("port", "text"),
        ("database", "database") => ("database", "text"),
        ("bank", "bankName") => ("bank", "text"),
        ("bank", "owner") | ("software", "reg_name") => ("holder", "text"),
        ("driver" | "passport", "fullname") | ("driver", "name") | ("membership", "member_name") => ("holder", "text"),
        ("bank", "iban") => ("iban", "secret"),
        ("bank", "swift") => ("bic", "text"),
        // Sans équivalent, mais ils valent un IBAN : gardés sous leur libellé, et masqués.
        ("bank", "accountNo" | "routingNo") => ("", "secret"),
        ("driver" | "passport", "number") => ("number", "secret"),
        ("driver", "class") => ("classes", "text"),
        ("passport", "nationality") => ("nationality", "text"),
        ("passport", "birthplace") => ("birthplace", "text"),
        ("passport", "issue_date") => ("issued", "text"),
        ("passport", "issuing_authority") => ("authority", "text"),
        ("medical", "name" | "patient") => ("holder", "text"),
        ("medical", "number") => ("ssn", "secret"),
        ("medical", "healthcareprofessional") => ("doctor", "text"),
        ("membership", "org_name" | "company_name") => ("organisation", "text"),
        ("membership", "membership_no" | "member_id") => ("member_number", "text"),
        ("wifi", "network_name") => ("ssid", "text"),
        ("wifi", "wireless_security") => ("security", "text"),
        ("email", "pop_server") => ("imap", "text"),
        ("email", "smtp_server") => ("smtp", "text"),
        ("software", "reg_code") => ("license_key", "secret"),
        ("software", "product_version") => ("version", "text"),
        ("api", "credential") => ("api_key", "secret"),
        ("crypto", "recoveryPhrase") => ("seed_phrase", "secret"),
        ("crypto", "password") => ("password", "secret"),
        ("crypto", "walletAddress") => ("wallet_address", "text"),
        _ => return None,
    })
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
    let read = crate::json::parse(data.as_bytes()).map(crate::json::Secret);
    let root = &read.as_ref().ok_or_else(bad)?.0;
    let mut out = Imported::default();
    let accounts = root["accounts"].as_array().ok_or_else(bad)?;
    // Plusieurs coffres deviennent des étiquettes ; un seul n'apprend rien.
    let several = accounts.iter().flat_map(|a| list(a, "vaults")).nth(1).is_some();
    for vault in accounts.iter().flat_map(|a| list(a, "vaults")) {
        let name = str_of(&vault["attrs"], "name");
        for entry in list(vault, "items") {
            let mut item = one_password_item(&mut out, entry);
            if several && !name.is_empty() && !item.tags.iter().any(|t| t == name) {
                item.tags.push(name.into());
            }
            finish(&mut out, item)?;
            let files = entry["details"]["sections"].as_array().into_iter().flatten();
            out.attachments += usize::from(entry["details"]["documentAttributes"].is_object())
                + files.flat_map(|s| s["fields"].as_array().into_iter().flatten()).filter(|f| f["value"]["file"].is_object()).count();
        }
    }
    Ok(out)
}

fn one_password_item(out: &mut Imported, entry: &Value) -> Item {
    let (overview, details) = (&entry["overview"], &entry["details"]);
    let mut item = Item {
        title: str_of(overview, "title").into(),
        favorite: entry["favIndex"].as_u64().unwrap_or(0) > 0,
        notes: Zeroizing::new(str_of(details, "notesPlain").into()),
        tags: overview["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(str::to_owned)).take(MAX_PARTS + 1).collect(),
        kind: category(str_of(entry, "categoryUuid")).into(),
        ..Default::default()
    };
    for field in details["loginFields"].as_array().into_iter().flatten() {
        match str_of(field, "designation") {
            "username" => add(&mut item, "username", "text", "", str_of(field, "value")),
            "password" => add(&mut item, "password", "secret", "", str_of(field, "value")),
            // Autre champ du formulaire du site ; ni case à cocher, ni bouton, ni choix.
            _ if !["C", "B", "I", "S"].contains(&str_of(field, "fieldType")) => add(&mut item, "", "secret", str_of(field, "name"), str_of(field, "value")),
            _ => {}
        }
    }
    add(&mut item, "password", "secret", "", str_of(details, "password"));
    out.omitted += usize::from(details["passkey"].is_object());
    let old = list(details, "passwordHistory");
    history(out, &mut item, old.map(|h| (str_of(h, "value"), h["time"].as_i64().and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok()))));
    let urls = overview["urls"].as_array().filter(|u| !u.is_empty());
    match urls {
        // « website » est le libellé que 1Password met de lui-même.
        Some(urls) => urls.iter().for_each(|u| add(&mut item, "url", "url", Some(str_of(u, "label")).filter(|l| *l != "website").unwrap_or_default(), str_of(u, "url"))),
        None => add(&mut item, "url", "url", "", str_of(overview, "url")),
    }
    mark_archived(&mut item, str_of(entry, "state") == "archived");
    for section in details["sections"].as_array().into_iter().flatten() {
        // Recopié devant chaque champ : un titre démesuré multiplierait la mémoire demandée.
        let title: String = str_of(section, "title").chars().take(100).collect();
        out.omitted += usize::from(title.len() < str_of(section, "title").len());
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
                    // Dans l'ordre d'une enveloppe, puis ce qui serait inconnu.
                    const LINES: [&str; 5] = ["street", "zip", "city", "state", "country"];
                    let known = LINES.iter().filter_map(|name| object.get(*name));
                    let other = object.iter().filter(|(name, _)| !LINES.contains(&name.as_str())).map(|(_, v)| v);
                    known.chain(other).filter_map(Value::as_str).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ")
                }
                Value::Null => continue,
                Value::Object(_) => {
                    // Un fichier est déjà compté parmi les pièces jointes.
                    out.omitted += usize::from(kind != "file");
                    continue;
                }
                other => other.to_string(),
            };
            // Présent, mais sous une forme inconnue : une clé privée ne disparaît pas sans le dire.
            out.omitted += usize::from(shown.is_empty() && value.as_object().is_some_and(|o| o.values().any(|v| !v.is_null() && v != "")));
            let (name, shape) = match (kind.as_str(), str_of(field, "id")) {
                ("totp", _) => ("totp", "totp"),
                ("creditCardNumber", _) => ("number", "secret"),
                ("sshKey", _) => ("private_key", "secret"),
                (shape, id) => match equivalent(&item.kind, id) {
                    // Un même nom ne sert qu'une fois : le second garde son libellé, et reste masqué comme le premier.
                    Some((name, shape)) => (if item.field(name).is_none() { name } else { "" }, shape),
                    None if shape == "url" => ("", "url"),
                    None if SHOWN.contains(&shape) => ("", "text"),
                    None => ("", "secret"),
                },
            };
            // Masqué là-bas, ou sous une forme inconnue : masqué ici, même quand ce champ s'affiche d'ordinaire.
            let shape = if ["totp", "url"].contains(&kind.as_str()) || SHOWN.contains(&kind.as_str()) { shape } else { "secret" };
            // Gardé même pour un champ reconnu : deux codes à usage unique ne se distinguent que par lui.
            let label = match (title.as_str(), label) {
                ("", label) => label.to_owned(),
                (title, "") => title.to_owned(),
                (title, label) => format!("{title} : {label}"),
            };
            if kind == "sshKey" {
                let public = if label.is_empty() { String::new() } else { format!("Clé publique ({label})") };
                add(&mut item, "public_key", "text", &public, str_of(&value["metadata"], "publicKey"));
            }
            add(&mut item, name, shape, &label, &shown);
        }
    }
    item
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn cle_ssh_de_1password_avec_sa_cle_publique() {
        let entry = serde_json::json!({"categoryUuid": "114", "overview": {"title": "Serveur"}, "details": {"sections": [{"fields": [
            {"title": "clé", "value": {"sshKey": {"privateKey": "PRIVEE", "metadata": {"publicKey": "ssh-ed25519 AAAA", "fingerprint": "SHA256:x"}}}}]}]}});
        let item = one_password_item(&mut Imported::default(), &entry);
        assert_eq!((item.field("private_key"), item.field("public_key"), item.fields.len()), (Some("PRIVEE"), Some("ssh-ed25519 AAAA"), 2));
        let shown: Vec<_> = item.fields.iter().map(|f| (f.label.as_str(), f.is_secret())).collect();
        assert_eq!(shown, [("Clé publique (clé)", false), ("clé", true)]);
    }

    #[test]
    fn codes_de_1password_distingues_par_leur_libelle() {
        let code = |title: &str, secret: &str| serde_json::json!({"title": title, "value": {"totp": secret}});
        let entry = serde_json::json!({"overview": {"title": "Console"}, "details": {"sections": [
            {"title": "", "fields": [code("Production", "GEZDGNBV")]}, {"title": "Secours", "fields": [code("Astreinte", "MFRGGZDF")]}]}});
        let item = one_password_item(&mut Imported::default(), &entry);
        let codes: Vec<_> = item.fields.iter().filter(|f| f.name == "totp").map(|f| (f.label.as_str(), f.value.as_str())).collect();
        assert_eq!(codes, [("Production", "GEZDGNBV"), ("Secours : Astreinte", "MFRGGZDF")]);
    }

    #[test]
    fn titre_de_section_coupe_annonce() {
        let read = |length: usize| {
            let entry = serde_json::json!({"overview": {"title": "Fiche"}, "details": {"sections": [{"title": "é".repeat(length), "fields": [{"title": "PIN", "value": {"string": "1"}}]}]}});
            let mut out = Imported::default();
            let item = one_password_item(&mut out, &entry);
            (item.fields[0].label.chars().count(), out.omitted)
        };
        assert_eq!((read(100), read(101)), ((106, 0), (106, 1)));
    }

    #[test]
    fn noms_de_dossiers_peses_avant_d_etre_recopies() {
        let file = |size: usize, cited: usize| {
            serde_json::json!({"encrypted": false, "collections": [{"id": "c", "name": "n".repeat(size)}],
                   "items": [{"type": 2, "name": "Note", "notes": "x", "collectionIds": vec!["c"; cited]}]}).to_string()
        };
        // Au-delà des deux bornes : c'est le poids, vérifié avant toute copie, qui doit refuser.
        let refused = read(file(200_000, MAX_PARTS + 1).as_bytes()).unwrap_err().to_string();
        assert!(refused.contains("Trop de contenu"), "{refused}");
        let refused = read(file(10, MAX_PARTS + 1).as_bytes()).unwrap_err().to_string();
        assert!(refused.contains("étiquettes"), "{refused}");
        assert_eq!(read(file(10, MAX_PARTS).as_bytes()).unwrap().items[0].tags.len(), MAX_PARTS);
    }

    #[test]
    fn csv_de_chrome_et_de_bitwarden() {
        let chrome = "\u{feff}name,url,username,password,note\nExemple,https://ex.fr,moi,\"a,\"\"b\"\"\",\n,https://www.sans-titre.fr/x,moi,p,\nVide,,,,\n";
        let out = read(chrome.as_bytes()).unwrap();
        assert_eq!(out.items.len(), 2);
        assert_eq!(out.items[0].field("password"), Some("a,\"b\""));
        assert_eq!(out.items[1].title, "sans-titre.fr");
        assert_eq!(out.skipped, ["Vide"]);
        // Une virgule fait partie de l'adresse, sauf dans une colonne qui en réunit plusieurs.
        let item = &read(b"name,url,username,password,archived\nCarte,\"https://ex.fr/a,b?c=1,2\",u,p,true\n").unwrap().items[0];
        assert_eq!((item.field("url"), item.fields.len(), item.tags.as_slice()), (Some("https://ex.fr/a,b?c=1,2"), 3, ["Archivé".to_owned()].as_slice()));
        let item = &read(b"name,username,password\nEspaces,u,\"  \"\n").unwrap().items[0];
        assert_eq!(item.field("password"), Some("  "), "un mot de passe fait d'espaces n'est pas vide");
        let bitwarden = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nPro,1,login,Banque,n,code: 12,0,\"https://a.fr,https://b.fr\",u,p,GEZDGNBV\n";
        let item = &read(bitwarden.as_bytes()).unwrap().items[0];
        assert_eq!((item.favorite, item.tags.as_slice(), item.field("totp")), (true, ["Pro".to_owned()].as_slice(), Some("GEZDGNBV")));
        assert_eq!(item.fields.iter().filter(|f| f.name == "url").count(), 2);
        // Le type annoncé l'emporte ; sans lui, il se déduit du contenu.
        let kinds = |head: &str, first: &str| {
            let text = format!("{head}name,notes,fields,login_username,login_password\n{first}Alarme,appeler le gardien,code: 12,,\n");
            let item = &read(text.as_bytes()).unwrap().items[0];
            (item.kind.clone(), item.fields.iter().any(|f| *f.value == *"code: 12"), item.notes.to_string())
        };
        for (head, first, kind) in [("type,", "note,", "note"), ("type,", "login,", "login"), ("type,", "autre,", "login"), ("", "", "login")] {
            assert_eq!(kinds(head, first), (kind.to_owned(), true, "appeler le gardien".to_owned()), "{first}");
        }
        let tags = |head: &str| read(format!("{head},name,username,password\n\"Clients, France; Direction\",Site,u,p\n").as_bytes()).unwrap().items[0].tags.clone();
        assert_eq!((tags("folder"), tags("tags").len()), (vec!["Clients, France; Direction".to_owned()], 3), "un dossier n'est pas une liste");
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

    /// Rien n'est écarté en silence : repris, ou compté pour que la personne garde l'ancien coffre.
    #[test]
    fn ce_qui_accompagne_une_fiche_est_repris_ou_annonce() {
        let former = |item: &Item| item.history.iter().map(|h| (h.value.to_string(), h.until.clone())).collect::<Vec<_>>();
        let pair = |value: &str, until: &str| (value.to_owned(), until.to_owned());
        let text = r#"{"collections":[{"id":"c","name":"Équipe"}],"items":[
          {"type":1,"name":"Site","collectionIds":["c"],"login":{"username":"u","password":"p","fido2Credentials":[{"credentialId":"x"}]},
           "passwordHistory":[{"lastUsedDate":"2023-01-02T03:04:05.000Z","password":"vieux"},{"lastUsedDate":"2024-01-02T05:04:05+02:00","password":"ancien"}]},
          {"type":3,"name":"Carte","archivedDate":"2025-01-01T00:00:00Z","card":{"number":"4","brand":"Visa"}},
          {"type":9,"name":"Futur","notes":"n"},
          {"type":2,"name":"Seulement un ancien","passwordHistory":[{"lastUsedDate":null,"password":"seul"}]}]}"#;
        let out = read(text.as_bytes()).unwrap();
        assert_eq!(former(&out.items[0]), [pair("ancien", "2024-01-02T03:04:05Z"), pair("vieux", "2023-01-02T03:04:05Z")]);
        assert_eq!((out.items[0].tags.as_slice(), out.items.len()), (["Équipe".to_owned()].as_slice(), 4));
        assert_eq!(out.items[1].tags, ["Archivé"]);
        assert!(out.items[1].fields.iter().any(|f| f.value.as_str() == "Visa"));
        assert_eq!(former(&out.items[3]), [pair("seul", "")]);
        assert_eq!(out.omitted, 2, "une clé d'accès et une fiche d'un type inconnu");

        let old: Vec<String> = (1..=25).map(|n| format!(r#"{{"value":"p{n}","time":{n}}}"#)).collect();
        let data = format!(r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"Privé"}},"items":[{{"categoryUuid":"001","state":"archived","overview":{{"title":"Site","urls":[{{"label":"website","url":"https://a.fr"}},{{"label":"secours","url":"https://b.fr"}}]}},"details":{{
            "loginFields":[{{"designation":"password","value":"p"}},{{"name":"code_client","value":"123","fieldType":"T"}},{{"name":"rester","value":"✓","fieldType":"C"}}],
            "passkey":{{"credentialId":"x"}},"passwordHistory":[{}],
            "sections":[{{"title":"Accès","fields":[{{"title":"PIN","value":{{"concealed":"12"}}}},{{"title":"lien","value":{{"inconnu":{{"a":1}}}}}},{{"title":"scan","value":{{"file":{{"fileName":"a"}}}}}}]}}]}}}}]}},{{"attrs":{{"name":"Travail"}},"items":[]}}]}}]}}"#, old.join(","));
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(data.as_bytes()).unwrap();
        let out = read(&zip.finish().unwrap().into_inner()).unwrap();
        let site = &out.items[0];
        assert_eq!((former(site).len(), &former(site)[0]), (20, &pair("p25", "1970-01-01T00:00:25Z")));
        assert_eq!(site.tags, ["Archivé", "Privé"]);
        assert_eq!(site.fields.iter().filter(|f| f.name == "url").map(|f| f.label.as_str()).collect::<Vec<_>>(), ["", "secours"]);
        assert_eq!(site.fields.iter().filter(|f| f.name.is_empty()).map(|f| (f.label.as_str(), f.value.as_str(), f.is_secret())).collect::<Vec<_>>(), [("code_client", "123", true), ("Accès : PIN", "12", true)]);
        assert_eq!((out.omitted, out.attachments), (5 + 2, 1), "cinq anciens mots de passe, une clé d'accès, un type inconnu");
    }

    /// Un numéro de pièce d'identité s'affiche masqué ; un renvoi ou une forme inconnue est annoncé.
    #[test]
    fn identite_masquee_et_valeurs_inconnues_annoncees() {
        let text = r#"{"items":[{"type":4,"name":"Moi","identity":{"firstName":"D","ssn":"1","passportNumber":"2","licenseNumber":"3","address1":"1 rue A","postalCode":"75001","city":"Paris","country":"FR","nouveau":"?","age":42},
          "fields":[{"name":"renvoi","type":3,"value":null,"linkedId":400},{"name":"vide","type":0,"value":null},{"name":"plein","type":0,"value":"v"}]}]}"#;
        let out = read(text.as_bytes()).unwrap();
        let hidden = |name: &str| out.items[0].fields.iter().find(|f| f.name == name || f.label == name).unwrap().is_secret();
        assert_eq!(["first_name", "ssn", "passport_number", "license_number", "nouveau", "plein"].map(hidden), [false, true, true, true, true, false]);
        assert_eq!((out.items[0].kind.as_str(), out.items[0].field("address")), ("identity", Some("1 rue A\n75001 Paris\nFR")));
        assert_eq!(out.items[0].fields.len(), 7, "rien en double, rien de perdu");
        assert_eq!(out.omitted, 2, "le renvoi et la valeur qui n'est pas un texte, pas le champ vide");

        let data = r#"{"accounts":[{"vaults":[{"attrs":{"name":"P"},"items":[{"categoryUuid":"114","overview":{"title":"Serveur"},"details":{"notesPlain":"n","sections":[{"title":"","fields":[
            {"title":"clé","value":{"sshKey":{"autreForme":"SECRET"}}},{"title":"courriel","value":{"email":{"adresse":"a@b.fr"}}},{"title":"vide","value":{"email":{"email_address":""}}},{"title":"bonne","value":{"sshKey":{"privateKey":"K"}}}]}]}}]}]}]}"#;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(data.as_bytes()).unwrap();
        let out = read(&zip.finish().unwrap().into_inner()).unwrap();
        assert_eq!((out.omitted, out.items[0].field("private_key")), (2, Some("K")), "une clé et un courriel de forme inconnue");
    }

    /// Chaque catégorie de 1Password arrive dans le formulaire du même type : un champ masqué à la saisie
    /// l'est aussi après un import, et rien ne se perd quand deux champs visent la même case.
    #[test]
    fn categories_de_1password_dans_les_bons_formulaires() {
        let screen = include_str!("../../app/ui/state.js");
        let forms = screen.split("export const TEMPLATES").nth(1).unwrap();
        let labels = screen.split("export const LABELS").nth(1).unwrap().split("};").next().unwrap();
        // « identifiant>case », puis « ! » si masqué ; sans case, le champ garde son libellé. Écrit ici
        // champ par champ pour ne rien déduire du code vérifié.
        let cases: [(&str, &str, &str); 17] = [
            ("002", "card", "cardholder>holder cvv>cvv! expiry>expiry pin>pin!"),
            ("004", "identity", "firstname>first_name lastname>last_name birthdate>birthdate company>company jobtitle>job address>address defphone>phone email>email username>username remindera>! inconnu>"),
            ("100", "software", "product_version>version reg_code>license_key! reg_name>holder reg_email>email"),
            ("101", "bank", "bankName>bank owner>holder iban>iban! swift>bic branchPhone>phone accountNo>! routingNo>! telephonePin>pin!"),
            ("102", "database", "database_type>engine hostname>host port>port database>database username>username password>password! sid>"),
            ("103", "driver", "fullname>holder number>number! class>classes birthdate>birthdate address>address expiry_date>expiry"),
            ("104", "driver", "name>holder number>number! expires>expiry state>"),
            ("105", "membership", "org_name>organisation member_name>holder membership_no>member_number pin>pin! expiry_date>expiry"),
            ("106", "passport", "fullname>holder number>number! nationality>nationality birthdate>birthdate birthplace>birthplace issue_date>issued expiry_date>expiry issuing_authority>authority"),
            ("107", "membership", "company_name>organisation member_id>member_number"),
            ("108", "medical", "name>holder number>ssn! healthcareprofessional>doctor"),
            ("109", "wifi", "network_name>ssid wireless_password>password! wireless_security>security"),
            ("110", "server", "url>host username>username password>password!"),
            ("111", "email", "pop_username>username pop_password>password! pop_server>imap smtp_server>smtp"),
            ("112", "api", "username>username credential>api_key! hostname>url expires>expiry"),
            ("115", "crypto", "recoveryPhrase>seed_phrase! walletAddress>wallet_address password>password!"),
            ("999", "login", "quelconque>"),
        ];
        for (code, kind, table) in cases {
            let ids: Vec<(&str, &str, bool)> = table.split(' ').map(|line| line.split_once('>').unwrap()).map(|(id, to)| (id, to.trim_end_matches('!'), to.ends_with('!'))).collect();
            // « string » : la forme que 1Password donne même à un numéro de passeport ou à un IBAN.
            // Tous en double : le second de chaque champ est aussi secret que le premier.
            let fields: Vec<_> = ids.iter().chain(&ids).map(|(id, ..)| serde_json::json!({"id": id, "title": format!("titre {id}"), "value": {"string": format!("valeur {id}")}})).collect();
            let entry = serde_json::json!({"categoryUuid": code, "overview": {"title": "Fiche"}, "details": {"sections": [{"fields": fields}]}});
            let item = one_password_item(&mut Imported::default(), &entry);
            assert_eq!((item.kind.as_str(), item.fields.len()), (kind, 2 * ids.len()), "{code}");
            for (n, (field, (id, name, hidden))) in item.fields.iter().zip(ids.iter().chain(&ids)).enumerate() {
                let expected = if n < ids.len() { *name } else { "" };
                assert_eq!((field.name.as_str(), field.is_secret()), (expected, *hidden), "{code}.{id}");
                assert_eq!(field.label, format!("titre {id}"), "{code} : un champ se reconnaît à son libellé");
            }
            let form = forms.split(&format!("  {kind}: \"")).nth(1).unwrap().split('"').next().unwrap();
            for field in item.fields.iter().filter(|f| !f.name.is_empty()) {
                assert!(labels.contains(&format!(" {}: \"", field.name)), "{} n'a pas de libellé", field.name);
                assert_eq!(item.fields.iter().filter(|f| f.name == field.name).count(), 1, "{code}.{}", field.name);
                let planned = form.split(' ').find(|n| n.trim_end_matches('!') == field.name);
                // Hors du formulaire de saisie, mais connus de tous les types.
                assert!(planned.is_some() || ["username", "password", "pin", "address"].contains(&field.name.as_str()), "{code}.{} : aucune case", field.name);
                assert!(planned.is_none_or(|p| field.is_secret() == p.ends_with('!')), "{code}.{}", field.name);
            }
        }
        let known = |code: &str, id: &str, name: &str| {
            let entry = serde_json::json!({"categoryUuid": code, "details": {"sections": [{"fields": [{"id": id, "value": {"concealed": "v"}}]}]}});
            assert_eq!(one_password_item(&mut Imported::default(), &entry).field(name), Some("v"), "{code}.{id}");
        };
        // Le nom « password » porte l'historique, la santé et le générateur.
        for (code, id) in [("102", "password"), ("109", "wireless_password"), ("110", "password"), ("111", "pop_password")] {
            known(code, id, "password");
        }
        known("112", "credential", "api_key");
        // Une forme que cette version ne connaît pas est masquée.
        let entry = serde_json::json!({"categoryUuid": "001", "details": {"sections": [{"fields": [{"id": "x", "value": {"futur": "v"}}]}]}});
        assert!(one_password_item(&mut Imported::default(), &entry).fields[0].is_secret());
        // Même exportée sous la forme d'un lien, l'adresse d'un serveur est son hôte.
        let entry = serde_json::json!({"categoryUuid": "110", "details": {"sections": [{"fields": [{"id": "url", "value": {"url": "srv.test"}}, {"id": "x", "value": {"url": "https://a.fr"}}]}]}});
        let item = one_password_item(&mut Imported::default(), &entry);
        assert_eq!((item.field("host"), item.fields[1].kind.as_str()), (Some("srv.test"), "url"));

        // Masqué dans 1Password, ou numéro de compte : jamais affiché ici, quel que soit le champ.
        let entry = serde_json::json!({"categoryUuid": "101", "details": {"sections": [{"fields": [
            {"id": "owner", "value": {"concealed": "a"}}, {"id": "swift", "value": {"futur": "e"}}, {"id": "bankName", "value": {"string": "b"}},
            {"id": "accountNo", "title": "compte", "value": {"string": "c"}}, {"id": "routingNo", "title": "guichet", "value": {"string": "d"}},
            {"id": "branchAddress", "value": {"address": {"city": "Paris", "country": "fr", "street": "1 rue A", "zip": "75001", "autre": "bât. B"}}}]}]}});
        let item = one_password_item(&mut Imported::default(), &entry);
        assert_eq!(item.fields.iter().map(|f| (f.value.as_str(), f.is_secret())).collect::<Vec<_>>(),
            [("a", true), ("e", true), ("b", false), ("c", true), ("d", true), ("1 rue A, 75001, Paris, fr, bât. B", false)]);
        assert_eq!((item.fields[3].label.as_str(), item.fields[4].label.as_str()), ("compte", "guichet"));
    }

    /// Un nom écrit une fois dans le fichier est recopié dans chaque fiche : 1,5 Mio en demanderait 10 000.
    #[test]
    fn contenu_multiplie_refuse_avant_de_remplir_la_memoire() {
        let long = "d".repeat(1 << 20);
        let entry = r#"{"type":2,"name":"n","notes":"x","folderId":"f"},"#;
        let json = |name: &str, n: usize| {
            let entries = entry.repeat(n);
            format!(r#"{{"folders":[{{"id":"f","name":"{name}"}}],"items":[{}]}}"#, entries.trim_end_matches(','))
        };
        // Colonne inconnue au nom démesuré, reprise comme libellé de chaque ligne.
        let csv = |name: &str, n: usize| format!("name,password,{name}\n{}", "a,b,c\n".repeat(n));
        for text in [json(&long, 10_000), csv(&long, 10_000)] {
            assert!(text.len() < 2 << 20);
            let error = read(text.as_bytes()).expect_err("contenu multiplié accepté").to_string();
            assert!(error.contains("Trop de contenu"), "{error}");
        }
        // Témoins : les mêmes fichiers, avec un nom ordinaire, et le nombre de fiches à sa limite.
        assert_eq!(read(json("Perso", 20_000).as_bytes()).unwrap().items.len(), 20_000);
        assert_eq!(read(csv("pin", 10_000).as_bytes()).unwrap().items.len(), 10_000);
        assert!(read(json("Perso", 20_001).as_bytes()).is_err());
        for wide in [format!("name,url,password\na,\"{}\",p\n", "x\n".repeat(2000)), format!("name,password,tags\na,p,\"{}\"\n", "x,".repeat(2000)), format!("name,password\na,p{}\n", ",x".repeat(2000)), format!("name,password{}\na,p\n", ",x".repeat(2000))] {
            assert!(read(wide.as_bytes()).expect_err("fiche démesurée acceptée").to_string().contains(" plus de 1000 "));
        }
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
