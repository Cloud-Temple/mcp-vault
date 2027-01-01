//! Coffres de service : ceux des agents et des applications, lisibles par le serveur.
//!
//! Accès par un jeton MCP Vault ordinaire, donc dans la limite de ses droits. Rien n'est gardé
//! sur le poste : chaque lecture est demandée au serveur, et tracée par lui.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::enroll::brief;
use crate::error::{Error, Result};
use crate::model::Item;
use crate::remote::Remote;

/// Au-delà, la fenêtre mettrait trop longtemps à tout afficher : la réponse est refusée.
const MAX_ENTRIES: usize = 5000;
const MAX_FIELDS: usize = 500;
const MAX_SECRET: usize = 2 * 1024 * 1024;

fn listed<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let (mut count, mut long) = (0, false);
    names.for_each(|name| (count, long) = (count + 1, long || name.len() > 4096));
    if count > MAX_ENTRIES || long {
        return Err(Error::invalid(format!("Liste trop longue pour être affichée ici ({MAX_ENTRIES} noms au plus)")));
    }
    Ok(())
}

const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.');

#[derive(Debug, Serialize)]
pub struct ServiceVault {
    pub id: String,
    pub description: String,
}

pub struct Service<'a> {
    pub remote: &'a dyn Remote,
    pub token: &'a str,
}

/// Un segment vide, `.` ou `..` serait interprété en route et désignerait une autre adresse.
fn encode(path: &str) -> Result<String> {
    if path.split('/').any(|s| ["", ".", ".."].contains(&s)) {
        return Err(Error::invalid("Emplacement invalide"));
    }
    Ok(path.split('/').map(|s| utf8_percent_encode(s, SEGMENT).to_string()).collect::<Vec<_>>().join("/"))
}

impl Service<'_> {
    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> Result<Value> {
        let answer = self.remote.send(method, &format!("/admin/api/{route}"), Some(self.token), body.map(Value::to_string).as_deref())?;
        if (200..300).contains(&answer.status) && answer.body["status"] != "error" {
            return Ok(answer.body);
        }
        let message = match brief(&answer.body["message"]) {
            text if text.is_empty() => "Refus du serveur".to_owned(),
            text => text,
        };
        Err(match answer.status {
            401 => Error::Refused { status: 401, reason: "service_token".into(), message: "Jeton de service refusé ou expiré".into() },
            500.. | 429 => Error::Offline(message),
            status => Error::Refused { status, reason: "service".into(), message },
        })
    }

    pub fn vaults(&self) -> Result<Vec<ServiceVault>> {
        let answer = self.call("GET", "vaults", None)?;
        let mut out: Vec<ServiceVault> = answer["vaults"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| {
                Some(ServiceVault {
                    id: v["vault_id"].as_str()?.into(),
                    description: brief(&v["description"]),
                })
            })
            .collect();
        listed(out.iter().map(|v| v.id.as_str()))?;
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Un niveau : les dossiers se terminent par `/`.
    pub fn keys(&self, vault: &str, prefix: &str) -> Result<Vec<String>> {
        let query = if prefix.is_empty() { String::new() } else { format!("?prefix={}", utf8_percent_encode(prefix, SEGMENT)) };
        let answer = self.call("GET", &format!("vaults/{}/secrets{query}", encode(vault)?), None)?;
        let keys: Vec<String> = answer["keys"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_owned)).collect();
        listed(keys.iter().map(String::as_str))?;
        Ok(keys)
    }

    pub fn read(&self, vault: &str, path: &str) -> Result<Map<String, Value>> {
        let mut answer = self.call("GET", &format!("vaults/{}/secrets/{}", encode(vault)?, encode(path)?), None)?;
        match answer["data"].take() {
            Value::Object(data) if data.len() > MAX_FIELDS || data.iter().map(|(k, v)| k.len() + v.to_string().len()).sum::<usize>() > MAX_SECRET => {
                Err(Error::invalid("Secret trop volumineux pour être affiché ici"))
            }
            Value::Object(data) => Ok(data),
            _ => Err(Error::Offline("réponse illisible".into())),
        }
    }

    /// Copie une fiche personnelle. À partir de là, le serveur et tout jeton autorisé peuvent la lire.
    /// `create_only` : une copie ne remplace jamais un secret dont un agent dépend.
    pub fn copy(&self, vault: &str, path: &str, item: &Item) -> Result<()> {
        let (kind, data) = convert(item);
        self.call("POST", &format!("vaults/{}/secrets", encode(vault)?), Some(&json!({"path": path, "type": kind, "data": data, "create_only": true})))?;
        Ok(())
    }
}

/// Type et champs attendus par le serveur ; `custom` si la fiche n'entre dans aucun.
fn convert(item: &Item) -> (&'static str, Map<String, Value>) {
    let mut data = Map::new();
    let names: &[(&str, &str)] = match item.kind.as_str() {
        "card" => &[("number", "number"), ("expiry", "expiry"), ("cvv", "cvv"), ("holder", "cardholder")],
        "key" => &[("private_key", "private_key"), ("public_key", "public_key"), ("passphrase", "passphrase")],
        "login" => &[("username", "username"), ("password", "password"), ("url", "url"), ("totp", "totp_secret")],
        "api" => &[("api_key", "key"), ("api_secret", "secret"), ("url", "endpoint")],
        "server" => &[("host", "host"), ("port", "port"), ("username", "username"), ("password", "password"), ("private_key", "private_key")],
        "database" => &[("host", "host"), ("port", "port"), ("database", "database"), ("username", "username"), ("password", "password"), ("connection_string", "connection_string")],
        "certificate" => &[("certificate", "certificate"), ("private_key", "private_key"), ("chain", "chain"), ("expiry", "expiry")],
        "wifi" => &[("ssid", "ssid"), ("password", "password"), ("security", "security_type")],
        "identity" => &[("name", "name"), ("email", "email"), ("phone", "phone"), ("address", "address"), ("company", "company")],
        "crypto" => &[("seed_phrase", "seed_phrase"), ("private_key", "private_key"), ("wallet_address", "address")],
        _ => &[],
    };
    let notes = !item.notes.trim().is_empty();
    for field in item.fields.iter().filter(|f| !f.value.is_empty()) {
        let known = names.iter().find(|(from, _)| *from == field.name).map(|(_, to)| (*to).to_owned());
        // Un champ libre ne prend ni la place d'un champ du type, ni celle des notes.
        let free = known.is_none();
        let reserved = |key: &str| free && (names.iter().any(|(_, to)| *to == key) || (notes && key == "notes"));
        let mut key = known.unwrap_or_else(|| match (field.label.as_str(), field.name.as_str()) {
            ("", "") => "champ".into(),
            ("", name) => name.to_owned(),
            (label, _) => label.to_owned(),
        });
        // `_type` et les autres noms réservés du serveur commencent par un trait bas.
        key = key.trim_start_matches('_').to_owned();
        let base = key.clone();
        let mut n = 2;
        while data.contains_key(&key) || reserved(&key) {
            key = format!("{base} {n}");
            n += 1;
        }
        data.insert(key, Value::String(field.value.to_string()));
    }
    if item.kind == "identity" {
        // Le serveur veut un nom : celui de la personne, à défaut le titre de la fiche.
        let whole = [item.field("first_name"), item.field("last_name")].into_iter().flatten().collect::<Vec<_>>().join(" ");
        data.entry("name").or_insert(Value::String(if whole.is_empty() { item.title.clone() } else { whole }));
    }
    let has = |names: &[&str]| names.iter().all(|n| data.contains_key(*n));
    let kind = match item.kind.as_str() {
        "login" if has(&["username", "password"]) => "login",
        "login" if has(&["password"]) => "password",
        "card" if has(&["number", "expiry", "cvv"]) => "credit_card",
        "key" if has(&["private_key"]) => "ssh_key",
        "note" if data.is_empty() => "secure_note",
        "api" if has(&["key"]) => "api_key",
        "server" if has(&["host", "username"]) => "server",
        "database" if has(&["host", "username", "password"]) => "database",
        "certificate" if has(&["certificate", "private_key"]) => "certificate",
        "wifi" if has(&["ssid", "password"]) => "wifi",
        "identity" => "identity",
        "crypto" => "crypto_wallet",
        _ => "custom",
    };
    if notes {
        data.insert(if kind == "secure_note" { "content" } else { "notes" }.into(), Value::String(item.notes.to_string()));
    }
    (kind, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Field;

    #[test]
    fn conversion_vers_les_types_du_serveur() {
        let item = |kind: &str, fields: Vec<Field>| Item { kind: kind.into(), title: "t".into(), fields, ..Default::default() };
        let (kind, data) = convert(&item("login", vec![Field::new("username", "text", "u"), Field::new("password", "secret", "p"), Field::new("url", "url", "a"), Field::new("url", "url", "b")]));
        assert_eq!((kind, &data["url"], &data["url 2"]), ("login", &json!("a"), &json!("b")));
        assert_eq!(convert(&item("login", vec![Field::new("password", "secret", "p")])).0, "password");
        assert_eq!(convert(&item("card", vec![Field::new("number", "secret", "4")])).0, "custom");
        let free = Field { label: "_type".into(), ..Field::new("", "secret", "x") };
        assert!(!convert(&item("note", vec![free])).1.contains_key("_type"));
        // Des champs libres portant un nom déjà pris : rien n'est écrasé, rien ne change de rôle.
        let free = |label: &str| Field { label: label.into(), ..Field::new("", "text", "libre") };
        let mut login = item("login", vec![free("notes"), free("password"), Field::new("password", "secret", "vrai")]);
        login.notes = "texte".to_owned().into();
        let (_, data) = convert(&login);
        assert_eq!(Value::Object(data), json!({"notes": "texte", "notes 2": "libre", "password": "vrai", "password 2": "libre"}));
    }

    /// Un type du serveur exige ses champs : chaque fiche complète y entre, une fiche incomplète reste libre.
    #[test]
    fn chaque_type_du_serveur_recoit_ses_champs() {
        let cases: [(&str, &[&str], &str, &[&str]); 7] = [
            ("api", &["api_key", "api_secret", "url"], "api_key", &["key", "secret", "endpoint"]),
            ("server", &["host", "port", "username", "password"], "server", &["host", "port", "username", "password"]),
            ("database", &["engine", "host", "port", "database", "username", "password"], "database", &["engine", "host", "port", "database", "username", "password"]),
            ("certificate", &["host", "certificate", "private_key", "chain", "expiry"], "certificate", &["host", "certificate", "private_key", "chain", "expiry"]),
            ("wifi", &["ssid", "password", "security"], "wifi", &["ssid", "password", "security_type"]),
            ("crypto", &["seed_phrase", "wallet_address"], "crypto_wallet", &["seed_phrase", "address"]),
            ("bank", &["bank", "iban"], "custom", &["bank", "iban"]),
        ];
        for (kind, names, expected, keys) in cases {
            let fields: Vec<Field> = names.iter().map(|n| Field::new(n, "secret", format!("v-{n}"))).collect();
            let of = |fields: Vec<Field>| convert(&Item { kind: kind.into(), title: "t".into(), fields, ..Default::default() });
            let (found, data) = of(fields.clone());
            assert_eq!(found, expected);
            for (name, key) in names.iter().zip(keys) {
                assert_eq!(data[*key], json!(format!("v-{name}")), "{kind}.{name}");
            }
            assert_eq!(data.len(), names.len(), "{kind}");
            if !["crypto", "bank"].contains(&kind) {
                // Sans son dernier champ exigé, le serveur refuserait le type.
                let needed = if kind == "api" { "api_key" } else if kind == "certificate" { "private_key" } else if kind == "server" { "username" } else { "password" };
                assert_eq!(of(fields.into_iter().filter(|f| f.name != needed).collect()).0, "custom", "{kind} sans {needed}");
            }
        }
        let person = |fields: Vec<Field>| convert(&Item { kind: "identity".into(), title: "Moi".into(), fields, ..Default::default() });
        assert_eq!(person(vec![]).1["name"], "Moi", "le serveur exige un nom");
        let free = Field { label: "name".into(), ..Field::new("", "text", "libre") };
        let (_, data) = person(vec![free, Field::new("first_name", "text", "Ada"), Field::new("last_name", "text", "Lovelace")]);
        assert_eq!((&data["name"], &data["name 2"]), (&json!("Ada Lovelace"), &json!("libre")));
    }

    struct Fixed(Value);

    impl Remote for Fixed {
        fn send(&self, _: &str, _: &str, _: Option<&str>, _: Option<&str>) -> Result<crate::remote::Answer> {
            Ok(crate::remote::Answer { status: 200, body: self.0.clone() })
        }
    }

    /// 16 Mio de noms d'une lettre donneraient des millions d'éléments à construire dans la fenêtre.
    #[test]
    fn reponse_demesuree_refusee_avant_la_fenetre() {
        let ask = |body: Value| {
            let remote = Fixed(body);
            let service = Service { remote: &remote, token: "t" };
            (service.vaults().map(|v| v.len()), service.keys("v", "").map(|k| k.len()), service.read("v", "p").map(|d| d.len()))
        };
        let body = |count: usize, name: &str, value: &str| {
            let fields: Map<String, Value> = (0..count / 10).map(|i| (format!("{i}{name}"), json!(value))).collect();
            json!({"vaults": vec![json!({"vault_id": name, "description": "d".repeat(5000)}); count], "keys": vec![name; count], "data": fields})
        };
        let (vaults, keys, read) = ask(body(5000, "a", "b"));
        assert_eq!((vaults.unwrap(), keys.unwrap(), read.unwrap()), (5000, 5000, 500), "témoin : à la limite");
        for bad in [body(5010, "a", "b"), body(10, &"a".repeat(3 << 20), "b")] {
            let (vaults, keys, read) = ask(bad);
            assert!(vaults.is_err() && keys.is_err() && read.is_err());
        }
        assert!(ask(body(10, "a", &"b".repeat(3 << 20))).2.is_err());
    }

    #[test]
    fn un_chemin_ne_sort_pas_de_son_segment() {
        assert_eq!(encode("a b/c?d#e%2F").unwrap(), "a%20b/c%3Fd%23e%252F");
        for bad in ["..", "a/../b", "./a", "a//b", "a/", ""] {
            assert!(encode(bad).is_err(), "{bad}");
        }
        assert!(encode("a..b/.c").is_ok(), "témoin");
    }
}
