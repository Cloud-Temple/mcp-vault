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

fn encode(path: &str) -> String {
    path.split('/').map(|s| utf8_percent_encode(s, SEGMENT).to_string()).collect::<Vec<_>>().join("/")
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
                    description: v["description"].as_str().unwrap_or_default().into(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Un niveau : les dossiers se terminent par `/`.
    pub fn keys(&self, vault: &str, prefix: &str) -> Result<Vec<String>> {
        let query = if prefix.is_empty() { String::new() } else { format!("?prefix={}", utf8_percent_encode(prefix, SEGMENT)) };
        let answer = self.call("GET", &format!("vaults/{}/secrets{query}", encode(vault)), None)?;
        Ok(answer["keys"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_owned)).collect())
    }

    pub fn read(&self, vault: &str, path: &str) -> Result<Map<String, Value>> {
        let mut answer = self.call("GET", &format!("vaults/{}/secrets/{}", encode(vault), encode(path)), None)?;
        match answer["data"].take() {
            Value::Object(data) => Ok(data),
            _ => Err(Error::Offline("réponse illisible".into())),
        }
    }

    /// Copie une fiche personnelle. À partir de là, le serveur et tout jeton autorisé peuvent la lire.
    /// `create_only` : une copie ne remplace jamais un secret dont un agent dépend.
    pub fn copy(&self, vault: &str, path: &str, item: &Item) -> Result<()> {
        let (kind, data) = convert(item);
        self.call("POST", &format!("vaults/{}/secrets", encode(vault)), Some(&json!({"path": path, "type": kind, "data": data, "create_only": true})))?;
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
        _ => &[],
    };
    let notes = !item.notes.trim().is_empty();
    for field in item.fields.iter().filter(|f| !f.value.is_empty()) {
        let known = names.iter().find(|(from, _)| *from == field.name).map(|(_, to)| (*to).to_owned());
        // Un champ libre ne prend ni la place d'un champ du type, ni celle des notes.
        let free = known.is_none();
        let reserved = |key: &str| free && (names.iter().any(|(_, to)| *to == key) || (notes && key == "notes"));
        let mut key = known.unwrap_or_else(|| if field.label.is_empty() { "champ".into() } else { field.label.clone() });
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
    let has = |names: &[&str]| names.iter().all(|n| data.contains_key(*n));
    let kind = match item.kind.as_str() {
        "login" if has(&["username", "password"]) => "login",
        "login" if has(&["password"]) => "password",
        "card" if has(&["number", "expiry", "cvv"]) => "credit_card",
        "key" if has(&["private_key"]) => "ssh_key",
        "note" if data.is_empty() => "secure_note",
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

    #[test]
    fn un_chemin_ne_sort_pas_de_son_segment() {
        assert_eq!(encode("a b/c?d#e%2F"), "a%20b/c%3Fd%23e%252F");
    }
}
