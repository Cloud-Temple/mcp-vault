//! Contenu d'une fiche, tel qu'il est chiffré.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const KINDS: [&str; 4] = ["login", "note", "card", "key"];

/// `kind` et `Field::kind` restent des textes : une version plus récente du client peut en
/// ajouter, et celle-ci doit rendre la fiche intacte après une modification.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Item {
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub notes: Zeroizing<String>,
    /// Anciens mots de passe, le plus récent d'abord.
    #[serde(default)]
    pub history: Vec<Former>,
    #[serde(default)]
    pub updated_at: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Field {
    /// Nom connu (`username`, `password`, `url`, `totp`…) ou vide pour un champ libre.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub label: String,
    pub value: Zeroizing<String>,
    /// `text`, `url`, `secret` ou `totp` : les deux derniers sont masqués.
    pub kind: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Former {
    pub value: Zeroizing<String>,
    pub until: String,
}

const HISTORY: usize = 20;

impl Field {
    pub fn new(name: &str, kind: &str, value: impl Into<String>) -> Self {
        Self { name: name.into(), kind: kind.into(), value: Zeroizing::new(value.into()), ..Default::default() }
    }

    /// Masqué : tout ce qui n'est pas explicitement affichable, donc aussi un type inconnu.
    pub fn is_secret(&self) -> bool {
        !matches!(self.kind.as_str(), "text" | "url")
    }
}

impl Item {
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|f| f.name == name && !f.value.is_empty()).map(|f| f.value.as_str())
    }

    /// Prépare l'enregistrement : garde les mots de passe remplacés par rapport à `before`.
    pub fn succeed(&mut self, before: Option<&Item>, now: &str) {
        self.updated_at = now.into();
        let Some(before) = before else { return };
        self.history = before.history.clone();
        for old in before.fields.iter().filter(|f| f.name == "password" && !f.value.is_empty()) {
            if !self.fields.iter().any(|f| f.name == "password" && f.value == old.value) {
                self.history.insert(0, Former { value: old.value.clone(), until: now.into() });
            }
        }
        self.history.truncate(HISTORY);
    }

    /// Ligne secondaire de la liste ; jamais un secret, un numéro de carte est réduit.
    pub fn subtitle(&self) -> String {
        match self.kind.as_str() {
            "card" => match self.field("number") {
                Some(number) => {
                    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
                    let last: String = digits.iter().skip(digits.len().saturating_sub(4)).collect();
                    if digits.len() < 12 { String::new() } else { format!("•••• {last}") }
                }
                None => String::new(),
            },
            "note" => String::new(),
            _ => self
                .field("username")
                .or_else(|| self.field("url"))
                .or_else(|| self.fields.iter().find(|f| !f.is_secret() && !f.value.is_empty()).map(|f| f.value.as_str()))
                .unwrap_or_default()
                .into(),
        }
    }

    pub fn host(&self) -> Option<String> {
        let url = self.field("url")?;
        let parsed = url::Url::parse(url).or_else(|_| url::Url::parse(&format!("https://{url}"))).ok()?;
        parsed.host_str().map(|h| h.trim_start_matches("www.").to_owned())
    }

    /// Texte de recherche : titre, étiquettes et champs affichables, jamais une valeur masquée.
    pub fn search_text(&self) -> String {
        let shown = self.fields.iter().filter(|f| !f.is_secret()).map(|f| f.value.as_str());
        fold(&std::iter::once(self.title.as_str()).chain(self.tags.iter().map(String::as_str)).chain(shown).collect::<Vec<_>>().join("\n"))
    }
}

/// Minuscules et sans accents : « societe » trouve « Société ».
pub fn fold(text: &str) -> String {
    use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};
    text.nfkd().filter(|c| !is_combining_mark(*c)).flat_map(char::to_lowercase).collect()
}
