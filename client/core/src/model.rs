//! Contenu d'une fiche, tel qu'il est chiffré.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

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
    /// Versions que celle-ci remplace, la plus récente à la fin. Chiffrée avec le reste : c'est la
    /// preuve, que le serveur ne peut pas fabriquer, qu'une version disparue l'a été volontairement.
    #[serde(default)]
    pub replaces: Vec<Uuid>,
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

pub const HISTORY: usize = 20;

/// Au-delà, un poste resté absent pendant plus de 32 écritures sur une même fiche verra sa version
/// proposée alors qu'elle est bien remplacée : une question de trop, jamais une perte.
const REPLACED: usize = 32;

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

    /// Les deux fiches ne diffèrent que par ce que l'historique sait garder.
    pub fn same_but_passwords(&self, other: &Self) -> bool {
        let rest = |item: &Self| {
            let mut item = item.clone();
            item.fields.retain(|f| f.name != "password");
            (item.history, item.replaces, item.updated_at) = (Vec::new(), Vec::new(), String::new());
            item
        };
        rest(self) == rest(other)
    }

    /// Prépare l'enregistrement : garde les mots de passe remplacés par rapport à `before`.
    pub fn succeed(&mut self, before: Option<&Item>, now: &str) {
        self.updated_at = now.into();
        if let Some(before) = before {
            let own = self.history.clone();
            self.absorb(before, now, &own);
        }
    }

    /// Reprend les mots de passe d'une version que celle-ci remplace : l'actuel et les anciens, dans la
    /// limite de `HISTORY`. Rend `false` si l'un d'eux n'y a pas trouvé place alors qu'une seule des
    /// deux versions le connaissait (`own` : l'historique d'origine de celle-ci). Ceux que les deux connaissent vieillissent comme à chaque modification.
    /// Aucune date n'en décide : l'horloge d'un poste peut reculer.
    pub fn absorb(&mut self, other: &Item, now: &str, own: &[Former]) -> bool {
        let known = |list: &[Former], value: &str| list.iter().any(|h| h.value.as_str() == value);
        let mut all = other.history.clone();
        all.append(&mut self.history);
        // Du plus récent au plus ancien : les dates sont au même format, en temps universel.
        all.sort_by(|a, b| b.until.cmp(&a.until));
        for old in other.fields.iter().filter(|f| f.name == "password" && !f.value.is_empty()) {
            if !self.fields.iter().any(|f| f.name == "password" && f.value == old.value) {
                // Jamais avant le précédent : après un recul de l'horloge, le plus récent serait effacé le premier.
                let until = all.first().map_or(now, |h| now.max(&h.until)).into();
                all.insert(0, Former { value: old.value.clone(), until });
            }
        }
        let mut whole = true;
        for former in all {
            if known(&self.history, &former.value) {
                continue;
            }
            if self.history.len() < HISTORY {
                self.history.push(former);
            } else {
                whole &= (known(own, &former.value) && known(&other.history, &former.value))
                    || self.fields.iter().any(|f| f.name == "password" && f.value == former.value);
            }
        }
        whole
    }

    /// Ajoute des versions remplacées, sans doublon et dans la limite prévue.
    pub fn replace(&mut self, ids: impl IntoIterator<Item = Uuid>) {
        for id in ids {
            self.replaces.retain(|known| *known != id);
            self.replaces.push(id);
        }
        self.replaces.drain(..self.replaces.len().saturating_sub(REPLACED));
    }

    /// Ligne secondaire de la liste ; jamais un secret, un numéro de carte est réduit.
    pub fn subtitle(&self) -> String {
        // Un champ rendu secret par la personne ne doit pas réapparaître dans la liste.
        let shown = |names: &[&str]| {
            let of = |name: &&str| self.fields.iter().find(|f| f.name == **name && !f.is_secret() && !f.value.is_empty());
            names.iter().find_map(of).map(|f| f.value.to_string()).unwrap_or_default()
        };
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
            "identity" => {
                format!("{} {}", shown(&["first_name"]), shown(&["last_name"])).trim().into()
            }
            "code" => shown(&["place"]),
            "membership" => shown(&["organisation"]),
            "bank" => shown(&["bank", "holder"]),
            "passport" | "id_card" | "driver" | "medical" => shown(&["holder"]),
            "server" | "database" | "certificate" => shown(&["host"]),
            "wifi" => shown(&["ssid"]),
            "email" => shown(&["email", "username"]),
            "software" => shown(&["version", "holder"]),
            "crypto" => shown(&["wallet_address"]),
            _ => match shown(&["username", "url"]) {
                found if !found.is_empty() => found,
                _ => self.fields.iter().find(|f| !f.is_secret() && !f.value.is_empty()).map(|f| f.value.to_string()).unwrap_or_default(),
            },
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

#[cfg(test)]
mod tests {
    use super::*;

    fn known(password: &str, history: &[(&str, &str)]) -> Item {
        let history = history.iter().map(|(v, until)| Former { value: Zeroizing::new((*v).into()), until: (*until).into() }).collect();
        Item { fields: vec![Field::new("password", "secret", password)], history, ..Default::default() }
    }

    /// La liste et la recherche s'affichent sans rien demander : aucune valeur masquée n'y passe, pour
    /// aucun type, même si la personne a masqué un champ d'ordinaire affiché.
    #[test]
    fn aucun_type_ne_montre_un_secret_dans_la_liste() {
        let screen = include_str!("../../app/ui/state.js");
        let forms = screen.split("export const TEMPLATES").nth(1).unwrap().split("}).map").next().unwrap();
        let mut seen = 0;
        for line in forms.lines().filter_map(|l| l.trim().strip_suffix("\",")) {
            let (kind, names) = line.split_once(": \"").unwrap();
            let fill = |hide_all: bool| Item {
                kind: kind.into(),
                fields: names.split(' ').filter(|n| !n.is_empty()).map(|n| {
                    let hidden = hide_all || n.ends_with('!');
                    Field::new(n.trim_end_matches('!'), if hidden { "secret" } else { "text" }, if hidden { "SECRET-123456789012" } else { "visible" })
                }).collect(),
                ..Default::default()
            };
            for item in [fill(false), fill(true)] {
                let subtitle = item.subtitle();
                assert!(!subtitle.contains("SECRET") && !item.search_text().contains("secret"), "{kind} : {subtitle}");
            }
            assert_eq!(fill(false).subtitle().is_empty(), ["note"].contains(&kind), "{kind} : une ligne qui aide à reconnaître la fiche");
            seen += 1;
        }
        assert_eq!(seen, 20);
    }

    /// Les dates viennent des postes : une horloge qui recule ne doit faire passer aucun mot de passe
    /// récent pour un ancien, ni lors d'un choix, ni lors d'une simple modification.
    #[test]
    fn horloge_reculee_sans_perte() {
        let day = |prefix: &str, n: usize, hour: usize| (format!("{prefix}{n:02}"), format!("2026-01-01T{hour:02}:{:02}:00Z", 30 - n));
        let of = |prefix: &str, hour: usize| {
            let own: Vec<_> = (0..14).map(|n| day(prefix, n, hour)).chain([("commun".to_owned(), "2026-01-01T10:30:00Z".to_owned())]).collect();
            known(&format!("{prefix} actuel"), &own.iter().map(|(v, u)| (v.as_str(), u.as_str())).collect::<Vec<_>>())
        };
        // A a reculé d'avant le dernier mot de passe commun ; B est à l'heure.
        let mut kept = of("B", 11);
        assert!(!kept.absorb(&of("A", 9), "2026-01-01T12:00:00Z", &of("B", 11).history), "des mots de passe de A ne tiennent pas : le dire");

        let mut item = known("p0", &[]);
        for n in 1..=30 {
            let mut next = known(&format!("p{n}"), &[]);
            next.history = item.history.clone();
            // Une heure de recul à la dixième modification.
            next.succeed(Some(&item), &format!("2026-01-01T{:02}:{n:02}:00Z", if n < 10 { 10 } else { 9 }));
            item = next;
        }
        let expected: Vec<String> = (10..30).rev().map(|n| format!("p{n}")).collect();
        assert_eq!(item.history.iter().map(|h| h.value.to_string()).collect::<Vec<_>>(), expected, "les vingt derniers, dans l'ordre");
    }
}
