//! Lecture d'un JSON venu d'ailleurs : serveur, fichier d'import, export d'un coffre.
//!
//! Un petit texte peut demander une mémoire démesurée : `{"":0}` tient en 7 octets et en occupe
//! près de 700 une fois lu. La place est donc estimée AVANT de construire quoi que ce soit.

use serde_json::Value;
use zeroize::Zeroize;

/// Efface les textes d'un JSON : les libérer ne suffit pas, leur contenu resterait dans la mémoire du programme.
pub fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(list) => list.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

/// JSON plein de secrets, effacé par quelque chemin qu'on le quitte.
pub struct Secret(pub Value);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Un coffre plein, ou un import de 20 000 fiches ordinaires, en demande moins de la moitié.
const BUDGET: usize = 512 * 1024 * 1024;

/// Majorants. Mesuré le 31/12/2026 avec un allocateur qui compte (serde_json 1.0.158, sept formes de
/// JSON) : un texte peut demander cent fois sa taille, et la mémoire reste sous ce qui est compté ici.
/// Un objet réserve onze places dès la première.
const OBJECT: usize = 750;
const ARRAY: usize = 150;
const ENTRY: usize = 150;

/// None : illisible, ou trop de valeurs pour être lu sans risque.
pub fn parse(text: &[u8]) -> Option<Value> {
    parse_within(text, BUDGET)
}

#[doc(hidden)]
pub fn parse_within(text: &[u8], budget: usize) -> Option<Value> {
    let (mut weight, mut quoted, mut escaped) = (0_usize, false, false);
    for byte in text {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            _ if quoted => {}
            b'{' => weight += OBJECT,
            b'[' => weight += ARRAY,
            b',' => weight += ENTRY,
            _ => {}
        }
        if weight > budget {
            return None;
        }
    }
    serde_json::from_slice(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuse_ce_qui_couterait_trop_cher_a_lire() {
        // Un Mio de petits objets en demanderait cent.
        for shape in [r#"{"":0}"#, "[0]", "0", r#""a""#, r#"{"a":{"a":0}}"#] {
            let text = format!("[{}]", vec![shape; (1 << 20) / shape.len()].join(","));
            assert!(parse_within(text.as_bytes(), 16 << 20).is_none(), "{shape}");
            assert!(parse(text.as_bytes()).is_some(), "témoin : {shape} se lit avec le vrai budget");
        }
        // Dans un texte, virgules, accolades et guillemets échappés ne coûtent rien.
        let note = format!(r#"{{"notes":"{}"}}"#, r#"{[,\\\"{,"#.repeat(100_000));
        assert!(parse_within(note.as_bytes(), 1000).is_some());
        // Un texte jamais refermé ne cache pas la suite : il est illisible.
        assert!(parse(br#"{"a":"b\"}"#).is_none());
    }

    /// Un coffre plein et un import à la limite doivent passer largement.
    #[test]
    fn un_contenu_legitime_tient_dans_le_budget() {
        let entry = r#"{"id":"i","folderId":"f","type":1,"reprompt":0,"name":"Site","notes":null,"favorite":false,"fields":[{"name":"a","value":"b","type":0},{"name":"a","value":"b","type":0}],"login":{"uris":[{"match":null,"uri":"https://a.fr"},{"match":null,"uri":"https://b.fr"}],"username":"u","password":"p","totp":null},"collectionIds":[],"passwordHistory":[{"lastUsedDate":"d","password":"p"}],"revisionDate":"d","creationDate":"d","deletedDate":null}"#;
        assert!(parse(format!("[{}]", vec![entry; 20_000].join(",")).as_bytes()).is_some());
        let version = r#"{"mutation_id":"m","parent_epoch":"e","parent_revision":1,"state":"live","generation":1,"wrapped_key":"k","content":"c","device_id":"d","created_at":"d"}"#;
        assert!(parse(format!("[{}]", vec![version; 60_000].join(",")).as_bytes()).is_some());
    }
}
