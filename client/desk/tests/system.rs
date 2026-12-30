//! Trousseau et presse-papiers RÉELS du poste. Ignorés par défaut : ils écrivent dans ceux de la
//! personne connectée. La CI les lance sur macOS, Windows et Linux (`--ignored`).

use mcp_vault_desk::{Clipboard, Keychain, SystemClipboard, SystemKeychain};

#[test]
#[ignore = "écrit dans le trousseau du poste"]
fn trousseau_du_systeme() {
    let name = format!("essai-{}", uuid::Uuid::new_v4());
    let chain = SystemKeychain;
    assert!(chain.get(&name).unwrap().is_none());
    // Taille réelle d'une entrée : clé de compte, jeton et accents.
    let value = format!("{{\"é\":\"{}\"}}", "x".repeat(300));
    chain.set(&name, &value).unwrap();
    let kept = chain.get(&name).unwrap();
    chain.set(&name, "remplacé").unwrap();
    let replaced = chain.get(&name).unwrap();
    chain.delete(&name).unwrap();
    assert_eq!(kept.unwrap().as_str(), value);
    assert_eq!(replaced.unwrap().as_str(), "remplacé");
    assert!(chain.get(&name).unwrap().is_none());
    chain.delete(&name).unwrap(); // déjà absente : pas une erreur
}

#[test]
#[ignore = "remplace le presse-papiers du poste"]
fn presse_papiers_du_systeme() {
    let read = || arboard::Clipboard::new().unwrap().get_text().unwrap_or_default();
    let board = SystemClipboard;
    board.copy("Mot-de-passe-d'essai-é").unwrap();
    assert_eq!(read(), "Mot-de-passe-d'essai-é");
    board.clear_if("autre chose");
    assert_eq!(read(), "Mot-de-passe-d'essai-é");
    board.clear_if("Mot-de-passe-d'essai-é");
    assert_eq!(read(), "");
}
