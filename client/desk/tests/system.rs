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
    let board = SystemClipboard::default();
    board.copy("Mot-de-passe-d'essai-é").unwrap();
    assert_eq!(read(), "Mot-de-passe-d'essai-é");
    board.clear_if("autre chose").unwrap();
    assert_eq!(read(), "Mot-de-passe-d'essai-é");
    // Un autre programme doit pouvoir coller, pas seulement celui-ci.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let other = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "relu_par_un_autre_programme"])
        .env("MCPV_ATTENDU", "Mot-de-passe-d'essai-é")
        .status();
    assert!(other.unwrap().success());
    // Au retour de `copy`, la valeur est posée : la copie suivante la recouvre, jamais l'inverse.
    for i in 0..30 {
        board.copy(&format!("copie {i}")).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(read(), "copie 29");
    board.clear_if("copie 29").unwrap();
    assert_eq!(read(), "");
}

/// Lancé par l'essai précédent, dans un autre processus ; seul, il ne vérifie rien.
#[test]
#[ignore = "lancé par presse_papiers_du_systeme"]
fn relu_par_un_autre_programme() {
    if let Ok(expected) = std::env::var("MCPV_ATTENDU") {
        assert_eq!(arboard::Clipboard::new().unwrap().get_text().unwrap(), expected);
    }
}
