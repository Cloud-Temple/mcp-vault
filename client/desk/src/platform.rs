//! Ce que le poste fournit : trousseau et presse-papiers. Remplaçable pour les essais.

use std::time::Duration;

use mcp_vault_core::error::{Error, Result};
use mcp_vault_core::vault::{DeviceSecrets, KeyStore};
use zeroize::Zeroizing;

const SERVICE: &str = "com.cloud-temple.mcp-vault";

/// Textes gardés par le système : trousseau macOS, gestionnaire d'identification Windows,
/// Secret Service sous Linux.
pub trait Keychain: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>>;
    fn set(&self, name: &str, value: &str) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
}

pub struct SystemKeychain;

fn unavailable(error: keyring::Error) -> Error {
    // Pas de repli vers un fichier en clair : la personne doit savoir que son poste ne protège pas.
    Error::Storage(format!("trousseau du système indisponible ({error})"))
}

impl Keychain for SystemKeychain {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        match keyring::Entry::new(SERVICE, name).and_then(|e| e.get_password()) {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(unavailable(error)),
        }
    }

    fn set(&self, name: &str, value: &str) -> Result<()> {
        keyring::Entry::new(SERVICE, name).and_then(|e| e.set_password(value)).map_err(unavailable)
    }

    fn delete(&self, name: &str) -> Result<()> {
        match keyring::Entry::new(SERVICE, name).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(unavailable(error)),
        }
    }
}

/// Clé de compte et jeton d'appareil, dans une seule entrée du trousseau.
pub(crate) struct AccountStore(pub std::sync::Arc<dyn Keychain>);

const ACCOUNT: &str = "compte";

impl KeyStore for AccountStore {
    fn load(&self) -> Result<Option<DeviceSecrets>> {
        let Some(text) = self.0.get(ACCOUNT)? else { return Ok(None) };
        serde_json::from_str(&text).map(Some).map_err(|_| Error::Storage("entrée du trousseau illisible".into()))
    }

    fn save(&self, secrets: &DeviceSecrets) -> Result<()> {
        let text = Zeroizing::new(serde_json::to_string(secrets).expect("deux textes"));
        self.0.set(ACCOUNT, &text)?;
        // Relu : un trousseau qui accepte sans garder rendrait le coffre impossible à rouvrir.
        match self.0.get(ACCOUNT)? {
            Some(kept) if kept == text => Ok(()),
            _ => Err(Error::Storage("le trousseau du système n'a pas gardé la clé de compte".into())),
        }
    }

    fn clear(&self) -> Result<()> {
        self.0.delete(ACCOUNT)
    }
}

pub trait Clipboard: Send + Sync {
    fn copy(&self, text: &str) -> Result<()>;
    /// Efface seulement si le presse-papiers contient encore `text`.
    fn clear_if(&self, text: &str);
}

pub struct SystemClipboard;

fn no_clipboard(error: arboard::Error) -> Error {
    Error::invalid(format!("Presse-papiers indisponible : {error}"))
}

impl Clipboard for SystemClipboard {
    /// Marqué confidentiel : ni historique, ni synchronisation entre appareils.
    fn copy(&self, text: &str) -> Result<()> {
        let mut board = arboard::Clipboard::new().map_err(no_clipboard)?;
        #[cfg(target_os = "macos")]
        let set = arboard::SetExtApple::exclude_from_history(board.set());
        #[cfg(windows)]
        let set = arboard::SetExtWindows::exclude_from_monitoring(board.set());
        #[cfg(target_os = "linux")]
        {
            // Sous Linux, le contenu vit dans le programme qui l'a copié : il est servi par un
            // fil qui s'arrête dès qu'un autre programme copie autre chose.
            use arboard::SetExtLinux;
            let text = Zeroizing::new(text.to_owned());
            std::thread::spawn(move || drop(board.set().exclude_from_history().wait().text(text.as_str())));
            std::thread::sleep(Duration::from_millis(50));
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        set.text(text).map_err(no_clipboard)
    }

    fn clear_if(&self, text: &str) {
        if let Ok(mut board) = arboard::Clipboard::new() {
            if board.get_text().is_ok_and(|now| Zeroizing::new(now).as_str() == text) {
                let _ = board.clear();
            }
        }
    }
}

/// Efface plus tard, sur un autre fil.
pub(crate) fn clear_later(board: std::sync::Arc<dyn Clipboard>, text: Zeroizing<String>, after: Duration) {
    std::thread::spawn(move || {
        std::thread::sleep(after);
        board.clear_if(&text);
    });
}
