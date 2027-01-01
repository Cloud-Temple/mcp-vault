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
    /// Efface si le presse-papiers contient encore `text`. Réussit quand `text` n'y est plus ; échoue
    /// quand on ne peut pas le savoir, par exemple si une autre application l'occupe.
    fn clear_if(&self, text: &str) -> Result<()>;
}

#[derive(Default)]
pub struct SystemClipboard {
    /// Sous Linux, le contenu vit dans le programme qui l'a copié : il disparaîtrait avec cet objet.
    #[cfg(target_os = "linux")]
    kept: std::sync::Mutex<Option<arboard::Clipboard>>,
}

fn no_clipboard(error: arboard::Error) -> Error {
    Error::invalid(format!("Presse-papiers indisponible : {error}"))
}

impl Clipboard for SystemClipboard {
    /// Marqué confidentiel. Windows : ni historique, ni synchronisation. macOS : une demande que respectent les
    /// gestionnaires d'historique ; le presse-papiers universel peut tout de même passer sur un autre appareil.
    #[cfg(not(target_os = "linux"))]
    fn copy(&self, text: &str) -> Result<()> {
        let mut board = arboard::Clipboard::new().map_err(no_clipboard)?;
        #[cfg(target_os = "macos")]
        let set = arboard::SetExtApple::exclude_from_history(board.set());
        #[cfg(windows)]
        let set = arboard::SetExtWindows::exclude_from_monitoring(board.set());
        set.text(text).map_err(no_clipboard)
    }

    #[cfg(target_os = "linux")]
    fn copy(&self, text: &str) -> Result<()> {
        let mut kept = crate::hold(&self.kept);
        let mut board = kept.take().map_or_else(arboard::Clipboard::new, Ok).map_err(no_clipboard)?;
        arboard::SetExtLinux::exclude_from_history(board.set()).text(text).map_err(no_clipboard)?;
        // Sous Wayland, la pose finit sur un autre fil : seule une relecture prouve qu'elle a eu
        // lieu. Rendre la main avant laisserait cette copie recouvrir la suivante.
        for _ in 0..100 {
            if board.get_text().is_ok_and(|now| Zeroizing::new(now).as_str() == text) {
                *kept = Some(board);
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = board.clear();
        Err(Error::invalid("Presse-papiers indisponible : copie non confirmée"))
    }

    fn clear_if(&self, text: &str) -> Result<()> {
        let mut board = arboard::Clipboard::new().map_err(no_clipboard)?;
        match board.get_text().map(Zeroizing::new) {
            Ok(now) if now.as_str() == text => board.clear().map_err(no_clipboard),
            // Vide, ou autre chose qu'un texte.
            Ok(_) | Err(arboard::Error::ContentNotAvailable) => Ok(()),
            Err(busy) => Err(no_clipboard(busy)),
        }
    }
}

/// Suivi de la copie. Tout se lit et s'écrit sous un seul verrou, que la pose garde aussi.
#[derive(Default)]
pub(crate) struct Last {
    order: u64,
    /// Dernière valeur copiée, tant qu'elle n'est pas effacée.
    text: Option<Zeroizing<String>>,
}

pub(crate) type Copied = std::sync::Arc<std::sync::Mutex<Last>>;

/// Efface la dernière copie sans attendre son échéance. Faux si le presse-papiers est resté occupé.
pub(crate) fn clear_now(board: &dyn Clipboard, copied: &Copied) -> bool {
    let mut last = crate::hold(copied);
    for _ in 0..20 {
        let Some(text) = &last.text else { break };
        if board.clear_if(text).is_ok() {
            last.text = None;
        } else {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    last.text.is_none()
}

/// Une valeur copiée est-elle encore à effacer ?
pub(crate) fn pending(copied: &Copied) -> bool {
    crate::hold(copied).text.is_some()
}

/// Copie, puis efface plus tard sur un autre fil, sauf si une autre valeur a été copiée
/// entre-temps. Le verrou couvre la copie elle-même : la valeur suivie est toujours la dernière
/// posée, même quand deux copies se croisent. `allowed` est relu sous ce verrou : la demande a pu
/// attendre pendant que le coffre se verrouillait ou que le programme se fermait.
pub(crate) fn copy_for(board: std::sync::Arc<dyn Clipboard>, copied: &Copied, text: Zeroizing<String>, after: Duration, allowed: impl Fn() -> bool) -> Result<()> {
    let mine = {
        let mut last = crate::hold(copied);
        if !allowed() {
            return Err(Error::Locked);
        }
        board.copy(&text)?;
        last.order += 1;
        last.text = Some(text);
        last.order
    };
    let copied = copied.clone();
    std::thread::spawn(move || {
        std::thread::sleep(after);
        // Refusé, l'effacement est redemandé jusqu'à ce qu'il ait lieu : la valeur resterait collable.
        loop {
            let mut last = crate::hold(&copied);
            let Some(text) = last.text.as_ref().filter(|_| last.order == mine) else { return };
            if board.clear_if(text).is_ok() {
                last.text = None;
                return;
            }
            drop(last);
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    Ok(())
}
