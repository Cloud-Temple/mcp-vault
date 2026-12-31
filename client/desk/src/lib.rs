//! Logique de l'application de bureau, sans fenêtre : une fonction, `Desk::invoke`.
//!
//! L'interface n'a pas d'autre accès. Elle reçoit les fiches avec leurs valeurs masquées et
//! demande chaque secret quand la personne veut le voir ; une copie ne passe pas par elle.
//! Seule exception : `edit`, qui rend une fiche entière pour la modifier.

mod platform;

use std::collections::hash_map::Entry;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use mcp_vault_core::crypto::KdfParameters;
use mcp_vault_core::enroll::{Account, Enrollment, Invitation};
use mcp_vault_core::error::{Error, Result};
use mcp_vault_core::generator::{self, Recipe};
use mcp_vault_core::import;
use mcp_vault_core::model::Item;
use mcp_vault_core::remote::{Http, Remote, normalize_server};
use mcp_vault_core::service::Service;
use mcp_vault_core::totp::Totp;
use mcp_vault_core::vault::{Opened, Vault};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub use platform::{Clipboard, Keychain, SystemClipboard, SystemKeychain};

const SERVICE_TOKEN: &str = "coffres-de-service";
/// Au-delà de cet écart entre deux battements, le poste a dormi.
const SLEEP: Duration = Duration::from_secs(45);
const SYNC_EVERY: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub lock_minutes: u32,
    pub clipboard_seconds: u32,
    /// `system`, `light` ou `dark`
    pub theme: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self { lock_minutes: 10, clipboard_seconds: 30, theme: "system".into() }
    }
}

impl Settings {
    fn check(&self) -> Result<()> {
        let sound = (1..=240).contains(&self.lock_minutes)
            && (5..=300).contains(&self.clipboard_seconds)
            && ["system", "light", "dark"].contains(&self.theme.as_str());
        if sound { Ok(()) } else { Err(Error::invalid("Réglage hors limites")) }
    }
}

/// Session dans laquelle une demande a été reçue.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ticket(u64);

pub struct Desk {
    folder: PathBuf,
    keychain: Arc<dyn Keychain>,
    clipboard: Arc<dyn Clipboard>,
    kdf: fn() -> mcp_vault_core::crypto::Result<KdfParameters>,
    vault: Mutex<Option<Arc<Vault>>>,
    enrollment: Mutex<Option<Enrollment>>,
    /// Dernier fichier lu, avec le numéro de l'aperçu montré à la personne.
    imported: Mutex<Option<(Uuid, Vec<Item>)>>,
    settings: Mutex<Settings>,
    clock: Mutex<Clock>,
    problem: Mutex<Option<Value>>,
    /// Dernière valeur copiée, à effacer si le programme se ferme avant l'heure.
    copied: platform::Copied,
    /// Augmente à chaque verrouillage. Une commande retient sa session au départ et la compare
    /// avant tout effet durable : un secret lu avant le verrouillage n'agit pas après.
    session: AtomicU64,
    /// Le programme se ferme : plus personne n'effacerait une copie ni ne verrait un effet.
    closing: AtomicBool,
    /// Fermeture retenue parce que le presse-papiers n'a pas pu être effacé.
    held: Mutex<Held>,
    /// Change à chaque connexion ou retrait du jeton de service : seule la dernière demande compte.
    service_turn: Mutex<u64>,
    /// Pendant l'oubli, que le trousseau peut faire attendre : l'état montré, celui d'un poste verrouillé.
    leaving: Mutex<Option<Value>>,
    /// Tenu pendant toute lecture ou tout ajout d'un import.
    importing: Mutex<()>,
}

/// Fermetures retenues. La suivante n'est accordée qu'une fois l'interface informée de celle-ci : un second
/// clic, donné pendant que la fenêtre semblait figée, n'accepte rien.
#[derive(Default)]
struct Held {
    since: Option<Instant>,
    count: u32,
    told: bool,
}

/// Interface muette depuis ce délai : la fenêtre ne doit pas devenir impossible à fermer.
const MUTE: Duration = Duration::from_secs(15);

struct Clock {
    active: Instant,
    /// Dernier passage de la surveillance, seule à l'écrire : une veille se lit dans l'écart.
    beat: SystemTime,
    synced: Option<Instant>,
}

/// Un verrou empoisonné par une panique garde des données cohérentes : on continue.
fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn failure(error: &Error) -> Value {
    json!({"code": error.code(), "message": error.to_string()})
}

fn arg<T: for<'a> Deserialize<'a>>(args: &Value, name: &str) -> Result<T> {
    T::deserialize(&args[name]).map_err(|_| Error::invalid(format!("Paramètre « {name} » invalide")))
}

fn secret(args: &Value, name: &str) -> Result<Zeroizing<String>> {
    arg::<String>(args, name).map(Zeroizing::new)
}

fn value(item: impl Serialize) -> Value {
    serde_json::to_value(item).expect("types internes toujours représentables en JSON")
}

/// Fiche pour l'affichage : les valeurs masquées sont remplacées par leur seule présence.
struct Digesting(Sha256);

impl std::io::Write for Digesting {
    fn write(&mut self, part: &[u8]) -> std::io::Result<usize> {
        self.0.update(part);
        Ok(part.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Efface les textes d'une demande une fois traitée : mot de passe maître, clé de compte, fiche, fichier.
pub fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(list) => list.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

fn masked(item: &Item) -> Value {
    let fields: Vec<Value> = item
        .fields
        .iter()
        .map(|f| {
            let hidden = f.is_secret();
            json!({"name": f.name, "label": f.label, "kind": f.kind, "secret": hidden,
                   "value": if hidden { "" } else { f.value.as_str() },
                   "strength": (f.name == "password").then(|| generator::strength(&f.value, &[&item.title]))})
        })
        .collect();
    json!({"kind": item.kind, "title": item.title, "favorite": item.favorite, "tags": item.tags, "fields": fields,
           "notes": item.notes.as_str(), "updated_at": item.updated_at,
           "history": item.history.iter().map(|h| h.until.as_str()).collect::<Vec<_>>()})
}

/// Mots attendus dans un mauvais choix : claviers français et noms de la maison.
const OBVIOUS: [&str; 9] = ["mcp", "vault", "coffre", "cloud", "temple", "motdepasse", "azertyuiop", "qsdfghjklm", "wxcvbn"];

impl Desk {
    pub fn new(folder: PathBuf, keychain: Arc<dyn Keychain>, clipboard: Arc<dyn Clipboard>) -> Result<Self> {
        std::fs::create_dir_all(&folder).map_err(|e| Error::Storage(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).map_err(|e| Error::Storage(e.to_string()))?;
        }
        let settings = std::fs::read(folder.join("reglages.json"))
            .ok()
            .and_then(|t| serde_json::from_slice::<Settings>(&t).ok())
            .filter(|s| s.check().is_ok())
            .unwrap_or_default();
        let desk = Self {
            folder,
            keychain,
            clipboard,
            kdf: KdfParameters::generate,
            vault: Mutex::new(None),
            enrollment: Mutex::new(None),
            imported: Mutex::new(None),
            settings: Mutex::new(settings),
            clock: Mutex::new(Clock { active: Instant::now(), beat: SystemTime::now(), synced: None }),
            problem: Mutex::new(None),
            copied: platform::Copied::default(),
            session: AtomicU64::new(0),
            closing: AtomicBool::new(false),
            held: Mutex::default(),
            service_turn: Mutex::new(0),
            leaving: Mutex::new(None),
            importing: Mutex::new(()),
        };
        desk.load()?;
        Ok(desk)
    }

    /// Dérivation rapide, pour les essais seulement.
    #[doc(hidden)]
    pub fn with_kdf(mut self, kdf: fn() -> mcp_vault_core::crypto::Result<KdfParameters>) -> Self {
        self.kdf = kdf;
        self
    }

    /// Force d'un mot de passe maître, sachant à qui il appartient. La jauge et le refus la partagent.
    fn master_strength(&self, master: &str, account: Option<&Account>) -> u8 {
        let known = account.map(|a| format!("{} {} {}", a.org_name, a.display_name, a.email.replace(['@', '.'], " "))).unwrap_or_default();
        let words: Vec<&str> = OBVIOUS.into_iter().chain(known.split_whitespace()).collect();
        let score = generator::strength(master, &words);
        // Une suite de mots attendus compte comme longue pour l'estimation, pas pour qui connaît la personne.
        let mut rest = master.to_lowercase();
        for word in &words {
            rest = rest.replace(&word.to_lowercase(), "");
        }
        let own = rest.chars().filter(|c| c.is_alphanumeric()).count();
        if master.chars().count() < 12 || own < 6 { score.min(2) } else { score }
    }

    fn check_master(&self, master: &str, account: Option<&Account>) -> Result<()> {
        if self.master_strength(master, account) < 3 {
            return Err(Error::invalid("Mot de passe maître trop facile à deviner : douze caractères au moins, par exemple quatre mots sans rapport"));
        }
        Ok(())
    }

    fn path(&self) -> PathBuf {
        self.folder.join("coffre.db")
    }

    fn load(&self) -> Result<()> {
        Vault::settle_forget(&self.path(), &platform::AccountStore(self.keychain.clone()))?;
        if let Some(account) = Vault::account_at(&self.path())? {
            *hold(&self.vault) = Some(Arc::new(self.read_vault(&account)?));
        }
        Ok(())
    }

    fn read_vault(&self, account: &Account) -> Result<Vault> {
        let store = platform::AccountStore(self.keychain.clone());
        Vault::load(&self.path(), Box::new(Http::new(&account.server)?), Box::new(store))
    }

    fn vault(&self) -> Result<Arc<Vault>> {
        hold(&self.vault).clone().ok_or_else(|| Error::invalid("Aucun compte sur ce poste"))
    }

    /// Verrouille un poste abandonné. À appeler toutes les quelques secondes, sur un fil qui ne
    /// fait QUE cela : aucun appel réseau ici, un serveur lent garderait sinon le coffre ouvert.
    pub fn tick(&self) -> bool {
        self.tick_at(Instant::now(), SystemTime::now())
    }

    /// La fenêtre peut-elle se fermer ? Non, une fois, si une valeur copiée n'a pas pu être effacée : la
    /// personne en est avertie. Redemander, c'est accepter de la laisser.
    pub fn may_close(&self) -> bool {
        let cleared = platform::clear_now(&*self.clipboard, &self.copied);
        let mut held = hold(&self.held);
        let insisted = held.since.is_some_and(|since| held.told || since.elapsed() > MUTE);
        if cleared || insisted {
            held.since = None;
            return true;
        }
        if held.since.is_none() {
            *held = Held { since: Some(Instant::now()), count: held.count + 1, told: false };
        }
        false
    }

    /// À la fermeture : le fil qui devait effacer la copie s'arrête avec le programme. Les demandes
    /// en cours sont périmées d'abord, pour qu'aucune n'agisse après ce passage.
    pub fn leave(&self) {
        self.closing.store(true, Ordering::SeqCst);
        platform::clear_now(&*self.clipboard, &self.copied);
    }

    /// Synchronise quand c'est l'heure, sur un autre fil que `tick`.
    pub fn sync_if_due(&self) -> bool {
        let Ok(vault) = self.vault() else { return false };
        let due = hold(&self.clock).synced.is_none_or(|t| t.elapsed() >= SYNC_EVERY);
        vault.is_unlocked() && due && { self.sync(&vault); true }
    }

    #[doc(hidden)]
    pub fn tick_at(&self, now: Instant, wall: SystemTime) -> bool {
        let slept = {
            let mut clock = hold(&self.clock);
            // Horloge murale : elle avance pendant la veille, contrairement à `Instant`.
            let gap = wall.duration_since(clock.beat).unwrap_or_default();
            clock.beat = wall;
            gap > SLEEP
        };
        if slept {
            // Coffre ouvert ou non : une ouverture commencée avant la veille n'aboutit pas après.
            // Avant de chercher le coffre, qu'une création peut être en train de poser.
            self.session.fetch_add(1, Ordering::SeqCst);
        }
        let Ok(vault) = self.vault() else { return false };
        if !vault.is_unlocked() {
            return false;
        }
        let limit = Duration::from_secs(60 * u64::from(hold(&self.settings).lock_minutes));
        let idle = now.saturating_duration_since(hold(&self.clock).active) >= limit;
        if idle || slept {
            self.lock_vault(&vault);
        }
        idle || slept
    }

    fn lock_vault(&self, vault: &Vault) {
        // D'abord la session : une copie qui attend son tour doit déjà la voir périmée.
        self.session.fetch_add(1, Ordering::SeqCst);
        vault.lock();
        *hold(&self.imported) = None;
    }

    /// Une panne de réseau n'est pas une erreur pour la personne : son travail est déjà gardé.
    fn sync(&self, vault: &Vault) {
        hold(&self.clock).synced = Some(Instant::now());
        let result = vault.sync();
        *hold(&self.problem) = match result {
            Ok(_) | Err(Error::Locked) => None,
            Err(error) => Some(failure(&error)),
        };
    }

    /// À prendre dès la réception d'une demande, avant de la confier à un autre fil : exécutée après une
    /// veille ou un verrouillage, elle serait sinon prise pour une demande faite depuis.
    pub fn ticket(&self) -> Ticket {
        Ticket(self.session.load(Ordering::SeqCst))
    }

    /// Reçue et exécutée aussitôt.
    pub fn invoke(&self, command: &str, args: &Value) -> std::result::Result<Value, Value> {
        self.invoke_as(self.ticket(), command, args)
    }

    /// Point d'entrée unique de l'interface.
    pub fn invoke_as(&self, ticket: Ticket, command: &str, args: &Value) -> std::result::Result<Value, Value> {
        // Lire l'état et verrouiller valent toujours.
        if ticket != self.ticket() && !matches!(command, "state" | "lock") {
            return Err(failure(&Error::Locked));
        }
        // Lectures que l'interface fait d'elle-même : elles ne prouvent pas une présence.
        if !matches!(command, "state" | "list" | "open" | "totp" | "branches" | "service_vaults") {
            hold(&self.clock).active = Instant::now();
        }
        self.run(ticket.0, command, args).map_err(|e| failure(&e))
    }

    fn still(&self, session: u64) -> bool {
        self.session.load(Ordering::SeqCst) == session && !self.closing.load(Ordering::SeqCst)
    }

    fn run(&self, session: u64, command: &str, args: &Value) -> Result<Value> {
        let id = || arg::<Uuid>(args, "id");
        Ok(match command {
            "state" => return self.state(),
            "active" => Value::Null,
            "settings" => {
                // Seuls les réglages nommés changent, sous le verrou : un écran qui montrait d'anciennes
                // valeurs ne les remet pas, et le fichier garde l'ordre des demandes.
                let mut held = hold(&self.settings);
                let mut next = value(&*held);
                let change: serde_json::Map<String, Value> = arg(args, "settings")?;
                next.as_object_mut().expect("structure simple").extend(change);
                let settings: Settings = arg(&json!({ "settings": next }), "settings")?;
                settings.check()?;
                let text = serde_json::to_vec_pretty(&settings).expect("réglages simples");
                std::fs::write(self.folder.join("reglages.json"), text).map_err(|e| Error::Storage(e.to_string()))?;
                *held = settings;
                next
            }

            "enroll" => return self.enroll(args),
            "enroll_create" => return self.enroll_create(session, &secret(args, "master")?),
            "enroll_join" => return self.enroll_join(session, &secret(args, "master")?, &secret(args, "account_key")?),

            "unlock" => {
                let vault = self.vault()?;
                vault.unlock_if(&secret(args, "master")?, || self.still(session))?;
                let mut clock = hold(&self.clock);
                (clock.active, clock.synced) = (Instant::now(), None);
                Value::Null
            }
            "lock" => {
                self.lock_vault(&*self.vault()?);
                Value::Null
            }
            "sync" => {
                self.sync(&*self.vault()?);
                return self.state();
            }
            "forget" => return self.forget(&arg::<String>(args, "confirm")?),

            "list" => value(self.vault()?.list(&arg::<String>(args, "query")?)?),
            "open" => {
                let (vault, id) = (self.vault()?, id()?);
                let opened = vault.get(id)?;
                let mut out = masked(&opened.item);
                out["tag"] = json!(opened.tag);
                out["trashed"] = json!(vault.list("")?.iter().any(|s| s.id == id && s.trashed));
                out
            }
            "edit" => value(self.vault()?.get(id()?)?),
            "add" => json!({ "id": self.vault()?.add(arg(args, "item")?)? }),
            "save" => {
                self.vault()?.save(id()?, &arg::<Opened>(args, "opened")?, arg(args, "item")?)?;
                Value::Null
            }
            "favorite" => {
                let (vault, id) = (self.vault()?, id()?);
                let opened = vault.get(id)?;
                let mut item = opened.item.clone();
                item.favorite = arg(args, "favorite")?;
                vault.save(id, &opened, item)?;
                Value::Null
            }
            "trash" => {
                self.vault()?.set_trashed(id()?, arg(args, "trashed")?)?;
                Value::Null
            }

            "reveal" => value(self.secret_of(args)?.as_str()),
            "copy" => self.copy(session, self.secret_of(args)?)?,
            "copy_text" => {
                if self.vault().is_ok_and(|v| !v.is_unlocked()) {
                    return Err(Error::Locked);
                }
                self.copy(session, secret(args, "text")?)?
            }
            "totp" => {
                let text = self.secret_of(args)?;
                let code = Totp::parse(&text).ok_or_else(|| Error::invalid("Code à usage unique illisible"))?;
                let (code, left) = code.at(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs());
                if args["copy"] == true { self.copy(session, Zeroizing::new(code))? } else { json!({"code": code, "left": left}) }
            }

            "branches" => {
                let found = self.vault()?.branches(id()?)?;
                found
                    .iter()
                    .map(|b| json!({"tag": b.tag, "trashed": b.trashed, "created_at": b.created_at, "this_device": b.this_device,
                                    "item": b.item.as_ref().map(masked), "differs": differences(found[0].item.as_ref(), b.item.as_ref())}))
                    .collect()
            }
            "resolve" => {
                let (vault, id, tag) = (self.vault()?, id()?, arg::<Uuid>(args, "tag")?);
                let chosen = vault.branches(id)?.into_iter().find(|b| b.tag == tag).ok_or_else(|| Error::invalid("Cette fiche vient de changer : relire les versions"))?;
                let item = chosen.item.ok_or_else(|| Error::invalid("Version illisible"))?;
                vault.resolve(id, item, chosen.trashed, &arg::<Vec<Uuid>>(args, "seen")?)?;
                Value::Null
            }
            "proposals" => self
                .vault()?
                .proposals()?
                .iter()
                .map(|p| json!({"id": p.id, "reason": p.reason, "created_at": p.created_at, "item": p.item.as_ref().map(masked)}))
                .collect(),
            "proposal_accept" => json!({ "id": self.vault()?.accept_proposal(arg(args, "proposal")?)? }),
            "proposal_dismiss" => {
                self.vault()?.dismiss_proposal(arg(args, "proposal")?)?;
                Value::Null
            }
            "notice_dismiss" => {
                self.vault()?.dismiss_notice(&arg::<String>(args, "notice")?)?;
                Value::Null
            }

            "health" => value(self.vault()?.health()?),
            "generate" => value(generator::generate(&arg::<Recipe>(args, "recipe")?).map_err(|_| Error::invalid("Longueur hors limites"))?.as_str()),
            "strength" => json!(generator::strength(&secret(args, "password")?, &[])),
            "master_strength" => {
                // `vault` est relâché avant `enrollment` : la création les prend dans l'autre ordre.
                let known = match self.vault() {
                    Ok(vault) => Some(vault.account()?),
                    Err(_) => hold(&self.enrollment).as_ref().and_then(|e| e.account().cloned()),
                };
                json!(self.master_strength(&secret(args, "password")?, known.as_ref()))
            }

            "devices" => self.vault()?.devices()?,
            "device_invite" => {
                let (link, expires_at) = self.vault()?.invite_device()?;
                json!({"link": link, "expires_at": expires_at})
            }
            "device_revoke" => {
                let vault = self.vault()?;
                let before = vault.key_generation()?;
                let confirmed = vault.revoke_device(id()?)?;
                // La clé du coffre est changée tout de suite, sans attendre le prochain passage.
                self.sync(&vault);
                json!({ "confirmed": confirmed, "rekeyed": hold(&self.problem).is_none() && vault.key_generation()? > before })
            }
            "account_key" => value(self.vault()?.account_key()?.as_str()),
            "change_password" => {
                let new = secret(args, "new")?;
                self.check_master(&new, Some(&self.vault()?.account()?))?;
                self.vault()?.change_password(&secret(args, "old")?, &new, (self.kdf)()?)?;
                Value::Null
            }

            "import_read" => return self.import_read(session, &secret(args, "data")?),
            "import_run" => return self.import_run(arg(args, "import")?),

            command if command.starts_with("service_") => return self.service(session, command, args),
            _ => return Err(Error::invalid("Commande inconnue")),
        })
    }

    fn state(&self) -> Result<Value> {
        let mut out = self.stage()?;
        // Sur tout écran, accueil compris : la copie survit au verrouillage et à l'oubli du poste.
        let mut held = hold(&self.held);
        let stuck = held.since.is_some() && platform::pending(&self.copied);
        held.told |= stuck;
        out["clipboard_stuck"] = json!(if stuck { held.count } else { 0 });
        Ok(out)
    }

    fn stage(&self) -> Result<Value> {
        let vault = hold(&self.vault).clone();
        let mut out = json!({"version": env!("CARGO_PKG_VERSION"), "settings": *hold(&self.settings), "stage": "welcome"});
        let Some(vault) = vault else { return Ok(hold(&self.leaving).clone().unwrap_or(out)) };
        let account = vault.account()?;
        out["stage"] = json!(if vault.is_unlocked() { "unlocked" } else { "locked" });
        out["account"] = present(&account)?;
        out["status"] = value(vault.status()?);
        out["stamp"] = json!(vault.stamp());
        out["problem"] = hold(&self.problem).clone().unwrap_or_default();
        Ok(out)
    }

    // ── Compte ───────────────────────────────────────────────────────────────

    fn enroll(&self, args: &Value) -> Result<Value> {
        if hold(&self.vault).is_some() {
            return Err(Error::invalid("Un compte est déjà enregistré sur ce poste"));
        }
        let link: String = arg(args, "link")?;
        let invitation = if link.trim().to_lowercase().starts_with("mcpvault:") {
            Invitation::parse(&link)?
        } else {
            Invitation { server: normalize_server(&arg::<String>(args, "server")?)?, code: link.trim().into(), escrow: None }
        };
        let remote = Http::new(&invitation.server)?;
        let mut slot = hold(&self.enrollment);
        // Même invitation rappelée après une panne : même poste, la réponse perdue est rendue.
        if slot.as_ref().is_none_or(|e| *e.invitation() != invitation) {
            *slot = Some(Enrollment::new(invitation, &arg::<String>(args, "device_name")?)?);
        }
        let enrollment = slot.as_mut().expect("créé ci-dessus");
        let checked = enrollment.escrow_was_checked();
        let (account, exists) = enrollment.send(&remote)?;
        Ok(json!({"account": present(account)?, "exists": exists, "escrow_checked": checked}))
    }

    fn enroll_create(&self, session: u64, master: &str) -> Result<Value> {
        let mut slot = hold(&self.enrollment);
        let enrollment = slot.as_mut().ok_or_else(|| Error::invalid("Enrôlement non commencé"))?;
        self.check_master(master, enrollment.account())?;
        let done = enrollment.create(master, (self.kdf)()?)?;
        let key = done.2.to_text();
        let vault = self.install(enrollment.token(), done)?;
        let opened = vault.unlock_if(master, || self.still(session));
        if opened.is_ok() {
            // Quelle que soit la réponse, le serveur a pu garder ces clés : le coffre reste ici, et le
            // dépôt reprend à la prochaine synchronisation. Seule la personne peut oublier ce poste.
            *hold(&self.problem) = vault.publish().err().map(|e| failure(&e));
        }
        *slot = None;
        // Retiré quand la personne dit l'avoir notée : une veille ou un arrêt peut sauter l'écran qui la montre.
        vault.remind("account_key")?;
        self.keep(session, vault, opened)?;
        Ok(json!({ "account_key": key.as_str() }))
    }

    fn enroll_join(&self, session: u64, master: &str, account_key: &str) -> Result<Value> {
        let mut slot = hold(&self.enrollment);
        let enrollment = slot.as_ref().ok_or_else(|| Error::invalid("Enrôlement non commencé"))?;
        let done = enrollment.join(master, account_key)?;
        let vault = self.install(enrollment.token(), done)?;
        let opened = vault.unlock_if(master, || self.still(session));
        *slot = None;
        self.keep(session, vault, opened)?;
        Ok(Value::Null)
    }

    fn install(&self, token: &str, done: (Account, mcp_vault_core::enroll::Keys, mcp_vault_core::crypto::AccountKey)) -> Result<Vault> {
        Vault::install(&self.path(), &done.0, &done.1, &done.2, token, &platform::AccountStore(self.keychain.clone()))?;
        self.read_vault(&done.0)
    }

    /// Le coffre neuf devient celui de ce poste. Une veille pendant sa création l'a laissé, ou le
    /// laisse, verrouillé : la surveillance ne le voyait pas encore.
    fn keep(&self, session: u64, vault: Vault, opened: Result<()>) -> Result<()> {
        let vault = Arc::new(vault);
        *hold(&self.vault) = Some(vault.clone());
        if !self.still(session) {
            vault.lock();
            return Err(Error::Locked);
        }
        opened
    }

    fn forget(&self, confirm: &str) -> Result<Value> {
        if confirm != "oublier ce poste" {
            return Err(Error::invalid("Confirmation attendue"));
        }
        let mut shown = self.state()?;
        shown["stage"] = json!("locked");
        let vault = {
            let mut slot = hold(&self.vault);
            match Arc::try_unwrap(slot.take().ok_or_else(|| Error::invalid("Aucun compte sur ce poste"))?) {
                // Plus aucune commande en cours, et plus aucune ne peut commencer : rien ne réécrira le jeton.
                Ok(vault) => {
                    *hold(&self.leaving) = Some(shown);
                    vault
                }
                Err(busy) => {
                    *slot = Some(busy);
                    return Err(Error::invalid("Une synchronisation est en cours : réessayer"));
                }
            }
        };
        let done = self.keychain.delete(SERVICE_TOKEN).and_then(|()| vault.forget(&self.path()));
        self.session.fetch_add(1, Ordering::SeqCst);
        *hold(&self.imported) = None;
        // Refusé : comme au démarrage, le compte est là, verrouillé, et l'oubli peut être redemandé.
        let again = if done.is_err() { self.load() } else { Ok(()) };
        if done.is_ok() {
            *hold(&self.problem) = None;
        }
        *hold(&self.leaving) = None;
        again?;
        done.map(|()| Value::Null)
    }

    // ── Secrets ──────────────────────────────────────────────────────────────

    /// La fiche telle que la personne la voit. Une synchronisation a pu la changer depuis : à la même
    /// place, un mot de passe aurait remplacé l'identifiant qu'elle croit copier.
    fn shown(&self, args: &Value) -> Result<Item> {
        let opened = self.vault()?.get(arg(args, "id")?)?;
        if opened.tag != arg::<Uuid>(args, "tag")? {
            return Err(Error::invalid("Cette fiche vient de changer : vérifiez-la, puis recommencez"));
        }
        Ok(opened.item)
    }

    /// Valeur désignée par son `name`, ou par sa place (`index`, `history`) dans la version affichée (`tag`).
    fn secret_of(&self, args: &Value) -> Result<Zeroizing<String>> {
        let missing = || Error::invalid("Champ inconnu");
        if let Some(name) = args["name"].as_str() {
            let item = self.vault()?.get(arg(args, "id")?)?.item;
            return item.field(name).map(|v| Zeroizing::new(v.to_owned())).ok_or_else(missing);
        }
        let item = self.shown(args)?;
        if let Some(index) = args["history"].as_u64() {
            return Ok(item.history.get(index as usize).ok_or_else(missing)?.value.clone());
        }
        Ok(item.fields.get(arg::<usize>(args, "index")?).ok_or_else(missing)?.value.clone())
    }

    /// Adresse d'un champ « site », prête à ouvrir. Une fiche importée ou écrite ailleurs ne peut
    /// pas faire lancer autre chose qu'une page web (`file:`, `javascript:`, autre application).
    pub fn url_of(&self, args: &Value) -> std::result::Result<String, Value> {
        let check = || {
            let item = self.shown(args)?;
            let field = item.fields.get(arg::<usize>(args, "index")?).filter(|f| f.kind == "url");
            let text = field.ok_or_else(|| Error::invalid("Ce champ n'est pas une adresse"))?.value.trim().to_owned();
            let text = if text.contains("://") { text } else { format!("https://{text}") };
            let url = url::Url::parse(&text).map_err(|_| Error::invalid("Adresse illisible"))?;
            let plain = url.username().is_empty() && url.password().is_none();
            if !["http", "https"].contains(&url.scheme()) || url.host_str().is_none() || !plain {
                return Err(Error::invalid("Seule une adresse web simple peut être ouverte"));
            }
            Ok(url.to_string())
        };
        check().map_err(|e| failure(&e))
    }

    /// Ouvre cette adresse par `launch`, sauf si le coffre s'est verrouillé entre-temps.
    pub fn open_url(&self, ticket: Ticket, args: &Value, launch: impl FnOnce(&str) -> std::io::Result<()>) -> std::result::Result<Value, Value> {
        let url = self.url_of(args)?;
        if !self.still(ticket.0) {
            return Err(failure(&Error::Locked));
        }
        launch(&url).map(|()| Value::Null).map_err(|e| failure(&Error::invalid(e.to_string())))
    }

    fn copy(&self, session: u64, text: Zeroizing<String>) -> Result<Value> {
        let seconds = hold(&self.settings).clipboard_seconds;
        platform::copy_for(self.clipboard.clone(), &self.copied, text, Duration::from_secs(seconds.into()), || self.still(session))?;
        hold(&self.held).since = None; // autre valeur : la personne n'a pas accepté de la laisser
        Ok(json!({ "seconds": seconds }))
    }

    // ── Import ───────────────────────────────────────────────────────────────

    /// Un seul import à la fois : un fichier relu pendant un ajout ne verrait pas comme déjà présentes
    /// les fiches qui restent à ajouter.
    fn alone(&self) -> Result<MutexGuard<'_, ()>> {
        match self.importing.try_lock() {
            Ok(held) => Ok(held),
            Err(TryLockError::Poisoned(held)) => Ok(held.into_inner()),
            Err(TryLockError::WouldBlock) => Err(Error::invalid("Un import est déjà en cours : attendre qu'il se termine")),
        }
    }

    fn import_read(&self, session: u64, data: &str) -> Result<Value> {
        let vault = self.vault()?;
        let _alone = self.alone()?;
        if data.len() as u64 > import::MAX_FILE / 3 * 4 + 4 {
            return Err(Error::invalid("Fichier trop volumineux (64 Mio au plus)"));
        }
        let bytes = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(data).map_err(|_| Error::invalid("Fichier illisible"))?);
        let mut found = import::read(&bytes)?;
        // Une empreinte à usage unique : tout le coffre n'est pas recopié en clair pour être comparé.
        let salt = Uuid::new_v4();
        let print = |item: &Item| -> [u8; 32] {
            let mut fields: Vec<[&str; 4]> = item.fields.iter().map(|f| [&f.name, &f.label, &f.kind, f.value.as_str()]).collect();
            fields.sort_unstable();
            // Un ancien mot de passe que seule une des deux fiches garde serait perdu.
            let former: std::collections::BTreeSet<&str> = item.history.iter().map(|h| h.value.as_str()).collect();
            let mut digest = Digesting(Sha256::new_with_prefix(salt));
            serde_json::to_writer(&mut digest, &(&item.kind, &item.title, fields, &item.notes, former)).expect("structure simple");
            digest.0.finalize().into()
        };
        enum Seen {
            /// Dans le coffre, avec ces étiquettes et ce favori.
            Known(Vec<String>, bool),
            /// À cette place dans la liste gardée.
            Kept(usize),
        }
        let mut seen = std::collections::HashMap::new();
        for summary in vault.list("")?.iter().filter(|s| !s.trashed) {
            seen.insert(print(&vault.get(summary.id)?.item), Seen::Known(summary.tags.clone(), summary.favorite));
        }
        let total = found.items.len();
        let mut kept: Vec<Item> = Vec::new();
        for item in found.items {
            match seen.entry(print(&item)) {
                Entry::Vacant(place) => {
                    place.insert(Seen::Kept(kept.len()));
                    kept.push(item);
                }
                Entry::Occupied(place) => match place.get() {
                    // La même fiche rangée dans deux dossiers : une seule, avec les deux étiquettes.
                    Seen::Kept(place) => {
                        let first = &mut kept[*place];
                        first.favorite |= item.favorite;
                        let new: Vec<String> = item.tags.into_iter().filter(|t| !first.tags.contains(t)).collect();
                        first.tags.extend(new);
                        // Sans borne, des milliers de doublons compareraient des millions d'étiquettes.
                        if first.tags.len() > import::MAX_PARTS {
                            return Err(Error::invalid(format!("Fichier refusé : une fiche réunit plus de {} étiquettes", import::MAX_PARTS)));
                        }
                    }
                    // La fiche du coffre n'est pas modifiée ; ce que le fichier y ajouterait est annoncé.
                    Seen::Known(tags, favorite) => {
                        found.omitted += usize::from((item.favorite && !favorite) || item.tags.iter().any(|t| !tags.contains(t)));
                    }
                },
            }
        }
        found.items = kept;
        let mut kinds = std::collections::BTreeMap::<&str, usize>::new();
        for item in &found.items {
            *kinds.entry(&item.kind).or_default() += 1;
        }
        let id = Uuid::new_v4();
        let out = json!({"import": id, "count": found.items.len(), "duplicates": total - found.items.len(), "kinds": kinds,
                         "skipped": found.skipped, "attachments": found.attachments, "omitted": found.omitted});
        let mut waiting = hold(&self.imported);
        if !self.still(session) {
            return Err(Error::Locked);
        }
        *waiting = Some((id, found.items));
        Ok(out)
    }

    /// `id` : l'aperçu que la personne accepte. Un autre fichier a pu être lu depuis.
    fn import_run(&self, id: Uuid) -> Result<Value> {
        let vault = self.vault()?;
        let _alone = self.alone()?;
        let accepted = hold(&self.imported).take_if(|(shown, _)| *shown == id);
        let (_, items) = accepted.ok_or_else(|| Error::invalid("Cet aperçu ne vaut plus : choisir de nouveau le fichier"))?;
        let (added, refused) = vault.add_all(items)?;
        Ok(json!({"added": added, "refused": refused}))
    }

    // ── Coffres de service ───────────────────────────────────────────────────

    fn service(&self, session: u64, command: &str, args: &Value) -> Result<Value> {
        let vault = self.vault()?;
        // Le jeton est dans le trousseau, mais seul un coffre ouvert permet de s'en servir.
        if !vault.is_unlocked() {
            return Err(Error::Locked);
        }
        if command == "service_disconnect" {
            let mut turn = hold(&self.service_turn);
            *turn += 1;
            self.keychain.delete(SERVICE_TOKEN)?;
            return Ok(Value::Null);
        }
        let connecting = command == "service_connect";
        let mine = connecting.then(|| {
            let mut turn = hold(&self.service_turn);
            *turn += 1;
            *turn
        });
        let server = vault.account()?.server;
        // Rangé avec son serveur : un jeton oublié là n'est jamais présenté à un autre.
        let token = if connecting {
            Some(Zeroizing::new(secret(args, "token")?.trim().to_owned()))
        } else {
            self.keychain.get(SERVICE_TOKEN)?.and_then(|kept| {
                kept.split_once(' ').filter(|(origin, _)| *origin == server).map(|(_, token)| Zeroizing::new(token.to_owned()))
            })
        };
        let Some(token) = token else { return Err(Error::Refused { status: 0, reason: "service_absent".into(), message: "Aucun jeton de service".into() }) };
        let remote: Box<dyn Remote> = Box::new(Http::new(&server)?);
        let service = Service { remote: &*remote, token: &token };
        let place = || Ok::<_, Error>((arg::<String>(args, "vault")?, arg::<String>(args, "path")?));
        let out = match command {
            "service_connect" => {
                let found = service.vaults()?;
                // Pendant la réponse : jeton retiré, autre jeton saisi, ou coffre verrouillé.
                let turn = hold(&self.service_turn);
                if Some(*turn) != mine {
                    return Err(Error::invalid("Connexion abandonnée : le jeton a été retiré ou remplacé"));
                }
                if !self.still(session) {
                    return Err(Error::Locked);
                }
                self.keychain.set(SERVICE_TOKEN, &Zeroizing::new(format!("{server} {}", *token)))?;
                value(found)
            }
            "service_vaults" => value(service.vaults()?),
            "service_keys" => {
                let (vault, prefix) = place()?;
                value(service.keys(&vault, &prefix)?)
            }
            "service_read" => {
                let (vault, path) = place()?;
                value(service.read(&vault, &path)?)
            }
            "service_copy_item" => {
                let (target, path) = place()?;
                let item = self.shown(args)?;
                // Le trousseau a pu faire attendre : ne rien envoyer après un verrouillage.
                if !self.still(session) {
                    return Err(Error::Locked);
                }
                service.copy(&target, &path, &item)?;
                Value::Null
            }
            _ => return Err(Error::invalid("Commande inconnue")),
        };
        // Verrouillé pendant que le serveur répondait : la réponse n'est pas montrée.
        if vault.is_unlocked() && self.still(session) { Ok(out) } else { Err(Error::Locked) }
    }
}

fn present(account: &Account) -> Result<Value> {
    Ok(json!({"server": account.server, "org_name": account.org_name, "display_name": account.display_name, "email": account.email,
              "device_id": account.device_id, "device_name": account.device_name, "escrow_fingerprint": account.escrow_fingerprint()?,
              "escrow_threshold": account.escrow_threshold, "escrow_shares": account.escrow_shares}))
}

/// Noms des champs qui diffèrent, pour choisir sans afficher les secrets.
fn differences(a: Option<&Item>, b: Option<&Item>) -> Vec<String> {
    let (Some(a), Some(b)) = (a, b) else { return Vec::new() };
    let mut out = Vec::new();
    if a.title != b.title {
        out.push("title".to_owned());
    }
    if a.notes != b.notes {
        out.push("notes".to_owned());
    }
    for (x, y) in [(a, b), (b, a)] {
        for field in &x.fields {
            let name = if field.name.is_empty() { &field.label } else { &field.name };
            let same = y.fields.iter().any(|f| (&f.name, &f.label, &f.value) == (&field.name, &field.label, &field.value));
            if !same && !out.contains(name) {
                out.push(name.clone());
            }
        }
    }
    out
}
