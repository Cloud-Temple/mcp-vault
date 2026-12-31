//! Coffre local et synchronisation.
//!
//! Trois règles :
//! 1. une modification est écrite sur le poste avant toute tentative d'envoi ;
//! 2. ce que le serveur a accepté reste visible jusqu'à ce qu'il le renvoie ;
//! 3. une version que ce poste détient et que le serveur ne présente plus devient une
//!    proposition : elle n'est ni effacée en silence, ni réécrite d'office.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{AccountKey, Bundle, Identity, ItemContext, KdfParameters, KeyRecord, SealedItem, Secret, VaultKey, decode, encode, unlock_key};
use crate::enroll::{API, Account, Invitation, Keys, brief, call, not_opened, refusal};
use crate::error::{Error, Result};
use crate::generator::strength;
use crate::import::MAX_ITEMS;
use crate::model::{Item, fold};
use crate::remote::Remote;

/// Secrets du poste, gardés par le trousseau du système.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceSecrets {
    pub account_key: Zeroizing<String>,
    pub token: Zeroizing<String>,
}

pub trait KeyStore: Send + Sync {
    fn load(&self) -> Result<Option<DeviceSecrets>>;
    fn save(&self, secrets: &DeviceSecrets) -> Result<()>;
    fn clear(&self) -> Result<()>;
}

type Revision = (Uuid, u64);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
struct Version {
    mutation_id: Uuid,
    parent_epoch: Option<Uuid>,
    parent_revision: Option<u64>,
    state: String,
    generation: u32,
    wrapped_key: String,
    content: String,
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    created_at: String,
}

impl Version {
    fn context(&self, vault: Uuid, item: Uuid) -> ItemContext {
        ItemContext {
            vault,
            item,
            mutation: self.mutation_id,
            parent: self.parent_epoch.zip(self.parent_revision),
            trashed: self.state != "live",
        }
    }

    fn open(&self, key: &VaultKey, vault: Uuid, item: Uuid) -> Option<Item> {
        let sealed = SealedItem { generation: self.generation, wrapped_key: self.wrapped_key.clone(), content: self.content.clone() };
        serde_json::from_slice(&key.open_item(&self.context(vault, item), &sealed).ok()?).ok()
    }
}

/// Une fiche telle que le serveur la présente.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Row {
    item_id: Uuid,
    epoch: Uuid,
    revision: u64,
    change_seq: u64,
    state: String,
    #[serde(default)]
    trashed_at: Option<String>,
    current: Option<Version>,
    branches: Vec<Version>,
}

impl Row {
    fn versions(&self) -> impl Iterator<Item = &Version> {
        self.current.iter().chain(&self.branches)
    }

    /// Le contrat du serveur : dix versions en conflit au plus, toutes différentes. Au-delà, une
    /// seule fiche occuperait le poste, coffre ouvert, le temps de tout déchiffrer. Et une version
    /// courante, sauf pour une fiche purgée, qui n'en a aucune : sinon la fiche disparaîtrait de
    /// l'écran alors que ses versions, présentes en branches, passeraient pour conservées.
    fn within_contract(&self) -> bool {
        let ids: BTreeSet<Uuid> = self.versions().map(|v| v.mutation_id).collect();
        let sound = match self.state.as_str() {
            "live" | "trash" => self.current.is_some(),
            "purged" => ids.is_empty(),
            _ => false,
        };
        // Hors de ces bornes, le serveur, une fois sain, refuserait pour toujours ce qu'on lui en renvoie.
        let numbered = |revision: u64| (1..=1 << 62).contains(&revision);
        let usable = numbered(self.revision)
            && self.versions().all(|v| v.parent_revision.is_none_or(numbered) && decode(&v.wrapped_key).is_ok_and(|k| k.len() == 60));
        sound && usable && self.branches.len() <= MAX_BRANCHES && ids.len() == self.versions().count()
    }
}

/// Une modification en attente, ou acceptée mais pas encore relue.
#[derive(Clone)]
struct Pending {
    id: i64,
    item_id: Uuid,
    mutation_id: Uuid,
    draft: String,
    trashed: bool,
    base: Option<Revision>,
    resolves: Vec<Uuid>,
    request: Option<String>,
    accepted: bool,
    done: Option<Revision>,
    error: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Summary {
    pub id: Uuid,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub host: Option<String>,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub updated_at: String,
    pub trashed: bool,
    pub conflict: bool,
    pub pending: bool,
    pub error: Option<String>,
    #[serde(skip)]
    search: String,
}

/// Fiche ouverte pour lecture ou modification. `tag` et `base` sont à rendre à `save` : si la
/// fiche a changé entre-temps, l'enregistrement devient une version en conflit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Opened {
    pub item: Item,
    pub tag: Uuid,
    pub base: Option<Revision>,
    /// En corbeille quand elle a été ouverte : une suppression arrivée depuis n'emporte pas la modification.
    #[serde(default)]
    pub trashed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Branch {
    pub tag: Uuid,
    pub item: Option<Item>,
    pub trashed: bool,
    pub created_at: String,
    pub this_device: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Proposal {
    pub id: i64,
    pub item_id: Uuid,
    pub reason: String,
    pub created_at: String,
    pub item: Option<Item>,
}

#[derive(Deserialize)]
struct Recovery {
    recovery_id: Uuid,
    downloaded_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Notice {
    pub id: String,
    pub kind: String,
    pub at: String,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Status {
    pub unlocked: bool,
    pub pending: usize,
    pub blocked: usize,
    pub conflicts: usize,
    pub proposals: usize,
    pub last_sync: Option<String>,
    pub password_changed_elsewhere: bool,
    pub notices: Vec<Notice>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Health {
    /// Fiches portant un mot de passe, quel que soit leur type.
    pub total: usize,
    pub weak: Vec<Uuid>,
    /// Groupes de fiches partageant un même mot de passe.
    pub reused: Vec<Vec<Uuid>>,
    pub insecure_url: Vec<Uuid>,
}

struct Open {
    identity: Identity,
    local: Secret,
    key: VaultKey,
    items: HashMap<Uuid, Summary>,
}

struct Inner {
    db: Connection,
    open: Option<Open>,
}

pub struct Vault {
    inner: Mutex<Inner>,
    remote: Box<dyn Remote>,
    keystore: Box<dyn KeyStore>,
    /// Une seule synchronisation à la fois ; l'interface reste utilisable pendant ce temps.
    syncing: Mutex<()>,
    pull_limit: std::time::Duration,
    pull_weight: usize,
    trash_kept: time::Duration,
}

/// Une fiche reste trente jours en corbeille sur le serveur. Un jour de moins ici : les horloges des
/// deux postes concernés et du serveur peuvent différer.
const TRASH_KEPT: time::Duration = time::Duration::days(29);

/// Un coffre plein (104 Mio avec la réserve, 60 000 versions) et ses marqueurs, avec de la marge. Vaut pour un
/// transfert, gardé en mémoire jusqu'à la dernière page, et pour toute la copie locale.
const PULL_WEIGHT: usize = 256 * 1024 * 1024;

/// Comme le serveur (`store.MAX_BRANCHES`).
const MAX_BRANCHES: usize = 10;

/// Le serveur annonce au plus 50 récupérations ; au-delà de cent avis en attente, il ment.
const MAX_NOTICES: usize = 100;

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA secure_delete=ON;
CREATE TABLE IF NOT EXISTS kv(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS items(item_id TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT NOT NULL, mutation_id TEXT NOT NULL,
  draft TEXT NOT NULL, trashed INTEGER NOT NULL, base TEXT, resolves TEXT NOT NULL DEFAULT '[]', request TEXT,
  accepted INTEGER NOT NULL DEFAULT 0, done TEXT, error TEXT) STRICT;
CREATE INDEX IF NOT EXISTS outbox_item ON outbox(item_id);
CREATE TABLE IF NOT EXISTS proposals(id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT NOT NULL, mutation_id TEXT NOT NULL UNIQUE,
  draft TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL) STRICT;
";

pub fn now() -> String {
    OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default()
}

/// Une modification faite par-dessus l'envoi `id` le continue. Faite depuis une version plus ancienne, elle
/// ne le nomme pas : elle garde son point de départ, et le serveur en fait un conflit.
fn continue_from(tx: &Transaction, open: &Open, item_id: Uuid, id: i64, revision: &Revision) -> Result<()> {
    let queue = outbox(tx, Some(item_id))?;
    let Some(sent) = queue.iter().find(|p| p.id == id).map(|p| p.mutation_id) else { return Ok(()) };
    for next in queue.iter().filter(|p| p.id > id && p.request.is_none()) {
        if open.open_draft(item_id, &next.draft).is_some_and(|item| item.replaces.contains(&sent)) {
            tx.execute("UPDATE outbox SET base=?2 WHERE id=?1", params![next.id, text(revision)])?;
        }
    }
    Ok(())
}

/// Copie en cours d'oubli, à côté de la base.
const FORGOTTEN: &str = ".oublie";

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Efface une copie oubliée. Ce qui résiste, sans clé dans le trousseau, est repris au prochain démarrage.
fn discard(path: &Path) {
    // La copie en dernier : c'est elle qui rappelle ce qu'il reste à effacer.
    for suffix in ["-wal", "-shm", FORGOTTEN] {
        match std::fs::remove_file(beside(path, suffix)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return,
            _ => {}
        }
    }
}

/// Ce poste sait par lui-même que la clé du coffre doit changer, quoi que dise le serveur. Seule une clé que ce
/// poste aura créée ENSUITE l'en libère : toute autre peut dater d'avant, et être connue d'un poste retiré.
fn require_rekey(db: &Connection) -> Result<()> {
    db.execute("DELETE FROM kv WHERE name='rekey_sent'", [])?;
    put(db, "rekey_own", &true)?;
    put(db, "rekey_wanted", &true)
}

/// Le droit d'écrire est pris dès le début : une transaction qui lit d'abord échouerait aussitôt, sans attendre
/// son tour, si la base est occupée à ce moment.
fn begin(db: &Connection) -> Result<rusqlite::Transaction<'_>> {
    Ok(rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?)
}

fn open_db(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.execute_batch(SCHEMA)?;
    Ok(db)
}

fn get<T: DeserializeOwned>(db: &Connection, name: &str) -> Result<Option<T>> {
    let text: Option<String> = db.query_row("SELECT value FROM kv WHERE name=?1", [name], |r| r.get(0)).optional()?;
    text.map(|t| serde_json::from_str(&t).map_err(|_| Error::Storage(format!("« {name} » illisible")))).transpose()
}

fn put(db: &Connection, name: &str, value: &impl Serialize) -> Result<()> {
    db.execute("INSERT INTO kv(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value", params![name, text(value)])?;
    Ok(())
}

fn text(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("types internes toujours représentables en JSON")
}

fn parse<T: DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|_| Error::Storage("enregistrement local illisible".into()))
}

fn uuid(text: &str) -> Result<Uuid> {
    Uuid::parse_str(text).map_err(|_| Error::Storage("identifiant local illisible".into()))
}

/// 188 Kio de contenu, plus ce que le client écrit de lui-même (la liste `replaces`, 1,3 Kio au plus,
/// et la date, de longueur variable), tiennent dans les 256 Kio admis par le serveur, complément
/// compris. Ces deux-là ne comptent pas : une fiche admise peut toujours aller à la corbeille ou être choisie.
fn check(item: &Item) -> Result<()> {
    if item.title.trim().is_empty() {
        return Err(Error::invalid("Un titre est nécessaire"));
    }
    if Zeroizing::new(text(item)).len() - text(&item.replaces).len() - item.updated_at.len() > 188 * 1024 {
        return Err(Error::invalid("Fiche trop volumineuse (188 Kio au plus)"));
    }
    Ok(())
}

fn enqueue(db: &Connection, id: Uuid, mutation: &str, draft: &str, trashed: bool, base: Option<Revision>, resolves: &[Uuid]) -> Result<()> {
    db.execute(
        "INSERT INTO outbox(item_id,mutation_id,draft,trashed,base,resolves) VALUES(?1,?2,?3,?4,?5,?6)",
        params![id.to_string(), mutation, draft, trashed, base.map(|b| text(&b)), text(&resolves)],
    )?;
    Ok(())
}

fn rows(db: &Connection) -> Result<Vec<Row>> {
    let mut query = db.prepare_cached("SELECT body FROM items")?;
    let texts = query.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    texts.iter().map(|t| parse(t)).collect()
}

fn row(db: &Connection, id: Uuid) -> Result<Option<Row>> {
    let text: Option<String> = db.query_row("SELECT body FROM items WHERE item_id=?1", [id.to_string()], |r| r.get(0)).optional()?;
    text.map(|t| parse(&t)).transpose()
}

fn outbox(db: &Connection, item: Option<Uuid>) -> Result<Vec<Pending>> {
    const ALL: &str = "SELECT id,item_id,mutation_id,draft,trashed,base,resolves,request,accepted,done,error FROM outbox";
    // Deux requêtes : réunies par un « ou », elles liraient toute la file à chaque fiche, et un gros import
    // tiendrait le coffre des minutes.
    let mut query = db.prepare_cached(&match item {
        Some(_) => format!("{ALL} WHERE item_id=?1 ORDER BY id"),
        None => format!("{ALL} ORDER BY id"),
    })?;
    let mut found = query.query(rusqlite::params_from_iter(item.map(|i| i.to_string())))?;
    let mut out = Vec::new();
    while let Some(r) = found.next()? {
        out.push(Pending {
            id: r.get(0)?,
            item_id: uuid(&r.get::<_, String>(1)?)?,
            mutation_id: uuid(&r.get::<_, String>(2)?)?,
            draft: r.get(3)?,
            trashed: r.get(4)?,
            base: r.get::<_, Option<String>>(5)?.map(|t| parse(&t)).transpose()?,
            resolves: parse(&r.get::<_, String>(6)?)?,
            request: r.get(7)?,
            accepted: r.get(8)?,
            done: r.get::<_, Option<String>>(9)?.map(|t| parse(&t)).transpose()?,
            error: r.get(10)?,
        });
    }
    Ok(out)
}

impl Open {
    fn draft_context(item: Uuid) -> Vec<u8> {
        [b"mcp-vault/local/draft/".as_slice(), item.as_bytes()].concat()
    }

    fn seal_draft(&self, id: Uuid, item: &Item) -> Result<String> {
        let plain = Zeroizing::new(serde_json::to_vec(item).expect("une fiche est toujours représentable en JSON"));
        Ok(encode(&self.local.seal(&plain, &Self::draft_context(id))?))
    }

    fn open_draft(&self, id: Uuid, draft: &str) -> Option<Item> {
        serde_json::from_slice(&self.local.open(&decode(draft).ok()?, &Self::draft_context(id)).ok()?).ok()
    }

    fn propose(&self, db: &Connection, id: Uuid, mutation: Uuid, item: &Item, reason: &str) -> Result<()> {
        db.execute(
            "INSERT INTO proposals(item_id,mutation_id,draft,reason,created_at) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(mutation_id) DO NOTHING",
            params![id.to_string(), mutation.to_string(), self.seal_draft(id, item)?, reason, now()],
        )?;
        Ok(())
    }

    /// Garde en proposition une version sur le point de disparaître d'ici, quel que soit son âge.
    fn rescue(&self, db: &Connection, id: Uuid, mutation: Uuid, (item, trashed): (&Item, bool), cutoff: OffsetDateTime, reason: &str) -> Result<()> {
        let early = trashed && !Self::expired(item, cutoff) && !["server_restored", "unreadable"].contains(&reason);
        self.propose(db, id, mutation, item, if early { "trash_cut" } else { reason })
    }

    /// D'après la date que la personne a chiffrée avec la fiche : ni un marqueur ni une date du serveur ne
    /// suffisent, il pourrait les donner dès la mise à la corbeille.
    fn expired(item: &Item, cutoff: OffsetDateTime) -> bool {
        OffsetDateTime::parse(&item.updated_at, &Rfc3339).is_ok_and(|since| since <= cutoff)
    }

    /// Ce que la personne voit : sa dernière modification, sinon la version du serveur.
    fn effective(&self, db: &Connection, vault: Uuid, id: Uuid) -> Result<Option<Opened>> {
        let row = row(db, id)?;
        if let Some(last) = outbox(db, Some(id))?.pop() {
            let item = self.open_draft(id, &last.draft).ok_or_else(|| Error::Storage("modification locale illisible".into()))?;
            let base = last.done.or(last.base);
            return Ok(Some(Opened { item, tag: last.mutation_id, base, trashed: last.trashed }));
        }
        let Some(row) = row else { return Ok(None) };
        let Some(current) = &row.current else { return Ok(None) };
        // Une fiche illisible reste visible, pour qu'on sache qu'elle existe.
        let item = current.open(&self.key, vault, id).unwrap_or_else(|| Item { kind: "unreadable".into(), title: "Fiche illisible".into(), ..Default::default() });
        Ok(Some(Opened { item, tag: current.mutation_id, base: Some((row.epoch, row.revision)), trashed: current.state != "live" }))
    }

    fn refresh(&mut self, db: &Connection, vault: Uuid, id: Uuid) -> Result<()> {
        let Some(opened) = self.effective(db, vault, id)? else {
            self.items.remove(&id);
            return Ok(());
        };
        let waiting = outbox(db, Some(id))?;
        let (item, trashed) = (opened.item, opened.trashed);
        let summary = Summary {
            id,
            subtitle: item.subtitle(),
            host: item.host(),
            search: item.search_text(),
            // Un choix fait hors ligne vaut tout de suite pour la personne, même s'il part plus tard.
            conflict: row(db, id)?.is_some_and(|r| r.branches.iter().any(|b| !waiting.iter().any(|p| p.resolves.contains(&b.mutation_id)))),
            pending: waiting.iter().any(|p| !p.accepted),
            error: waiting.iter().find_map(|p| p.error.clone()),
            kind: item.kind,
            title: item.title,
            favorite: item.favorite,
            tags: item.tags,
            updated_at: item.updated_at,
            trashed,
        };
        self.items.insert(id, summary);
        Ok(())
    }
}

impl Inner {
    fn account(&self) -> Result<Account> {
        get(&self.db, "account")?.ok_or_else(|| Error::Storage("aucun compte sur ce poste".into()))
    }

    fn keys(&self) -> Result<Keys> {
        get(&self.db, "keys")?.ok_or_else(|| Error::Storage("clés absentes de ce poste".into()))
    }

    fn opened(&self) -> Result<&Open> {
        self.open.as_ref().ok_or(Error::Locked)
    }

    /// Au-delà, le serveur refuserait la fiche, que plus rien ne permettrait de retirer d'ici.
    fn room_for(&self, more: usize) -> Result<()> {
        let count: i64 = self.db.query_row("SELECT count(*) FROM (SELECT item_id FROM items UNION SELECT item_id FROM outbox)", [], |r| r.get(0))?;
        if count as usize + more > MAX_ITEMS {
            return Err(Error::invalid(format!("Un coffre contient {MAX_ITEMS} fiches au plus, corbeille comprise")));
        }
        Ok(())
    }

    /// Écrit dans la base seulement : à l'appelant de rafraîchir la liste, une fois tout enregistré.
    fn write(&self, id: Uuid, mut item: Item, trashed: bool, from: Option<&Opened>) -> Result<()> {
        let (open, vault) = (self.opened()?, self.account()?.vault_id);
        let before = open.effective(&self.db, vault, id)?;
        let unchanged = before.as_ref().map(|b| b.tag) == from.map(|f| f.tag);
        let last = outbox(&self.db, Some(id))?.pop();
        // Jamais envoyée, la version remplacée ici n'est connue de personne : la nommer finirait, après
        // assez de modifications hors ligne, par chasser de la liste celle que les autres postes ont.
        let unknown = last.as_ref().filter(|last| unchanged && last.request.is_none()).map(|last| last.mutation_id);
        // Seulement ce que la personne avait sous les yeux, jamais une version arrivée entre-temps.
        let parent = if unchanged { before.as_ref() } else { from };
        item.succeed(parent.map(|p| &p.item), &now());
        if let Some(parent) = parent {
            item.replace(parent.item.replaces.iter().copied().chain([parent.tag]).filter(|tag| Some(*tag) != unknown).collect::<Vec<_>>());
        }
        check(&item)?;
        let draft = open.seal_draft(id, &item)?;
        let mutation = Uuid::new_v4().to_string();
        match last {
            // Pas encore envoyée : la modification suivante la remplace.
            Some(last) if unknown.is_some() => {
                self.db.execute(
                    "UPDATE outbox SET mutation_id=?2,draft=?3,trashed=?4,error=NULL WHERE id=?1",
                    params![last.id, mutation, draft, trashed],
                )?;
            }
            _ => {
                let base = if unchanged { before.and_then(|b| b.base) } else { from.and_then(|f| f.base) };
                enqueue(&self.db, id, &mutation, &draft, trashed, base, &[])?;
            }
        }
        Ok(())
    }

    fn refresh(&mut self, ids: impl IntoIterator<Item = Uuid>) -> Result<()> {
        let vault = self.account()?.vault_id;
        let open = self.open.as_mut().ok_or(Error::Locked)?;
        ids.into_iter().try_for_each(|id| open.refresh(&self.db, vault, id))
    }
}

impl Vault {
    /// Vrai si un compte est déjà enregistré dans ce fichier.
    pub fn account_at(path: &Path) -> Result<Option<Account>> {
        if path.exists() { get(&open_db(path)?, "account") } else { Ok(None) }
    }

    /// Enregistre un compte neuf. Ses clés peuvent n'être pas encore déposées : voir `publish`.
    pub fn install(path: &Path, account: &Account, keys: &Keys, key: &AccountKey, token: &str, keystore: &dyn KeyStore) -> Result<()> {
        let db = open_db(path)?;
        if get::<Account>(&db, "account")?.is_some() {
            return Err(Error::invalid("Un compte est déjà enregistré sur ce poste"));
        }
        keystore.save(&DeviceSecrets { account_key: key.to_text(), token: Zeroizing::new(token.to_owned()) })?;
        let tx = begin(&db)?;
        put(&tx, "keys", keys)?;
        put(&tx, "account", account)?;
        tx.commit()?;
        Ok(())
    }

    pub fn load(path: &Path, remote: Box<dyn Remote>, keystore: Box<dyn KeyStore>) -> Result<Self> {
        let db = open_db(path)?;
        let vault = Self { inner: Mutex::new(Inner { db, open: None }), remote, keystore, syncing: Mutex::new(()), pull_limit: std::time::Duration::from_secs(15 * 60), pull_weight: PULL_WEIGHT, trash_kept: TRASH_KEPT };
        vault.account()?;
        Ok(vault)
    }

    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        // Une panique laisse la base intacte (transactions) : mieux vaut continuer que tout bloquer.
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn account(&self) -> Result<Account> {
        self.lock_inner().account()
    }

    fn secrets(&self) -> Result<DeviceSecrets> {
        self.keystore.load()?.ok_or_else(|| Error::invalid("Clé de compte absente du trousseau de ce poste"))
    }

    pub fn account_key(&self) -> Result<Zeroizing<String>> {
        self.lock_inner().opened()?;
        Ok(self.secrets()?.account_key)
    }

    // ── Ouverture ────────────────────────────────────────────────────────────

    /// Ouvre le coffre, réseau ou non.
    pub fn unlock(&self, master: &str) -> Result<()> {
        self.unlock_if(master, || true)
    }

    /// Comme `unlock`, mais `allowed` est consulté au dernier moment : le poste a pu se verrouiller
    /// ou dormir pendant la dérivation.
    pub fn unlock_if(&self, master: &str, allowed: impl FnOnce() -> bool) -> Result<()> {
        let key = AccountKey::parse(&self.secrets()?.account_key).map_err(|_| Error::Storage("clé de compte illisible".into()))?;
        let read = |inner: &Inner| Ok::<_, Error>((inner.keys()?, get::<Keys>(&inner.db, "previous_keys")?));
        let (account, (mut keys, mut previous)) = {
            let inner = self.lock_inner();
            (inner.account()?, read(&inner)?)
        };
        // Hors du verrou : la dérivation prend volontairement du temps.
        let attempt = |keys: &Keys| -> Result<Identity> {
            let unlock = unlock_key(master, &key, &account.owner(), &keys.bundle.kdf)?;
            Identity::open(&keys.bundle, &unlock, &account.owner()).map_err(not_opened)
        };
        let (identity, current, vault_key, mut inner) = loop {
            let (identity, current) = match (attempt(&keys), &previous) {
                (Ok(identity), _) => (identity, true),
                // Mot de passe changé sur un autre poste : l'ancien ouvre encore la copie locale,
                // sinon un serveur malveillant pourrait fermer ce coffre à sa propriétaire.
                (Err(error), Some(previous)) => (attempt(previous).map_err(|_| error)?, false),
                (Err(error), None) => return Err(error),
            };
            let vault_key = VaultKey::open(&keys.key_record, &identity, &account.owner(), &account.escrow()?)
                .map_err(|_| Error::Alert("la clé du coffre n'est pas signée par vous".into()))?;
            let inner = self.lock_inner();
            // Une autre ouverture a pu synchroniser pendant la dérivation, et recevoir une nouvelle clé.
            let now = read(&inner)?;
            if now == (keys.clone(), previous.clone()) {
                break (identity, current, vault_key, inner);
            }
            (keys, previous) = now;
        };
        if !allowed() {
            return Err(Error::Locked);
        }
        if current && previous.is_some() {
            inner.db.execute("DELETE FROM kv WHERE name='previous_keys'", [])?;
        }
        let local = identity.local_key();
        inner.open = Some(Open { identity, local, key: vault_key, items: HashMap::new() });
        let ids: BTreeSet<Uuid> = rows(&inner.db)?.iter().map(|r| r.item_id).chain(outbox(&inner.db, None)?.iter().map(|p| p.item_id)).collect();
        inner.refresh(ids)
    }

    pub fn lock(&self) {
        self.lock_inner().open = None;
    }

    /// Change à chaque écriture locale : dit à l'interface s'il faut relire.
    pub fn stamp(&self) -> u64 {
        self.lock_inner().db.total_changes()
    }

    pub fn is_unlocked(&self) -> bool {
        self.lock_inner().open.is_some()
    }

    /// Efface la copie locale et le trousseau. Les modifications non envoyées sont perdues.
    /// Le fichier est d'abord mis de côté : s'il résiste, rien n'a changé. Si le trousseau refuse, ses clés
    /// y sont toujours, et `settle_forget`, à appeler avant de relire le compte, remet le fichier.
    pub fn forget(self, path: &Path) -> Result<()> {
        drop(self.inner);
        std::fs::rename(path, beside(path, FORGOTTEN)).map_err(|e| Error::Storage(e.to_string()))?;
        self.keystore.clear()?;
        discard(path);
        Ok(())
    }

    /// Termine un oubli interrompu ou refusé : le défait si le trousseau a encore les clés, l'achève sinon.
    pub fn settle_forget(path: &Path, keystore: &dyn KeyStore) -> Result<()> {
        let aside = beside(path, FORGOTTEN);
        if !aside.exists() {
            return Ok(());
        }
        if !path.exists() && !matches!(keystore.load(), Ok(None)) {
            return std::fs::rename(&aside, path).map_err(|e| Error::Storage(e.to_string()));
        }
        if path.exists() { drop(std::fs::remove_file(&aside)) } else { discard(path) }
        Ok(())
    }

    // ── Lecture ──────────────────────────────────────────────────────────────

    /// Fiches triées : favoris, puis titre. `query` cherche chaque mot, sans accents.
    pub fn list(&self, query: &str) -> Result<Vec<Summary>> {
        let words: Vec<String> = fold(query).split_whitespace().map(str::to_owned).collect();
        let inner = self.lock_inner();
        let mut found: Vec<Summary> =
            inner.opened()?.items.values().filter(|s| words.iter().all(|w| s.search.contains(w))).cloned().collect();
        found.sort_by_cached_key(|s| (!s.favorite, fold(&s.title), s.id));
        Ok(found)
    }

    pub fn get(&self, id: Uuid) -> Result<Opened> {
        let inner = self.lock_inner();
        let vault = inner.account()?.vault_id;
        let found = inner.opened()?.effective(&inner.db, vault, id)?;
        found.ok_or_else(|| Error::invalid("Fiche inconnue"))
    }

    pub fn branches(&self, id: Uuid) -> Result<Vec<Branch>> {
        let inner = self.lock_inner();
        let (open, account) = (inner.opened()?, inner.account()?);
        let Some(row) = row(&inner.db, id)? else { return Ok(Vec::new()) };
        Ok(row.versions().map(|v| Branch {
            tag: v.mutation_id,
            item: v.open(&open.key, account.vault_id, id),
            trashed: v.state != "live",
            created_at: v.created_at.clone(),
            this_device: v.device_id == Some(account.device_id),
        }).collect())
    }

    /// Les 200 plus anciennes : les suivantes apparaissent à mesure ; `Status::proposals` les compte toutes.
    pub fn proposals(&self) -> Result<Vec<Proposal>> {
        let inner = self.lock_inner();
        let open = inner.opened()?;
        let mut query = inner.db.prepare("SELECT id,item_id,draft,reason,created_at FROM proposals ORDER BY id LIMIT 200")?;
        let mut found = query.query([])?;
        let mut out = Vec::new();
        while let Some(r) = found.next()? {
            let item_id = uuid(&r.get::<_, String>(1)?)?;
            let item = open.open_draft(item_id, &r.get::<_, String>(2)?);
            out.push(Proposal { id: r.get(0)?, item_id, item, reason: r.get(3)?, created_at: r.get(4)? });
        }
        Ok(out)
    }

    pub fn status(&self) -> Result<Status> {
        let inner = self.lock_inner();
        let waiting = outbox(&inner.db, None)?;
        Ok(Status {
            unlocked: inner.open.is_some(),
            pending: waiting.iter().filter(|p| !p.accepted).count(),
            blocked: waiting.iter().filter(|p| p.error.is_some()).count(),
            conflicts: inner.open.as_ref().map_or(0, |o| o.items.values().filter(|s| s.conflict).count()),
            proposals: inner.db.query_row("SELECT count(*) FROM proposals", [], |r| r.get::<_, i64>(0))? as usize,
            last_sync: get(&inner.db, "last_sync")?,
            password_changed_elsewhere: get::<Keys>(&inner.db, "previous_keys")?.is_some(),
            notices: get(&inner.db, "notices")?.unwrap_or_default(),
        })
    }

    pub fn dismiss_notice(&self, id: &str) -> Result<()> {
        let inner = self.lock_inner();
        inner.opened()?;
        let mut notices: Vec<Notice> = get(&inner.db, "notices")?.unwrap_or_default();
        notices.retain(|n| n.id != id);
        put(&inner.db, "notices", &notices)
    }

    /// Avis né sur ce poste, gardé jusqu'à ce que la personne l'écarte.
    pub fn remind(&self, kind: &str) -> Result<()> {
        let inner = self.lock_inner();
        let mut notices: Vec<Notice> = get(&inner.db, "notices")?.unwrap_or_default();
        notices.push(Notice { id: kind.into(), kind: kind.into(), at: now() });
        put(&inner.db, "notices", &notices)
    }

    /// Mots de passe faibles, réutilisés, ou envoyés sans chiffrement. Calculé sur le poste.
    pub fn health(&self) -> Result<Health> {
        let ids: Vec<Uuid> = self.list("")?.into_iter().filter(|s| !s.trashed).map(|s| s.id).collect();
        let mut out = Health::default();
        let mut same: BTreeMap<[u8; 32], Vec<Uuid>> = BTreeMap::new();
        for id in ids {
            let Ok(Opened { item, .. }) = self.get(id) else { continue };
            if item.fields.iter().any(|f| f.name == "url" && f.value.trim().to_lowercase().starts_with("http://")) {
                out.insecure_url.push(id);
            }
            let Some(password) = item.field("password") else { continue };
            out.total += 1;
            if strength(password, &[&item.title, item.field("username").unwrap_or_default()]) < 3 {
                out.weak.push(id);
            }
            same.entry(Sha256::digest(password.as_bytes()).into()).or_default().push(id);
        }
        out.reused = same.into_values().filter(|ids| ids.len() > 1).collect();
        Ok(out)
    }

    // ── Modification ─────────────────────────────────────────────────────────

    pub fn add(&self, item: Item) -> Result<Uuid> {
        self.lock_inner().room_for(1)?;
        let id = Uuid::new_v4();
        self.write(id, item, false, None)?;
        Ok(id)
    }

    /// Ajoute tout, ou rien : une panne, une veille ou un arrêt ne laisse pas un import à moitié fait. Rend
    /// le nombre de fiches ajoutées, et pour chaque fiche refusée son titre et le motif.
    pub fn add_all(&self, items: Vec<Item>) -> Result<(usize, Vec<String>)> {
        let mut inner = self.lock_inner();
        inner.room_for(items.len())?;
        let tx = begin(&inner.db)?;
        let (mut added, mut refused) = (Vec::new(), Vec::new());
        for item in items {
            let (id, title) = (Uuid::new_v4(), item.title.clone());
            match inner.write(id, item, false, None) {
                Ok(()) => added.push(id),
                Err(Error::Invalid(reason)) => refused.push(format!("{title} : {reason}")),
                Err(other) => return Err(other),
            }
        }
        tx.commit()?;
        let count = added.len();
        inner.refresh(added)?;
        Ok((count, refused))
    }

    /// `opened` : la fiche telle qu'elle a été lue avant modification.
    pub fn save(&self, id: Uuid, opened: &Opened, item: Item) -> Result<()> {
        self.write(id, item, opened.trashed, Some(opened))
    }

    pub fn set_trashed(&self, id: Uuid, trashed: bool) -> Result<()> {
        let opened = self.get(id)?;
        self.write(id, opened.item.clone(), trashed, Some(&opened))
    }

    /// Retient `item` et écarte les autres versions que la personne a VUES (`seen`). Leurs mots de
    /// passe restent dans l'historique : un mauvais choix se rattrape. Ce qui n'y tient pas, et une
    /// modification d'ici que le serveur refuse, deviennent des propositions, dans la même transaction.
    pub fn resolve(&self, id: Uuid, mut item: Item, trashed: bool, seen: &[Uuid]) -> Result<()> {
        let mut inner = self.lock_inner();
        let (open, vault, now) = (inner.opened()?, inner.account()?.vault_id, now());
        let row = row(&inner.db, id)?.ok_or_else(|| Error::invalid("Fiche inconnue"))?;
        let waiting = outbox(&inner.db, Some(id))?;
        // Refusée, une modification ne partira pas avant ce choix, ni celles qui la suivent : les attendre
        // l'interdirait pour toujours. Envoyée sans réponse connue, elle a pu être appliquée.
        let stuck = waiting.iter().any(|w| w.error.is_some());
        if waiting.iter().any(|w| !stuck || w.accepted || w.request.is_some()) {
            return Err(Error::invalid("Une modification de cette fiche est en cours d'envoi : réessayer après la synchronisation"));
        }
        let current = row.current.as_ref().ok_or_else(|| Error::invalid("Fiche inconnue"))?;
        if !seen.contains(&current.mutation_id) {
            return Err(Error::invalid("Cette fiche vient de changer : relire les versions"));
        }
        item.updated_at = now.clone();
        check(&item)?;
        let mut aside: Vec<(Uuid, Item, &str)> = Vec::new();
        for refused in &waiting {
            let draft = open.open_draft(id, &refused.draft).ok_or_else(|| Error::Storage("modification locale illisible".into()))?;
            // Une modification faite par-dessus la précédente la contient déjà.
            aside.retain(|(known, ..)| !draft.replaces.contains(known));
            aside.push((refused.mutation_id, draft, "refused"));
        }
        let dropped: Vec<&Version> = row.branches.iter().filter(|b| seen.contains(&b.mutation_id)).collect();
        let own = item.history.clone();
        let mut replaced = Vec::new();
        for version in dropped.iter().copied().chain([current]) {
            let Some(known) = version.open(&open.key, vault, id) else { continue };
            replaced.extend(known.replaces.iter().copied());
            let mut whole = item.clone();
            if whole.absorb(&known, &now, &own) && check(&whole).is_ok() { item = whole } else { aside.push((version.mutation_id, known, "too_large")) }
        }
        let resolves: Vec<Uuid> = dropped.iter().map(|b| b.mutation_id).collect();
        item.replace(replaced.into_iter().chain([current.mutation_id]).chain(resolves.iter().copied()));
        let draft = open.seal_draft(id, &item)?;
        let tx = begin(&inner.db)?;
        for (mutation, item, reason) in &aside {
            open.propose(&tx, id, *mutation, item, reason)?;
        }
        tx.execute("DELETE FROM outbox WHERE item_id=?1", [id.to_string()])?;
        enqueue(&tx, id, &Uuid::new_v4().to_string(), &draft, trashed, Some((row.epoch, row.revision)), &resolves)?;
        tx.commit()?;
        inner.refresh([id])
    }

    fn write(&self, id: Uuid, item: Item, trashed: bool, from: Option<&Opened>) -> Result<()> {
        let mut inner = self.lock_inner();
        inner.write(id, item, trashed, from)?;
        inner.refresh([id])
    }

    /// Remet une version mise de côté : sur la fiche si elle existe encore et peut garder dans son
    /// historique le mot de passe remplacé, sinon comme nouvelle fiche. Lecture, choix, écriture et retrait
    /// de la proposition forment un tout : une synchronisation ou un second clic ne s'y glisse pas.
    pub fn accept_proposal(&self, proposal: i64) -> Result<Uuid> {
        let mut inner = self.lock_inner();
        let (open, vault) = (inner.opened()?, inner.account()?.vault_id);
        let found: Option<(String, String)> =
            inner.db.query_row("SELECT item_id,draft FROM proposals WHERE id=?1", [proposal], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let (of, draft) = found.ok_or_else(|| Error::invalid("Proposition inconnue"))?;
        let of = uuid(&of)?;
        let item = open.open_draft(of, &draft).ok_or_else(|| Error::Storage("proposition illisible".into()))?;
        // À la place de la fiche actuelle seulement si rien ne s'y perd : l'historique garde les mots de
        // passe, tant qu'il y a la place, mais ni une note, ni une clé, ni un code. Sinon, à côté.
        let target = open.effective(&inner.db, vault, of)?.filter(|opened| {
            let mut whole = item.clone();
            (opened.item.kind == "unreadable" || opened.item.same_but_passwords(&item))
                && whole.absorb(&opened.item, &now(), &item.history)
                && check(&whole).is_ok()
        });
        let id = if target.is_some() { of } else { Uuid::new_v4() };
        if target.is_none() {
            inner.room_for(1)?;
        }
        let tx = begin(&inner.db)?;
        inner.write(id, item, false, target.as_ref())?;
        tx.execute("DELETE FROM proposals WHERE id=?1", [proposal])?;
        tx.commit()?;
        inner.refresh([id])?;
        Ok(id)
    }

    pub fn dismiss_proposal(&self, proposal: i64) -> Result<()> {
        let inner = self.lock_inner();
        inner.opened()?;
        inner.db.execute("DELETE FROM proposals WHERE id=?1", [proposal])?;
        Ok(())
    }

    // ── Synchronisation ──────────────────────────────────────────────────────

    #[doc(hidden)]
    pub fn with_trash_kept(mut self, kept: time::Duration) -> Self {
        self.trash_kept = kept;
        self
    }

    #[doc(hidden)]
    pub fn with_pull_limits(mut self, limit: std::time::Duration, weight: usize) -> Self {
        (self.pull_limit, self.pull_weight) = (limit, weight);
        self
    }

    pub fn sync(&self) -> Result<Status> {
        let _single = self.syncing.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.lock_inner().opened()?;
        let token = self.secrets()?.token;
        self.publish_keys(&token)?;
        self.pull(&token)?;
        // Avant tout envoi : une clé à changer est peut-être connue d'un poste retiré, rien de nouveau ne part sous elle.
        self.restore_bundle(&token)?;
        self.renew_keys(&token)?;
        // Chaque tour règle au moins un changement de clé ou de conflit survenu entre-temps.
        for _ in 0..4 {
            let (sent, again) = self.push(&token)?;
            if sent {
                self.pull(&token)?;
            }
            if !again {
                break;
            }
        }
        self.restore_bundle(&token)?;
        self.renew_keys(&token)?;
        put(&self.lock_inner().db, "last_sync", &now())?;
        self.status()
    }

    /// Dépose les clés d'un coffre créé sur ce poste, si ce n'est pas déjà fait. Sans effet sinon ;
    /// à rappeler tant que l'issue est inconnue, ce que fait chaque synchronisation.
    pub fn publish(&self) -> Result<()> {
        let _single = self.syncing.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.publish_keys(&self.secrets()?.token)
    }

    fn publish_keys(&self, token: &str) -> Result<()> {
        let keys = {
            let inner = self.lock_inner();
            inner.opened()?;
            inner.keys()?
        };
        if keys.bundle_version > 0 {
            return Ok(());
        }
        let body = json!({"expected_version": 0, "bundle": keys.bundle, "key_record": keys.key_record}).to_string();
        let answer = self.remote.send("PUT", &format!("{API}keys"), Some(token), Some(&body))?;
        let changed = answer.status == 409 && answer.body["error_type"] == "keys_changed";
        if answer.status != 200 && !changed {
            return Err(refusal(answer.status, &answer.body));
        }
        let kept = Keys::read(&answer.body)?.filter(|k| k.bundle_version > 0);
        let lost = || Error::Alert("le serveur n'a pas gardé les clés envoyées".into());
        let kept = kept.ok_or_else(lost)?;
        let inner = self.lock_inner();
        if changed {
            // Nos clés, acceptées sans que la réponse arrive puis modifiées depuis un autre poste :
            // la lecture qui suit les vérifie et les reprend. Sinon, un autre poste a créé le coffre.
            inner.opened()?.identity.check(&kept.bundle, &inner.account()?.owner()).map_err(|_| {
                Error::invalid("Ce coffre a été créé sur un autre poste : l'oublier ici, puis l'ajouter depuis cet autre poste")
            })?;
        } else if kept.bundle != keys.bundle || kept.key_record != keys.key_record {
            return Err(lost());
        }
        put(&inner.db, "keys", &Keys { bundle_version: kept.bundle_version, ..keys })
    }

    /// Lit les changements. Serveur restauré d'avant la création du coffre : il en a perdu les clés, ce
    /// poste les lui rend, puis compare toutes ses fiches comme après n'importe quelle restauration.
    fn pull(&self, token: &str) -> Result<()> {
        if self.read_changes(token)? {
            return Ok(());
        }
        self.publish_keys(token)?;
        if self.read_changes(token)? { Ok(()) } else { Err(Error::Alert("le serveur ne garde pas les clés du coffre".into())) }
    }

    /// Faux si le serveur n'a plus les clés : elles sont alors à déposer de nouveau.
    fn read_changes(&self, token: &str) -> Result<bool> {
        let (mut epoch, mut since): (Option<Uuid>, u64) = get(&self.lock_inner().db, "cursor")?.unwrap_or((None, 0));
        let mut full = since == 0;
        let mut found: BTreeMap<Uuid, Row> = BTreeMap::new();
        let begun = std::time::Instant::now();
        let (mut weight, mut resets) = (0, 0_u8);
        let last = loop {
            // Le curseur peut avancer sans fin : le délai d'une requête ne borne pas le parcours.
            if begun.elapsed() > self.pull_limit {
                return Err(Error::Alert("synchronisation trop longue : interrompue".into()));
            }
            let route = match epoch {
                // Suite d'une relecture complète : dite, sinon le serveur la prendrait pour un poste en retard.
                Some(epoch) if full && since > 0 => format!("sync?since={since}&epoch={epoch}&full=1"),
                Some(epoch) => format!("sync?since={since}&epoch={epoch}"),
                None => format!("sync?since={since}"),
            };
            let page = call(&*self.remote, "GET", &route, Some(token), None)?;
            let broken = || Error::Alert("page de synchronisation illisible".into());
            if page["reset"].as_bool().ok_or_else(broken)? {
                full = true;
                weight = 0;
                found.clear();
            }
            for value in page["items"].as_array().ok_or_else(broken)? {
                let row: Row = serde_json::from_value(value.clone()).map_err(|_| broken())?;
                if !row.within_contract() {
                    return Err(broken());
                }
                // Toute la ligne compte, pas seulement son contenu : chaque texte vient du serveur.
                weight += 1024 + text(value).len();
                if weight > self.pull_weight {
                    return Err(Error::Alert("le serveur envoie plus que ce qu'un coffre peut contenir".into()));
                }
                found.insert(row.item_id, row);
            }
            // Le serveur ne relit que 18 chiffres : au-delà, plus aucune lecture n'aboutirait, même une fois sain.
            let cursor = page["cursor"].as_u64().filter(|c| *c < 10_u64.pow(18)).ok_or_else(broken)?;
            let more = page["more"].as_bool().ok_or_else(broken)?;
            // Sans cette règle, un serveur pourrait faire tourner le poste sans fin.
            let reset = page["reset"] == true;
            resets += u8::from(reset);
            if resets > 3 || (more && cursor <= if reset { 0 } else { since }) {
                return Err(broken());
            }
            epoch = Some(serde_json::from_value(page["epoch"].clone()).map_err(|_| broken())?);
            since = cursor;
            if !more {
                break page;
            }
        };
        self.apply(full, found, &last, (epoch, since))
    }

    fn apply(&self, full: bool, found: BTreeMap<Uuid, Row>, page: &Value, cursor: (Option<Uuid>, u64)) -> Result<bool> {
        let mut inner = self.lock_inner();
        let account = inner.account()?;
        let known_keys = inner.keys()?;
        let Inner { db, open } = &mut *inner;
        let open = open.as_mut().ok_or(Error::Locked)?;
        let known_epoch = get::<(Option<Uuid>, u64)>(db, "cursor")?.and_then(|(epoch, _)| epoch);
        let restored = known_epoch.is_some() && known_epoch != cursor.0;
        let cutoff = OffsetDateTime::now_utc() - self.trash_kept;

        // Clés : vérifiées avant d'écrire quoi que ce soit.
        let Some(mut keys) = Keys::read(page)? else {
            if known_epoch == cursor.0 {
                return Err(Error::Alert("le serveur ne connaît plus ce coffre, sans annoncer de restauration".into()));
            }
            let tx = begin(db)?;
            put(&tx, "keys", &Keys { bundle_version: 0, ..known_keys })?;
            // Clé rendue après une restauration : un poste retiré pendant les minutes perdues l'a peut-être connue.
            require_rekey(&tx)?;
            tx.commit()?;
            return Ok(false);
        };
        if !restored && keys.key_generation < known_keys.key_generation {
            return Err(Error::Alert("le serveur présente d'anciennes clés sans annoncer de restauration".into()));
        }
        // L'enveloppe la plus récente que la personne a signée l'emporte, quoi que dise le serveur.
        if keys.bundle != known_keys.bundle {
            open.identity.check(&keys.bundle, &account.owner())
                .map_err(|_| Error::Alert("le serveur présente des clés chiffrées que vous n'avez pas signées".into()))?;
        }
        let older = keys.bundle.order() < known_keys.bundle.order();
        if older {
            // Attendu après une restauration, et tant que la nôtre n'a pas pu lui être rendue.
            if !restored && !get::<bool>(db, "bundle_to_restore")?.unwrap_or(false) {
                return Err(Error::Alert("le serveur présente d'anciennes clés sans annoncer de restauration".into()));
            }
            keys.bundle = known_keys.bundle.clone();
        }
        // `open.key` ouvre les fiches connues ; elle n'est remplacée qu'une fois la page validée.
        let new_key = if keys.key_record == known_keys.key_record {
            open.key.clone()
        } else {
            VaultKey::open(&keys.key_record, &open.identity, &account.owner(), &account.escrow()?)
                .map_err(|_| Error::Alert("nouvelle clé de coffre non signée par vous, ou autre clé de séquestre".into()))?
        };

        let tx = begin(db)?;
        let mut notices: Vec<Notice> = get(&tx, "notices")?.unwrap_or_default();
        if restored {
            // Toujours montré : un serveur malveillant pourrait s'en servir pour revenir en arrière.
            // Un seul à la fois : le dernier dit tout.
            notices.retain(|n| n.kind != "server_restored");
            notices.push(Notice { id: format!("epoch-{}", cursor.0.unwrap_or_default()), kind: "server_restored".into(), at: now() });
        }
        // Le serveur rend à chaque fois ses dernières récupérations : seules celles-là sont à retenir.
        let recoveries: Vec<Recovery> = serde_json::from_value(page["recoveries"].clone())
            .map_err(|_| Error::Alert("page de synchronisation illisible".into()))?;
        let already: BTreeSet<Uuid> = get(&tx, "notified")?.unwrap_or_default();
        let notified: BTreeSet<Uuid> = recoveries.iter().map(|r| r.recovery_id).collect();
        for recovery in recoveries.iter().filter(|r| !already.contains(&r.recovery_id)) {
            notices.push(Notice { id: format!("recovery-{}", recovery.recovery_id), kind: "recovered".into(), at: recovery.downloaded_at.clone() });
        }
        if recoveries.len() > MAX_NOTICES || notices.len() > MAX_NOTICES || recoveries.iter().any(|r| r.downloaded_at.len() > 40) {
            return Err(Error::Alert("le serveur annonce un nombre anormal de récupérations".into()));
        }

        let mut touched: BTreeSet<Uuid> = found.keys().copied().collect();
        for next in found.values() {
            let id = next.item_id;
            let known = row(&tx, id)?;
            if let Some(known) = &known {
                if !restored && next.epoch == known.epoch && next.revision < known.revision {
                    return Err(Error::Alert("le serveur présente une ancienne version d'une fiche".into()));
                }
                Self::keep_lost(&tx, open, &account, known, Self::named(Some(next), &new_key, account.vault_id, restored), cutoff)?;
            }
            if next.state == "purged" {
                tx.execute("DELETE FROM items WHERE item_id=?1", [id.to_string()])?;
            } else {
                tx.execute(
                    "INSERT INTO items(item_id,body) VALUES(?1,?2) ON CONFLICT(item_id) DO UPDATE SET body=excluded.body",
                    params![id.to_string(), text(next)],
                )?;
            }
        }
        if full {
            // Liste complète : ce que ce poste a et que le serveur n'a plus.
            for known in rows(&tx)?.iter().filter(|r| !found.contains_key(&r.item_id)) {
                Self::keep_lost(&tx, open, &account, known, Self::named(None, &new_key, account.vault_id, restored), cutoff)?;
                tx.execute("DELETE FROM items WHERE item_id=?1", [known.item_id.to_string()])?;
                touched.insert(known.item_id);
            }
        }
        if keys.key_record != known_keys.key_record {
            // L'ancienne clé va disparaître d'ici : rien ne doit plus en dépendre.
            for row in rows(&tx)?.iter().filter(|r| !found.contains_key(&r.item_id)) {
                let opens = |v: &Version, key| v.open(key, account.vault_id, row.item_id).is_some();
                if row.versions().any(|v| opens(v, &open.key) && !opens(v, &new_key)) {
                    return Err(Error::Alert("le serveur a changé la clé du coffre sans rendre toutes les fiches".into()));
                }
            }
        }
        let queue = outbox(&tx, None)?;
        // Création partie sans réponse connue, et absente d'une liste complète : elle a pu être reçue, puis
        // effacée il y a si longtemps que le serveur a oublié l'une et l'autre. Trop récente pour avoir passé
        // son temps en corbeille, elle n'est simplement jamais arrivée : elle repart.
        let doubtful: BTreeSet<Uuid> = queue
            .iter()
            .filter(|w| full && w.request.is_some() && open.open_draft(w.item_id, &w.draft).is_none_or(|item| Open::expired(&item, cutoff)))
            .map(|w| w.item_id)
            .collect();
        for waiting in queue {
            // Accepté : la lecture, toujours postérieure à l'envoi, doit le contenir. L'état du
            // serveur prend alors le relais. Aucun numéro ne fait patienter : le serveur le choisit,
            // et les envois s'accumuleraient ici.
            // Relu ici, il est arrivé même si l'accusé s'est perdu. Le renvoyer finirait par échouer sans fin :
            // le serveur oublie les numéros d'envoi après 180 jours, mais pas la version elle-même.
            let present = row(&tx, waiting.item_id)?;
            let (named, reason) = Self::named(present.as_ref(), &new_key, account.vault_id, restored);
            let arrived = named.contains(&waiting.mutation_id);
            if waiting.accepted || arrived {
                // Le serveur a pu accuser réception d'une version qu'il ne rend pas, ou plus : le
                // brouillon en est peut-être le seul exemplaire.
                if !arrived
                    && let Some(item) = open.open_draft(waiting.item_id, &waiting.draft)
                {
                    open.rescue(&tx, waiting.item_id, waiting.mutation_id, (&item, waiting.trashed), cutoff, reason)?;
                }
                if let Some(now) = present.filter(|r| r.current.as_ref().is_some_and(|v| v.mutation_id == waiting.mutation_id)) {
                    continue_from(&tx, open, waiting.item_id, waiting.id, &(now.epoch, now.revision))?;
                }
                tx.execute("DELETE FROM outbox WHERE id=?1", [waiting.id])?;
            } else if (waiting.base.is_some() || doubtful.contains(&waiting.item_id)) && present.is_none() {
                // Modification d'une fiche qui n'existe plus : elle ne revient que sur demande.
                if let Some(item) = open.open_draft(waiting.item_id, &waiting.draft) {
                    open.rescue(&tx, waiting.item_id, waiting.mutation_id, (&item, waiting.trashed), cutoff, if restored { reason } else { "deleted_elsewhere" })?;
                }
                tx.execute("DELETE FROM outbox WHERE id=?1", [waiting.id])?;
            }
            touched.insert(waiting.item_id);
        }
        // La borne d'un transfert ne suffit pas : le serveur pourrait remplir le disque peu à peu,
        // par des fiches nouvelles ou en rejouant d'anciennes versions, qui font des propositions.
        let kept: i64 = tx.query_row(
            "SELECT (SELECT COALESCE(SUM(octet_length(body)+1024),0) FROM items) + (SELECT COALESCE(SUM(octet_length(draft)+1024),0) FROM proposals)",
            [],
            |r| r.get(0),
        )?;
        if kept as usize > self.pull_weight {
            return Err(Error::Alert("le serveur envoie plus que ce qu'un coffre peut contenir".into()));
        }
        // L'enveloppe connue reste jusqu'à la première ouverture avec celle du serveur : sans
        // elle, un changement fait ailleurs, ou une restauration, fermerait la copie locale.
        if keys.bundle != known_keys.bundle && get::<Keys>(&tx, "previous_keys")?.is_none() {
            put(&tx, "previous_keys", &known_keys)?;
        }
        put(&tx, "bundle_to_restore", &older)?;
        put(&tx, "keys", &keys)?;
        // Retour à une ancienne clé : un poste retiré l'a peut-être connue. Ce poste le sait par lui-même,
        // quoi que le serveur demande, et jusqu'à ce que la clé ait changé.
        let highest = get::<u32>(&tx, "key_highest")?.unwrap_or(0).max(known_keys.key_generation);
        let behind = keys.key_record != known_keys.key_record && keys.key_generation <= highest;
        put(&tx, "key_highest", &highest.max(keys.key_generation))?;
        if behind {
            require_rekey(&tx)?;
        } else if get::<KeyRecord>(&tx, "rekey_sent")?.is_some_and(|sent| sent == keys.key_record) {
            tx.execute("DELETE FROM kv WHERE name IN ('rekey_own','rekey_sent')", [])?;
        }
        let own = get::<bool>(&tx, "rekey_own")?.unwrap_or(false);
        put(&tx, "rekey_wanted", &(own || page["rekey_wanted"].as_bool().unwrap_or(false)))?;
        put(&tx, "cursor", &cursor)?;
        put(&tx, "notices", &notices)?;
        put(&tx, "notified", &notified)?;
        tx.commit()?;
        open.key = new_key;
        inner.refresh(touched)?;
        Ok(true)
    }

    /// Versions que la fiche du serveur contient ou dit remplacer, de façon lisible ; toute autre est
    /// perdue, pour la raison rendue avec. Les numéros de révision ne comptent pas : c'est le
    /// serveur qui les donne.
    fn named(row: Option<&Row>, key: &VaultKey, vault: Uuid, restored: bool) -> (BTreeSet<Uuid>, &'static str) {
        let mut named = BTreeSet::new();
        let mut reason = if restored { "server_restored" } else { "missing" };
        let Some(row) = row else { return (named, reason) };
        if row.state == "purged" {
            return (named, "deleted_elsewhere");
        }
        for version in row.versions() {
            match version.open(key, vault, row.item_id) {
                Some(item) => named.extend(item.replaces.iter().copied().chain([version.mutation_id])),
                None => reason = "unreadable",
            }
        }
        (named, reason)
    }

    /// Avant de remplacer `known` : garde en proposition chaque version que la suivante ne nomme pas. Seule
    /// part en silence une fiche relue du serveur, sans conflit, dont le temps en corbeille est écoulé.
    fn keep_lost(tx: &Transaction, open: &Open, account: &Account, known: &Row, (named, reason): (BTreeSet<Uuid>, &str), cutoff: OffsetDateTime) -> Result<()> {
        // Un conflit jamais tranché ne vieillit pas en corbeille : le serveur ne le purge pas non plus.
        let settled = known.branches.is_empty();
        for version in known.versions().filter(|v| !named.contains(&v.mutation_id)) {
            if let Some(item) = version.open(&open.key, account.vault_id, known.item_id) {
                // État authentifié : il entre dans le contexte du chiffrement.
                let trashed = version.state != "live";
                if !(settled && trashed && Open::expired(&item, cutoff)) {
                    open.rescue(tx, known.item_id, version.mutation_id, (&item, trashed), cutoff, reason)?;
                }
            }
        }
        Ok(())
    }

    /// (quelque chose a été envoyé, il faut recommencer après une relecture)
    fn push(&self, token: &str) -> Result<(bool, bool)> {
        let (mut sent, mut again) = (false, false);
        let mut stopped: BTreeSet<Uuid> = BTreeSet::new();
        let queue: Vec<(i64, Uuid)> =
            outbox(&self.lock_inner().db, None)?.iter().filter(|p| !p.accepted).map(|p| (p.id, p.item_id)).collect();
        for (id, item_id) in queue {
            // La suite d'une modification refusée attend : sa base n'est pas encore connue.
            if stopped.contains(&item_id) {
                continue;
            }
            // Préparée ici et non d'avance : l'envoi précédent vient peut-être de fixer sa base.
            let Some(request) = self.prepare(id, item_id)? else { continue };
            match call(&*self.remote, "PUT", &format!("items/{item_id}"), Some(token), Some(&request)) {
                Ok(answer) => {
                    self.accepted(id, item_id, &answer)?;
                    sent = true;
                }
                Err(Error::Refused { reason, message, .. }) => {
                    stopped.insert(item_id);
                    let inner = self.lock_inner();
                    match reason.as_str() {
                        // Refus certain : rien n'a été appliqué, la demande peut être refaite.
                        "keys_changed" => {
                            inner.db.execute("UPDATE outbox SET request=NULL WHERE id=?1", [id])?;
                            (sent, again) = (true, true);
                        }
                        // Le conflit a bougé : la version choisie est gardée à côté des autres.
                        "conflict_changed" => {
                            inner.db.execute("UPDATE outbox SET request=NULL,resolves='[]' WHERE id=?1", [id])?;
                            (sent, again) = (true, true);
                        }
                        "purged" => {
                            let open = inner.opened()?;
                            for waiting in outbox(&inner.db, Some(item_id))? {
                                if let Some(item) = open.open_draft(item_id, &waiting.draft) {
                                    let cutoff = OffsetDateTime::now_utc() - self.trash_kept;
                                    open.rescue(&inner.db, item_id, waiting.mutation_id, (&item, waiting.trashed), cutoff, "deleted_elsewhere")?;
                                }
                                inner.db.execute("DELETE FROM outbox WHERE id=?1", [waiting.id])?;
                            }
                            sent = true;
                        }
                        _ => {
                            let tx = begin(&inner.db)?;
                            tx.execute("UPDATE outbox SET request=NULL,error=?2 WHERE id=?1", params![id, message])?;
                            again |= Self::give_way(&tx, inner.opened()?, item_id, id)?;
                            tx.commit()?;
                        }
                    }
                }
                // Issue inconnue : la demande enregistrée sera rejouée à l'identique.
                Err(other) => return Err(other),
            }
        }
        for id in stopped {
            self.lock_inner().refresh([id])?;
        }
        Ok((sent, again))
    }

    /// Une version refusée et déjà suivie d'une autre ne retient pas celle-ci : la personne a pu la corriger
    /// avant de connaître le refus. Elle reste en proposition si la suivante ne la remplace pas.
    fn give_way(tx: &Transaction, open: &Open, item_id: Uuid, id: i64) -> Result<bool> {
        let mut after = outbox(tx, Some(item_id))?.into_iter().skip_while(|p| p.id != id);
        let (Some(refused), Some(next)) = (after.next(), after.next()) else { return Ok(false) };
        let unreadable = || Error::Storage("modification locale illisible".into());
        let item = open.open_draft(item_id, &next.draft).ok_or_else(unreadable)?;
        if item.replaces.contains(&refused.mutation_id) {
            let resolves: BTreeSet<Uuid> = refused.resolves.iter().chain(&next.resolves).copied().collect();
            tx.execute("UPDATE outbox SET base=?2,resolves=?3 WHERE id=?1", params![next.id, refused.base.as_ref().map(text), text(&resolves)])?;
        } else {
            let kept = open.open_draft(item_id, &refused.draft).ok_or_else(unreadable)?;
            open.propose(tx, item_id, refused.mutation_id, &kept, "refused")?;
        }
        tx.execute("DELETE FROM outbox WHERE id=?1", [refused.id])?;
        Ok(true)
    }

    /// Demande exacte à envoyer, enregistrée avant l'envoi pour pouvoir être rejouée.
    fn prepare(&self, id: i64, item_id: Uuid) -> Result<Option<String>> {
        let inner = self.lock_inner();
        let (open, vault) = (inner.opened()?, inner.account()?.vault_id);
        let Some(waiting) = outbox(&inner.db, Some(item_id))?.into_iter().find(|p| p.id == id) else { return Ok(None) };
        if let Some(request) = waiting.request {
            return Ok(Some(request));
        }
        let item = open.open_draft(waiting.item_id, &waiting.draft).ok_or_else(|| Error::Storage("modification locale illisible".into()))?;
        let at = ItemContext { vault, item: waiting.item_id, mutation: waiting.mutation_id, parent: waiting.base, trashed: waiting.trashed };
        let sealed = open.key.seal_item(&at, Zeroizing::new(text(&item)).as_bytes())?;
        let request = json!({
            "mutation_id": waiting.mutation_id, "resolves": waiting.resolves, "generation": sealed.generation,
            "parent": waiting.base.map(|(epoch, revision)| json!({"epoch": epoch, "revision": revision})),
            "state": if waiting.trashed { "trash" } else { "live" },
            "wrapped_key": sealed.wrapped_key, "content": sealed.content})
        .to_string();
        inner.db.execute("UPDATE outbox SET request=?2,error=NULL WHERE id=?1", params![id, request])?;
        Ok(Some(request))
    }

    fn accepted(&self, id: i64, item_id: Uuid, answer: &Value) -> Result<()> {
        let broken = || Error::Offline("accusé illisible".into());
        let revision: Revision = (
            serde_json::from_value(answer["epoch"].clone()).map_err(|_| broken())?,
            answer["revision"].as_u64().filter(|r| (1..=1 << 62).contains(r)).ok_or_else(broken)?,
        );
        let applied = answer["outcome"] == "applied";
        let mut inner = self.lock_inner();
        let Inner { db, open } = &mut *inner;
        let tx = begin(db)?;
        tx.execute("UPDATE outbox SET accepted=1,done=?2,error=NULL WHERE id=?1", params![id, applied.then(|| text(&revision))])?;
        // Verrouillé entre-temps : la prochaine lecture, qui rend cette version, le fera.
        if let (true, Some(open)) = (applied, open) {
            continue_from(&tx, open, item_id, id, &revision)?;
        }
        tx.commit()?;
        if inner.open.is_some() { inner.refresh([item_id]) } else { Ok(()) }
    }

    /// Le serveur a été restauré avant le dernier changement de mot de passe : le lui rendre.
    fn restore_bundle(&self, token: &str) -> Result<()> {
        let keys = {
            let inner = self.lock_inner();
            if !get::<bool>(&inner.db, "bundle_to_restore")?.unwrap_or(false) {
                return Ok(());
            }
            inner.keys()?
        };
        let body = json!({"expected_version": keys.bundle_version, "bundle": keys.bundle}).to_string();
        let answer = match call(&*self.remote, "PUT", "keys", Some(token), Some(&body)) {
            Ok(answer) => answer,
            // Un autre poste a écrit entre-temps : la prochaine lecture dira s'il faut recommencer.
            Err(Error::Refused { .. }) => return Ok(()),
            Err(other) => return Err(other),
        };
        let inner = self.lock_inner();
        Self::keep_bundle(&inner, &answer, keys.bundle)?;
        put(&inner.db, "bundle_to_restore", &false)
    }

    // ── Clés et appareils ────────────────────────────────────────────────────

    /// Après le retrait d'un poste ou une récupération, l'ancienne clé est réputée connue.
    fn renew_keys(&self, token: &str) -> Result<()> {
        for _ in 0..3 {
            let (next, body) = {
                let inner = self.lock_inner();
                if !get::<bool>(&inner.db, "rekey_wanted")?.unwrap_or(false) {
                    return Ok(());
                }
                let (open, account, keys) = (inner.opened()?, inner.account()?, inner.keys()?);
                // Avec une autre clé que celle des fiches, tout serait rendu illisible.
                if open.key.generation != keys.key_generation {
                    return Err(Error::Alert("la clé en mémoire n'est plus celle du coffre : verrouiller, puis rouvrir".into()));
                }
                // Au-dessus de toutes celles que ce poste a connues : deux clés ne portent jamais le même numéro.
                let highest = get::<u32>(&inner.db, "key_highest")?.unwrap_or(0).max(keys.key_generation);
                let next = VaultKey::generate(highest.checked_add(1).ok_or_else(|| Error::Alert("numéro de clé épuisé".into()))?)?;
                let record = next.publish(&open.identity, &account.owner(), &account.escrow()?)?;
                let mut wrapped = BTreeMap::new();
                for row in rows(&inner.db)? {
                    for version in row.versions() {
                        // Une enveloppe déjà illisible est rendue telle quelle : elle ne doit pas
                        // empêcher de protéger toutes les autres fiches.
                        let new = open.key.rewrap(&next, account.vault_id, row.item_id, version.mutation_id, &version.wrapped_key);
                        wrapped.insert(version.mutation_id, new.unwrap_or_else(|_| version.wrapped_key.clone()));
                    }
                }
                put(&inner.db, "rekey_sent", &record)?;
                let body = json!({"expected_generation": keys.key_generation, "key_record": record, "wrapped": wrapped}).to_string();
                (next.generation, body)
            };
            match call(&*self.remote, "POST", "rekey", Some(token), Some(&body)) {
                Ok(_) => {
                    self.pull(token)?;
                    if self.lock_inner().keys()?.key_generation < next {
                        return Err(Error::Alert("le serveur n'a pas appliqué le changement de clé".into()));
                    }
                }
                Err(Error::Refused { reason, .. }) if reason == "content_changed" || reason == "keys_changed" => self.pull(token)?,
                Err(other) => return Err(other),
            }
        }
        if get::<bool>(&self.lock_inner().db, "rekey_wanted")?.unwrap_or(false) {
            return Err(Error::Refused {
                status: 409,
                reason: "rekey_pending".into(),
                message: "La clé du coffre n'a pas encore pu être changée : un autre poste écrivait en même temps. Nouvel essai à la prochaine synchronisation".into(),
            });
        }
        Ok(())
    }

    /// Augmente à chaque changement de clé réussi.
    pub fn key_generation(&self) -> Result<u32> {
        Ok(self.lock_inner().keys()?.key_generation)
    }

    /// Après un dépôt accepté : seule l'enveloppe que CE poste a envoyée change. La clé de coffre
    /// jointe à la réponse n'est pas vérifiée ici ; `apply` le fera avant de la retenir.
    fn keep_bundle(inner: &Inner, answer: &Value, bundle: Bundle) -> Result<()> {
        let mut keys = inner.keys()?;
        keys.bundle_version += 1;
        if answer["bundle"] != json!(bundle) || answer["bundle_version"] != keys.bundle_version {
            return Err(Error::Alert("le serveur n'a pas gardé les nouvelles clés".into()));
        }
        keys.bundle = bundle;
        put(&inner.db, "keys", &keys)
    }

    pub fn change_password(&self, old: &str, new: &str, kdf: KdfParameters) -> Result<()> {
        let _single = self.syncing.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let secrets = self.secrets()?;
        let key = AccountKey::parse(&secrets.account_key).map_err(|_| Error::Storage("clé de compte illisible".into()))?;
        self.publish_keys(&secrets.token)?;
        self.pull(&secrets.token)?;
        let (account, keys) = {
            let inner = self.lock_inner();
            inner.opened()?;
            (inner.account()?, inner.keys()?)
        };
        let identity = Identity::open(&keys.bundle, &unlock_key(old, &key, &account.owner(), &keys.bundle.kdf)?, &account.owner())
            .map_err(not_opened)?;
        let bundle = identity.seal(&unlock_key(new, &key, &account.owner(), &kdf)?, &account.owner(), &kdf, keys.bundle.rank + 1)?;
        let body = json!({"expected_version": keys.bundle_version, "bundle": bundle}).to_string();
        // Retenu AVANT l'envoi : une application fermée pendant l'attente laisserait ici l'ancien mot de passe, quand
        // le serveur a déjà le nouveau. Seul un refus rend l'ancien.
        let unsent = {
            let inner = self.lock_inner();
            let unsent = get::<bool>(&inner.db, "bundle_to_restore")?.unwrap_or(false);
            let tx = begin(&inner.db)?;
            put(&tx, "keys", &Keys { bundle: bundle.clone(), ..keys.clone() })?;
            put(&tx, "bundle_to_restore", &true)?;
            tx.execute("DELETE FROM kv WHERE name='previous_keys'", [])?;
            tx.commit()?;
            unsent
        };
        let mut answer = call(&*self.remote, "PUT", "keys", Some(&secrets.token), Some(&body));
        if matches!(answer, Err(Error::Offline(_))) {
            let again = call(&*self.remote, "PUT", "keys", Some(&secrets.token), Some(&body));
            // Poste retiré entre les deux : cela ne dit rien du premier envoi, dont l'issue reste inconnue.
            if !matches!(again, Err(Error::Revoked)) {
                answer = again;
            }
        }
        let inner = self.lock_inner();
        match answer {
            Err(other @ (Error::Refused { .. } | Error::Revoked)) => {
                let tx = begin(&inner.db)?;
                put(&tx, "keys", &keys)?;
                put(&tx, "bundle_to_restore", &unsent)?;
                tx.commit()?;
                Err(other)
            }
            Ok(answer) if Self::keep_bundle(&inner, &answer, bundle).is_ok() => put(&inner.db, "bundle_to_restore", &false),
            // Sans réponse, ou réponse qui ne le confirme pas : le serveur l'a peut-être reçu. Annoncer un échec
            // ferait oublier à la personne un mot de passe devenu le bon. Le changement vaut ici, et la prochaine
            // synchronisation le renvoie, ou signale ce que fait le serveur.
            _ => Ok(()),
        }
    }

    pub fn devices(&self) -> Result<Value> {
        self.lock_inner().opened()?;
        let mut answer = call(&*self.remote, "GET", "devices", Some(&self.secrets()?.token), None)?;
        // Vingt postes actifs au plus, et ceux qui ont été retirés.
        if answer["devices"].as_array().is_none_or(|list| list.len() > 2000 || list.iter().any(|d| text(d).len() > 4096)) {
            return Err(Error::Alert("liste des postes illisible ou démesurée".into()));
        }
        Ok(answer["devices"].take())
    }

    /// Lien d'ajout d'un autre poste. La clé de compte se transmet à part.
    pub fn invite_device(&self) -> Result<(String, String)> {
        let account = {
            let inner = self.lock_inner();
            inner.opened()?;
            inner.account()?
        };
        // Avant : un poste ajouté à un coffre encore inconnu du serveur en créerait un autre.
        self.publish()?;
        let answer = call(&*self.remote, "POST", "devices/invitation", Some(&self.secrets()?.token), Some("{}"))?;
        let code = answer["code"].as_str().filter(|c| c.len() <= 300).ok_or_else(|| Error::Offline("réponse illisible".into()))?.to_owned();
        let link = Invitation { server: account.server.clone(), code, escrow: Some(account.escrow_fingerprint()?) }.link();
        Ok((link, brief(&answer["expires_at"])))
    }

    /// Rend vrai si le retrait est aussi recopié hors de la base du serveur.
    pub fn revoke_device(&self, device: Uuid) -> Result<bool> {
        // Aucune synchronisation entre-temps : elle changerait la clé avant le retrait, et ce poste aurait la nouvelle.
        let _single = self.syncing.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        {
            // Retenu ici, et avant l'envoi : ni une réponse perdue ni un serveur qui se tait ne l'évitent.
            let inner = self.lock_inner();
            inner.opened()?;
            let tx = begin(&inner.db)?;
            require_rekey(&tx)?;
            tx.commit()?;
        }
        let answer = call(&*self.remote, "DELETE", &format!("devices/{device}"), Some(&self.secrets()?.token), None)?;
        Ok(answer["confirmed"] == true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_date_ecrite_par_le_client_ne_compte_pas() {
        let of = |n: usize, date: &str| Item { title: "t".into(), notes: "x".repeat(n).into(), updated_at: date.into(), ..Default::default() };
        let most = (180 * 1024..190 * 1024).rev().find(|n| check(&of(*n, "2026-01-01T00:00:00.1Z")).is_ok()).unwrap();
        assert!(check(&of(most, "2026-01-01T00:00:00.123456789Z")).is_ok());
        assert!(check(&of(most + 1, "")).is_err(), "témoin : la limite est bien là");
    }
}
