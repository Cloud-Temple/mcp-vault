//! Client réel contre serveur réel (PostgreSQL, OpenBao). Lancer : tests/bench/personal_client.sh
//!
//! `Line` est la liaison d'un poste : elle peut être coupée, perdre une réponse APRÈS que le
//! serveur a écrit, ou falsifier ce que le serveur dit.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use mcp_vault_core::crypto::{ItemContext, KdfParameters, SealedItem, VaultKey, decode, encode, fingerprint, public_key, random};
use mcp_vault_core::enroll::{Account, Enrollment, Invitation};
use mcp_vault_core::error::{Error, Result};
use mcp_vault_core::model::{Field, Item};
use mcp_vault_core::remote::{Answer, Http, Remote};
use mcp_vault_core::shares;
use mcp_vault_core::vault::{DeviceSecrets, KeyStore, Status, Vault};
use serde_json::{Value, json};
use uuid::Uuid;

const MASTER: &str = "phrase de passe d'essai";

type Hook = Box<dyn FnMut(&str, &str, Result<Answer>) -> Result<Answer> + Send>;

/// Méthode, morceau d'adresse, combien.
type Stop = Option<(&'static str, &'static str, usize)>;

#[derive(Clone, Default)]
struct Line {
    cut: Arc<Mutex<bool>>,
    /// Demandes à perdre AVANT le serveur.
    stop: Arc<Mutex<Stop>>,
    hook: Arc<Mutex<Option<Hook>>>,
}

impl Line {
    fn cut(&self, cut: bool) {
        *self.cut.lock().unwrap() = cut;
    }

    fn on(&self, hook: impl FnMut(&str, &str, Result<Answer>) -> Result<Answer> + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn off(&self) {
        *self.hook.lock().unwrap() = None;
    }

    /// Perd les `count` prochaines réponses à une demande `method` contenant `part`.
    fn lose(&self, method: &'static str, part: &'static str, mut count: usize) {
        self.on(move |m, path, answer| {
            if m == method && path.contains(part) && count > 0 {
                count -= 1;
                assert_eq!(answer.expect("la demande doit avoir atteint le serveur").status, 200);
                return Err(Error::Offline("réponse perdue".into()));
            }
            answer
        });
    }
}

struct Wire {
    http: Http,
    line: Line,
}

impl Remote for Wire {
    fn send(&self, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> Result<Answer> {
        if *self.line.cut.lock().unwrap() {
            return Err(Error::Offline("câble débranché".into()));
        }
        if let Some((m, part, left)) = self.line.stop.lock().unwrap().as_mut()
            && *left > 0 && *m == method && path.contains(*part)
        {
            *left -= 1;
            return Err(Error::Offline("demande jamais arrivée".into()));
        }
        let answer = self.http.send(method, path, token, body);
        match self.line.hook.lock().unwrap().as_mut() {
            Some(hook) => hook(method, path, answer),
            None => answer,
        }
    }
}

#[derive(Clone, Default)]
struct Keychain(Arc<Mutex<Option<DeviceSecrets>>>);

impl KeyStore for Keychain {
    fn load(&self) -> Result<Option<DeviceSecrets>> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, secrets: &DeviceSecrets) -> Result<()> {
        *self.0.lock().unwrap() = Some(secrets.clone());
        Ok(())
    }
    fn clear(&self) -> Result<()> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

fn server() -> String {
    std::env::var("MCP_VAULT_TEST_SERVER").expect("lancer par tests/bench/personal_client.sh")
}

fn banc(action: &str, body: Value) -> Value {
    let answer = Http::new(&server()).unwrap().send("POST", &format!("/banc/{action}"), None, Some(&body.to_string())).unwrap();
    assert_eq!(answer.status, 200, "{action} : {}", answer.body);
    answer.body
}

fn sql(query: &str) -> Value {
    banc("sql", json!({ "query": query }))["rows"].take()
}

fn cheap() -> KdfParameters {
    KdfParameters::with_cost(65_536, 2, 1).unwrap()
}

struct World {
    escrow: [u8; 32],
    principal: String,
    invitation: Invitation,
}

fn world() -> World {
    banc("new_world", json!({}));
    let escrow: [u8; 32] = random().unwrap();
    let public = public_key(&escrow).unwrap();
    let person = banc("person", json!({"escrow_public": encode(&public)}));
    let code = person["code"].as_str().unwrap().into();
    World {
        escrow,
        principal: person["principal_id"].as_str().unwrap().into(),
        invitation: Invitation { server: server(), code, escrow: Some(fingerprint(&public)) },
    }
}

struct Post {
    vault: Vault,
    line: Line,
    path: PathBuf,
    keychain: Keychain,
    account: Account,
}

impl std::ops::Deref for Post {
    type Target = Vault;
    fn deref(&self) -> &Vault {
        &self.vault
    }
}

fn wire(line: &Line) -> Box<Wire> {
    Box::new(Wire { http: Http::new(&server()).unwrap(), line: line.clone() })
}

fn install(line: Line, token: &str, done: (Account, mcp_vault_core::enroll::Keys, mcp_vault_core::crypto::AccountKey)) -> Post {
    let post = install_only(line, token, done);
    post.sync().unwrap();
    post
}

/// Enregistré sur le poste et ouvert, sans aucun échange avec le serveur.
fn install_only(line: Line, token: &str, done: (Account, mcp_vault_core::enroll::Keys, mcp_vault_core::crypto::AccountKey)) -> Post {
    let path = std::env::temp_dir().join(format!("mcpv-essai-{}.db", Uuid::new_v4()));
    let keychain = Keychain::default();
    Vault::install(&path, &done.0, &done.1, &done.2, token, &keychain).unwrap();
    let vault = Vault::load(&path, wire(&line), Box::new(keychain.clone())).unwrap();
    vault.unlock(MASTER).unwrap();
    Post { vault, line, path, keychain, account: done.0 }
}

fn first(world: &World) -> Post {
    let line = Line::default();
    let mut enrollment = Enrollment::new(world.invitation.clone(), "poste 1").unwrap();
    assert!(!enrollment.send(&*wire(&line)).unwrap().1);
    let done = enrollment.create(MASTER, cheap()).unwrap();
    let token = enrollment.token().to_owned();
    install(line, &token, done)
}

fn other(from: &Post) -> Post {
    let line = Line::default();
    let mut enrollment = Enrollment::new(Invitation::parse(&from.invite_device().unwrap().0).unwrap(), "poste 2").unwrap();
    assert!(enrollment.send(&*wire(&line)).unwrap().1);
    let done = enrollment.join(MASTER, &from.account_key().unwrap()).unwrap();
    let token = enrollment.token().to_owned();
    install(line, &token, done)
}

impl Post {
    /// Ferme et rouvre l'application : rien ne doit dépendre de la mémoire.
    fn restart(self) -> Self {
        self.restart_with(MASTER)
    }

    fn restart_with(mut self, master: &str) -> Self {
        self.vault = Vault::load(&self.path, wire(&self.line), Box::new(self.keychain.clone())).unwrap();
        self.vault.unlock(master).unwrap();
        self
    }

    fn passwords(&self) -> Vec<String> {
        self.list("").unwrap().iter().filter(|s| !s.trashed).map(|s| password(&self.get(s.id).unwrap().item)).collect()
    }

    fn edit_all(&self, password: &str) {
        self.list("").unwrap().iter().for_each(|s| self.edit(s.id, password));
    }

    fn edit(&self, id: Uuid, password: &str) {
        let opened = self.get(id).unwrap();
        self.save(id, &opened, login(&opened.item.title, password)).unwrap();
    }

    fn clean(&self) -> Status {
        let status = self.sync().unwrap();
        assert_eq!((status.pending, status.blocked), (0, 0), "{status:?}");
        status
    }
}

fn login(title: &str, password: &str) -> Item {
    Item {
        kind: "login".into(),
        title: title.into(),
        fields: vec![Field::new("username", "text", "dominique"), Field::new("password", "secret", password)],
        ..Default::default()
    }
}

fn password(item: &Item) -> String {
    item.field("password").unwrap_or_default().to_owned()
}

fn versions(post: &Post, id: Uuid) -> Vec<String> {
    let mut out: Vec<String> = post.branches(id).unwrap().iter().map(|b| password(b.item.as_ref().unwrap())).collect();
    out.sort();
    out
}

// ── Enrôlement ───────────────────────────────────────────────────────────────

#[test]
fn enrolement_dont_chaque_reponse_se_perd() {
    let world = world();
    let line = Line::default();
    let mut enrollment = Enrollment::new(world.invitation.clone(), "poste").unwrap();
    line.lose("POST", "enroll", 1);
    assert_eq!(enrollment.send(&*wire(&line)).unwrap_err().code(), "offline");
    enrollment.send(&*wire(&line)).unwrap();
    let post = install_only(line, enrollment.token(), enrollment.create(MASTER, cheap()).unwrap());
    // Le serveur garde les clés, mais le poste ne le sait pas, et l'application se ferme.
    post.line.lose("PUT", "keys", 1);
    assert_eq!(post.publish().unwrap_err().code(), "offline");
    let post = post.restart();
    post.add(login("Essai", "un")).unwrap();
    post.clean();
    assert_eq!(sql("SELECT count(*) FROM vault_personal.devices"), json!([["1"]]));
    assert_eq!(other(&post).passwords(), ["un"], "un second poste s'ajoute avec la clé de compte gardée");
}

/// Clés acceptées sans que ce poste le sache, puis mot de passe changé ailleurs : ce sont toujours
/// les siennes, il ne doit pas croire que quelqu'un d'autre a créé le coffre.
#[test]
fn depot_perdu_puis_mot_de_passe_change_ailleurs() {
    let world = world();
    let mut enrollment = Enrollment::new(world.invitation.clone(), "poste 1").unwrap();
    enrollment.send(&*wire(&Line::default())).unwrap();
    let a = install_only(Line::default(), enrollment.token(), enrollment.create(MASTER, cheap()).unwrap());
    a.line.lose("PUT", "keys", 1);
    assert_eq!(a.publish().unwrap_err().code(), "offline");
    a.add(login("Hors ligne", "un")).unwrap();
    let code = banc("invite", json!({"principal_id": world.principal}))["code"].as_str().unwrap().into();
    let mut second = Enrollment::new(Invitation { code, ..world.invitation.clone() }, "poste 2").unwrap();
    assert!(second.send(&*wire(&Line::default())).unwrap().1);
    let b = install(Line::default(), second.token(), second.join(MASTER, &a.account_key().unwrap()).unwrap());
    b.change_password(MASTER, "un autre mot de passe", cheap()).unwrap();
    a.clean();
    b.clean();
    assert_eq!((a.passwords(), b.passwords()), (vec!["un".to_owned()], vec!["un".to_owned()]));
    a.restart_with("un autre mot de passe");
}

/// Deux premiers postes à la fois : le second ne remplace pas les clés du premier, et garde ce
/// que la personne y a déjà écrit.
#[test]
fn deux_creations_du_meme_coffre() {
    let world = world();
    let code = banc("invite", json!({"principal_id": world.principal}))["code"].as_str().unwrap().into();
    let posts = [world.invitation.clone(), Invitation { code, ..world.invitation.clone() }].map(|link| {
        let mut enrollment = Enrollment::new(link, "poste").unwrap();
        assert!(!enrollment.send(&*wire(&Line::default())).unwrap().1);
        install_only(Line::default(), enrollment.token(), enrollment.create(MASTER, cheap()).unwrap())
    });
    posts[1].add(login("Ici seulement", "deux")).unwrap();
    posts[0].add(login("Banque", "un")).unwrap();
    posts[0].clean();
    let error = posts[1].sync().unwrap_err();
    assert!(error.code() == "invalid" && error.to_string().contains("créé sur un autre poste"), "{error}");
    assert_eq!(posts[1].invite_device().unwrap_err().code(), "invalid", "n'invite pas pour un coffre qui n'est pas le sien");
    assert_eq!(posts[1].passwords(), ["deux"]);
    posts[0].edit_all("trois");
    posts[0].clean();
    assert_eq!(posts[0].passwords(), ["trois"]);
}

/// Un serveur qui répond « gardé » en montrant d'autres clés n'a rien gardé.
#[test]
fn depot_des_cles_accuse_sans_etre_garde() {
    let world = world();
    let foreign = {
        let mut enrollment = Enrollment::new(world.invitation.clone(), "x").unwrap();
        enrollment.send(&*wire(&Line::default())).unwrap();
        json!(enrollment.create(MASTER, cheap()).unwrap().1)
    };
    let mut enrollment = Enrollment::new(self::world().invitation, "poste").unwrap();
    enrollment.send(&*wire(&Line::default())).unwrap();
    let post = install_only(Line::default(), enrollment.token(), enrollment.create(MASTER, cheap()).unwrap());
    for (status, code) in [(200, "alert"), (409, "invalid")] {
        let foreign = foreign.clone();
        post.line.on(move |method, path, answer| {
            if method == "PUT" && path.contains("keys") {
                let mut body = foreign.clone();
                (body["bundle_version"], body["error_type"]) = (json!(1), json!("keys_changed"));
                return Ok(Answer { status, body });
            }
            answer
        });
        assert_eq!(post.publish().unwrap_err().code(), code);
    }
    post.line.off();
    post.clean();
}

/// Verrouillé, ou poste endormi, pendant la dérivation : l'ouverture n'aboutit pas.
#[test]
fn ouverture_perimee_pendant_la_derivation() {
    let post = first(&world());
    post.lock();
    assert_eq!(post.unlock_if(MASTER, || false).unwrap_err().code(), "locked");
    assert!(!post.is_unlocked());
    post.unlock_if(MASTER, || true).unwrap();
}

/// Toute la réponse serait construite d'un coup dans la fenêtre.
#[test]
fn liste_de_postes_demesuree_refusee() {
    let post = first(&world());
    assert_eq!(post.devices().unwrap().as_array().unwrap().len(), 1);
    for (count, name) in [(2001, "p".to_owned()), (1, "p".repeat(5000))] {
        post.line.on(move |_, _, answer| {
            answer.map(|mut answer| {
                answer.body["devices"] = json!(vec![json!({"name": name}); count]);
                answer
            })
        });
        assert_eq!(post.devices().unwrap_err().code(), "alert");
    }
}

#[test]
fn sequestre_substitue_a_l_enrolement() {
    let world = world();
    let line = Line::default();
    let attacker = encode(&public_key(&random().unwrap()).unwrap());
    line.on(move |_, _, answer| {
        answer.map(|mut a| {
            a.body["org"]["escrow_public"] = json!(attacker);
            a
        })
    });
    let mut enrollment = Enrollment::new(world.invitation.clone(), "poste").unwrap();
    assert_eq!(enrollment.send(&*wire(&line)).unwrap_err().code(), "alert");
    // Poste suivant, invitation sans empreinte : la signature du premier poste protège encore.
    line.off();
    let code = banc("invite", json!({"principal_id": world.principal}))["code"].as_str().unwrap().into();
    let post = first(&World { invitation: Invitation { code, ..world.invitation.clone() }, ..world });
    let mut link = Invitation::parse(&post.invite_device().unwrap().0).unwrap();
    link.escrow = None;
    let attacker = encode(&public_key(&random().unwrap()).unwrap());
    line.on(move |_, _, answer| {
        answer.map(|mut a| {
            a.body["org"]["escrow_public"] = json!(attacker);
            a
        })
    });
    let mut enrollment = Enrollment::new(link, "poste 2").unwrap();
    enrollment.send(&*wire(&line)).unwrap();
    assert_eq!(enrollment.join(MASTER, &post.account_key().unwrap()).unwrap_err().code(), "alert");
}

#[test]
fn second_poste_refuse_un_mauvais_mot_de_passe() {
    let world = world();
    let post = first(&world);
    let mut enrollment = Enrollment::new(Invitation::parse(&post.invite_device().unwrap().0).unwrap(), "poste 2").unwrap();
    enrollment.send(&*wire(&Line::default())).unwrap();
    let key = post.account_key().unwrap();
    assert_eq!(enrollment.join("faux", &key).unwrap_err().code(), "wrong_password");
    assert!(enrollment.join(MASTER, &key).is_ok());
}

// ── Synchronisation ──────────────────────────────────────────────────────────

#[test]
fn deux_postes_voient_la_meme_chose() {
    let a = first(&world());
    let ids: Vec<Uuid> = (0..5).map(|i| a.add(login(&format!("Fiche {i}"), &format!("p{i}"))).unwrap()).collect();
    a.clean();
    let b = other(&a);
    assert_eq!(b.passwords(), a.passwords());
    b.edit(ids[2], "nouveau");
    b.set_trashed(ids[0], true).unwrap();
    b.clean();
    a.clean();
    assert_eq!(a.passwords(), ["p1", "nouveau", "p3", "p4"]);
    let history = a.get(ids[2]).unwrap().item.history;
    assert_eq!(history.iter().map(|h| h.value.as_str()).collect::<Vec<_>>(), ["p2"]);
    a.set_trashed(ids[0], false).unwrap();
    a.clean();
    b.clean();
    assert_eq!(b.passwords().len(), 5);
}

#[test]
fn sante_de_tous_les_mots_de_passe() {
    let world = world();
    let a = first(&world);
    let of = |kind: &str, title: &str, fields: Vec<Field>| a.add(Item { kind: kind.into(), title: title.into(), fields, ..Default::default() }).unwrap();
    let weak = a.add(login("Site", "azerty")).unwrap();
    let wifi = of("wifi", "Bureau", vec![Field::new("ssid", "text", "b"), Field::new("password", "secret", "azerty")]);
    of("server", "Sain", vec![Field::new("password", "secret", "v7#Kq9!xTz2@Lm4$Wp")]);
    // Ni mot de passe, ni mot de passe en corbeille : hors du compte.
    of("code", "Porte", vec![Field::new("pin", "secret", "1234")]);
    let gone = a.add(login("Ancien", "azerty")).unwrap();
    a.set_trashed(gone, true).unwrap();
    let mut health = a.health().unwrap();
    let mut both = vec![weak, wifi];
    both.sort();
    health.weak.sort();
    health.reused.iter_mut().for_each(|g| g.sort());
    assert_eq!((health.total, &health.weak, &health.reused), (3, &both, &vec![both.clone()]));
}

#[test]
fn rien_de_lisible_sur_le_serveur_ni_sur_le_disque() {
    let world = world();
    let a = first(&world);
    let secret = "MotDePasseTemoin-7391";
    a.add(login("TitreTemoin", secret)).unwrap();
    a.clean();
    a.line.cut(true);
    a.add(login("TitreTemoin2", secret)).unwrap();
    let dump = sql("SELECT content||wrapped_key FROM vault_personal.versions")[0][0].as_str().unwrap().to_owned();
    let base = String::from_utf8_lossy(&decode(&dump[..dump.len() - 80]).unwrap()).into_owned();
    let mut local = std::fs::read(&a.path).unwrap();
    local.extend(std::fs::read(a.path.with_extension("db-wal")).unwrap_or_default());
    let local = String::from_utf8_lossy(&local).into_owned();
    let secrets = a.keychain.load().unwrap().unwrap();
    for text in [secret, "TitreTemoin", MASTER, secrets.account_key.as_str(), secrets.token.as_str()] {
        assert!(!base.contains(text) && !local.contains(text), "{text} lisible");
    }
    // Témoins : la modification en attente est bien dans ce qui a été lu, et un texte en clair s'y verrait.
    let draft = rusqlite::Connection::open(&a.path).unwrap().query_row("SELECT draft FROM outbox", [], |r| r.get::<_, String>(0)).unwrap();
    assert!(local.contains(&draft[..40]) && local.contains(&a.account.principal_id.to_string()));
}

/// Coffre neuf : tant que rien n'a été écrit, chaque lecture est complète et ne contient pas la fiche.
#[test]
fn premiere_fiche_dont_l_envoi_n_arrive_pas() {
    for restored in [false, true] {
        let mut a = first(&world());
        if restored {
            banc("snapshot", json!({}));
        }
        let id = a.add(login("Banque", "un")).unwrap();
        *a.line.stop.lock().unwrap() = Some(("PUT", "items/", 3));
        for _ in 0..2 {
            assert_eq!(a.sync().unwrap_err().code(), "offline");
            let status = a.status().unwrap();
            assert_eq!((status.pending, status.proposals), (1, 0), "elle attend toujours son envoi");
        }
        if restored {
            banc("restore", json!({}));
        }
        a = a.restart();
        a.edit(id, "deux");
        assert_eq!(a.sync().unwrap_err().code(), "offline");
        assert_eq!(a.clean().proposals, 0);
        assert_eq!((a.passwords(), other(&a).passwords()), (vec!["deux".to_owned()], vec!["deux".to_owned()]));
    }
}

#[test]
fn quarante_modifications_hors_ligne_sans_proposition() {
    let a = first(&world());
    let id = a.add(login("Banque", "départ")).unwrap();
    a.clean();
    let b = other(&a);
    a.line.cut(true);
    (0..40).for_each(|n| a.edit(id, &format!("essai {n}")));
    a.line.cut(false);
    for post in [&a, &b] {
        assert_eq!(post.clean().proposals, 0);
        assert_eq!(post.passwords(), ["essai 39"]);
    }
}

/// Deux enregistrements partis de la même version : le second n'a pas vu le premier.
#[test]
fn second_enregistrement_depuis_une_version_ancienne() {
    let a = first(&world());
    let id = a.add(login("Banque", "départ")).unwrap();
    a.clean();
    for (n, lost) in [(0, false), (1, true)] {
        let opened = a.get(id).unwrap();
        a.save(id, &opened, login("Banque", "premier")).unwrap();
        *a.line.stop.lock().unwrap() = Some(("PUT", "items/", usize::from(!lost)));
        if lost {
            a.line.lose("PUT", "items/", 1);
        }
        assert_eq!(a.sync().unwrap_err().code(), "offline");
        a.line.off();
        a.save(id, &opened, login("Banque", "second")).unwrap();
        assert_eq!(a.sync().unwrap().proposals, 0, "cas {n}");
        assert_eq!(versions(&a, id), ["premier", "second"], "cas {n} : un conflit, pas un remplacement");
        let seen: Vec<Uuid> = a.branches(id).unwrap().iter().map(|b| b.tag).collect();
        a.resolve(id, login("Banque", "choisi"), false, &seen).unwrap();
        a.clean();
    }
}

#[test]
fn suppression_arrivee_pendant_la_saisie() {
    let a = first(&world());
    let id = a.add(login("Banque", "un")).unwrap();
    a.clean();
    let b = other(&a);
    let opened = a.get(id).unwrap();
    b.set_trashed(id, true).unwrap();
    b.clean();
    a.clean();
    a.save(id, &opened, login("Banque", "deux")).unwrap();
    a.clean();
    b.clean();
    for post in [&a, &b] {
        assert_eq!(post.passwords(), ["deux"], "la modification l'emporte sur la corbeille");
    }
}

/// Restauration d'avant un changement de clé, sur un serveur qui ne demande pas de la changer.
#[test]
fn ancienne_cle_rendue_changee_sans_que_le_serveur_le_demande() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let b = other(&a);
    banc("snapshot", json!({}));
    a.revoke_device(b.account.device_id).unwrap();
    a.clean();
    assert_eq!(a.key_generation().unwrap(), 2);
    banc("restore", json!({}));
    sql("UPDATE vault_personal.principals SET rekey_wanted=false");
    *a.line.stop.lock().unwrap() = Some(("POST", "rekey", 1));
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    assert_eq!(a.key_generation().unwrap(), 1, "témoin : l'ancienne clé est bien revenue");
    let a = a.restart();
    let changes = Arc::new(Mutex::new(0));
    let seen = changes.clone();
    a.line.on(move |method, path, answer| {
        *seen.lock().unwrap() += i32::from(method == "POST" && path.contains("rekey"));
        answer
    });
    a.clean();
    a.line.off();
    // Le numéro 2, repris pour une autre clé, serait remarqué ensuite et changé encore : deux envois.
    assert_eq!(*changes.lock().unwrap(), 1, "un numéro déjà servi a été repris");
    assert_eq!(sql("SELECT key_generation FROM vault_personal.principals"), json!([["3"]]), "un numéro jamais servi");
    a.clean();
    assert_eq!((a.key_generation().unwrap(), a.passwords()), (3, vec!["un".to_owned()]), "une seule fois");
}

/// Un poste a été retiré : la clé qu'il connaît ne doit plus rien protéger de nouveau.
#[test]
fn rien_ne_part_avant_le_changement_de_cle() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let b = other(&a);
    a.revoke_device(b.account.device_id).unwrap();
    let id = a.add(login("Nouvelle", "deux")).unwrap();
    a.edit_all("trois");
    *a.line.stop.lock().unwrap() = Some(("POST", "rekey", 1));
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    assert_eq!(sql("SELECT count(*) FROM vault_personal.versions"), json!([["1"]]), "rien n'est parti sous l'ancienne clé");
    assert!(a.status().unwrap().pending == 2 && a.get(id).is_ok(), "rien n'est perdu non plus");
    a.clean();
    assert_eq!(sql("SELECT DISTINCT generation FROM vault_personal.versions"), json!([["2"]]));
    assert_eq!(a.restart().passwords(), ["trois", "trois"]);
}

/// Serveur hostile : il retire le poste, mais ne dit pas qu'il faut changer la clé. Ou la réponse se perd.
#[test]
fn retrait_d_un_poste_change_la_cle_sans_que_le_serveur_le_demande() {
    for lost in [false, true] {
        let a = first(&world());
        a.add(login("Banque", "un")).unwrap();
        a.clean();
        let b = other(&a);
        if lost {
            a.line.lose("DELETE", "devices", 1);
        }
        assert_eq!(a.revoke_device(b.account.device_id).is_err(), lost);
        let a = a.restart();
        a.line.on(silent);
        a.add(login("Nouvelle", "deux")).unwrap();
        a.clean();
        assert_eq!(sql("SELECT DISTINCT generation FROM vault_personal.versions"), json!([["2"]]), "réponse perdue : {lost}");
        a.clean();
        assert_eq!(a.key_generation().unwrap(), 2, "une seule fois");
    }
}

/// Le serveur sert une clé que ce poste n'avait pas encore vue, mais d'AVANT le retrait : le poste retiré la connaît.
#[test]
fn cle_inconnue_mais_anterieure_au_retrait_changee_quand_meme() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let (b, c) = (other(&a), other(&a));
    // B change la clé pendant que A est fermé.
    b.revoke_device(c.account.device_id).unwrap();
    b.clean();
    assert_eq!((a.key_generation().unwrap(), b.key_generation().unwrap()), (1, 2));
    a.revoke_device(b.account.device_id).unwrap();
    a.line.on(silent);
    a.sync().unwrap();
    a.clean();
    assert_eq!((a.key_generation().unwrap(), sql("SELECT key_generation FROM vault_personal.principals")), (3, json!([["3"]])));
}

/// Restauration d'avant la création du coffre : ce poste rend ses clés, puis les change de lui-même.
#[test]
fn cles_rendues_apres_une_restauration_changees_sans_qu_on_le_demande() {
    let (line, world) = (Line::default(), world());
    let mut enrollment = Enrollment::new(world.invitation.clone(), "poste 1").unwrap();
    enrollment.send(&*wire(&line)).unwrap();
    banc("snapshot", json!({}));
    let done = enrollment.create(MASTER, cheap()).unwrap();
    let a = install(line, enrollment.token(), done);
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    assert_eq!(a.key_generation().unwrap(), 1, "témoin : un coffre neuf garde sa clé");
    banc("restore", json!({}));
    sql("UPDATE vault_personal.principals SET rekey_wanted=false");
    a.line.on(silent);
    a.sync().unwrap();
    a.clean();
    assert_eq!(a.key_generation().unwrap(), 2);
    // Ce que le serveur a perdu est proposé, et repart sous la nouvelle clé.
    a.accept_proposal(a.proposals().unwrap()[0].id).unwrap();
    a.clean();
    assert_eq!((a.passwords(), sql("SELECT DISTINCT generation FROM vault_personal.versions")), (vec!["un".to_owned()], json!([["2"]])));
}

fn silent(_: &str, _: &str, answer: Result<Answer>) -> Result<Answer> {
    answer.map(|mut answer| {
        if answer.body["rekey_wanted"] == true {
            answer.body["rekey_wanted"] = json!(false);
        }
        answer
    })
}

/// « Remettre » ne garde l'actuelle que si l'historique sait garder ce qui change : les mots de passe.
#[test]
fn proposition_remise_sans_effacer_une_note_ni_une_cle() {
    for (secret, together) in [(false, true), (true, false)] {
        let a = first(&world());
        let id = a.add(login("Serveur", "un")).unwrap();
        a.clean();
        banc("snapshot", json!({}));
        a.edit(id, "deux");
        a.clean();
        let b = other(&a);
        banc("restore", json!({}));
        // B, inscrit après la sauvegarde, n'existe plus ; A propose sa version perdue.
        drop(b);
        a.clean();
        let opened = a.get(id).unwrap();
        let mut now = login("Serveur", "trois");
        if secret {
            now.fields.push(Field::new("private_key", "secret", "clé SSH"));
        }
        a.save(id, &opened, now).unwrap();
        a.clean();
        let proposal = a.proposals().unwrap().into_iter().find(|p| p.item.as_ref().is_some_and(|i| password(i) == "deux")).unwrap();
        let back = a.accept_proposal(proposal.id).unwrap();
        a.clean();
        assert_eq!(back == id, together);
        let all: Vec<Item> = a.list("").unwrap().iter().map(|s| a.get(s.id).unwrap().item).collect();
        assert!(all.iter().any(|i| password(i) == "deux"));
        if together {
            assert!(all[0].history.iter().any(|h| h.value.as_str() == "trois"));
        } else {
            assert!(all.iter().any(|i| i.field("private_key") == Some("clé SSH")), "la clé a disparu");
        }
    }
}

/// Un serveur un temps faussé ne doit pas laisser de quoi bloquer le poste une fois redevenu sain.
#[test]
fn nombres_hors_bornes_refuses_puis_tout_repart() {
    let a = first(&world());
    let id = a.add(login("Banque", "un")).unwrap();
    a.clean();
    type Change = fn(&mut Value);
    let changes: [Change; 8] = [
        |page| page["cursor"] = json!(1_000_000_000_000_000_000_u64),
        |page| page["bundle_version"] = json!(u32::MAX),
        |page| page["bundle_version"] = json!(i32::MAX),
        |page| page["bundle_version"] = json!(0),
        |page| page["items"][0]["revision"] = json!(0),
        |page| page["items"][0]["revision"] = json!((1_u64 << 62) + 1),
        |page| page["items"][0]["current"]["wrapped_key"] = json!("AAAA"),
        |page| (page["reset"], page["more"], page["cursor"]) = (json!(true), json!(true), json!(5)),
    ];
    for (n, change) in changes.into_iter().enumerate() {
        a.edit(id, &format!("essai {n}"));
        let mut asked = 0;
        a.line.on(move |method, path, answer| {
            let mut answer = answer?;
            if method == "GET" && path.contains("sync") {
                asked += 1;
                assert!(asked < 10, "cas {n} : le poste tourne en rond");
                if answer.body["items"] == json!([]) {
                    answer.body["items"] = json!([{"item_id": Uuid::new_v4(), "epoch": Uuid::new_v4(), "revision": 1, "change_seq": 1, "state": "live",
                        "current": {"mutation_id": Uuid::new_v4(), "parent_epoch": null, "parent_revision": null, "state": "live", "generation": 1,
                                    "wrapped_key": encode(&[0; 60]), "content": "AAAA"}, "branches": []}]);
                }
                change(&mut answer.body);
            }
            Ok(answer)
        });
        assert_eq!(a.sync().unwrap_err().code(), "alert", "cas {n}");
        a.line.off();
        assert_eq!(a.clean().proposals, 0, "cas {n}");
        assert_eq!(a.passwords(), [format!("essai {n}")]);
    }
}

#[test]
fn mot_de_passe_change_sans_reponse_du_serveur() {
    for arrived in [true, false] {
        let a = first(&world());
        a.add(login("Banque", "un")).unwrap();
        a.clean();
        if arrived {
            a.line.lose("PUT", "keys", 2);
        } else {
            *a.line.stop.lock().unwrap() = Some(("PUT", "keys", 2));
        }
        a.change_password(MASTER, "nouveau maître", cheap()).expect("le changement vaut ici, il partira plus tard");
        a.line.off();
        let a = a.restart_with("nouveau maître");
        a.lock();
        assert_eq!(a.unlock(MASTER).unwrap_err().code(), "wrong_password");
        a.unlock("nouveau maître").unwrap();
        a.clean();
        // Un poste ajouté ensuite le confirme : c'est bien ce que le serveur a.
        let mut enrollment = Enrollment::new(Invitation::parse(&a.invite_device().unwrap().0).unwrap(), "poste 2").unwrap();
        enrollment.send(&*wire(&a.line)).unwrap();
        assert!(enrollment.create(MASTER, cheap()).is_err(), "le coffre existe : il se rejoint");
        assert_eq!(enrollment.join(MASTER, &a.account_key().unwrap()).err().unwrap().code(), "wrong_password");
        enrollment.join("nouveau maître", &a.account_key().unwrap()).unwrap();
        a.change_password("nouveau maître", "encore un autre", cheap()).unwrap();
        assert!(!a.status().unwrap().password_changed_elsewhere);
    }
}

/// Application fermée pendant l'attente : le serveur a déjà le nouveau mot de passe, ce poste doit le connaître aussi.
#[test]
fn application_fermee_pendant_le_changement_de_mot_de_passe() {
    let mut a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let (path, copy) = (a.path.clone(), a.path.with_extension("fermee.db"));
    let kept = copy.clone();
    a.line.on(move |method, path_of, answer| {
        if method == "PUT" && path_of.contains("keys") {
            // L'état du poste à cet instant : c'est tout ce qui resterait.
            rusqlite::Connection::open(&path).unwrap().execute("VACUUM INTO ?1", [kept.to_str().unwrap()]).unwrap();
        }
        answer
    });
    a.change_password(MASTER, "nouveau maître", cheap()).unwrap();
    a.line.off();
    a.path = copy;
    let a = a.restart_with("nouveau maître");
    a.clean();
    assert_eq!(a.passwords(), ["un"]);
    a.change_password("nouveau maître", "encore un autre", cheap()).unwrap();
}

/// Réponse 200 qui ne confirme rien, d'un relais ou d'un serveur hostile : il a pourtant le nouveau mot de passe.
#[test]
fn changement_de_mot_de_passe_mal_confirme() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    a.line.on(|method, path, answer| match answer {
        Ok(answer) if method == "PUT" && path.contains("keys") => Ok(Answer { body: json!({"status": "ok"}), ..answer }),
        other => other,
    });
    a.change_password(MASTER, "nouveau maître", cheap()).expect("annoncer un échec ferait oublier le bon mot de passe");
    a.line.off();
    let a = a.restart_with("nouveau maître");
    a.clean();
    a.change_password("nouveau maître", "encore un autre", cheap()).unwrap();
}

/// Premier envoi reçu mais sans réponse, puis poste retiré : les autres postes ont déjà le nouveau mot de passe.
#[test]
fn poste_retire_pendant_le_changement_de_mot_de_passe() {
    let a = first(&world());
    let mut sent = 0;
    a.line.on(move |method, path, answer| {
        if method != "PUT" || !path.contains("keys") {
            return answer;
        }
        sent += 1;
        if sent == 1 {
            return Err(Error::Offline("réponse perdue".into()));
        }
        Ok(Answer { status: 401, body: json!({"status": "error", "error_type": "device_unknown", "message": "retiré"}) })
    });
    a.change_password(MASTER, "nouveau maître", cheap()).expect("annoncer un échec ferait oublier le bon mot de passe");
    a.lock();
    assert_eq!(a.unlock(MASTER).unwrap_err().code(), "wrong_password");
    a.unlock("nouveau maître").unwrap();
}

/// Refus : l'ancien mot de passe reste le seul bon.
#[test]
fn changement_de_mot_de_passe_refuse() {
    let a = first(&world());
    a.line.on(|method, path, answer| {
        if method == "PUT" && path.contains("keys") {
            return Ok(Answer { status: 409, body: json!({"status": "error", "error_type": "keys_changed", "message": "non"}) });
        }
        answer
    });
    assert_eq!(a.change_password(MASTER, "nouveau maître", cheap()).unwrap_err().code(), "keys_changed");
    a.lock();
    assert_eq!(a.unlock("nouveau maître").unwrap_err().code(), "wrong_password");
    a.unlock(MASTER).unwrap();
}

/// Une enveloppe falsifiée n'est pas une faute de frappe : la personne chercherait son erreur pour rien.
#[test]
fn enveloppe_falsifiee_a_l_ajout_d_un_poste() {
    let a = first(&world());
    type Change = fn(&mut Value);
    let changes: [(Change, &str); 4] = [
        (|_| (), "ok"),
        (|body| body["bundle"]["rank"] = json!(7), "alert"),
        (|body| body["org"]["escrow_threshold"] = json!(0), "alert"),
        (|body| body["org"]["escrow_shares"] = json!(99), "alert"),
    ];
    for (n, (change, wanted)) in changes.into_iter().enumerate() {
        let line = Line::default();
        line.on(move |_, _, answer| answer.map(|mut answer| { change(&mut answer.body); answer }));
        let mut enrollment = Enrollment::new(Invitation::parse(&a.invite_device().unwrap().0).unwrap(), "poste 2").unwrap();
        let result = enrollment.send(&*wire(&line)).map(drop).and_then(|()| enrollment.join(MASTER, &a.account_key().unwrap()).map(drop));
        assert_eq!(result.as_ref().map_or_else(|e| e.code(), |()| "ok"), wanted, "cas {n}");
    }
}

#[test]
fn coffre_plein_dit_avant_l_ajout() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    let db = rusqlite::Connection::open(&a.path).unwrap();
    db.execute_batch("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<19998) \
                      INSERT INTO items(item_id,body) SELECT 'factice-'||i,'{}' FROM n").unwrap();
    assert_eq!(a.add_all(vec![login("a", "1"), login("b", "2")]).unwrap_err().code(), "invalid");
    a.add(login("Dernière", "deux")).unwrap();
    assert_eq!(a.add(login("De trop", "trois")).unwrap_err().code(), "invalid");
    db.execute("DELETE FROM items WHERE item_id LIKE 'factice-%'", []).unwrap();
    assert_eq!(a.clean().pending, 0);
    assert_eq!(a.passwords(), ["un", "deux"]);
}

/// La clé change pendant une ouverture : celle retenue à la fin doit être la nouvelle.
#[test]
fn ouverture_pendant_un_changement_de_cle() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    a.change_password(MASTER, MASTER, KdfParameters::with_cost(262_144, 8, 1).unwrap()).unwrap();
    let b = other(&a);
    a.revoke_device(b.account.device_id).unwrap();
    std::thread::scope(|threads| {
        let opening = threads.spawn(|| a.unlock(MASTER));
        std::thread::sleep(std::time::Duration::from_millis(100));
        a.sync().unwrap();
        assert!(!opening.is_finished(), "témoin : la dérivation dure encore");
        opening.join().unwrap().unwrap();
    });
    assert_eq!((a.key_generation().unwrap(), a.passwords()), (2, vec!["un".to_owned()]));
    a.add(login("Suite", "deux")).unwrap();
    a.clean();
    assert_eq!(a.restart().passwords(), ["un", "deux"]);
}

#[test]
fn ajout_groupe_tout_ou_rien() {
    let a = first(&world());
    let block = |sql: &str| rusqlite::Connection::open(&a.path).unwrap().execute_batch(sql).unwrap();
    block("CREATE TRIGGER panne BEFORE INSERT ON outbox WHEN (SELECT count(*) FROM outbox)>=2 BEGIN SELECT RAISE(ABORT,'disque plein'); END");
    let items = || vec![login("a", "1"), login("", "sans titre"), login("b", "2"), login("c", "3")];
    assert_eq!(a.add_all(items()).unwrap_err().code(), "storage");
    assert_eq!((a.status().unwrap().pending, a.passwords().len()), (0, 0));
    block("DROP TRIGGER panne");
    let (added, refused) = a.add_all(items()).unwrap();
    assert_eq!((added, refused.len(), a.passwords()), (3, 1, vec!["1".to_owned(), "2".into(), "3".into()]));
    a.clean();
    a.lock();
    assert_eq!(a.add_all(items()).unwrap_err().code(), "locked");
    assert_eq!(a.devices().unwrap_err().code(), "locked", "verrouillé, le jeton du poste ne sert pas");
}

#[test]
fn hors_ligne_puis_redemarrage_rien_ne_se_perd() {
    let a = first(&world());
    let kept = a.add(login("Banque", "un")).unwrap();
    a.clean();
    a.line.cut(true);
    a.edit(kept, "deux");
    a.edit(kept, "trois");
    a.add(login("Impôts", "x")).unwrap();
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    let a = a.restart();
    assert_eq!(a.passwords(), ["trois", "x"]);
    assert_eq!(a.status().unwrap().pending, 2, "deux modifications de la même fiche partent en une fois");
    a.line.cut(false);
    a.clean();
    assert_eq!(a.passwords(), ["trois", "x"]);
    assert_eq!(versions(&a, kept), ["trois"], "aucun conflit avec soi-même");
}

#[test]
fn ecriture_reussie_dont_la_reponse_se_perd() {
    let a = first(&world());
    let id = a.add(login("Banque", "un")).unwrap();
    a.clean();
    a.edit(id, "deux");
    a.line.lose("PUT", "items/", 1);
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    // Une autre modification arrive avant que le poste sache que la première est passée.
    a.edit(id, "trois");
    let a = a.restart();
    a.clean();
    assert_eq!(versions(&a, id), ["trois"], "ni doublon, ni conflit avec soi-même");
    assert_eq!(a.get(id).unwrap().item.history.len(), 2);
}

#[test]
fn accuse_recu_mais_relecture_coupee() {
    let a = first(&world());
    let id = a.add(login("Banque", "un")).unwrap();
    a.clean();
    a.edit(id, "deux");
    let mut reads = 0;
    a.line.on(move |method, path, answer| {
        reads += usize::from(method == "GET" && path.contains("sync"));
        if reads == 2 { Err(Error::Offline("coupé".into())) } else { answer }
    });
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    let a = a.restart();
    assert_eq!(a.passwords(), ["deux"], "la fiche ne doit pas revenir à l'ancienne valeur");
    a.line.off();
    a.edit(id, "trois");
    a.clean();
    assert_eq!(versions(&a, id), ["trois"]);
}

#[test]
fn deux_postes_hors_ligne_gardent_les_deux_versions() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    b.edit(id, "de B");
    a.clean();
    b.clean();
    a.clean();
    for post in [&a, &b] {
        assert_eq!(versions(post, id), ["de A", "de B"]);
        assert_eq!(post.status().unwrap().conflicts, 1);
    }
    let seen: Vec<Uuid> = b.branches(id).unwrap().iter().map(|v| v.tag).collect();
    b.resolve(id, login("Banque", "choisi"), false, &seen).unwrap();
    b.clean();
    a.clean();
    assert_eq!((versions(&a, id), a.status().unwrap().conflicts), (vec!["choisi".to_owned()], 0));
}

#[test]
fn trancher_un_conflit_ne_perd_aucun_mot_de_passe() {
    for keep in ["A2", "B2"] {
        let a = first(&world());
        let id = a.add(login("Banque", "origine")).unwrap();
        a.clean();
        let b = other(&a);
        for (post, words) in [(&a, ["A1", "A2"]), (&b, ["B1", "B2"])] {
            words.iter().for_each(|w| post.edit(id, w));
            post.clean();
        }
        a.clean();
        let branches = a.branches(id).unwrap();
        let seen: Vec<Uuid> = branches.iter().map(|v| v.tag).collect();
        let chosen = branches.into_iter().filter_map(|v| v.item).find(|i| password(i) == keep).unwrap();
        a.resolve(id, chosen, false, &seen).unwrap();
        a.clean();
        b.clean();
        let item = b.get(id).unwrap().item;
        assert_eq!(password(&item), keep);
        let mut old: Vec<&str> = item.history.iter().map(|h| h.value.as_str()).collect();
        assert!(item.history.is_sorted_by(|x, y| x.until >= y.until), "du plus récent au plus ancien");
        old.sort_unstable();
        let expected: Vec<&str> = ["A1", "A2", "B1", "B2", "origine"].into_iter().filter(|w| *w != keep).collect();
        assert_eq!(old, expected, "version gardée : {keep}");
    }
}

/// Les deux mots de passe ne tiennent pas dans une seule fiche : l'historique ne doit pas interdire le choix.
#[test]
fn trancher_entre_deux_versions_trop_grandes_pour_l_historique() {
    let (long_a, long_b) = ("a".repeat(100_000), "b".repeat(100_000));
    for keep in [&long_a, &long_b] {
        let a = first(&world());
        let id = a.add(login("Banque", "origine")).unwrap();
        a.clean();
        let b = other(&a);
        a.edit(id, &long_a);
        b.edit(id, &long_b);
        a.clean();
        b.clean();
        let found = b.branches(id).unwrap();
        let seen: Vec<Uuid> = found.iter().map(|v| v.tag).collect();
        let chosen = found.into_iter().filter_map(|v| v.item).find(|i| password(i) == *keep).unwrap();
        b.resolve(id, chosen, false, &seen).unwrap();
        b.clean();
        assert_eq!((versions(&b, id), b.status().unwrap().conflicts), (vec![keep.clone()], 0));
        assert!(b.get(id).unwrap().item.history.iter().any(|h| h.value.as_str() == "origine"));
        let aside = b.proposals().unwrap();
        let lost = if *keep == long_a { &long_b } else { &long_a };
        assert_eq!(aside.iter().map(|p| (password(p.item.as_ref().unwrap()), p.reason.as_str())).collect::<Vec<_>>(), [(lost.clone(), "too_large")]);
        // Remise : à côté de la première, puisqu'une seule ne peut pas porter les deux.
        assert_ne!(b.accept_proposal(aside[0].id).unwrap(), id);
        b.clean();
        a.clean();
        let mut both = a.passwords();
        both.sort();
        assert_eq!(both, [long_a.clone(), long_b.clone()]);
        // L'autre poste avait aussi sa version : le choix la nomme, il ne la propose pas de nouveau.
        assert_eq!(a.proposals().unwrap().len(), 0);
    }
}

/// Dix versions en conflit : le serveur refuse la onzième et demande de choisir. Le choix doit rester possible.
#[test]
fn modification_refusee_n_empeche_pas_de_trancher() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let start = a.get(id).unwrap();
    a.edit(id, "courante");
    a.clean();
    for n in 0..11 {
        a.save(id, &start, login("Banque", &format!("v{n:02}"))).unwrap();
        a.sync().unwrap();
    }
    let status = a.status().unwrap();
    assert_eq!((status.blocked, versions(&a, id).len()), (1, 11), "témoin : la onzième branche est refusée");
    a.sync().unwrap();
    let seen: Vec<Uuid> = a.branches(id).unwrap().iter().map(|v| v.tag).collect();
    a.resolve(id, login("Banque", "choisie"), false, &seen).unwrap();
    a.clean();
    assert_eq!((versions(&a, id), a.status().unwrap().conflicts), (vec!["choisie".to_owned()], 0));
    let aside = a.proposals().unwrap();
    assert_eq!(aside.iter().map(|p| (password(p.item.as_ref().unwrap()), p.reason.as_str())).collect::<Vec<_>>(), [("v10".to_owned(), "refused")]);
    a.accept_proposal(aside[0].id).unwrap();
    a.clean();
    assert_eq!(a.passwords(), ["v10"]);
    // Une modification qui n'est pas encore partie, elle, doit toujours être envoyée d'abord.
    a.edit(id, "neuve");
    let seen = [a.branches(id).unwrap()[0].tag];
    assert_eq!(a.resolve(id, login("Banque", "x"), false, &seen).unwrap_err().code(), "invalid");
}

/// Modifiée de nouveau pendant l'envoi que le serveur va refuser : le second brouillon n'est jamais
/// envoyé, donc jamais refusé lui-même. Sans réponse connue, en revanche, il faut attendre.
#[test]
fn modification_suivant_une_refusee_n_empeche_pas_de_trancher() {
    let a = Arc::new(first(&world()));
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let start = a.get(id).unwrap();
    a.edit(id, "courante");
    a.clean();
    for n in 0..10 {
        a.save(id, &start, login("Banque", &format!("v{n}"))).unwrap();
        a.clean();
    }
    let seen: Vec<Uuid> = a.branches(id).unwrap().iter().map(|v| v.tag).collect();
    let choose = || a.resolve(id, login("Banque", "choisie"), false, &seen);
    a.save(id, &start, login("Banque", "refusée")).unwrap();
    a.line.on(|method, _, answer| if method == "PUT" { Err(Error::Offline("coupé".into())) } else { answer });
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    a.edit(id, "suivante");
    assert_eq!(choose().unwrap_err().code(), "invalid", "issue inconnue : le serveur a pu l'appliquer");
    a.line.off();
    for _ in 0..2 {
        a.sync().unwrap();
        let status = a.status().unwrap();
        assert_eq!((status.blocked, status.pending), (1, 1), "la seconde, qui contient la première, l'a remplacée");
    }
    choose().unwrap();
    a.clean();
    assert_eq!((versions(&a, id), a.status().unwrap().conflicts), (vec!["choisie".to_owned()], 0));
    let aside = a.proposals().unwrap();
    assert_eq!(aside.iter().map(|p| password(p.item.as_ref().unwrap())).collect::<Vec<_>>(), ["suivante"]);
    let old: Vec<String> = aside[0].item.as_ref().unwrap().history.iter().map(|h| h.value.to_string()).collect();
    assert!(old.contains(&"refusée".to_owned()), "contenue dans la suivante : {old:?}");
}

fn note(title: &str, size: usize) -> Item {
    Item { notes: "n".repeat(size).into(), ..login(title, "secret") }
}

/// Refus dont la réponse s'est perdue : la personne a réduit sa note sans le savoir. La version trop
/// grande ne doit pas retenir celle qui tient, ni disparaître si la suivante ne la remplace pas.
#[test]
fn version_refusee_ne_retient_pas_la_suivante() {
    for (created, replaced) in [(true, true), (false, true), (false, false)] {
        let a = first(&world());
        a.add(login("Autre", "x")).unwrap();
        let known = (!created).then(|| a.add(note("Note", 10)).unwrap());
        a.clean();
        banc("capacity", json!({"size": 20_000}));
        let start = known.map(|id| a.get(id).unwrap());
        let id = match (&start, known) {
            (Some(start), Some(id)) => { a.save(id, start, note("Note", 40_000)).unwrap(); id }
            _ => a.add(note("Note", 40_000)).unwrap(),
        };
        let refused = Arc::new(Mutex::new(Vec::new()));
        let seen = refused.clone();
        a.line.on(move |method, path, answer| {
            if method == "PUT" && path.contains("items/") {
                seen.lock().unwrap().push(answer?.body["error_type"].clone());
                return Err(Error::Offline("réponse perdue".into()));
            }
            answer
        });
        assert_eq!(a.sync().unwrap_err().code(), "offline");
        assert_eq!(*refused.lock().unwrap(), ["vault_full"], "témoin : vraiment refusée par le serveur");
        a.line.off();
        let from = if replaced { a.get(id).unwrap() } else { start.unwrap() };
        a.save(id, &from, note("Note", 100)).unwrap();
        let a = a.restart();
        a.clean();
        assert_eq!(a.get(id).unwrap().item.notes.len(), 100);
        assert_eq!((a.branches(id).unwrap().len(), a.status().unwrap().conflicts), (1, 0));
        let aside: Vec<usize> = a.proposals().unwrap().iter().map(|p| p.item.as_ref().unwrap().notes.len()).collect();
        assert_eq!(aside, if replaced { vec![] } else { vec![40_000] });
        assert_eq!(other(&a).get(id).unwrap().item.notes.len(), 100);
    }
}

/// La réserve du serveur (`STATE_CHANGE_RESERVE`, 20 000 fiches) couvre tout ce que des allers-retours
/// en corbeille ajoutent, quelle que soit la place qui restait dans le dernier palier.
#[test]
fn allers_retours_en_corbeille_tiennent_dans_la_reserve() {
    let a = first(&world());
    let ids: Vec<Uuid> = (0..8).map(|n| a.add(note("Note", n * 32)).unwrap()).collect();
    a.clean();
    let sizes = || -> Vec<usize> {
        let rows = sql("SELECT octet_length(content) FROM vault_personal.versions ORDER BY item_id");
        rows.as_array().unwrap().iter().map(|r| r[0].as_str().unwrap().parse().unwrap()).collect()
    };
    let before = sizes();
    for n in 0..44 {
        ids.iter().for_each(|id| a.set_trashed(*id, n % 2 == 0).unwrap());
        a.clean();
    }
    let growth: Vec<usize> = sizes().iter().zip(&before).map(|(after, before)| after - before).collect();
    let most = *growth.iter().max().unwrap();
    assert!((1_700..=2_052).contains(&most), "2 052 octets au plus par fiche : {growth:?}");
}

/// Vingt anciens mots de passe de chaque côté : ceux qui n'entrent pas ne disparaissent pas en silence.
#[test]
fn trancher_entre_deux_longs_historiques_ne_perd_rien() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    let words = |who: &str| (0..15).map(|n| format!("{who}{n:02}")).collect::<Vec<_>>();
    for (post, who) in [(&a, "A"), (&b, "B")] {
        words(who).iter().for_each(|w| post.edit(id, w));
        post.clean();
    }
    a.clean();
    let all = |post: &Post| {
        let kept = post.list("").unwrap().into_iter().map(|s| post.get(s.id).unwrap().item);
        let aside = post.proposals().unwrap().into_iter().filter_map(|p| p.item);
        let mut out: Vec<String> = kept.chain(aside).flat_map(|i| i.history.iter().map(|h| h.value.to_string()).chain([password(&i)]).collect::<Vec<_>>()).collect();
        out.sort();
        out.dedup();
        out
    };
    let mut expected = [words("A"), words("B"), vec!["origine".to_owned()]].concat();
    expected.sort();
    let found = a.branches(id).unwrap();
    let seen: Vec<Uuid> = found.iter().map(|v| v.tag).collect();
    let chosen = found.into_iter().filter_map(|v| v.item).find(|i| password(i) == "B14").unwrap();
    a.resolve(id, chosen, false, &seen).unwrap();
    a.clean();
    assert_eq!((versions(&a, id), all(&a)), (vec!["B14".to_owned()], expected.clone()));
    // Remise : à côté, pour la même raison.
    assert_ne!(a.accept_proposal(a.proposals().unwrap()[0].id).unwrap(), id);
    a.clean();
    assert_eq!((a.proposals().unwrap().len(), all(&a)), (0, expected));
}

/// Fiche souvent modifiée, historique plein : les mots de passe communs aux deux versions vieillissent
/// comme d'habitude. Un conflit ordinaire ne doit pas laisser une question à chaque fois.
#[test]
fn trancher_avec_un_historique_plein_ne_demande_rien_de_plus() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    (0..25).for_each(|n| a.edit(id, &format!("p{n:02}")));
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    b.edit(id, "de B");
    a.clean();
    b.clean();
    let seen: Vec<Uuid> = b.branches(id).unwrap().iter().map(|v| v.tag).collect();
    b.resolve(id, b.get(id).unwrap().item, false, &seen).unwrap();
    let item = b.get(id).unwrap().item;
    let old: Vec<&str> = item.history.iter().map(|h| h.value.as_str()).collect();
    assert_eq!((old.len(), old[0], old[1], old[19]), (20, if password(&item) == "de A" { "de B" } else { "de A" }, "p24", "p06"));
    assert_eq!(b.proposals().unwrap().len(), 0);
}

/// Une fiche acceptée à la limite reste utilisable : corbeille, retour, choix dans un conflit.
#[test]
fn fiche_a_la_taille_maximale_reste_utilisable() {
    let a = first(&world());
    let size = |n: usize| Item { notes: "x".repeat(n).into(), ..login("Banque", "p") };
    let (mut fits, mut over) = (0, 200 * 1024);
    while over - fits > 1 {
        let n = (fits + over) / 2;
        if a.add(size(n)).is_ok() { fits = n } else { over = n }
        a.list("").unwrap().iter().for_each(|s| drop(rusqlite::Connection::open(&a.path).unwrap().execute("DELETE FROM outbox WHERE item_id=?1", [s.id.to_string()])));
    }
    let a = a.restart();
    let id = a.add(size(fits)).unwrap();
    a.clean();
    for _ in 0..40 {
        a.set_trashed(id, true).unwrap();
        a.clean();
        a.set_trashed(id, false).unwrap();
        a.clean();
    }
    assert_eq!(a.get(id).unwrap().item.replaces.len(), 32, "témoin : la liste a grandi jusqu'à sa limite");
}

#[test]
fn resolution_pendant_qu_une_troisieme_version_arrive() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let (b, c) = (other(&a), other(&a));
    a.edit(id, "de A");
    b.edit(id, "de B");
    c.edit(id, "de C");
    a.clean();
    b.clean();
    let seen: Vec<Uuid> = b.branches(id).unwrap().iter().map(|v| v.tag).collect();
    b.resolve(id, login("Banque", "choisi"), false, &seen).unwrap();
    c.clean();
    b.clean();
    assert_eq!(versions(&b, id), ["choisi", "de C"], "la version non vue survit à la résolution");
}

#[test]
fn deux_postes_tranchent_le_meme_conflit() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    b.edit(id, "de B");
    a.clean();
    b.clean();
    a.clean();
    for (post, choice) in [(&a, "choix de A"), (&b, "choix de B")] {
        let seen: Vec<Uuid> = post.branches(id).unwrap().iter().map(|v| v.tag).collect();
        assert_eq!(post.status().unwrap().conflicts, 1);
        post.resolve(id, login("Banque", choice), false, &seen).unwrap();
        assert_eq!(post.status().unwrap().conflicts, 0, "le choix vaut avant d'être envoyé");
    }
    a.clean();
    b.clean();
    a.clean();
    for post in [&a, &b] {
        assert_eq!(post.status().unwrap().conflicts, 1, "deux choix différents redeviennent un conflit");
        assert_eq!(versions(post, id), ["choix de A", "choix de B"], "aucun des deux choix n'est perdu");
    }
}

#[test]
fn fiche_ouverte_pendant_qu_elle_change_ailleurs() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    let opened = a.get(id).unwrap(); // formulaire ouvert sur A
    b.edit(id, "de B");
    b.clean();
    a.clean(); // la synchronisation automatique passe pendant la saisie
    a.save(id, &opened, login("Banque", "de A")).unwrap();
    a.clean();
    assert_eq!(versions(&a, id), ["de A", "de B"], "la version de B ne doit pas être écrasée en silence");
}

#[test]
fn modification_contre_suppression() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    a.set_trashed(id, true).unwrap();
    a.clean();
    b.edit(id, "utile");
    b.clean();
    a.clean();
    assert_eq!(a.passwords(), ["utile"], "la modification l'emporte");
    assert_eq!(a.status().unwrap().conflicts, 1);
}

/// Le serveur annonce la purge dès la mise à la corbeille, ou cesse de présenter la fiche : trente jours
/// étaient promis. La date qui compte est celle que la personne a chiffrée, pas celle du serveur.
#[test]
fn corbeille_ecourtee_par_le_serveur() {
    let reasons = |post: &Post| post.proposals().unwrap().iter().map(|p| (password(p.item.as_ref().unwrap()), p.reason.clone())).collect::<Vec<_>>();
    let purge = || {
        sql("UPDATE vault_personal.items SET trashed_at=trashed_at-interval '31 days' WHERE state='trash'");
        assert_eq!(banc("maintain", json!({}))["purged"], 1);
    };
    // Version relue du serveur.
    let a = first(&world());
    let id = a.add(login("Banque", "unique")).unwrap();
    a.clean();
    a.set_trashed(id, true).unwrap();
    a.clean();
    purge();
    a.clean();
    assert_eq!(reasons(&a), [("unique".to_owned(), "trash_cut".to_owned())]);
    // Remise à la demande, comme une fiche neuve.
    a.accept_proposal(a.proposals().unwrap()[0].id).unwrap();
    a.clean();
    assert_eq!(a.passwords(), ["unique"]);

    // Brouillon en corbeille, seul à porter la dernière modification : purge apprise à l'envoi, ou avant.
    for told in ["envoi", "lecture"] {
        let a = first(&world());
        let id = a.add(login("Banque", "un")).unwrap();
        a.clean();
        let b = other(&a);
        a.set_trashed(id, true).unwrap();
        a.clean();
        b.edit(id, "deux");
        b.set_trashed(id, true).unwrap();
        if told == "envoi" {
            // La lecture qui précède l'envoi ne dit rien encore ; la purge tombe entre les deux.
            b.line.on(move |method, path, answer| {
                if method == "GET" && path.contains("sync") {
                    sql("UPDATE vault_personal.items SET trashed_at=trashed_at-interval '31 days' WHERE state='trash'");
                    banc("maintain", json!({}));
                }
                answer
            });
        } else {
            purge();
        }
        b.sync().unwrap();
        b.line.off();
        b.clean();
        assert!(reasons(&b).contains(&("deux".to_owned(), "trash_cut".to_owned())), "{told} : {:?}", reasons(&b));
    }

    // Accusé de réception, puis plus rien.
    let a = first(&world());
    let id = a.add(login("Banque", "un")).unwrap();
    a.clean();
    a.edit(id, "deux");
    a.set_trashed(id, true).unwrap();
    a.line.on(|_, path, answer| answer.map(|mut answer| {
        if path.contains("sync") {
            answer.body["items"].as_array_mut().unwrap().clear();
        }
        answer
    }));
    a.sync().unwrap();
    assert!(reasons(&a).contains(&("deux".to_owned(), "trash_cut".to_owned())), "{:?}", reasons(&a));

    // Temps écoulé : la fiche part sans rien demander.
    let mut a = first(&world());
    a.vault = Vault::load(&a.path, wire(&a.line), Box::new(a.keychain.clone())).unwrap().with_trash_kept(time::Duration::ZERO);
    a.unlock(MASTER).unwrap();
    let id = a.add(login("Banque", "vieux")).unwrap();
    a.clean();
    a.set_trashed(id, true).unwrap();
    a.clean();
    purge();
    a.clean();
    assert_eq!((a.list("").unwrap().len(), a.proposals().unwrap().len()), (0, 0));
}

/// Le serveur ne purge jamais un conflit non tranché : la version en corbeille n'y vieillit pas ici non plus.
#[test]
fn conflit_en_corbeille_perdu_par_le_serveur() {
    let mut a = first(&world());
    a.vault = Vault::load(&a.path, wire(&a.line), Box::new(a.keychain.clone())).unwrap().with_trash_kept(time::Duration::ZERO);
    a.unlock(MASTER).unwrap();
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    a.clean();
    banc("snapshot", json!({}));
    b.edit(id, "de B");
    b.set_trashed(id, true).unwrap();
    b.clean();
    a.clean();
    assert_eq!(versions(&a, id), ["de A", "de B"], "témoin : le conflit est connu ici");
    banc("restore", json!({}));
    a.clean();
    assert_eq!(versions(&a, id), ["de A"]);
    assert_eq!(a.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect::<Vec<_>>(), ["de B"]);
}

/// Même règle pour une version acceptée, puis perdue avant d'avoir été relue ici : rangée à côté d'une
/// autre, ou devenue la version courante sans que le conflit soit tranché.
#[test]
fn conflit_en_corbeille_perdu_avant_relecture() {
    for wanted in ["branched", "applied"] {
        let a = first(&world());
        let id = a.add(login("Banque", "origine")).unwrap();
        a.clean();
        let mut b = other(&a);
        b.vault = Vault::load(&b.path, wire(&b.line), Box::new(b.keychain.clone())).unwrap().with_trash_kept(time::Duration::ZERO);
        b.unlock(MASTER).unwrap();
        a.edit(id, "de A");
        a.clean();
        if wanted == "applied" {
            b.edit(id, "autre");
            b.clean();
            assert_eq!(versions(&b, id), ["autre", "de A"], "témoin : conflit connu");
        }
        let before = versions(&a, id).len();
        banc("snapshot", json!({}));
        b.edit(id, "de B");
        b.set_trashed(id, true).unwrap();
        // L'envoi est accepté, puis la relecture qui le suit est coupée.
        let sent = Arc::new(AtomicBool::new(false));
        let seen = sent.clone();
        b.line.on(move |method, path, answer| {
            if method == "PUT" {
                assert_eq!(answer.as_ref().unwrap().body["outcome"], wanted, "témoin");
                seen.store(true, SeqCst);
            } else if path.contains("sync") && seen.load(SeqCst) {
                return Err(Error::Offline("coupé".into()));
            }
            answer
        });
        assert_eq!(b.sync().unwrap_err().code(), "offline");
        b.line.off();
        assert!(sent.load(SeqCst));
        banc("restore", json!({}));
        b.clean();
        assert_eq!(before, 1);
        let kept: Vec<String> = b.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect();
        assert_eq!(kept, ["de B"], "{wanted}");
    }
}

/// Modifiée puis mise en corbeille hors ligne, retrouvée longtemps après : ce poste en a le seul exemplaire.
#[test]
fn brouillon_ancien_en_corbeille_jamais_perdu() {
    for told in ["lecture", "envoi"] {
        let a = first(&world());
        let id = a.add(login("Banque", "un")).unwrap();
        a.clean();
        let mut b = other(&a);
        b.vault = Vault::load(&b.path, wire(&b.line), Box::new(b.keychain.clone())).unwrap().with_trash_kept(time::Duration::ZERO);
        b.unlock(MASTER).unwrap();
        b.edit(id, "seulement ici");
        b.set_trashed(id, true).unwrap();
        a.set_trashed(id, true).unwrap();
        a.clean();
        let purge = || {
            sql("UPDATE vault_personal.items SET trashed_at=trashed_at-interval '31 days' WHERE state='trash'");
            banc("maintain", json!({}));
        };
        if told == "envoi" {
            b.line.on(move |method, path, answer| {
                if method == "GET" && path.contains("sync") {
                    purge();
                }
                answer
            });
        } else {
            purge();
        }
        b.sync().unwrap();
        b.line.off();
        b.clean();
        let kept: Vec<(String, String)> = b.proposals().unwrap().iter().map(|p| (password(p.item.as_ref().unwrap()), p.reason.clone())).collect();
        assert!(kept.contains(&("seulement ici".to_owned(), "deleted_elsewhere".to_owned())), "{told} : {kept:?}");
    }
}

/// Reçu, mais l'accusé se perd, puis le serveur oublie le numéro d'envoi : la file ne doit pas se bloquer.
#[test]
fn accuse_perdu_puis_numero_d_envoi_oublie() {
    // Fiche neuve ou connue ; version restée courante, remplacée par un autre poste, ou rangée à côté.
    for (known, other_first, other_after) in [(false, false, false), (true, false, false), (true, false, true), (true, true, false)] {
        let case = format!("{known} {other_first} {other_after}");
        let a = first(&world());
        let id = a.add(login("Banque", "un")).unwrap();
        if known {
            a.clean();
        }
        let b = other(&a);
        if known {
            a.edit(id, "deux");
        }
        if other_first {
            b.edit(id, "de B");
            b.clean();
            a.line.on(|method, _, answer| if method == "GET" { Err(Error::Offline("coupé".into())) } else { answer });
            assert_eq!(a.sync().unwrap_err().code(), "offline");
        }
        a.line.on(|method, _, answer| if method == "PUT" { Err(Error::Offline("coupé".into())) } else { answer });
        assert_eq!(a.sync().unwrap_err().code(), "offline");
        a.line.off();
        a.edit(id, "trois");
        let elsewhere = a.add(login("Suivante", "s")).unwrap();
        if other_after {
            b.clean();
            b.edit(id, "de B");
            b.clean();
        }
        sql("UPDATE vault_personal.mutations SET created_at=created_at-interval '181 days'");
        banc("maintain", json!({}));
        assert_eq!(sql("SELECT count(*) FROM vault_personal.mutations"), json!([["0"]]), "témoin : numéros oubliés");
        a.clean();
        b.clean();
        a.clean();
        assert_eq!(password(&b.get(elsewhere).unwrap().item), "s", "{case} : la suite de la file est partie");
        let mut found = versions(&a, id);
        found.sort();
        let wanted: &[&str] = match (other_first, other_after) {
            (false, false) => &["trois"],
            (false, true) => &["de B", "trois"],
            (true, _) => &["de B", "deux", "trois"],
        };
        assert_eq!(found, wanted, "{case}");
        assert_eq!(a.status().unwrap().proposals, 0, "{case}");
    }
}

/// Créée, reçue, mais l'accusé se perd ; effacée ailleurs, puis oubliée du serveur avec son numéro d'envoi.
#[test]
fn creation_sans_accuse_puis_effacee_ailleurs() {
    let mut a = first(&world());
    a.add(login("Reste", "r")).unwrap();
    a.clean();
    let b = other(&a);
    let id = a.add(login("Créée", "un")).unwrap();
    a.line.on(|method, _, answer| if method == "PUT" { Err(Error::Offline("coupé".into())) } else { answer });
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    a.line.off();
    a.edit(id, "deux");
    a.add(login("Jamais partie", "neuve")).unwrap();
    b.clean();
    assert_eq!(b.passwords(), ["un", "r"], "témoin : le serveur l'avait reçue");
    b.set_trashed(id, true).unwrap();
    b.clean();
    sql("UPDATE vault_personal.items SET trashed_at=trashed_at-interval '31 days'");
    assert_eq!(banc("maintain", json!({}))["purged"], 1);
    sql("UPDATE vault_personal.items SET purged_at=purged_at-interval '181 days'");
    sql("UPDATE vault_personal.mutations SET created_at=created_at-interval '181 days'");
    banc("maintain", json!({}));
    // Le temps a passé sur ce poste aussi : sa fiche a plus que l'âge d'une corbeille.
    a.vault = Vault::load(&a.path, wire(&a.line), Box::new(a.keychain.clone())).unwrap().with_trash_kept(time::Duration::ZERO);
    a.unlock(MASTER).unwrap();
    a.clean();
    b.clean();
    for post in [&a, &b] {
        assert_eq!(post.passwords(), ["neuve", "r"], "une fiche effacée ne revient jamais d'elle-même");
    }
    let kept: Vec<String> = a.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect();
    assert_eq!(kept, ["un", "deux"], "elle est proposée");
}

#[test]
fn modification_recue_apres_la_purge() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    b.edit(id, "travail hors ligne");
    a.set_trashed(id, true).unwrap();
    a.clean();
    sql("UPDATE vault_personal.items SET trashed_at=trashed_at-interval '31 days'");
    assert_eq!(banc("maintain", json!({}))["purged"], 1);
    let status = b.clean();
    assert_eq!((b.passwords().len(), status.proposals >= 1), (0, true), "ne revient pas seule, n'est pas perdue");
    let proposals = b.proposals().unwrap();
    let wanted = proposals.iter().find(|p| password(p.item.as_ref().unwrap()) == "travail hors ligne").unwrap();
    let back = b.accept_proposal(wanted.id).unwrap();
    assert_ne!(back, id);
    b.clean();
    a.clean();
    assert_eq!(a.passwords(), ["travail hors ligne"]);
}

#[test]
fn poste_absent_plus_de_180_jours() {
    let a = first(&world());
    let (gone, stays) = (a.add(login("Ancienne", "x")).unwrap(), a.add(login("Reste", "y")).unwrap());
    a.clean();
    let b = other(&a);
    b.edit(gone, "modifiée pendant l'absence");
    a.set_trashed(gone, true).unwrap();
    a.clean();
    sql("UPDATE vault_personal.items SET trashed_at=trashed_at-interval '31 days'");
    banc("maintain", json!({}));
    sql("UPDATE vault_personal.items SET purged_at=purged_at-interval '181 days'");
    banc("maintain", json!({}));
    a.edit(stays, "z");
    a.clean();
    let status = b.clean();
    assert_eq!(b.passwords(), ["z"]);
    assert!(status.proposals >= 1);
    b.clean();
    a.clean();
    assert_eq!(a.passwords(), ["z"], "une fiche purgée ne revient jamais d'elle-même");
}

#[test]
fn gros_coffre_sur_plusieurs_pages() {
    let a = first(&world());
    for i in 0..450 {
        a.add(login(&format!("Fiche {i:03}"), &format!("p{i}"))).unwrap();
    }
    a.clean();
    let b = other(&a);
    assert_eq!((b.passwords().len(), b.passwords()), (450, a.passwords()));
}

// ── Clés ─────────────────────────────────────────────────────────────────────

#[test]
fn poste_revoque_et_cle_changee() {
    let a = first(&world());
    let id = a.add(login("Banque", "un")).unwrap();
    a.clean();
    let (b, c) = (other(&a), other(&a));
    c.edit(id, "de C, hors ligne");
    assert!(a.revoke_device(b.account.device_id).unwrap());
    assert_eq!(b.sync().unwrap_err().code(), "revoked");
    a.clean();
    assert_eq!(sql("SELECT key_generation,rekey_wanted FROM vault_personal.principals"), json!([["2", "False"]]));
    // C a préparé sa modification avec l'ancienne clé : elle passe quand même.
    c.clean();
    a.clean();
    assert_eq!(a.passwords(), ["de C, hors ligne"]);
    assert_eq!(b.passwords(), ["un"], "la copie locale reste lisible, comme annoncé");
    let a = a.restart();
    assert_eq!(a.passwords(), ["de C, hors ligne"]);
}

#[test]
fn changement_de_cle_dont_la_reponse_se_perd() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let b = other(&a);
    a.revoke_device(b.account.device_id).unwrap();
    a.line.lose("POST", "rekey", 1);
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    let a = a.restart();
    a.clean();
    a.add(login("Suite", "deux")).unwrap();
    a.clean();
    assert_eq!(a.passwords(), ["un", "deux"]);
    assert_eq!(sql("SELECT key_generation FROM vault_personal.principals"), json!([["2"]]));
}

#[test]
fn changement_de_cle_toujours_refuse_est_annonce() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let (b, c) = (other(&a), other(&a));
    let hidden = b.add(login("Écrite ailleurs", "deux")).unwrap();
    b.clean();
    a.revoke_device(c.account.device_id).unwrap();
    // A n'a jamais toutes les fiches quand il propose la nouvelle clé : le vrai serveur la refuse.
    let refused = Arc::new(Mutex::new(0));
    let count = refused.clone();
    a.line.on(move |_, path, answer| {
        answer.map(|mut answer| {
            if path.contains("sync") {
                answer.body["items"].as_array_mut().unwrap().retain(|i| i["item_id"] != json!(hidden));
            } else if path.contains("rekey") {
                assert_eq!(answer.body["error_type"], "content_changed");
                *count.lock().unwrap() += 1;
            }
            answer
        })
    });
    assert_eq!(a.sync().unwrap_err().code(), "rekey_pending");
    assert_eq!((*refused.lock().unwrap(), a.key_generation().unwrap()), (3, 1));
    a.line.off();
    sql("UPDATE vault_personal.items SET change_seq=change_seq+1000");
    sql("UPDATE vault_personal.principals SET seq=seq+1000");
    a.clean();
    assert_eq!(a.key_generation().unwrap(), 2);
    assert_eq!(a.passwords(), ["un", "deux"]);
}

#[test]
fn mot_de_passe_change_sur_un_autre_poste() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let b = other(&a);
    assert_eq!(a.change_password("faux", "nouveau maître", cheap()).unwrap_err().code(), "wrong_password");
    a.line.lose("PUT", "keys", 1);
    a.change_password(MASTER, "nouveau maître", cheap()).unwrap();
    a.lock();
    assert_eq!(a.unlock(MASTER).unwrap_err().code(), "wrong_password");
    a.unlock("nouveau maître").unwrap();
    // B l'apprend ; l'ancien ouvre encore sa copie jusqu'à la première ouverture avec le nouveau.
    assert!(b.sync().unwrap().password_changed_elsewhere);
    b.lock();
    b.unlock(MASTER).unwrap();
    b.lock();
    b.unlock("nouveau maître").unwrap();
    assert!(!b.status().unwrap().password_changed_elsewhere);
    b.lock();
    assert_eq!(b.unlock(MASTER).unwrap_err().code(), "wrong_password");
}

#[test]
fn reponse_empoisonnee_au_changement_de_mot_de_passe() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    a.line.on(|method, path, answer| {
        answer.map(|mut answer| {
            if method == "PUT" && path.contains("keys") {
                answer.body["key_record"]["signature"] = json!(encode(&[7; 64]));
            }
            answer
        })
    });
    a.change_password(MASTER, "nouveau maître", cheap()).unwrap();
    a.line.off();
    a.line.cut(true);
    let a = a.restart_with("nouveau maître");
    assert_eq!(a.passwords(), ["un"], "la copie locale s'ouvre sans le serveur");
    a.line.cut(false);
    a.clean();
}

/// Les textes du serveur gardés hors des fiches ne remplissent pas le disque non plus.
#[test]
fn textes_demesures_du_serveur_non_gardes() {
    let world = world();
    let huge = "é".repeat(1_000_000);
    let line = Line::default();
    let text = huge.clone();
    line.on(move |_, path, answer| {
        answer.map(|mut answer| {
            if path.contains("enroll") {
                answer.body["org"]["name"] = json!(text);
            }
            answer
        })
    });
    let mut enrollment = Enrollment::new(world.invitation.clone(), "poste 1").unwrap();
    assert_eq!(enrollment.send(&*wire(&line)).unwrap_err().code(), "alert");

    let a = first(&self::world());
    for n in 0..20 {
        a.add(login("Banque", &n.to_string())).unwrap();
    }
    a.line.on(move |method, path, answer| {
        if method == "PUT" && path.contains("items") {
            return Ok(Answer { status: 409, body: json!({"error_type": "quota_exceeded", "message": huge}) });
        }
        answer
    });
    a.sync().unwrap();
    let db = rusqlite::Connection::open(&a.path).unwrap();
    let (rows, longest): (i64, i64) = db.query_row("SELECT count(error), max(length(error)) FROM outbox", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((rows, longest), (20, 300), "le début du message reste lisible");
    assert_eq!(a.passwords().len(), 20, "les modifications refusées restent");
}

/// Ce que le serveur rend à la prochaine lecture, enveloppe comprise.
fn serve_bundle(post: &Post, bundle: Value, version: u32, epoch: Option<Uuid>) {
    post.line.on(move |method, path, answer| {
        answer.map(|mut answer| {
            if method == "GET" && path.contains("sync") {
                (answer.body["bundle"], answer.body["bundle_version"]) = (bundle.clone(), json!(version));
                if let Some(epoch) = epoch {
                    answer.body["epoch"] = json!(epoch);
                }
            }
            answer
        })
    });
}

fn stored_bundle() -> Value {
    serde_json::from_str(sql("SELECT bundle::text FROM vault_personal.principals")[0][0].as_str().unwrap()).unwrap()
}

/// Seul `good` ouvre, sans réseau et après redémarrage.
fn only_opens_with(a: Post, good: &str, bad: &str) -> Post {
    a.line.cut(true);
    a.lock();
    assert_eq!(a.unlock(bad).unwrap_err().code(), "wrong_password");
    let a = a.restart_with(good);
    a.lock();
    assert_eq!(a.unlock(bad).unwrap_err().code(), "wrong_password");
    a.unlock(good).unwrap();
    a.line.cut(false);
    a
}

#[test]
fn enveloppe_inconnue_refusee_sans_fermer_le_coffre() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let good = stored_bundle();
    let size = decode(good["sealed"].as_str().unwrap()).unwrap().len();
    let mut forged = good.clone();
    forged["sealed"] = json!(encode(&vec![7; size]));
    let mut ranked = good.clone();
    ranked["rank"] = json!(9);
    for (bundle, epoch) in [(forged.clone(), None), (forged, Some(Uuid::new_v4())), (ranked, None)] {
        serve_bundle(&a, bundle, 9, epoch);
        assert_eq!(a.sync().unwrap_err().code(), "alert");
        a.line.off();
    }
    // Un compteur gonflé une fois ne doit pas bloquer le poste pour toujours.
    serve_bundle(&a, good, 9, None);
    a.sync().unwrap();
    a.line.off();
    a.lock();
    a.unlock(MASTER).expect("la personne ne doit pas être enfermée dehors");
    a.clean();
    assert_eq!(a.passwords(), ["un"]);
}

#[test]
fn ancien_mot_de_passe_rejoue_par_le_serveur() {
    let new = "nouveau maître";
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let b = other(&a);
    let old = stored_bundle();
    a.change_password(MASTER, new, cheap()).unwrap();
    b.clean();
    b.lock();
    b.unlock(new).unwrap();
    // Celui qui a changé le mot de passe, et celui qui l'a appris : aucun ne revient en arrière.
    for mut post in [a, b] {
        // 2 : le vrai numéro, sinon c'est la réponse au dépôt suivant qui serait refusée.
        serve_bundle(&post, old.clone(), 2, None);
        assert_eq!(post.sync().unwrap_err().code(), "alert");
        post = only_opens_with(post, new, MASTER);
        // Même en feignant une restauration, plusieurs fois.
        for _ in 0..2 {
            serve_bundle(&post, old.clone(), 9, Some(Uuid::new_v4()));
            let _ = post.sync();
            post = only_opens_with(post, new, MASTER);
        }
        post.line.off();
        post.clean();
        assert_eq!(only_opens_with(post, new, MASTER).passwords(), ["un"]);
    }
}

/// Dix versions en conflit au plus, toutes différentes : au-delà, tout déchiffrer occuperait le
/// poste et l'empêcherait de se verrouiller.
#[test]
fn branches_hors_contrat_refusees() {
    let a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    let row = capture(&a, id);
    let mut branch = row["current"].clone();
    branch["content"] = json!("");
    let branches = |count: usize| (0..count).map(|_| { branch["mutation_id"] = json!(Uuid::new_v4()); branch.clone() }).collect::<Vec<_>>();
    let mut branches = branches;
    let (ten, eleven) = (branches(10), branches(11));
    let twice = vec![ten[0].clone(), ten[0].clone()];
    for bad in [eleven, twice, vec![row["current"].clone()]] {
        let mut row = row.clone();
        row["branches"] = json!(bad);
        assert_eq!(tampered(&a, move |body| body["items"] = json!([row])).code(), "alert");
    }
    let mut row = row.clone();
    row["branches"] = json!(ten);
    present(&a, row);
    assert_eq!(a.branches(id).unwrap().len(), 11, "témoin : dix versions en conflit restent admises");
}

/// Le numéro d'ordre rendu avec un accusé est choisi par le serveur : il ne doit pas faire garder
/// chaque envoi sur le poste, où ils s'accumuleraient sans borne.
#[test]
fn accuse_au_numero_futur_ne_fait_rien_garder() {
    let a = first(&world());
    a.line.on(|method, path, answer| {
        answer.map(|mut answer| {
            if method == "PUT" && path.contains("items") {
                answer.body["change_seq"] = json!(1_u64 << 62);
            }
            answer
        })
    });
    let id = a.add(login("Banque", "v0")).unwrap();
    for n in 1..6 {
        a.edit(id, &format!("v{n}"));
        a.clean();
        let db = rusqlite::Connection::open(&a.path).unwrap();
        let waiting: i64 = db.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0)).unwrap();
        assert_eq!(waiting, 0, "envoi {n} gardé alors qu'il a été relu");
    }
    assert_eq!((a.passwords(), a.proposals().unwrap().len()), (vec!["v5".to_owned()], 0));
}

/// La dernière version, authentique, présentée comme simple branche : la fiche disparaîtrait de
/// l'écran, sans proposition puisque rien ne semble perdu.
#[test]
fn fiche_sans_version_courante_refusee() {
    type Twist = fn(&mut Value);
    let twists: [Twist; 3] = [
        |row| {
            let current = row["current"].take();
            row["branches"].as_array_mut().unwrap().push(current);
        },
        |row| row["state"] = json!("purged"),
        |row| row["state"] = json!("inconnu"),
    ];
    for twist in twists {
        let a = first(&world());
        let id = a.add(login("Banque", "un")).unwrap();
        a.clean();
        a.line.on(move |_, path, answer| {
            answer.map(|mut answer| {
                if path.contains("sync") {
                    answer.body["items"].as_array_mut().unwrap().iter_mut().for_each(twist);
                }
                answer
            })
        });
        // Relue parce qu'elle vient d'être modifiée ici.
        a.edit(id, "deux");
        assert_eq!(a.sync().unwrap_err().code(), "alert");
        let a = a.restart();
        assert_eq!(a.passwords(), ["deux"], "la fiche reste à l'écran");
        a.line.off();
        a.clean();
        assert_eq!((a.passwords(), a.proposals().unwrap().len()), (vec!["deux".to_owned()], 0));
    }
}

/// Rejouer d'anciennes versions fait des propositions : elles comptent dans la même limite.
#[test]
fn accumulation_par_anciennes_versions_rejouees_refusee() {
    let mut a = first(&world());
    let version = |n: usize| Item { notes: format!("{n} {}", "x".repeat(15_000)).into(), ..login("Banque", &n.to_string()) };
    let id = a.add(version(0)).unwrap();
    let mut history = vec![capture(&a, id)];
    for n in 1..10 {
        a.save(id, &a.get(id).unwrap(), version(n)).unwrap();
        history.push(capture(&a, id));
    }
    a.vault = Vault::load(&a.path, wire(&a.line), Box::new(a.keychain.clone())).unwrap().with_pull_limits(std::time::Duration::from_secs(60), 100_000);
    a.unlock(MASTER).unwrap();
    history.pop();
    let (mut accepted, mut cursor) = (0, 1_000_000);
    while let Some(mut row) = history.pop() {
        cursor += 1;
        (row["revision"], row["change_seq"]) = (json!(cursor), json!(cursor));
        a.line.on(move |method, path, answer| {
            answer.map(|mut page| {
                if method == "GET" && path.contains("sync") {
                    (page.body["items"], page.body["cursor"], page.body["reset"]) = (json!([row]), json!(cursor), json!(false));
                }
                page
            })
        });
        match a.sync() {
            Ok(_) => accepted += 1,
            Err(error) => {
                assert_eq!(error.code(), "alert");
                break;
            }
        }
    }
    assert!((2..=4).contains(&accepted), "{accepted} retours en arrière acceptés");
    assert_eq!(proposed(&a).len(), accepted, "le lot refusé n'a rien laissé, les propositions d'avant restent");
}

#[test]
fn accumulation_par_synchronisations_successives_refusee() {
    let mut a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    a.clean();
    a.vault = Vault::load(&a.path, wire(&a.line), Box::new(a.keychain.clone())).unwrap().with_pull_limits(std::time::Duration::from_secs(60), 100_000);
    a.unlock(MASTER).unwrap();
    // Chaque lecture reste très en dessous de la limite ; c'est leur somme qui la dépasse.
    let row = json!({"epoch": Uuid::new_v4(), "revision": 1, "change_seq": 1, "state": "live",
        "current": {"mutation_id": Uuid::new_v4(), "parent_epoch": null, "parent_revision": null, "state": "live", "generation": 1,
                    "wrapped_key": "A".repeat(80), "content": "A".repeat(20_000), "created_at": "", "device_id": Uuid::new_v4()}, "branches": []});
    let mut cursor = 1_000_000;
    a.line.on(move |method, path, answer| {
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                cursor += 1;
                let mut row = row.clone();
                row["item_id"] = json!(Uuid::new_v4());
                (page.body["items"], page.body["cursor"], page.body["reset"]) = (json!([row]), cursor.into(), false.into());
            }
            page
        })
    });
    let accepted = (0..12).take_while(|_| a.sync().is_ok()).count();
    assert!((2..=4).contains(&accepted), "{accepted} lectures acceptées");
    assert_eq!(a.sync().unwrap_err().code(), "alert");
    let db = rusqlite::Connection::open(&a.path).unwrap();
    let kept: i64 = db.query_row("SELECT count(*) FROM items", [], |r| r.get(0)).unwrap();
    assert_eq!(kept as usize, 1 + accepted, "le lot refusé n'a rien laissé");
    a.line.off();
    // La copie d'avant reste entière et utilisable.
    assert_eq!(password(&a.get(id).unwrap().item), "v1");
}

/// Deux clics sur « Remettre », ou une panne entre l'écriture et le retrait : une fiche, jamais deux.
#[test]
fn proposition_remise_une_seule_fois() {
    let a = first(&world());
    a.clean();
    banc("snapshot", json!({}));
    for n in 0..12 {
        a.add(login(&format!("F{n:02}"), &format!("p{n:02}"))).unwrap();
    }
    a.clean();
    banc("restore", json!({}));
    a.clean();
    let waiting = a.proposals().unwrap();
    assert_eq!((waiting.len(), a.passwords().len()), (12, 0), "témoin : tout est à remettre");
    let block = |sql: &str| rusqlite::Connection::open(&a.path).unwrap().execute_batch(sql).unwrap();
    block("CREATE TRIGGER panne BEFORE DELETE ON proposals BEGIN SELECT RAISE(ABORT, 'panne'); END");
    assert!(a.accept_proposal(waiting[0].id).is_err());
    block("DROP TRIGGER panne");
    assert_eq!((a.passwords().len(), a.status().unwrap().pending, a.proposals().unwrap().len()), (0, 0, 12), "rien n'est écrit à moitié");
    for proposal in &waiting {
        let start = std::sync::Barrier::new(4);
        let done = std::thread::scope(|threads| {
            let clicks: Vec<_> = (0..4).map(|_| threads.spawn(|| { start.wait(); a.accept_proposal(proposal.id).is_ok() })).collect();
            clicks.into_iter().map(|c| c.join().unwrap()).filter(|ok| *ok).count()
        });
        assert_eq!(done, 1);
    }
    a.clean();
    assert_eq!(a.passwords(), (0..12).map(|n| format!("p{n:02}")).collect::<Vec<_>>());
}

// ── Restauration du serveur ──────────────────────────────────────────────────

#[test]
fn restauration_ancienne_aucune_perte_silencieuse() {
    let a = first(&world());
    let edited = a.add(login("Modifiée", "v1")).unwrap();
    a.add(login("Intacte", "i")).unwrap();
    a.clean();
    banc("snapshot", json!({}));
    a.edit(edited, "v2");
    a.add(login("Créée après", "c")).unwrap();
    a.clean();
    banc("restore", json!({}));
    a.edit(edited, "v3, hors ligne");
    let status = a.clean();
    assert!(status.notices.iter().any(|n| n.kind == "server_restored"), "toujours affiché");
    let mut kept: Vec<String> = a.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect();
    kept.sort();
    assert!(kept.contains(&"c".into()) && kept.contains(&"v2".into()), "{kept:?}");
    assert!(versions(&a, edited).contains(&"v3, hors ligne".into()));
    for proposal in a.proposals().unwrap() {
        a.accept_proposal(proposal.id).unwrap();
    }
    a.clean();
    assert!(a.passwords().contains(&"c".into()) && a.passwords().contains(&"i".into()));
}

/// Sauvegarde prise entre l'enrôlement du poste et le dépôt de ses clés : le serveur le reconnaît, mais
/// n'a plus ni clés ni fiches. Le poste rend tout, sans intervention, même après une clé renouvelée.
#[test]
fn restauration_d_avant_la_creation_du_coffre() {
    for (renewed, cut) in [(false, None), (false, Some(true)), (true, Some(false))] {
        let world = world();
        let mut enrollment = Enrollment::new(world.invitation.clone(), "poste 1").unwrap();
        enrollment.send(&*wire(&Line::default())).unwrap();
        let a = install_only(Line::default(), enrollment.token(), enrollment.create(MASTER, cheap()).unwrap());
        banc("snapshot", json!({}));
        let edited = a.add(login("Banque", "un")).unwrap();
        a.clean();
        if renewed {
            a.revoke_device(other(&a).account.device_id).unwrap();
            a.clean();
        }
        let before = a.key_generation().unwrap();
        assert_eq!(before, if renewed { 2 } else { 1 });
        a.change_password(MASTER, "nouveau maître", cheap()).unwrap();
        banc("restore", json!({}));
        assert_eq!(sql("SELECT key_generation FROM vault_personal.principals"), json!([["0"]]), "témoin : clés perdues");
        a.edit(edited, "deux, hors ligne");
        // Réponse perdue, ou dépôt jamais arrivé, puis application fermée.
        let a = match cut {
            None => a,
            Some(received) => {
                if received {
                    a.line.lose("PUT", "keys", 1);
                    assert_eq!(a.sync().unwrap_err().code(), "offline");
                } else {
                    a.line.on(|method, path, answer| if method == "GET" && path.contains("sync") { Err(Error::Offline("coupé".into())) } else { answer });
                    assert_eq!(a.sync().unwrap_err().code(), "offline");
                    a.line.off();
                }
                a.restart_with("nouveau maître")
            }
        };
        let status = a.clean();
        assert!(status.notices.iter().any(|n| n.kind == "server_restored"));
        assert_eq!(a.key_generation().unwrap(), before + 1, "clé changée, comme après toute restauration");
        for proposal in a.proposals().unwrap() {
            a.accept_proposal(proposal.id).unwrap();
        }
        a.clean();
        assert!(a.passwords().contains(&"deux, hors ligne".into()), "{:?}", a.passwords());
        let status = a.clean();
        assert_eq!((status.proposals, a.key_generation().unwrap()), (0, before + 1), "rien ne recommence");
        // Un autre poste s'ajoute et lit tout.
        let line = Line::default();
        let mut joining = Enrollment::new(Invitation::parse(&a.invite_device().unwrap().0).unwrap(), "poste 2").unwrap();
        assert!(joining.send(&*wire(&line)).unwrap().1);
        let path = std::env::temp_dir().join(format!("mcpv-essai-{}.db", Uuid::new_v4()));
        let (account, keys, key) = joining.join("nouveau maître", &a.account_key().unwrap()).unwrap();
        let keychain = Keychain::default();
        Vault::install(&path, &account, &keys, &key, joining.token(), &keychain).unwrap();
        let b = Vault::load(&path, wire(&line), Box::new(keychain)).unwrap();
        b.unlock("nouveau maître").unwrap();
        b.sync().unwrap();
        assert_eq!(b.list("").unwrap().len(), a.list("").unwrap().len());
    }
}

/// Le poste qui a rendu les clés ne revient pas : un autre, qui ne les a jamais vues manquer, les change.
#[test]
fn cle_rendue_changee_par_un_autre_poste() {
    let world = world();
    let mut enrollment = Enrollment::new(world.invitation.clone(), "poste 1").unwrap();
    enrollment.send(&*wire(&Line::default())).unwrap();
    let a = install_only(Line::default(), enrollment.token(), enrollment.create(MASTER, cheap()).unwrap());
    // B est reconnu avant la création ; sa réponse se perd et il termine après.
    let code = banc("invite", json!({"principal_id": world.principal}))["code"].as_str().unwrap().into();
    let mut second = Enrollment::new(Invitation { code, ..world.invitation.clone() }, "poste 2").unwrap();
    let late = Line::default();
    late.lose("POST", "enroll", 1);
    assert_eq!(second.send(&*wire(&late)).unwrap_err().code(), "offline");
    banc("snapshot", json!({}));
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    assert!(second.send(&*wire(&late)).unwrap().1);
    let b = install(late, second.token(), second.join(MASTER, &a.account_key().unwrap()).unwrap());
    banc("restore", json!({}));
    a.line.lose("PUT", "keys", 1);
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    assert_eq!(sql("SELECT key_generation,rekey_wanted FROM vault_personal.principals"), json!([["1", "True"]]));
    b.sync().unwrap();
    assert_eq!(b.key_generation().unwrap(), 2);
    a.line.off();
    // A ne peut pas savoir que cette clé est postérieure à ce qu'il a rendu : il la change à son tour, une fois.
    // Ensuite, les deux postes s'arrêtent là.
    for _ in 0..3 {
        a.clean();
        b.sync().unwrap();
    }
    assert_eq!((a.key_generation().unwrap(), b.key_generation().unwrap()), (3, 3), "les postes se relancent");
}

/// Clés absentes sans restauration annoncée : rien n'est redéposé, la personne est prévenue.
#[test]
fn cles_absentes_sans_restauration_annoncee() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let sent = Arc::new(Mutex::new(0));
    let seen = sent.clone();
    a.line.on(move |method, path, answer| {
        *seen.lock().unwrap() += u32::from(method == "PUT" && path.contains("keys"));
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                (page.body["key_generation"], page.body["bundle_version"]) = (json!(0), json!(0));
            }
            page
        })
    });
    assert_eq!(a.sync().unwrap_err().code(), "alert");
    // Annoncée en boucle, elle ne fait pas tourner le poste sans fin.
    a.line.on({
        let inner = sent.clone();
        move |method, path, answer| {
            *inner.lock().unwrap() += u32::from(method == "PUT" && path.contains("keys"));
            answer.map(|mut page| {
                if method == "GET" && path.contains("sync") {
                    (page.body["key_generation"], page.body["bundle_version"], page.body["epoch"]) = (json!(0), json!(0), json!(Uuid::new_v4()));
                }
                page
            })
        }
    });
    assert_eq!((a.sync().unwrap_err().code(), *sent.lock().unwrap()), ("alert", 1));
    a.line.off();
    let a = a.restart();
    a.clean();
    assert_eq!(a.passwords(), ["un"]);
}

#[test]
fn restauration_d_avant_un_conflit_la_branche_perdue_est_proposee() {
    let a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    a.clean();
    banc("snapshot", json!({}));
    b.edit(id, "de B");
    b.clean();
    a.clean();
    assert_eq!(versions(&a, id), ["de A", "de B"]);
    // Les deux postes ont leur accusé : après la restauration, seules leurs copies ont « de B ».
    banc("restore", json!({}));
    for post in [&a, &b] {
        post.clean();
        assert_eq!(versions(post, id), ["de A"]);
        let kept: Vec<String> = post.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect();
        assert_eq!(kept, ["de B"]);
    }
}

#[test]
fn conflit_tranche_ailleurs_sans_fausse_alerte() {
    let a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    a.clean();
    b.edit(id, "de B");
    b.clean();
    a.clean();
    let seen: Vec<Uuid> = a.branches(id).unwrap().iter().map(|v| v.tag).collect();
    a.resolve(id, login("Banque", "de A"), false, &seen).unwrap();
    a.clean();
    b.clean();
    assert_eq!(versions(&b, id), ["de A"]);
    assert!(b.proposals().unwrap().is_empty());
}

#[test]
fn restauration_d_avant_un_changement_de_mot_de_passe() {
    let a = first(&world());
    banc("snapshot", json!({}));
    a.change_password(MASTER, "nouveau maître", cheap()).unwrap();
    a.clean();
    banc("restore", json!({}));
    a.clean();
    a.lock();
    a.unlock("nouveau maître").expect("la personne ne doit pas être enfermée dehors");
    a.lock();
    assert_eq!(a.unlock(MASTER).unwrap_err().code(), "wrong_password", "l'ancien mot de passe ne revient pas");
}

/// Le poste n'a pas pu rendre son enveloppe tout de suite : ce n'est pas une anomalie du serveur.
#[test]
fn restauration_puis_panne_avant_de_rendre_l_enveloppe() {
    let a = first(&world());
    banc("snapshot", json!({}));
    a.change_password(MASTER, "nouveau maître", cheap()).unwrap();
    a.clean();
    let newer = stored_bundle();
    banc("restore", json!({}));
    let older = stored_bundle();
    a.line.on(|method, path, answer| if method == "PUT" && path.contains("keys") { Err(Error::Offline("coupé".into())) } else { answer });
    assert_eq!(a.sync().unwrap_err().code(), "offline");
    // La restauration est déjà connue du poste : le serveur ne l'annonce plus.
    serve_bundle(&a, older, 1, None);
    a.sync().unwrap();
    a.line.off();
    a.clean();
    assert_eq!(stored_bundle(), newer);
    only_opens_with(a, "nouveau maître", MASTER);
}

/// Deux changements signés au même rang, de part et d'autre d'une restauration.
#[test]
fn deux_mots_de_passe_apres_une_restauration_les_postes_s_accordent() {
    let a = first(&world());
    let b = other(&a);
    banc("snapshot", json!({}));
    a.change_password(MASTER, "choix de A", cheap()).unwrap();
    let of_a = stored_bundle();
    banc("restore", json!({}));
    b.change_password(MASTER, "choix de B", cheap()).unwrap();
    let of_b = stored_bundle();
    assert_eq!((&of_a["rank"], &of_b["rank"]), (&json!(2), &json!(2)), "témoin : même rang");
    for _ in 0..2 {
        a.clean();
        b.clean();
    }
    let kept = stored_bundle();
    assert!(kept == of_a || kept == of_b);
    let (good, bad, loser) = if kept == of_a { ("choix de A", "choix de B", of_b) } else { ("choix de B", "choix de A", of_a) };
    for mut post in [a, b] {
        post.lock();
        post.unlock(good).expect("le même mot de passe ouvre les deux postes");
        post.clean();
        // Le serveur a les deux enveloppes signées : il ne doit pas pouvoir passer de l'une à l'autre.
        serve_bundle(&post, loser.clone(), 9, None);
        assert_eq!(post.sync().unwrap_err().code(), "alert");
        post = only_opens_with(post, good, bad);
        post.line.off();
        post.clean();
    }
    assert_eq!(stored_bundle(), kept, "plus rien ne bouge");
}

// ── Serveur malveillant ──────────────────────────────────────────────────────

fn tampered(post: &Post, change: impl Fn(&mut Value) + Send + 'static) -> Error {
    sql("UPDATE vault_personal.items SET change_seq=change_seq+1000");
    sql("UPDATE vault_personal.principals SET seq=seq+1000");
    post.line.on(move |method, path, answer| {
        answer.map(|mut a| {
            if method == "GET" && path.contains("sync") {
                change(&mut a.body);
            }
            a
        })
    });
    let error = post.sync().map(|s| panic!("accepté : {s:?}")).unwrap_err();
    post.line.off();
    error
}

#[test]
fn serveur_qui_pagine_sans_fin_abandonne() {
    let mut a = first(&world());
    a.vault = Vault::load(&a.path, wire(&a.line), Box::new(a.keychain.clone())).unwrap().with_pull_limits(std::time::Duration::from_millis(500), usize::MAX);
    a.unlock(MASTER).unwrap();
    let mut cursor = 1_000_000;
    a.line.on(move |method, path, answer| {
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                cursor += 1;
                page.body["more"] = true.into();
                page.body["cursor"] = cursor.into();
                page.body["reset"] = false.into();
            }
            page
        })
    });
    let begun = std::time::Instant::now();
    assert_eq!(a.sync().unwrap_err().code(), "alert");
    assert!(begun.elapsed().as_secs() < 5);
    a.line.off();
    a.clean();
}

#[test]
fn serveur_qui_envoie_trop_abandonne_avant_de_remplir_la_memoire() {
    let mut a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    a.clean();
    a.vault = Vault::load(&a.path, wire(&a.line), Box::new(a.keychain.clone())).unwrap().with_pull_limits(std::time::Duration::from_secs(60), 100_000);
    a.unlock(MASTER).unwrap();
    a.clean();
    let pages = Arc::new(Mutex::new(0));
    let counted = pages.clone();
    let row = json!({"item_id": id, "epoch": Uuid::new_v4(), "revision": 1, "change_seq": 1, "state": "live",
        "current": {"mutation_id": Uuid::new_v4(), "parent_epoch": null, "parent_revision": null, "state": "live", "generation": 1,
                    "wrapped_key": "A".repeat(80), "content": "", "created_at": "A".repeat(20_000), "device_id": Uuid::new_v4()}, "branches": []});
    let mut cursor = 1_000_000;
    a.line.on(move |method, path, answer| {
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                *counted.lock().unwrap() += 1;
                cursor += 1;
                let mut row = row.clone();
                row["item_id"] = json!(Uuid::new_v4());
                page.body["items"] = json!([row]);
                page.body["more"] = true.into();
                page.body["cursor"] = cursor.into();
                page.body["reset"] = false.into();
            }
            page
        })
    });
    assert_eq!(a.sync().unwrap_err().code(), "alert");
    assert_eq!(*pages.lock().unwrap(), 5, "arrêt dès que la borne est dépassée");
    a.line.off();
    a.clean();
    assert_eq!(a.passwords(), ["v1"]);
}

#[test]
fn avis_du_serveur_bornes() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    let flood = |count: usize, at: &'static str| {
        a.line.on(move |_, path, answer| {
            answer.map(|mut page| {
                if path.contains("sync") {
                    page.body["recoveries"] = (0..count).map(|_| json!({"recovery_id": Uuid::new_v4(), "downloaded_at": at})).collect();
                }
                page
            })
        });
        a.sync().map(|s| s.notices.len()).map_err(|e| e.code().to_owned())
    };
    const AT: &str = "2026-12-31 10:00:00+00";
    assert_eq!(flood(100_000, AT), Err("alert".into()));
    assert_eq!(flood(1, Box::leak("x".repeat(1_000_000).into_boxed_str())), Err("alert".into()));
    assert_eq!(a.status().unwrap().notices, [], "rien n'est gardé d'une page refusée");
    // Peu à la fois, mais toujours de nouvelles.
    assert_eq!((flood(50, AT), flood(50, AT), flood(50, AT)), (Ok(50), Ok(100), Err("alert".into())));
    assert_eq!(a.status().unwrap().notices.len(), 100);
    // La personne écarte les avis : le poste repart, sans réafficher les mêmes.
    for notice in a.status().unwrap().notices {
        a.dismiss_notice(&notice.id).unwrap();
    }
    a.line.off();
    assert_eq!(a.clean().notices, []);
}

#[test]
fn restaurations_annoncees_en_boucle_un_seul_avis() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    a.clean();
    for _ in 0..3 {
        a.line.on(|_, path, answer| {
            answer.map(|mut page| {
                if path.contains("sync") {
                    page.body["epoch"] = json!(Uuid::new_v4());
                }
                page
            })
        });
        let _ = a.sync();
    }
    a.line.off();
    a.clean();
    assert_eq!(a.status().unwrap().notices.iter().map(|n| n.kind.as_str()).collect::<Vec<_>>(), ["server_restored"]);
    assert_eq!(a.passwords(), ["un"]);
}

#[test]
fn accuse_de_reception_mensonger_la_fiche_reste_proposee() {
    let a = first(&world());
    a.line.on(|method, path, answer| {
        answer.map(|mut page| {
            // Le serveur accepte, avance son curseur, mais ne présente jamais la fiche.
            if method == "GET" && path.contains("sync") {
                page.body["items"] = json!([]);
            }
            page
        })
    });
    a.add(login("Neuve", "unique")).unwrap();
    a.sync().unwrap();
    let kept: Vec<String> = a.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect();
    assert_eq!(kept, ["unique"]);
}

#[test]
fn version_remplacee_avant_relecture_sans_fausse_alerte() {
    let a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    a.clean();
    let b = Arc::new(other(&a));
    // B écrit par-dessus la version de A entre l'accusé reçu par A et sa relecture.
    let (writer, mut sent) = (b.clone(), false);
    a.line.on(move |method, _, answer| {
        if method == "PUT" && !sent {
            sent = true;
            writer.clean();
            writer.edit(id, "de B");
            writer.clean();
        }
        answer
    });
    a.edit(id, "de A");
    a.clean();
    assert_eq!(versions(&a, id), ["de B"]);
    assert!(a.proposals().unwrap().is_empty());
}

#[test]
fn retour_en_arriere_non_annonce_detecte() {
    let a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    a.clean();
    a.edit(id, "v2");
    a.clean();
    let error = tampered(&a, |body| body["items"][0]["revision"] = json!(1));
    assert_eq!(error.code(), "alert");
    assert_eq!(a.passwords(), ["v2"], "rien n'est appliqué");
    a.clean();
}

#[test]
fn cle_de_coffre_imposee_par_le_serveur_refusee() {
    let world = world();
    let a = first(&world);
    a.add(login("Banque", "v1")).unwrap();
    a.clean();
    let account = a.account.clone();
    let rogue = mcp_vault_core::crypto::Identity::generate().unwrap();
    let escrow = account.escrow().unwrap();
    let error = tampered(&a, move |body| {
        let record = VaultKey::generate(2).unwrap().publish(&rogue, &account.owner(), &escrow).unwrap();
        body["key_generation"] = json!(2);
        body["key_record"] = serde_json::to_value(record).unwrap();
    });
    assert_eq!(error.code(), "alert");
    // La clé fausse ne doit pas rester en mémoire et servir à l'envoi suivant.
    a.add(login("Suite", "v2")).unwrap();
    a.clean();
    assert_eq!(a.restart().passwords(), ["v1", "v2"]);
}

#[test]
fn fiche_neuve_relue_illisible_le_brouillon_reste() {
    for later in [0, 5] {
        let a = first(&world());
        let id = a.add(login("Unique", "seul exemplaire")).unwrap();
        a.line.on(move |method, path, answer| {
            answer.map(|mut page| {
                if method == "GET" && path.contains("sync") {
                    for item in page.body["items"].as_array_mut().unwrap() {
                        let size = decode(item["current"]["content"].as_str().unwrap()).unwrap().len();
                        item["current"]["content"] = json!(encode(&vec![7; size]));
                        item["change_seq"] = json!(item["change_seq"].as_u64().unwrap() + later);
                    }
                    page.body["cursor"] = json!(page.body["cursor"].as_u64().unwrap() + later);
                }
                page
            })
        });
        let status = a.sync().unwrap();
        a.line.off();
        assert_eq!((status.pending, status.proposals), (0, 1));
        let kept = a.proposals().unwrap();
        assert_eq!((kept[0].reason.as_str(), password(kept[0].item.as_ref().unwrap()).as_str()), ("unreadable", "seul exemplaire"));
        assert_eq!(a.accept_proposal(kept[0].id).unwrap(), id);
        a.clean();
        assert_eq!(other(&a).passwords(), ["seul exemplaire"]);
    }
}

/// Dernière page vue par ce poste pour une fiche, à resservir plus tard.
fn capture(post: &Post, id: Uuid) -> Value {
    let seen = Arc::new(Mutex::new(Value::Null));
    let keep = seen.clone();
    post.line.on(move |method, path, answer| {
        answer.inspect(|page| {
            if method == "GET" && path.contains("sync") {
                for item in page.body["items"].as_array().unwrap().iter().filter(|i| i["item_id"] == json!(id)) {
                    *keep.lock().unwrap() = item.clone();
                }
            }
        })
    });
    post.clean();
    post.line.off();
    let seen = seen.lock().unwrap().clone();
    assert!(seen.is_object());
    seen
}

/// Le serveur présente `row` à la place de la fiche, avec des numéros aussi grands qu'il veut.
fn present(post: &Post, mut row: Value) -> Status {
    post.line.on(move |method, path, answer| {
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                let next = page.body["cursor"].as_u64().unwrap() + 100;
                (row["revision"], row["change_seq"], page.body["cursor"]) = (json!(next), json!(next), json!(next));
                page.body["items"] = json!([row]);
            }
            page
        })
    });
    let status = post.sync().unwrap();
    post.line.off();
    status
}

fn proposed(post: &Post) -> Vec<String> {
    post.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect()
}

#[test]
fn ancienne_version_authentique_aux_numeros_gonfles() {
    for reread in [true, false] {
        let a = first(&world());
        let id = a.add(login("Banque", "v1")).unwrap();
        let old = capture(&a, id);
        a.edit(id, "v2");
        if reread {
            a.clean();
        }
        // Sinon la v2 part pendant cette synchronisation, et la v1 revient à la relecture.
        present(&a, old);
        assert_eq!(proposed(&a), ["v2"], "relue avant : {reread}");
    }
}

#[test]
fn autre_poste_trompe_sur_les_numeros() {
    let a = first(&world());
    let id = a.add(login("Banque", "v1")).unwrap();
    let old = capture(&a, id);
    let b = other(&a);
    a.edit(id, "v2 de A");
    a.clean();
    // B croit que la v1 est la plus récente ; il la modifie de bonne foi.
    let sent = Arc::new(Mutex::new(Value::Null));
    let keep = sent.clone();
    b.line.on(move |method, path, answer| {
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                for item in page.body["items"].as_array_mut().unwrap() {
                    if let Some(from_b) = item["branches"].get(0) {
                        *keep.lock().unwrap() = from_b.clone();
                    }
                    item["revision"] = json!(10_000);
                    item["current"] = old["current"].clone();
                }
            }
            page
        })
    });
    b.clean();
    b.edit(id, "v3 de B");
    b.clean();
    let from_b = sent.lock().unwrap().clone();
    assert_eq!(from_b["parent_revision"], 10_000, "témoin : B a signé le faux numéro");
    let mut row = capture(&a, id);
    row["current"] = from_b;
    row["branches"] = json!([]);
    present(&a, row);
    assert_eq!(proposed(&a), ["v2 de A"]);
}

/// Enregistrer une fiche ouverte plus tôt ne dit rien des versions arrivées entre-temps.
#[test]
fn version_arrivee_pendant_la_modification_non_nommee() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    let opened = a.get(id).unwrap();
    b.edit(id, "de B");
    b.clean();
    a.clean();
    a.save(id, &opened, login("Banque", "de A")).unwrap();
    let mut row = capture(&a, id);
    assert_eq!(versions(&a, id), ["de A", "de B"]);
    row["current"] = row["branches"][0].take();
    row["branches"] = json!([]);
    present(&a, row);
    assert_eq!(proposed(&a), ["de B"]);
}

#[test]
fn branche_escamotee_par_le_serveur() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    a.clean();
    b.edit(id, "de B");
    b.clean();
    let mut row = capture(&a, id);
    assert_eq!(versions(&a, id), ["de A", "de B"]);
    row["branches"] = json!([]);
    present(&a, row);
    assert_eq!(proposed(&a), ["de B"]);
}

#[test]
fn cle_changee_sans_rendre_toutes_les_fiches() {
    let a = first(&world());
    let ids = [a.add(login("A", "un")).unwrap(), a.add(login("B", "deux")).unwrap()];
    a.clean();
    let (b, c) = (other(&a), other(&a));
    b.revoke_device(c.account.device_id).unwrap();
    b.clean();
    let hidden = ids[0];
    a.line.on(move |method, path, answer| {
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                page.body["items"].as_array_mut().unwrap().retain(|i| i["item_id"] != json!(hidden));
            }
            page
        })
    });
    assert_eq!(a.sync().unwrap_err().code(), "alert");
    a.line.off();
    let a = a.restart();
    assert_eq!(a.passwords(), ["un", "deux"], "l'ancienne clé ouvre toujours la copie locale");
    a.clean();
    assert_eq!((a.passwords(), a.key_generation().unwrap()), (vec!["un".into(), "deux".into()], 2));
}

/// Un serveur honnête ne doit jamais provoquer de proposition, quel que soit l'ordre des gestes.
#[test]
fn serveur_honnete_jamais_de_fausse_alerte() {
    let a = first(&world());
    let ids: Vec<Uuid> = (0..3).map(|i| a.add(login(&format!("F{i}"), "origine")).unwrap()).collect();
    a.clean();
    let mut posts = vec![other(&a), other(&a), a];
    let mut state: u64 = 20_261_231;
    let mut pick = |n: usize| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % n
    };
    // « too_large » vient d'un choix de la personne entre deux longs historiques, pas du serveur.
    let alarms = |post: &Post| post.proposals().unwrap().iter().filter(|p| p.reason != "too_large").count();
    let (mut conflicts, mut trashed, mut rekeyed) = (0, 0, 0);
    for step in 0..240 {
        let (n, id) = (pick(3), ids[pick(3)]);
        let post = &posts[n];
        match pick(10) {
            0..=3 => post.edit(id, &format!("p{step}")),
            4 => {
                let gone = post.list("").unwrap().iter().any(|s| s.id == id && s.trashed);
                trashed += usize::from(!gone);
                post.set_trashed(id, !gone).unwrap();
            }
            5 => {
                let found = post.branches(id).unwrap();
                let seen: Vec<Uuid> = found.iter().map(|b| b.tag).collect();
                let kept = &found[pick(found.len())];
                // Refusé si une modification de la fiche attend son envoi : rien à trancher alors.
                if found.len() > 1 && post.resolve(id, kept.item.clone().unwrap(), kept.trashed, &seen).is_ok() {
                    conflicts += 1;
                }
            }
            6 if step % 3 == 0 => {
                let gone = other(post);
                post.revoke_device(gone.account.device_id).unwrap();
                rekeyed += 1;
            }
            _ => {
                post.clean();
                assert_eq!(alarms(post), 0, "poste {n}, geste {step}");
            }
        }
        if step % 40 == 39 {
            let post = posts.remove(0).restart();
            posts.push(post);
        }
    }
    assert!(conflicts > 3 && trashed > 5 && rekeyed > 2, "témoin : {conflicts} conflits, {trashed} corbeilles, {rekeyed} clés");
    for _ in 0..2 {
        posts.iter().for_each(|p| assert_eq!((p.clean(), alarms(p)).1, 0));
    }
    for id in ids {
        assert_eq!(versions(&posts[0], id), versions(&posts[1], id));
        assert_eq!(versions(&posts[0], id), versions(&posts[2], id));
    }
}

#[test]
fn version_connue_rendue_illisible_dans_un_conflit() {
    let a = first(&world());
    let id = a.add(login("Banque", "origine")).unwrap();
    a.clean();
    let b = other(&a);
    a.edit(id, "de A");
    a.clean();
    b.edit(id, "de B");
    b.clean();
    // Le serveur met en avant la version de B et abîme celle de A, la seule que A connaisse.
    a.line.on(|method, path, answer| {
        answer.map(|mut page| {
            if method == "GET" && path.contains("sync") {
                for item in page.body["items"].as_array_mut().unwrap() {
                    let branch = item["branches"][0].take();
                    let mut known = std::mem::replace(&mut item["current"], branch);
                    let size = decode(known["content"].as_str().unwrap()).unwrap().len();
                    known["content"] = json!(encode(&vec![7; size]));
                    item["branches"] = json!([known]);
                }
            }
            page
        })
    });
    assert_eq!(a.sync().unwrap().proposals, 1);
    a.line.off();
    assert_eq!(password(a.proposals().unwrap()[0].item.as_ref().unwrap()), "de A");
}

#[test]
fn fiche_alteree_l_ancienne_est_gardee() {
    let a = first(&world());
    let (x, y) = (a.add(login("X", "de X")).unwrap(), a.add(login("Y", "de Y")).unwrap());
    a.clean();
    // Le serveur échange le contenu chiffré de deux fiches.
    sql(&format!(
        "UPDATE vault_personal.versions v SET content=o.content,wrapped_key=o.wrapped_key FROM vault_personal.versions o \
         WHERE (v.item_id='{x}' AND o.item_id='{y}') OR (v.item_id='{y}' AND o.item_id='{x}')"
    ));
    sql("UPDATE vault_personal.items SET change_seq=change_seq+1000");
    sql("UPDATE vault_personal.principals SET seq=seq+1000");
    let status = a.clean();
    assert_eq!(status.proposals, 2);
    let kept: Vec<String> = a.proposals().unwrap().iter().map(|p| password(p.item.as_ref().unwrap())).collect();
    assert!(kept.contains(&"de X".into()) && kept.contains(&"de Y".into()));
    assert!(a.list("").unwrap().iter().all(|s| s.kind == "unreadable"), "jamais le contenu d'une autre fiche");
}

#[test]
fn serveur_qui_fait_tourner_sans_fin() {
    let a = first(&world());
    let error = tampered(&a, |body| {
        body["more"] = json!(true);
        body["cursor"] = json!(0);
        body["reset"] = json!(false);
    });
    assert_eq!(error.code(), "alert");
}

// ── Séquestre ────────────────────────────────────────────────────────────────

#[test]
fn recuperation_par_les_porteurs_puis_nouvelle_cle() {
    let world = world();
    let a = first(&world);
    let id = a.add(login("Compte de service", "à récupérer")).unwrap();
    a.clean();
    let export = banc("recovery", json!({"principal_id": world.principal}))["export"].take();
    let public = public_key(&world.escrow).unwrap();
    let parts = shares::split(&world.escrow, 3, 5).unwrap();
    let private = shares::combine(&parts[1..4], &public).unwrap();
    let key = VaultKey::open_with_escrow(&serde_json::from_value(export["key_record"].clone()).unwrap(), &private, &a.account.owner()).unwrap();
    let read = |export: &Value| {
        let v = &export["versions"][0];
        let parse = |x: &Value| Uuid::parse_str(x.as_str().unwrap()).unwrap();
        let parent = v["parent_epoch"].as_str().map(|e| (Uuid::parse_str(e).unwrap(), v["parent_revision"].as_u64().unwrap()));
        let at = ItemContext { vault: a.account.vault_id, item: parse(&v["item_id"]), mutation: parse(&v["mutation_id"]), parent, trashed: v["state"] != "live" };
        let sealed = SealedItem {
            generation: v["generation"].as_u64().unwrap() as u32,
            wrapped_key: v["wrapped_key"].as_str().unwrap().into(),
            content: v["content"].as_str().unwrap().into(),
        };
        key.open_item(&at, &sealed).map(|plain| password(&serde_json::from_slice(&plain).unwrap()))
    };
    assert_eq!(read(&export).unwrap(), "à récupérer");
    // La personne est avertie, et la clé que les porteurs ont vue ne sert plus.
    let status = a.clean();
    assert!(status.notices.iter().any(|n| n.kind == "recovered"));
    // Écarté, l'avis ne revient pas tant que le serveur répète la même récupération.
    status.notices.iter().for_each(|n| a.dismiss_notice(&n.id).unwrap());
    assert_eq!(a.clean().notices, []);
    a.edit(id, "après");
    a.clean();
    let later = banc("recovery", json!({"principal_id": world.principal}))["export"].take();
    assert!(read(&later).is_err());
}

/// Marqueur oublié plus récent que les premières pages : le poste neuf dit qu'il poursuit une relecture, sans quoi
/// le serveur le renverrait au début à chaque page, et ce coffre ne s'ouvrirait plus nulle part ailleurs.
#[test]
fn relecture_complete_au_dela_d_une_page_apres_l_oubli_d_un_marqueur() {
    let a = first(&world());
    let (added, _) = a.add_all((0..230).map(|n| login(&format!("Site {n}"), "secret")).collect()).unwrap();
    assert_eq!(added, 230);
    a.clean();
    sql("UPDATE vault_personal.principals SET collected_seq=seq");
    let b = other(&a);
    b.clean();
    assert_eq!(b.passwords().len(), 230);
    // Et le poste d'origine, après une restauration : la nouvelle époque lui fait aussi tout relire.
    banc("snapshot", json!({}));
    banc("restore", json!({}));
    a.clean();
    assert_eq!(a.passwords().len(), 230);
}

/// Chaque fiche ajoutée ne lit que sa place dans la file : sinon un gros import tient le coffre des minutes, et la
/// surveillance prend cette attente pour une veille.
#[test]
fn file_d_envoi_lue_par_index() {
    let a = first(&world());
    a.add(login("Banque", "un")).unwrap();
    let db = rusqlite::Connection::open(&a.path).unwrap();
    let plan: String = db.query_row("EXPLAIN QUERY PLAN SELECT id FROM outbox WHERE item_id='x' ORDER BY id", [], |r| r.get(3)).unwrap();
    assert!(plan.contains("outbox_item"), "{plan}");
    let took = |count: usize| {
        let post = first(&world());
        let begun = std::time::Instant::now();
        post.add_all((0..count).map(|n| login(&format!("Site {n}"), "secret")).collect()).unwrap();
        begun.elapsed().as_secs_f64()
    };
    let (small, large) = (took(500), took(4000));
    println!("import : 500 fiches en {small:.2} s, 4 000 en {large:.2} s");
    // Huit fois plus de fiches : huit fois plus long, pas soixante-quatre.
    assert!(large < 24.0 * small, "{small} s puis {large} s");
}
