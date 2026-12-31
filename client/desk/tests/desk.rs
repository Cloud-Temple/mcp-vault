//! L'application sans fenêtre, contre le vrai serveur. Lancer : tests/bench/personal_client.sh
//! Ces essais passent par `invoke`, seule porte de l'interface.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant, SystemTime};

use mcp_vault_core::crypto::{KdfParameters, encode, fingerprint, public_key, random};
use mcp_vault_core::enroll::Invitation;
use mcp_vault_core::error::Result;
use mcp_vault_core::remote::{Http, Remote};
use mcp_vault_desk::{Clipboard, Desk, Keychain};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const MASTER: &str = "girafe-violon-39-tempête";
const SECRET: &str = "S3cret!Tr3s-Reconnaissable";

#[derive(Default)]
struct Memory(Mutex<HashMap<String, String>>, Mutex<Option<Arc<Barrier>>>, Mutex<Option<(&'static str, Arc<Barrier>, bool)>>);

impl Keychain for Memory {
    /// Le système peut demander un accord avant de rendre le jeton : la lecture attend deux signaux.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        let asked = if name == "coffres-de-service" { self.1.lock().unwrap().take() } else { None };
        if let Some(wait) = asked {
            wait.wait();
            wait.wait();
        }
        Ok(self.0.lock().unwrap().get(name).cloned().map(Zeroizing::new))
    }
    fn set(&self, name: &str, value: &str) -> Result<()> {
        self.0.lock().unwrap().insert(name.into(), value.into());
        Ok(())
    }
    /// Pour l'entrée nommée dans `2`, attend une fois deux signaux, puis accepte ou refuse (dernier élément).
    fn delete(&self, name: &str) -> Result<()> {
        let asked = self.2.lock().unwrap().take_if(|(asked, ..)| *asked == name);
        if let Some((_, wait, accept)) = asked {
            wait.wait();
            wait.wait();
            if !accept {
                return Err(mcp_vault_core::error::Error::invalid("refusé"));
            }
        }
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

/// `slow` : la prochaine copie, valeur déjà posée, ne rend la main qu'au signal.
#[derive(Default)]
struct Board {
    text: Mutex<String>,
    slow: Mutex<Option<Arc<Barrier>>>,
    /// Effacements à refuser : une autre application occupe le presse-papiers.
    busy: Mutex<u32>,
}

impl Board {
    fn now(&self) -> String {
        self.text.lock().unwrap().clone()
    }
}

impl Clipboard for Board {
    fn copy(&self, text: &str) -> Result<()> {
        *self.text.lock().unwrap() = text.into();
        let held = self.slow.lock().unwrap().take();
        if let Some(wait) = held {
            wait.wait();
        }
        Ok(())
    }
    fn clear_if(&self, text: &str) -> Result<()> {
        let mut busy = self.busy.lock().unwrap();
        if *busy > 0 {
            *busy -= 1;
            return Err(mcp_vault_core::error::Error::invalid("occupé"));
        }
        let mut now = self.text.lock().unwrap();
        if *now == text {
            now.clear();
        }
        Ok(())
    }
}

struct Post {
    desk: Desk,
    board: Arc<Board>,
    keychain: Arc<Memory>,
    folder: PathBuf,
}

impl Drop for Post {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn open_desk(folder: &Path, keychain: &Arc<Memory>, board: &Arc<Board>) -> Desk {
    Desk::new(folder.to_path_buf(), keychain.clone(), board.clone()).unwrap().with_kdf(|| KdfParameters::with_cost(65_536, 2, 1))
}

impl Post {
    fn new() -> Self {
        let folder = std::env::temp_dir().join(format!("mcpv-bureau-{}", uuid::Uuid::new_v4()));
        let (keychain, board) = (Arc::default(), Arc::default());
        Self { desk: open_desk(&folder, &keychain, &board), board, keychain, folder }
    }

    fn ok(&self, command: &str, args: Value) -> Value {
        self.desk.invoke(command, &args).unwrap_or_else(|e| panic!("{command} : {e}"))
    }

    fn code(&self, command: &str, args: Value) -> String {
        match self.desk.invoke(command, &args) {
            Ok(value) => panic!("{command} aurait dû être refusé : {value}"),
            Err(error) => error["code"].as_str().unwrap().into(),
        }
    }

    fn restart(&mut self) {
        self.desk = open_desk(&self.folder, &self.keychain, &self.board);
    }

    fn stage(&self) -> String {
        self.ok("state", json!({}))["stage"].as_str().unwrap().into()
    }

    /// Tout ce que l'application a écrit sur le disque.
    fn disk(&self) -> Vec<u8> {
        std::fs::read_dir(&self.folder).unwrap().flat_map(|f| std::fs::read(f.unwrap().path()).unwrap()).collect()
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

fn invitation() -> String {
    banc("new_world", json!({}));
    let public = public_key(&random().unwrap()).unwrap();
    let person = banc("person", json!({"escrow_public": encode(&public)}));
    Invitation { server: server(), code: person["code"].as_str().unwrap().into(), escrow: Some(fingerprint(&public)) }.link()
}

/// Fichiers du coffre local encore présents.
fn files(post: &Post) -> usize {
    std::fs::read_dir(&post.folder).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("coffre.db")).count()
}

fn enrolled() -> Post {
    let post = Post::new();
    let found = post.ok("enroll", json!({"link": invitation(), "server": "", "device_name": "poste 1"}));
    assert_eq!((&found["exists"], &found["escrow_checked"]), (&json!(false), &json!(true)));
    post.ok("enroll_create", json!({ "master": MASTER }));
    post
}

fn login(title: &str) -> Value {
    json!({"kind": "login", "title": title, "favorite": false, "tags": [], "notes": "", "history": [], "updated_at": "", "fields": [
        {"name": "username", "label": "", "kind": "text", "value": "dominique"},
        {"name": "password", "label": "", "kind": "secret", "value": SECRET},
        {"name": "url", "label": "", "kind": "url", "value": "mabanque-essai.net/compte"},
        {"name": "", "label": "Question", "kind": "inconnu", "value": "Rép0nse-Cachée"}]})
}

/// Champ désigné par sa place dans la version actuellement affichée.
fn at(post: &Post, id: &str, name: &str, place: usize) -> Value {
    json!({"id": id, "tag": post.ok("open", json!({ "id": id }))["tag"], name: place})
}

fn add(post: &Post, title: &str) -> String {
    post.ok("add", json!({ "item": login(title) }))["id"].as_str().unwrap().into()
}

#[test]
fn rien_de_secret_ne_part_vers_l_interface_ni_en_clair_sur_le_disque() {
    let post = enrolled();
    let id = add(&post, "Banque");
    post.ok("sync", json!({}));
    let shown = ["state", "list", "open", "branches", "proposals", "health", "devices"]
        .map(|c| post.ok(c, json!({"id": id, "query": ""})).to_string())
        .join("\n");
    assert!(shown.contains("dominique") && shown.contains("Banque"), "l'essai ne regarde pas la bonne fiche");
    // Un genre de champ inconnu, venu d'une version future, est masqué lui aussi.
    for secret in [SECRET, "Rép0nse-Cachée", MASTER] {
        assert!(!shown.contains(secret), "« {secret} » visible sans l'avoir demandé");
    }
    assert_eq!(post.ok("reveal", at(&post, &id, "index", 1)), SECRET);
    let disk = post.disk();
    assert!(disk.len() > 10_000);
    for clear in [SECRET, "dominique", "Banque", "mabanque-essai", MASTER] {
        assert!(!disk.windows(clear.len()).any(|w| w == clear.as_bytes()), "« {clear} » en clair sur le disque");
    }
}

#[test]
fn second_poste_et_mot_de_passe_maitre() {
    let post = enrolled();
    let id = add(&post, "Banque");
    post.ok("sync", json!({}));
    let link = post.ok("device_invite", json!({}))["link"].clone();
    let key = post.ok("account_key", json!({}));
    let other = Post::new();
    let found = other.ok("enroll", json!({"link": link, "server": "", "device_name": "poste 2"}));
    assert_eq!(found["exists"], true);
    // Une erreur de saisie ne consomme pas l'invitation, valable une seule fois.
    assert_eq!(other.code("enroll_join", json!({"master": "autre chose entièrement", "account_key": key})), "wrong_password");
    other.ok("enroll_join", json!({"master": MASTER, "account_key": key}));
    other.ok("sync", json!({}));
    assert_eq!(other.ok("reveal", json!({"id": id, "name": "password"})), SECRET);
    // Le changement fait sur un poste vaut sur l'autre, qui le demande à l'ouverture suivante.
    let new = "horloge-carafe-72-moulin";
    assert_eq!(post.code("change_password", json!({"old": MASTER, "new": "motdepasse123"})), "invalid");
    assert_eq!(post.code("change_password", json!({"old": "faux", "new": new})), "wrong_password");
    post.ok("change_password", json!({"old": MASTER, "new": new}));
    assert_eq!(other.ok("sync", json!({}))["status"]["password_changed_elsewhere"], true);
    // L'ancien ouvre encore, jusqu'à la première ouverture avec le nouveau : un serveur hostile
    // qui annoncerait un faux changement ne peut enfermer personne dehors.
    for (master, opens) in [(MASTER, true), (new, true), (MASTER, false)] {
        other.ok("lock", json!({}));
        assert_eq!(other.desk.invoke("unlock", &json!({ "master": master })).is_ok(), opens);
    }
}

#[test]
fn mot_de_passe_maitre_faible_refuse_sans_perdre_l_invitation() {
    let post = Post::new();
    let link = invitation();
    post.ok("enroll", json!({"link": link, "server": "", "device_name": "p"}));
    for weak in ["court", "Xk9$vQ2!mZ", "azertyuiopqs", "Cloud Temple Vault", "Dominique Exemple"] {
        assert_eq!(post.code("enroll_create", json!({ "master": weak })), "invalid", "{weak}");
    }
    assert_eq!(post.stage(), "welcome");
    // Retour à la première page avec le même lien : la même demande est rejouée.
    post.ok("enroll", json!({"link": link, "server": "", "device_name": "p"}));
    post.ok("enroll_create", json!({ "master": MASTER }));
    assert_eq!(post.stage(), "unlocked");
    assert_eq!(post.code("enroll", json!({"link": link, "server": "", "device_name": "p"})), "invalid");
}

#[test]
fn verrouillage_par_inactivite_et_apres_une_veille() {
    let post = enrolled();
    add(&post, "Banque");
    let minutes = |m: u64| Duration::from_secs(60 * m);
    // Battements réguliers : l'horloge murale avance avec l'autre.
    let (start, wall) = (Instant::now(), SystemTime::now());
    let beat = |after: Duration| post.desk.tick_at(start + after, wall + after);
    for s in (5..540).step_by(5) {
        beat(Duration::from_secs(s));
    }
    assert_eq!(post.stage(), "unlocked");
    for s in (540..=605).step_by(5) {
        beat(Duration::from_secs(s));
    }
    assert_eq!(post.stage(), "locked");
    for command in ["list", "health", "proposals", "account_key", "service_vaults", "devices", "device_invite", "notice_dismiss", "proposal_dismiss"] {
        assert_eq!(post.code(command, json!({ "query": "", "notice": "account_key", "proposal": 1 })), "locked", "{command}");
    }
    // Ce que l'interface lit toute seule ne prouve pas qu'une personne est là ; un geste, si.
    for (command, person) in [("state", false), ("list", false), ("active", true)] {
        post.ok("unlock", json!({ "master": MASTER }));
        let opened = Instant::now();
        std::thread::sleep(Duration::from_millis(100));
        post.ok(command, json!({ "query": "" }));
        post.desk.tick_at(opened + minutes(10) + Duration::from_millis(50), SystemTime::now());
        assert_eq!(post.stage(), if person { "unlocked" } else { "locked" }, "{command}");
        post.ok("lock", json!({}));
    }
    assert_eq!(post.code("copy_text", json!({ "text": SECRET })), "locked");
    assert_eq!(post.board.now(), "");
    // Veille : l'horloge murale saute, pas l'autre.
    post.ok("unlock", json!({ "master": MASTER }));
    // La surveillance ne synchronise pas : un serveur lent retarderait le verrouillage.
    assert!(!post.desk.tick_at(Instant::now(), SystemTime::now()));
    assert_eq!(post.stage(), "unlocked");
    assert!(post.desk.sync_if_due());
    assert!(!post.desk.sync_if_due());
    post.desk.tick_at(Instant::now(), SystemTime::now() + minutes(3));
    assert_eq!(post.stage(), "locked");
}

/// La veille commence avant la fin de l'ouverture. Au réveil, la surveillance passe avant ou après.
#[test]
fn veille_pendant_l_ouverture() {
    let folder = std::env::temp_dir().join(format!("mcpv-bureau-{}", uuid::Uuid::new_v4()));
    let (keychain, board): (Arc<Memory>, Arc<Board>) = Default::default();
    // Dérivation assez lente pour que la surveillance passe pendant qu'elle dure.
    let desk = open_desk(&folder, &keychain, &board).with_kdf(|| KdfParameters::with_cost(262_144, 6, 1));
    let post = Post { desk, board, keychain, folder };
    let minutes = |m: u64| Duration::from_secs(60 * m);
    let wall = SystemTime::now();
    // Longue attente sur l'écran d'accueil : le coffre créé ensuite reste ouvert.
    for s in (5..=120).step_by(5) {
        post.desk.tick_at(Instant::now(), wall + Duration::from_secs(s));
    }
    post.ok("enroll", json!({"link": invitation(), "server": "", "device_name": "p"}));
    post.ok("enroll_create", json!({ "master": MASTER }));
    post.desk.tick_at(Instant::now(), wall + Duration::from_secs(125));
    assert_eq!(post.stage(), "unlocked");
    post.ok("lock", json!({}));
    // Surveillance après l'ouverture : l'écart ne doit pas avoir été effacé par elle.
    post.desk.tick_at(Instant::now(), wall - minutes(6)); // dernier passage avant la veille
    post.ok("unlock", json!({ "master": MASTER }));
    post.desk.tick_at(Instant::now(), SystemTime::now());
    assert_eq!(post.stage(), "locked");
    // La fenêtre, au réveil, demande l'état avant que la surveillance ne soit repassée.
    post.ok("unlock", json!({ "master": MASTER }));
    post.desk.tick_at(Instant::now(), wall - minutes(6));
    assert_eq!(post.stage(), "locked", "secret encore à l'écran au réveil");
    // Surveillance pendant.
    std::thread::scope(|scope| {
        let opening = scope.spawn(|| post.desk.invoke("unlock", &json!({ "master": MASTER })));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!opening.is_finished(), "dérivation trop rapide : l'essai ne prouve rien");
        post.desk.tick_at(Instant::now(), wall + minutes(12));
        assert_eq!(opening.join().unwrap().unwrap_err()["code"], "locked");
    });
    assert_eq!(post.stage(), "locked");
}

#[test]
fn jauge_du_mot_de_passe_pendant_la_creation_du_coffre() {
    let post = Arc::new(Post::new());
    post.ok("enroll", json!({"link": invitation(), "server": "", "device_name": "p"}));
    let (send, done) = std::sync::mpsc::channel();
    let creating = Arc::new(std::sync::atomic::AtomicBool::new(true));
    for _ in 0..4 {
        let (post, creating) = (post.clone(), creating.clone());
        std::thread::spawn(move || {
            while creating.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = post.desk.invoke("master_strength", &json!({ "password": MASTER }));
            }
        });
    }
    let creator = post.clone();
    std::thread::spawn(move || {
        creator.ok("enroll_create", json!({ "master": MASTER }));
        send.send(()).unwrap();
    });
    done.recv_timeout(Duration::from_secs(30)).expect("création bloquée par la jauge");
    creating.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(post.stage(), "unlocked");
}

#[test]
fn jeton_de_service_jamais_presente_a_un_autre_serveur() {
    let post = enrolled();
    for (kept, code) in [("https://ancien.test JETON", "service_absent"), ("JETON", "service_absent")] {
        post.keychain.set("coffres-de-service", kept).unwrap();
        assert_eq!(post.code("service_vaults", json!({})), code);
    }
    // Témoin : rangé pour CE serveur, il est bien utilisé, et refusé par lui.
    post.keychain.set("coffres-de-service", &format!("{} JETON", server())).unwrap();
    assert_ne!(post.code("service_vaults", json!({})), "service_absent");
    post.ok("forget", json!({"confirm": "oublier ce poste"}));
    assert!(post.keychain.0.lock().unwrap().is_empty());
}

/// Relais vers le vrai serveur. Il répond lui-même aux lectures de coffres de service, après `wait`.
/// Le dépôt des clés atteint le serveur ; le poste reçoit `instead` à la place de la réponse, ou rien
/// si ce texte est vide.
type Instead = Arc<Mutex<Option<&'static str>>>;

fn relay(wait: Arc<std::sync::Barrier>, instead: Instead) -> String {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let behind = server().trim_start_matches("http://").to_owned();
    std::thread::spawn(move || {
        for mut client in listener.incoming().map(|c| c.unwrap()) {
            let (behind, wait, instead) = (behind.clone(), wait.clone(), instead.clone());
            std::thread::spawn(move || {
                let mut head = vec![0; 65_536];
                let size = client.read(&mut head).unwrap_or(0);
                if head.starts_with(b"GET /admin/api/vaults/") {
                    wait.wait();
                    wait.wait();
                    let body = json!({"status": "ok", "data": {"password": SECRET}}).to_string();
                    let _ = write!(client, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                    return;
                }
                // Liste des coffres de service : le jeton LENT attend, les autres non.
                if head.starts_with(b"GET /admin/api/vaults ") {
                    if String::from_utf8_lossy(&head[..size]).contains("Bearer LENT") {
                        wait.wait();
                        wait.wait();
                    }
                    let body = json!({"status": "ok", "vaults": []}).to_string();
                    let _ = write!(client, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                    return;
                }
                let mut upstream = TcpStream::connect(behind).unwrap();
                upstream.write_all(&head[..size]).unwrap();
                let (mut from, mut to) = (client.try_clone().unwrap(), upstream.try_clone().unwrap());
                std::thread::spawn(move || std::io::copy(&mut from, &mut to));
                let instead = *instead.lock().unwrap();
                if let Some(body) = instead.filter(|_| head.starts_with(b"PUT /personal/api/v1/keys")) {
                    let _ = upstream.read(&mut head); // traité par le serveur
                    if !body.is_empty() {
                        let _ = write!(client, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                    }
                    let _ = client.shutdown(std::net::Shutdown::Both);
                    return;
                }
                let _ = std::io::copy(&mut upstream, &mut client);
                let _ = client.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    address
}

/// Poste enrôlé à travers le relais.
fn relayed() -> (Arc<std::sync::Barrier>, String, Arc<Post>) {
    let wait = Arc::new(std::sync::Barrier::new(2));
    let address = relay(wait.clone(), Arc::default());
    let mut found = Invitation::parse(&invitation()).unwrap();
    found.server = address.clone();
    let post = Arc::new(Post::new());
    post.ok("enroll", json!({"link": found.link(), "server": "", "device_name": "p"}));
    post.ok("enroll_create", json!({ "master": MASTER }));
    (wait, address, post)
}

/// Le serveur a créé le coffre, sa réponse se perd ou ne veut rien dire, et l'application se ferme :
/// les seules clés qui l'ouvrent doivent déjà être sur le poste, et y rester.
#[test]
fn creation_mal_confirmee_puis_application_fermee() {
    for (answer, code) in [("", "offline"), ("{}", "alert"), (r#"{"key_generation":0,"bundle_version":0}"#, "alert")] {
        creation_mal_confirmee(answer, code);
    }
}

fn creation_mal_confirmee(answer: &'static str, code: &str) {
    let instead: Instead = Arc::new(Mutex::new(Some(answer)));
    let mut found = Invitation::parse(&invitation()).unwrap();
    found.server = relay(Arc::new(std::sync::Barrier::new(2)), instead.clone());
    let mut post = Post::new();
    post.ok("enroll", json!({"link": found.link(), "server": "", "device_name": "p"}));
    let key = post.ok("enroll_create", json!({ "master": MASTER }))["account_key"].clone();
    assert_eq!(banc("sql", json!({"query": "SELECT count(*) FROM vault_personal.principals WHERE key_generation=1"}))["rows"], json!([["1"]]), "témoin : le serveur a bien gardé les clés");
    assert_eq!(post.ok("state", json!({}))["problem"]["code"], code, "la personne sait que le dépôt n'est pas confirmé");
    post.restart();
    assert_eq!(post.stage(), "locked");
    post.ok("unlock", json!({ "master": MASTER }));
    assert_eq!(post.ok("account_key", json!({})), key);
    add(&post, "Banque");
    *instead.lock().unwrap() = None;
    let state = post.ok("sync", json!({}));
    assert_eq!((&state["problem"], &state["status"]["pending"]), (&Value::Null, &json!(0)));
}

/// Coffre créé au même moment ailleurs : la personne en est avertie, et peut relier ce poste.
#[test]
fn creation_devancee_par_un_autre_poste() {
    let link = invitation();
    let person = banc("sql", json!({"query": "SELECT principal_id FROM vault_personal.principals"}))["rows"][0][0].clone();
    let code = banc("invite", json!({ "principal_id": person }))["code"].as_str().unwrap().to_owned();
    let other = Invitation { code, ..Invitation::parse(&link).unwrap() }.link();
    let [first, late] = [link, other].map(|link| {
        let post = Post::new();
        post.ok("enroll", json!({"link": link, "server": "", "device_name": "p"}));
        post
    });
    first.ok("enroll_create", json!({ "master": MASTER }));
    late.ok("enroll_create", json!({ "master": MASTER }));
    let problem = late.ok("state", json!({}))["problem"]["message"].as_str().unwrap().to_owned();
    assert!(problem.contains("créé sur un autre poste"), "{problem}");
    late.ok("forget", json!({ "confirm": "oublier ce poste" }));
    assert!(late.keychain.0.lock().unwrap().is_empty());
    let link = first.ok("device_invite", json!({}))["link"].clone();
    assert_eq!(late.ok("enroll", json!({"link": link, "server": "", "device_name": "p"}))["exists"], true);
    late.ok("enroll_join", json!({ "master": MASTER, "account_key": first.ok("account_key", json!({})) }));
    assert_eq!(late.stage(), "unlocked");
}

/// Une connexion lente ne remet pas dans le trousseau un jeton retiré ou remplacé depuis.
#[test]
fn connexion_de_service_tardive_sans_effet() {
    let (wait, address, post) = relayed();
    let kept = || post.keychain.get("coffres-de-service").unwrap().map(|t| t.to_string());
    let saved = |token: &str| Some(format!("{address} {token}"));
    let during = |act: &dyn Fn()| {
        let slow = post.clone();
        let connecting = std::thread::spawn(move || slow.desk.invoke("service_connect", &json!({ "token": "LENT" })));
        wait.wait(); // la demande est arrivée au serveur
        act();
        wait.wait(); // il répond
        connecting.join().unwrap().map_err(|e| e["code"].as_str().unwrap().to_owned())
    };
    assert!(during(&|| {}).is_ok());
    assert_eq!(kept(), saved("LENT"), "témoin : sans rien entre-temps, le jeton est gardé");
    assert_eq!(during(&|| { post.ok("service_disconnect", json!({})); }).unwrap_err(), "invalid");
    assert_eq!(kept(), None, "le jeton retiré est revenu");
    assert_eq!(during(&|| { post.ok("service_connect", json!({ "token": "RAPIDE" })); }).unwrap_err(), "invalid");
    assert_eq!(kept(), saved("RAPIDE"), "le dernier jeton saisi l'emporte");
    post.ok("service_disconnect", json!({}));
    // Verrouillé, puis rouvert avant la réponse : la demande d'avant ne vaut plus.
    let reopened = during(&|| {
        post.ok("lock", json!({}));
        post.ok("unlock", json!({ "master": MASTER }));
    });
    assert_eq!((reopened.unwrap_err().as_str(), kept()), ("locked", None));
    // Fichier lu, puis poste oublié : rien n'en reste en mémoire pour le compte suivant.
    let csv = "name,url,username,password,note\nAutre,https://a.test,b,c,\n";
    let shown = post.ok("import_read", json!({ "data": encode(csv.as_bytes()) }))["import"].clone();
    // « Oublier ce poste » attend qu'aucune commande ne puisse plus réécrire le trousseau.
    let _ = during(&|| assert_eq!(post.code("forget", json!({ "confirm": "oublier ce poste" })), "invalid"));
    post.ok("forget", json!({ "confirm": "oublier ce poste" }));
    assert!(post.keychain.0.lock().unwrap().is_empty());
    post.ok("enroll", json!({"link": invitation(), "server": "", "device_name": "p"}));
    post.ok("enroll_create", json!({ "master": MASTER }));
    assert_eq!(post.code("import_run", json!({ "import": shown })), "invalid");
}

#[test]
fn connexion_de_service_pendant_la_fermeture_sans_effet() {
    let (wait, _, post) = relayed();
    let slow = post.clone();
    let connecting = std::thread::spawn(move || slow.desk.invoke("service_connect", &json!({ "token": "LENT" })));
    wait.wait();
    post.desk.leave();
    wait.wait();
    assert_eq!(connecting.join().unwrap().unwrap_err()["code"], "locked");
    assert!(post.keychain.get("coffres-de-service").unwrap().is_none());
}

#[test]
fn copie_vers_un_service_pas_envoyee_apres_verrouillage() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let tag = post.ok("open", json!({ "id": id }))["tag"].clone();
    post.keychain.set("coffres-de-service", &format!("{} JETON", server())).unwrap();
    for locked in [false, true] {
        let wait = Arc::new(Barrier::new(2));
        *post.keychain.1.lock().unwrap() = Some(wait.clone());
        let code = std::thread::scope(|scope| {
            let copying = scope.spawn(|| post.code("service_copy_item", json!({"id": id, "tag": tag, "vault": "web", "path": "a"})));
            wait.wait(); // le trousseau est interrogé
            if locked {
                post.ok("lock", json!({}));
                post.ok("unlock", json!({ "master": MASTER }));
            }
            wait.wait(); // il répond
            copying.join().unwrap()
        });
        // Ce jeton est faux : toute autre réponse que « locked » vient du serveur, qui a donc reçu la fiche.
        assert_eq!(code == "locked", locked, "{code}");
    }
}

#[test]
fn secret_de_service_recu_apres_verrouillage_jamais_rendu() {
    let (wait, address, post) = relayed();
    post.keychain.set("coffres-de-service", &format!("{address} JETON")).unwrap();
    for locked in [false, true] {
        let reader = post.clone();
        let reading = std::thread::spawn(move || reader.desk.invoke("service_read", &json!({"vault": "web", "path": "a"})));
        wait.wait(); // la demande est arrivée au serveur
        if locked {
            post.ok("lock", json!({}));
        }
        wait.wait(); // il répond
        let answer = reading.join().unwrap();
        if locked {
            assert_eq!(answer.unwrap_err()["code"], "locked");
        } else {
            assert_eq!(answer.unwrap()["password"], SECRET, "témoin : le relais rend bien le secret");
        }
    }
}

#[test]
fn import_deux_fiches_aux_libelles_echanges_ne_sont_pas_un_doublon() {
    let post = enrolled();
    let entry = |first: &str, second: &str| json!({"type": 2, "name": "Clés", "notes": "", "fields": [
        {"name": "production", "value": first, "type": 1}, {"name": "secours", "value": second, "type": 1}]});
    let file = json!({"encrypted": false, "folders": [], "items": [entry("alpha", "beta"), entry("beta", "alpha"), entry("alpha", "beta")]});
    let found = post.ok("import_read", json!({ "data": encode(file.to_string().as_bytes()) }));
    assert_eq!((&found["count"], &found["duplicates"]), (&json!(2), &json!(1)));
}

#[test]
fn copie_effacee_sauf_si_autre_chose_a_ete_copie() {
    let post = enrolled();
    let id = add(&post, "Banque");
    post.ok("settings", json!({"settings": {"lock_minutes": 10, "clipboard_seconds": 5, "theme": "dark"}}));
    assert_eq!(post.ok("copy", json!({"id": id, "name": "password"})), json!({ "seconds": 5 }));
    assert_eq!(post.board.now(), SECRET);
    // Recopiée avant l'échéance : la valeur a de nouveau tout son délai.
    std::thread::sleep(Duration::from_millis(3000));
    post.ok("copy", json!({"id": id, "name": "password"}));
    std::thread::sleep(Duration::from_millis(2600));
    assert_eq!(post.board.now(), SECRET, "effacée par l'échéance de la copie précédente");
    std::thread::sleep(Duration::from_millis(3000));
    assert_eq!(post.board.now(), "");
    post.ok("copy", json!({"id": id, "name": "password"}));
    post.board.copy("texte de la personne").unwrap();
    std::thread::sleep(Duration::from_millis(5600));
    assert_eq!(post.board.now(), "texte de la personne");
    // Fermeture avant l'échéance : même règle, sans attendre.
    post.ok("copy", json!({"id": id, "name": "password"}));
    post.board.copy("texte de la personne").unwrap();
    post.desk.leave();
    assert_eq!(post.board.now(), "texte de la personne");
}

/// Presse-papiers occupé par une autre application quand vient l'heure : la valeur ne doit pas y rester.
#[test]
fn effacement_refuse_puis_redemande() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let copy = || post.ok("copy", json!({"id": id, "name": "password"}));
    let refusals = |count: u32| *post.board.busy.lock().unwrap() = count;
    post.ok("settings", json!({"settings": {"lock_minutes": 10, "clipboard_seconds": 5, "theme": "dark"}}));
    let until = |done: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(20), "jamais arrivé");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    // À l'échéance : refusé deux fois, puis effacé.
    refusals(2);
    copy();
    until(&|| *post.board.busy.lock().unwrap() == 0);
    assert_eq!(post.board.now(), SECRET, "témoin : le refus a bien laissé la valeur");
    until(&|| post.board.now().is_empty());
    // Autre valeur posée pendant les refus : elle reste.
    refusals(1);
    copy();
    until(&|| *post.board.busy.lock().unwrap() == 0);
    post.board.copy("texte de la personne").unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(post.board.now(), "texte de la personne");
    // Refusé à l'échéance, puis à la fermeture : encore suivi, donc effacé avant de partir.
    refusals(3);
    copy();
    until(&|| *post.board.busy.lock().unwrap() == 2);
    post.desk.leave();
    assert_eq!(post.board.now(), "");
}

/// Presse-papiers bloqué pour de bon : jamais de fermeture silencieuse, ni de fenêtre impossible à fermer.
#[test]
fn fermeture_retenue_si_la_copie_ne_s_efface_pas() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let stuck = || post.ok("state", json!({}))["clipboard_stuck"].clone();
    let refusals = |count: u32| *post.board.busy.lock().unwrap() = count;
    assert!(post.desk.may_close(), "rien à effacer");
    post.ok("copy", json!({"id": id, "name": "password"}));
    refusals(3);
    assert!(post.desk.may_close(), "occupé un instant seulement");
    assert_eq!((post.board.now().as_str(), stuck()), ("", json!(0)));
    post.ok("copy", json!({"id": id, "name": "password"}));
    refusals(u32::MAX);
    assert!(!post.desk.may_close());
    assert!(!post.desk.may_close(), "second clic avant toute explication : il n'accepte rien");
    assert_eq!((post.board.now().as_str(), stuck()), (SECRET, json!(1)));
    assert!(post.desk.may_close(), "la personne insiste");
    post.ok("copy", json!({"id": id, "name": "username"}));
    assert!(!post.desk.may_close(), "une autre valeur demande un nouvel avertissement");
    assert_eq!(stuck(), json!(2), "chaque fermeture retenue se distingue de la précédente");
    // Restée ouverte et presse-papiers libéré : l'avertissement cesse, et vaudra de nouveau.
    refusals(0);
    assert!(post.desk.may_close());
    assert_eq!((post.board.now().as_str(), stuck()), ("", json!(0)));
    post.ok("copy", json!({"id": id, "name": "password"}));
    refusals(u32::MAX);
    assert!(!post.desk.may_close());
    refusals(0);
}

/// Veille pendant la création : la clé n'est jamais montrée. Le coffre existe pourtant, verrouillé, et le rappelle.
#[test]
fn veille_pendant_la_creation_du_coffre() {
    let folder = std::env::temp_dir().join(format!("mcpv-bureau-{}", uuid::Uuid::new_v4()));
    let (keychain, board): (Arc<Memory>, Arc<Board>) = Default::default();
    let desk = open_desk(&folder, &keychain, &board).with_kdf(|| KdfParameters::with_cost(262_144, 6, 1));
    let post = Post { desk, board, keychain, folder };
    post.ok("enroll", json!({"link": invitation(), "server": "", "device_name": "p"}));
    std::thread::scope(|scope| {
        let creating = scope.spawn(|| post.desk.invoke("enroll_create", &json!({ "master": MASTER })));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!creating.is_finished(), "dérivation trop rapide : l'essai ne prouve rien");
        post.desk.tick_at(Instant::now(), SystemTime::now() + Duration::from_secs(720));
        assert_eq!(creating.join().unwrap().unwrap_err()["code"], "locked", "la clé ne doit pas arriver sur un poste en veille");
    });
    assert_eq!(post.stage(), "locked");
    post.ok("unlock", json!({ "master": MASTER }));
    assert_eq!(post.ok("state", json!({}))["status"]["notices"][0]["kind"], "account_key");
}

/// L'avis reste tant que la personne n'a pas dit avoir noté sa clé.
#[test]
fn cle_de_compte_rappelee_tant_qu_elle_n_est_pas_notee() {
    let post = enrolled();
    let kinds = || post.ok("state", json!({}))["status"]["notices"].as_array().unwrap().iter().map(|n| n["kind"].clone()).collect::<Vec<_>>();
    assert_eq!(kinds(), ["account_key"]);
    post.ok("sync", json!({}));
    post.ok("lock", json!({}));
    post.ok("unlock", json!({ "master": MASTER }));
    assert_eq!(kinds(), ["account_key"], "ni la synchronisation ni une ouverture ne le retirent");
    post.ok("notice_dismiss", json!({ "notice": "account_key" }));
    post.ok("sync", json!({}));
    assert_eq!(kinds(), [""; 0]);
}

/// L'effacement seul : son appel, dans la fenêtre Tauri, n'est joué par aucun essai.
#[test]
fn effacement_de_tous_les_textes_d_une_demande() {
    let mut args = json!({"master": MASTER, "item": {"fields": [{"value": SECRET}]}, "count": 3});
    mcp_vault_desk::wipe(&mut args);
    assert_eq!(args, json!({"master": "", "item": {"fields": [{"value": ""}]}, "count": 3}));
}

/// La copie survit au verrouillage et à l'oubli du poste : l'avertissement aussi.
#[test]
fn fermeture_retenue_dite_aussi_sans_coffre() {
    let post = enrolled();
    let id = add(&post, "Banque");
    post.ok("copy", json!({"id": id, "name": "password"}));
    *post.board.busy.lock().unwrap() = u32::MAX;
    assert!(!post.desk.may_close());
    post.ok("lock", json!({}));
    let locked = post.ok("state", json!({}));
    post.ok("forget", json!({"confirm": "oublier ce poste"}));
    let forgotten = post.ok("state", json!({}));
    assert_eq!([&locked["stage"], &forgotten["stage"]], ["locked", "welcome"]);
    assert_eq!([&locked["clipboard_stuck"], &forgotten["clipboard_stuck"]], [1, 1]);
    *post.board.busy.lock().unwrap() = 0;
}

/// La fenêtre se ferme pendant qu'une copie est demandée : avant, pendant ou après la pose, rien
/// ne reste, puisque plus personne ne l'effacerait.
#[test]
fn copie_en_cours_a_la_fermeture_ne_laisse_rien() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let wait = Arc::new(Barrier::new(2));
    *post.board.slow.lock().unwrap() = Some(wait.clone());
    std::thread::scope(|threads| {
        threads.spawn(|| post.ok("copy", json!({"id": id, "name": "password"})));
        while post.board.now() != SECRET {
            std::thread::sleep(Duration::from_millis(5));
        }
        // La valeur est posée, mais la copie n'a pas encore rendu la main.
        threads.spawn(|| post.desk.leave());
        std::thread::sleep(Duration::from_millis(150));
        wait.wait();
    });
    assert_eq!(post.board.now(), "");
    // Demandée avant la fermeture, exécutée après.
    assert_eq!(post.code("copy", json!({"id": id, "name": "password"})), "locked");
    assert_eq!(post.code("copy_text", json!({"text": SECRET})), "locked");
    let opened = post.desk.open_url(post.desk.ticket(), &at(&post, &id, "index", 2), |url| panic!("ouvre {url}"));
    assert_eq!(opened.unwrap_err()["code"], "locked");
    assert_eq!(post.board.now(), "");
}

/// Reçue avant une veille ou un verrouillage, exécutée après : l'exécuteur a pu la faire attendre.
#[test]
fn demande_recue_avant_la_veille_perimee() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let link = at(&post, &id, "index", 2);
    let (unlock, copy) = (json!({ "master": MASTER }), json!({"id": id, "name": "password"}));
    let asleep = || post.desk.tick_at(Instant::now(), SystemTime::now() + Duration::from_secs(600));
    let open = || post.ok("state", json!({}))["stage"] == "unlocked";
    post.ok("lock", json!({}));
    let early = post.desk.ticket();
    asleep(); // coffre déjà verrouillé : rien ne change à l'écran
    assert_eq!(post.desk.invoke_as(early, "unlock", &unlock).unwrap_err()["code"], "locked");
    assert!(!open(), "coffre ouvert après la veille par une demande d'avant");
    post.desk.tick_at(Instant::now(), SystemTime::now());
    post.desk.invoke_as(post.desk.ticket(), "unlock", &unlock).unwrap();
    assert!(open(), "témoin : la même demande, faite maintenant, ouvre le coffre");
    // Verrouillé puis rouvert : ni copie, ni adresse demandées dans la session d'avant.
    let early = post.desk.ticket();
    post.ok("lock", json!({}));
    post.ok("unlock", unlock);
    for (command, args) in [("copy", &copy), ("reveal", &copy), ("trash", &json!({"id": id, "trashed": true}))] {
        assert_eq!(post.desk.invoke_as(early, command, args).unwrap_err()["code"], "locked", "{command}");
        assert!(command == "trash" || post.desk.invoke_as(post.desk.ticket(), command, args).is_ok(), "témoin : {command}");
    }
    post.ok("copy_text", json!({"text": "témoin"}));
    assert_eq!(post.desk.open_url(early, &link, |url| panic!("ouvre {url}")).unwrap_err()["code"], "locked");
    assert_eq!(post.board.now(), "témoin");
    // Verrouiller vaut toujours.
    post.desk.invoke_as(early, "lock", &json!({})).unwrap();
    assert!(!open());
}

/// Une copie qui attend son tour pendant que le coffre se verrouille, ou que le poste est oublié, ne pose rien ensuite.
#[test]
fn copie_en_attente_au_verrouillage_refusee() {
    for after in ["", "unlock", "forget"] {
        let post = &enrolled();
        let id = &add(post, "Banque");
        let wait = Arc::new(Barrier::new(2));
        *post.board.slow.lock().unwrap() = Some(wait.clone());
        std::thread::scope(|threads| {
            threads.spawn(|| post.ok("copy_text", json!({"text": "première"})));
            while post.board.now() != "première" {
                std::thread::sleep(Duration::from_millis(5));
            }
            // Le secret est lu coffre ouvert, puis attend que la première copie finisse. Reçue avant le
            // verrouillage : la réponse est la même si une machine lente n'a pas encore lu le secret.
            let ticket = post.desk.ticket();
            let second = threads.spawn(move || post.desk.invoke_as(ticket, "copy", &json!({"id": id, "name": "password"})));
            std::thread::sleep(Duration::from_millis(150));
            if after == "forget" {
                post.ok("forget", json!({ "confirm": "oublier ce poste" }));
            } else {
                post.ok("lock", json!({}));
            }
            if after == "unlock" {
                post.ok("unlock", json!({ "master": MASTER }));
            }
            wait.wait(); // la première copie finit
            assert_eq!(second.join().unwrap().unwrap_err()["code"], "locked");
        });
        assert_eq!(post.board.now(), "première");
    }
}

#[test]
fn deux_copies_croisees_ne_laissent_rien() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let wait = Arc::new(Barrier::new(2));
    *post.board.slow.lock().unwrap() = Some(wait.clone());
    std::thread::scope(|threads| {
        threads.spawn(|| post.ok("copy_text", json!({"text": "première"})));
        while post.board.now() != "première" {
            std::thread::sleep(Duration::from_millis(5));
        }
        threads.spawn(|| post.ok("copy", json!({"id": id, "name": "password"})));
        std::thread::sleep(Duration::from_millis(150));
        wait.wait();
    });
    assert_eq!(post.board.now(), SECRET, "la dernière copie demandée l'emporte");
    post.desk.leave();
    assert_eq!(post.board.now(), "");
}

#[test]
fn reglages_gardes_et_bornes() {
    let mut post = enrolled();
    let good = json!({"lock_minutes": 5, "clipboard_seconds": 60, "theme": "dark"});
    post.ok("settings", json!({ "settings": good }));
    for (name, value) in [("lock_minutes", json!(0)), ("lock_minutes", json!(100_000)), ("clipboard_seconds", json!(0)), ("theme", json!("<b>")), ("inconnu", json!(1))] {
        let mut bad = good.clone();
        bad[name] = value;
        assert_eq!(post.code("settings", json!({ "settings": bad })), "invalid", "{name}");
    }
    // Un seul réglage nommé : les autres gardent leur valeur.
    let after = post.ok("settings", json!({"settings": {"clipboard_seconds": 15}}));
    assert_eq!(after, json!({"lock_minutes": 5, "clipboard_seconds": 15, "theme": "dark"}));
    post.restart();
    assert_eq!(post.ok("state", json!({}))["settings"], after);
    // Fichier abîmé à la main pour supprimer le verrouillage : les valeurs sûres reviennent.
    std::fs::write(post.folder.join("reglages.json"), r#"{"lock_minutes": 999999}"#).unwrap();
    post.restart();
    assert_eq!(post.ok("state", json!({}))["settings"]["lock_minutes"], 10);
}

#[test]
fn une_place_ne_vaut_que_pour_la_version_affichee() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let shown = |place| at(&post, &id, "index", place);
    let (first, link) = (shown(0), shown(2));
    assert_eq!(post.ok("reveal", first.clone()), "dominique");
    // Ailleurs, ou ici depuis un autre écran, le premier champ est retiré : le mot de passe prend sa place.
    let opened = post.ok("edit", json!({ "id": id }));
    let mut item = opened["item"].clone();
    item["fields"].as_array_mut().unwrap().remove(0);
    post.ok("save", json!({"id": id, "opened": opened, "item": item}));
    for command in ["reveal", "copy", "totp"] {
        assert_eq!(post.code(command, first.clone()), "invalid", "{command}");
        assert_eq!(post.code(command, json!({"id": id, "index": 0})), "invalid", "{command} sans version");
    }
    assert_eq!(post.board.now(), "");
    assert!(post.desk.url_of(&link).is_err());
    // Même garde avant de confier une fiche à un coffre de service, qui la rend lisible par le serveur.
    let server = post.ok("state", json!({}))["account"]["server"].as_str().unwrap().to_owned();
    post.keychain.set("coffres-de-service", &format!("{server} JETON")).unwrap();
    let to_service = |tag: &Value| post.code("service_copy_item", json!({"id": id, "tag": tag, "vault": "web", "path": "a"}));
    assert_eq!(to_service(&first["tag"]), "invalid");
    assert_ne!(to_service(&shown(0)["tag"]), "invalid", "témoin : la version affichée part bien vers le serveur");
    assert_eq!(post.ok("reveal", shown(0)), SECRET, "témoin : le mot de passe est bien à cette place");
}

#[test]
fn adresses_ouvertes_seulement_si_elles_sont_web() {
    let post = enrolled();
    let id = add(&post, "Banque");
    assert_eq!(post.desk.url_of(&at(&post, &id, "index", 2)).unwrap(), "https://mabanque-essai.net/compte");
    for bad in ["file:///etc/passwd", "javascript:alert(1)", "ssh://hote", "https://banque.test@pirate.test/", "smb://hote/x", "vbscript://x"] {
        let mut item = login("Piège");
        item["fields"][2]["value"] = json!(bad);
        let id = post.ok("add", json!({ "item": item }))["id"].clone();
        assert!(post.desk.url_of(&at(&post, id.as_str().unwrap(), "index", 2)).is_err(), "{bad}");
    }
    // Un secret ne part jamais dans un navigateur, même si l'interface se trompe de champ.
    assert!(post.desk.url_of(&at(&post, &id, "index", 1)).is_err());
}

#[test]
fn import_rejoue_sans_doublon() {
    let post = enrolled();
    add(&post, "Déjà là");
    let csv = "name,url,username,password,note\nForum,https://forum.test,alex,Abc-123-xyz,\nForum,https://forum.test,alex,Abc-123-xyz,\nForum,https://forum.test,alex,autre-mot,\n";
    let read = || post.ok("import_read", json!({ "data": encode(csv.as_bytes()) }));
    let found = read();
    assert_eq!((&found["count"], &found["duplicates"]), (&json!(2), &json!(1)));
    assert_eq!(post.ok("list", json!({ "query": "" })).as_array().unwrap().len(), 1, "rien n'est ajouté avant l'accord");
    assert_eq!(post.ok("import_run", json!({ "import": found["import"] })), json!({"added": 2, "refused": []}));
    assert_eq!(post.code("import_run", json!({ "import": found["import"] })), "invalid", "accepté une seule fois");
    let found = read();
    assert_eq!(found["count"], 0);
    assert_eq!(post.ok("import_run", json!({ "import": found["import"] }))["added"], 0);
    // Un fichier lu puis un verrouillage : les mots de passe lus ne restent pas en attente.
    let csv = "name,url,username,password,note\nAutre,https://a.test,b,c,\n";
    let shown = post.ok("import_read", json!({ "data": encode(csv.as_bytes()) }))["import"].clone();
    post.ok("lock", json!({}));
    post.ok("unlock", json!({ "master": MASTER }));
    assert_eq!(post.code("import_run", json!({ "import": shown })), "invalid");
}

/// Deux fichiers lus coup sur coup : accepter l'aperçu du premier n'importe pas le second.
#[test]
fn import_de_l_apercu_accepte_et_de_lui_seul() {
    let post = enrolled();
    let [first, second] = ["Premier", "Second"].map(|name| {
        let csv = format!("name,url,username,password,note\n{name},https://a.test,b,c,\n");
        post.ok("import_read", json!({ "data": encode(csv.as_bytes()) }))["import"].clone()
    });
    let titles = || post.ok("list", json!({ "query": "" })).as_array().unwrap().iter().map(|i| i["title"].clone()).collect::<Vec<_>>();
    assert_eq!(post.code("import_run", json!({ "import": first })), "invalid");
    assert!(titles().is_empty());
    assert_eq!(post.ok("import_run", json!({ "import": second }))["added"], 1);
    assert_eq!(titles(), ["Second"]);
}

/// Deux fiches identiques, sauf un ancien mot de passe que seule l'une garde.
#[test]
fn import_garde_chaque_ancien_mot_de_passe() {
    let post = enrolled();
    let entry = |old: Value| json!({"type": 1, "name": "Forum", "login": {"username": "alex", "password": "actuel"}, "passwordHistory": old});
    let old = json!([{"lastUsedDate": "2024-01-02T03:04:05.000Z", "password": "ancien"}]);
    let file = json!({"encrypted": false, "items": [entry(json!([])), entry(old.clone()), entry(old)]});
    let read = || post.ok("import_read", json!({ "data": encode(file.to_string().as_bytes()) }));
    let found = read();
    assert_eq!((&found["count"], &found["duplicates"]), (&json!(2), &json!(1)));
    post.ok("import_run", json!({ "import": found["import"] }));
    assert_eq!(read()["count"], 0, "relu après enregistrement, l'historique est toujours là");
    let shown: Vec<Value> = post.ok("list", json!({ "query": "" })).as_array().unwrap().iter().map(|i| i["id"].clone()).collect();
    let kept = shown.iter().find(|id| !post.ok("open", json!({ "id": id }))["history"].as_array().unwrap().is_empty()).expect("historique perdu");
    assert_eq!(post.ok("reveal", at(&post, kept.as_str().unwrap(), "history", 0)), "ancien");
}

#[test]
fn import_d_une_fiche_rangee_dans_deux_dossiers() {
    let post = enrolled();
    let entry = |folder: &str, favorite: bool| json!({"type": 1, "name": "Forum", "notes": "", "folderId": folder, "favorite": favorite,
        "login": {"username": "alex", "password": "Abc-123-xyz", "uris": []}});
    let file = json!({"encrypted": false, "folders": [{"id": "a", "name": "Perso"}, {"id": "b", "name": "Travail"}],
                      "items": [entry("a", false), entry("b", true)]});
    let found = post.ok("import_read", json!({ "data": encode(file.to_string().as_bytes()) }));
    assert_eq!((&found["count"], &found["duplicates"]), (&json!(1), &json!(1)));
    post.ok("import_run", json!({ "import": found["import"] }));
    let list = post.ok("list", json!({ "query": "" }));
    assert_eq!((&list[0]["tags"], &list[0]["favorite"]), (&json!(["Perso", "Travail"]), &json!(true)));
    // Déjà présente : elle n'est pas modifiée, et une étiquette de plus est annoncée.
    let again = |folder: &str| {
        let file = json!({"encrypted": false, "folders": [{"id": "a", "name": folder}], "items": [entry("a", false)]});
        let found = post.ok("import_read", json!({ "data": encode(file.to_string().as_bytes()) }));
        (found["count"].clone(), found["omitted"].clone())
    };
    assert_eq!((again("Perso"), again("Clients")), ((json!(0), json!(0)), (json!(0), json!(1))));
    // Trop d'étiquettes réunies : refusé, jamais écarté en silence.
    let folders: Vec<Value> = (0..1500).map(|n| json!({"id": n.to_string(), "name": format!("d{n}")})).collect();
    let items: Vec<Value> = (0..1500).map(|n| json!({"type": 2, "name": "Note", "notes": "x", "folderId": n.to_string()})).collect();
    let file = json!({"encrypted": false, "folders": folders, "items": items});
    assert_eq!(post.code("import_read", json!({ "data": encode(file.to_string().as_bytes()) })), "invalid");
}

#[test]
fn fichier_d_import_demesure_refuse_avant_decodage() {
    let post = enrolled();
    // Pas du base64 : seul un refus fondé sur la taille peut parler de volume.
    let error = post.desk.invoke("import_read", &json!({ "data": "!".repeat(90 * 1024 * 1024) })).unwrap_err();
    assert!(error["message"].as_str().unwrap().contains("volumineux"), "{error}");
}

#[test]
fn oublier_ce_poste_efface_tout() {
    let mut post = enrolled();
    add(&post, "Banque");
    assert_eq!(post.code("forget", json!({ "confirm": "oui" })), "invalid");
    assert_eq!(post.stage(), "unlocked");
    post.ok("forget", json!({ "confirm": "oublier ce poste" }));
    assert_eq!(post.stage(), "welcome");
    assert!(post.keychain.0.lock().unwrap().is_empty());
    let left: Vec<_> = std::fs::read_dir(&post.folder).unwrap().map(|f| f.unwrap().file_name()).collect();
    assert!(left.iter().all(|f| f == "reglages.json"), "{left:?}");
    post.restart();
    assert_eq!(post.stage(), "welcome");
}

/// Le trousseau refuse : le compte est toujours là, et visible sans redémarrer.
#[test]
fn oubli_refuse_par_le_trousseau() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let forget = json!({ "confirm": "oublier ce poste" });
    for entry in ["coffres-de-service", "compte"] {
        let wait = Arc::new(Barrier::new(2));
        *post.keychain.2.lock().unwrap() = Some((entry, wait.clone(), false));
        std::thread::scope(|threads| {
            let leaving = threads.spawn(|| post.code("forget", forget.clone()));
            wait.wait(); // le trousseau interroge la personne
            let shown = post.ok("state", json!({}));
            wait.wait(); // elle refuse
            assert_eq!(leaving.join().unwrap(), "invalid");
            assert_eq!((&shown["stage"], shown["account"].is_object()), (&json!("locked"), true), "pas encore oublié");
        });
        assert_eq!(post.stage(), "locked");
        post.ok("unlock", json!({ "master": MASTER }));
        assert_eq!(post.ok("open", json!({ "id": id }))["title"], "Banque", "entrée refusée : {entry}");
    }
    post.ok("forget", forget);
    assert_eq!(post.stage(), "welcome");
}

/// Le fichier résiste (tenu par une sauvegarde, par exemple) : rien n'a changé, clés comprises.
#[test]
fn oubli_dont_le_fichier_resiste() {
    let post = enrolled();
    let id = add(&post, "Banque");
    let forget = json!({ "confirm": "oublier ce poste" });
    // Un dossier à la place de la copie mise de côté : la mise de côté échoue sur tout système.
    let aside = post.folder.join("coffre.db.oublie");
    std::fs::create_dir(&aside).unwrap();
    std::fs::write(aside.join("x"), "").unwrap();
    assert_eq!(post.code("forget", forget.clone()), "storage");
    assert!(post.keychain.0.lock().unwrap().contains_key("compte"), "les clés n'ont pas quitté le trousseau");
    assert_eq!(post.stage(), "locked");
    post.ok("unlock", json!({ "master": MASTER }));
    assert_eq!(post.ok("open", json!({ "id": id }))["title"], "Banque");
    // Et l'oubli peut être redemandé, même coffre verrouillé.
    std::fs::remove_dir_all(&aside).unwrap();
    post.ok("lock", json!({}));
    post.ok("forget", forget);
    assert_eq!((post.stage().as_str(), files(&post)), ("welcome", 0), "aucune copie ne reste");
}

/// Arrêt au milieu de l'oubli : le trousseau dit s'il avait eu lieu.
#[test]
fn oubli_interrompu_repris_au_demarrage() {
    let mut post = enrolled();
    let id = add(&post, "Banque");
    let (file, aside) = (post.folder.join("coffre.db"), post.folder.join("coffre.db.oublie"));
    let stopped = |post: &mut Post, forgotten: bool| {
        post.desk = Desk::new(post.folder.join("ailleurs"), post.keychain.clone(), post.board.clone()).unwrap(); // base fermée
        std::fs::rename(&file, &aside).unwrap();
        if forgotten {
            post.keychain.0.lock().unwrap().remove("compte");
        }
        post.restart();
    };
    stopped(&mut post, false);
    assert_eq!(post.stage(), "locked");
    post.ok("unlock", json!({ "master": MASTER }));
    assert_eq!(post.ok("open", json!({ "id": id }))["title"], "Banque");
    stopped(&mut post, true);
    assert_eq!((post.stage().as_str(), files(&post)), ("welcome", 0));
}

/// Le même fichier relu pendant son import : les fiches pas encore ajoutées paraîtraient nouvelles.
#[test]
fn imports_qui_se_chevauchent_refuses() {
    let post = enrolled();
    let lines: String = (0..50).map(|n| format!("Site {n},https://s{n}.test,u,p{n},\n")).collect();
    let file = json!({ "data": encode(format!("name,url,username,password,note\n{lines}").as_bytes()) });
    let found = post.ok("import_read", file.clone());
    // Base retenue par ailleurs : l'import attend sa première écriture, aussi longtemps qu'il faut à l'essai.
    let other = rusqlite::Connection::open(post.folder.join("coffre.db")).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    std::thread::scope(|threads| {
        let running = threads.spawn(|| post.ok("import_run", json!({ "import": found["import"] })));
        let refused = |data: &Value| post.desk.invoke("import_read", data).unwrap_err()["message"].as_str().unwrap().contains("déjà en cours");
        while !refused(&json!({ "data": "%" })) {
            assert!(!running.is_finished(), "témoin : l'import devait encore tourner");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(refused(&file));
        other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(running.join().unwrap(), json!({"added": 50, "refused": []}));
    });
    let count = post.ok("list", json!({ "query": "" })).as_array().unwrap().len();
    assert_eq!((count, post.ok("import_read", file)["count"].clone()), (50, json!(0)));
}

#[test]
fn retrait_d_un_poste_change_la_cle_aussitot() {
    let post = enrolled();
    let id = add(&post, "Banque");
    post.ok("sync", json!({}));
    let other = Post::new();
    other.ok("enroll", json!({"link": post.ok("device_invite", json!({}))["link"], "server": "", "device_name": "perdu"}));
    other.ok("enroll_join", json!({"master": MASTER, "account_key": post.ok("account_key", json!({}))}));
    other.ok("sync", json!({}));
    let devices = post.ok("devices", json!({}));
    let lost = devices.as_array().unwrap().iter().find(|d| d["name"] == "perdu").unwrap()["device_id"].clone();
    let generation = || banc("sql", json!({"query": "SELECT max(key_generation) FROM vault_personal.principals"}))["rows"][0][0].clone();
    let before = generation();
    assert_eq!(post.ok("device_revoke", json!({ "id": lost })), json!({"confirmed": true, "rekeyed": true}));
    let after = generation();
    assert_ne!(after, before);
    // Rejouée après une réponse perdue, la demande change la clé une fois de plus : sans danger, et dit tel quel.
    assert_eq!(post.ok("device_revoke", json!({ "id": lost })), json!({"confirmed": true, "rekeyed": true}));
    assert_ne!(generation(), after);
    assert_eq!(other.ok("sync", json!({}))["problem"]["code"], "revoked");
    // Son travail reste lisible chez lui, et l'autre poste continue avec la nouvelle clé.
    assert_eq!(other.ok("reveal", json!({"id": id, "name": "password"})), SECRET);
    add(&post, "Après");
    assert_eq!(post.ok("sync", json!({}))["status"]["pending"], 0);

    // Changement de clé impossible pour l'instant : le retrait vaut, mais rien n'est promis de plus.
    let third = Post::new();
    third.ok("enroll", json!({"link": post.ok("device_invite", json!({}))["link"], "server": "", "device_name": "troisième"}));
    third.ok("enroll_join", json!({"master": MASTER, "account_key": post.ok("account_key", json!({}))}));
    let unseen = add(&third, "Pas encore vue");
    third.ok("sync", json!({}));
    banc("sql", json!({"query": format!("UPDATE vault_personal.items SET change_seq=0 WHERE item_id='{unseen}'")}));
    let devices = post.ok("devices", json!({}));
    let lost = devices.as_array().unwrap().iter().find(|d| d["name"] == "troisième").unwrap()["device_id"].clone();
    assert_eq!(post.ok("device_revoke", json!({ "id": lost })), json!({"confirmed": true, "rekeyed": false}));
    assert_eq!(post.ok("state", json!({}))["problem"]["code"], "rekey_pending");
}
