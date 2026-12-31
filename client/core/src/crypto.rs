//! Clés et chiffrement des coffres personnels (conception §4).
//!
//! ```text
//! mot de passe maître ─ Argon2id ─┐
//! clé de compte (128 bits) ───────┴─ HKDF ─► clé d'ouverture ─► identité (X25519 + Ed25519)
//! identité ─ HPKE ─► clé du coffre ─ AES-256-GCM ─► clé de version ─ AES-256-GCM ─► contenu
//! clé publique du séquestre ─ HPKE ─► clé du coffre
//! ```
//!
//! Chaque chiffrement est lié à son contexte (`context`) : le serveur ne peut ni échanger deux
//! fiches, ni changer leur état, ni présenter une version sous un autre parent. Ce schéma n'a
//! PAS encore été relu par un cryptologue ; tout objet porte un numéro de format pour évoluer.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type Kem = hpke::kem::X25519HkdfSha256;
type Kdf = hpke::kdf::HkdfSha256;
type HpkeAead = hpke::aead::AesGcm256;

pub const FORMAT: u32 = 1;
const NONCE: usize = 12;
/// Les contenus sont complétés à un multiple de cette taille : la longueur exacte d'un mot
/// de passe ne se lit pas dans la taille du chiffré.
const PADDING: usize = 256;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum CryptoError {
    #[error("déchiffrement refusé : clé fausse ou contenu modifié")]
    Open,
    #[error("signature invalide")]
    Signature,
    #[error("donnée mal formée")]
    Malformed,
    #[error("paramètres de dérivation hors bornes")]
    Parameters,
    #[error("générateur aléatoire indisponible")]
    Random,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}

/// Contexte sans ambiguïté : chaque champ est précédé de sa longueur.
fn context(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("mcp-vault/personal/{FORMAT}/{label}").into_bytes();
    out.push(0);
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

pub fn encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn decode(text: &str) -> Result<Vec<u8>> {
    STANDARD.decode(text).map_err(|_| CryptoError::Malformed)
}

fn decode_array<const N: usize>(text: &str) -> Result<[u8; N]> {
    decode(text)?.try_into().map_err(|_| CryptoError::Malformed)
}

/// Clé symétrique de 256 bits, effacée de la mémoire à la libération.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret([u8; 32]);

impl Secret {
    pub fn random() -> Result<Self> {
        Ok(Self(random()?))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce: [u8; NONCE] = random()?;
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(self.0));
        let sealed = cipher
            .encrypt(&Nonce::from(nonce), Payload { msg: plaintext, aad })
            .map_err(|_| CryptoError::Malformed)?;
        Ok([&nonce[..], &sealed].concat())
    }

    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, body) = sealed.split_at_checked(NONCE).ok_or(CryptoError::Malformed)?;
        let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| CryptoError::Malformed)?;
        Aes256Gcm::new(&Key::<Aes256Gcm>::from(self.0))
            .decrypt(&Nonce::from(nonce), Payload { msg: body, aad })
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Open)
    }

    fn derive(&self, label: &str) -> Self {
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::new(None, &self.0)
            .expand(&context(label, &[]), &mut out)
            .expect("32 octets : longueur toujours admise par HKDF-SHA256");
        Self(out)
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

// ── Clé de compte ────────────────────────────────────────────────────────────

/// 128 bits créés sur le premier poste, jamais envoyés au serveur : un mot de passe maître
/// faible ne peut pas être essayé hors ligne à partir de ce que le serveur détient.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct AccountKey([u8; 16]);

impl AccountKey {
    const PREFIX: &str = "MV1";

    pub fn generate() -> Result<Self> {
        Ok(Self(random()?))
    }

    /// `MV1-XXXXX-…` : 128 bits et une somme de contrôle de 24 bits contre les fautes de frappe.
    pub fn to_text(&self) -> Zeroizing<String> {
        let sum = Sha256::digest(context("account-key-checksum", &[&self.0]));
        let mut raw = Zeroizing::new([0u8; 19]);
        raw[..16].copy_from_slice(&self.0);
        raw[16..].copy_from_slice(&sum[..3]);
        let text = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&raw[..]));
        let mut out = Zeroizing::new(String::from(Self::PREFIX));
        for (i, c) in text.chars().enumerate() {
            if i % 5 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self> {
        let joined: Zeroizing<String> = Zeroizing::new(text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect());
        let clean = Zeroizing::new(joined.to_uppercase());
        // `1` n'existe pas en base 32 : après le préfixe, 0 et 1 sont des fautes de lecture.
        let body = clean.strip_prefix(Self::PREFIX).ok_or(CryptoError::Malformed)?;
        let body = Zeroizing::new(body.replace('0', "O").replace('1', "I"));
        let raw = Zeroizing::new(
            data_encoding::BASE32_NOPAD.decode(body.as_bytes()).map_err(|_| CryptoError::Malformed)?,
        );
        let key = Self(raw.get(..16).and_then(|b| b.try_into().ok()).ok_or(CryptoError::Malformed)?);
        if !key.to_text().chars().filter(|c| *c != '-').skip(Self::PREFIX.len()).eq(body.chars()) {
            return Err(CryptoError::Malformed);
        }
        Ok(key)
    }
}

impl std::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountKey(…)")
    }
}

// ── Ouverture ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KdfParameters {
    pub name: String,
    pub salt: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParameters {
    /// 256 Mio, 3 passes : au-dessus du second choix de la RFC 9106 (64 Mio, 3 passes).
    pub fn generate() -> Result<Self> {
        Self::with_cost(256 * 1024, 3, 4)
    }

    /// Coût choisi par l'appelant ; `open` refuse tout ce qui est sous le plancher.
    pub fn with_cost(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self> {
        Ok(Self {
            name: "argon2id-1.3".into(),
            salt: encode(&random::<16>()?),
            memory_kib,
            iterations,
            parallelism,
        })
    }

    /// Les paramètres viennent du serveur : trop faibles ils aideraient un attaquant, trop
    /// forts ils bloqueraient le poste.
    fn check(&self) -> Result<[u8; 16]> {
        let sound = self.name == "argon2id-1.3"
            && (65_536..=1_048_576).contains(&self.memory_kib)
            && (2..=20).contains(&self.iterations)
            && (1..=16).contains(&self.parallelism);
        if !sound {
            return Err(CryptoError::Parameters);
        }
        decode_array(&self.salt)
    }

    fn canonical(&self) -> String {
        format!("{}|{}|{}|{}|{}", self.name, self.salt, self.memory_kib, self.iterations, self.parallelism)
    }
}

/// À qui appartient un coffre ; lié à tous ses chiffrements.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub org_id: Uuid,
    pub principal_id: Uuid,
    pub vault_id: Uuid,
}

impl Owner {
    fn fields(&self) -> [&[u8]; 3] {
        [self.org_id.as_bytes(), self.principal_id.as_bytes(), self.vault_id.as_bytes()]
    }
}

/// Clé d'ouverture : il faut le mot de passe maître ET la clé de compte.
pub fn unlock_key(master: &str, account: &AccountKey, owner: &Owner, kdf: &KdfParameters) -> Result<Secret> {
    let salt = kdf.check()?;
    // Le même mot de passe saisi sur deux systèmes doit donner les mêmes octets.
    let normal: Zeroizing<String> = Zeroizing::new(master.nfkc().collect());
    let params = argon2::Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|_| CryptoError::Parameters)?;
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(normal.as_bytes(), &salt, &mut stretched[..])
        .map_err(|_| CryptoError::Parameters)?;
    let mut key = [0u8; 32];
    let [org, principal, vault] = owner.fields();
    Hkdf::<Sha256>::new(Some(&account.0), &stretched[..])
        .expand(&context("unlock", &[org, principal, vault, kdf.canonical().as_bytes()]), &mut key)
        .map_err(|_| CryptoError::Parameters)?;
    Ok(Secret(key))
}

/// Identité d'une personne. Ses clés publiques sont TOUJOURS recalculées d'ici, jamais lues
/// du serveur, qui pourrait sinon présenter les siennes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    exchange: [u8; 32],
    signing: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub format: u32,
    pub kdf: KdfParameters,
    pub sealed: String,
    /// Augmente à chaque changement de mot de passe. Signé avec le reste : sans cela, le serveur
    /// ferait passer une ancienne enveloppe pour la dernière, et l'ancien mot de passe reviendrait.
    pub rank: u32,
    pub signature: String,
}

impl Bundle {
    /// Laquelle de deux enveloppes signées garder. Après une restauration du serveur, deux postes
    /// ont pu signer le même rang : la signature les départage, de la même façon partout.
    pub fn order(&self) -> (u32, &str) {
        (self.rank, &self.signature)
    }

    fn signed(&self, owner: &Owner) -> Result<Vec<u8>> {
        let [org, principal, vault] = owner.fields();
        let sealed = decode(&self.sealed)?;
        Ok(context("identity/record", &[org, principal, vault, &self.rank.to_be_bytes(), self.kdf.canonical().as_bytes(), &sealed]))
    }
}

impl Identity {
    pub fn generate() -> Result<Self> {
        Ok(Self { exchange: random()?, signing: random()? })
    }

    fn context(owner: &Owner, kdf: &KdfParameters) -> Vec<u8> {
        let [org, principal, vault] = owner.fields();
        context("identity", &[org, principal, vault, kdf.canonical().as_bytes()])
    }

    pub fn seal(&self, key: &Secret, owner: &Owner, kdf: &KdfParameters, rank: u32) -> Result<Bundle> {
        let plain = Zeroizing::new([self.exchange, self.signing].concat());
        let sealed = key.seal(&plain, &Self::context(owner, kdf))?;
        let mut bundle = Bundle { format: FORMAT, kdf: kdf.clone(), sealed: encode(&sealed), rank, signature: String::new() };
        bundle.signature = encode(&self.signer().sign(&bundle.signed(owner)?).to_bytes());
        Ok(bundle)
    }

    /// Cette enveloppe a-t-elle été faite par cette personne, à ce rang ? Sans mot de passe.
    pub fn check(&self, bundle: &Bundle, owner: &Owner) -> Result<()> {
        if bundle.format != FORMAT {
            return Err(CryptoError::Malformed);
        }
        VerifyingKey::from(&self.signer())
            .verify_strict(&bundle.signed(owner)?, &Signature::from_bytes(&decode_array(&bundle.signature)?))
            .map_err(|_| CryptoError::Signature)
    }

    pub fn open(bundle: &Bundle, key: &Secret, owner: &Owner) -> Result<Self> {
        if bundle.format != FORMAT {
            return Err(CryptoError::Malformed);
        }
        let plain = key.open(&decode(&bundle.sealed)?, &Self::context(owner, &bundle.kdf))?;
        let (exchange, signing) = plain.split_at_checked(32).ok_or(CryptoError::Malformed)?;
        let identity = Self {
            exchange: exchange.try_into().map_err(|_| CryptoError::Malformed)?,
            signing: signing.try_into().map_err(|_| CryptoError::Malformed)?,
        };
        identity.check(bundle, owner)?;
        Ok(identity)
    }

    fn signer(&self) -> SigningKey {
        SigningKey::from_bytes(&self.signing)
    }

    /// Clé des données gardées sur le poste seulement : modifications en attente et propositions.
    /// Indépendante de la clé du coffre, qui peut changer pendant qu'une modification attend.
    pub fn local_key(&self) -> Secret {
        Secret(self.exchange).derive("local")
    }
}

// ── HPKE ─────────────────────────────────────────────────────────────────────

fn private_key(bytes: &[u8; 32]) -> Result<<Kem as hpke::Kem>::PrivateKey> {
    Deserializable::from_bytes(bytes).map_err(|_| CryptoError::Malformed)
}

pub fn public_key(private: &[u8; 32]) -> Result<[u8; 32]> {
    let public = Kem::sk_to_pk(&private_key(private)?);
    public.to_bytes().as_slice().try_into().map_err(|_| CryptoError::Malformed)
}

fn hpke_seal(public: &[u8; 32], info: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let public = Deserializable::from_bytes(public).map_err(|_| CryptoError::Malformed)?;
    let (encapsulated, sealed) =
        hpke::single_shot_seal::<HpkeAead, Kdf, Kem>(&OpModeS::Base, &public, info, plain, &[])
            .map_err(|_| CryptoError::Malformed)?;
    Ok([encapsulated.to_bytes().as_slice(), &sealed].concat())
}

fn hpke_open(private: &[u8; 32], info: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (encapsulated, body) = sealed.split_at_checked(32).ok_or(CryptoError::Malformed)?;
    let encapsulated = Deserializable::from_bytes(encapsulated).map_err(|_| CryptoError::Malformed)?;
    hpke::single_shot_open::<HpkeAead, Kdf, Kem>(&OpModeR::Base, &private_key(private)?, &encapsulated, info, body, &[])
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Open)
}

// ── Clé du coffre ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub format: u32,
    pub generation: u32,
    pub for_owner: String,
    pub for_escrow: String,
    pub signature: String,
}

/// Clé symétrique d'un coffre, pour une génération donnée.
#[derive(Clone, Debug)]
pub struct VaultKey {
    pub generation: u32,
    key: Secret,
}

fn record_context(label: &str, owner: &Owner, generation: u32, extra: &[&[u8]]) -> Vec<u8> {
    let generation = generation.to_be_bytes();
    let mut fields = owner.fields().to_vec();
    fields.push(&generation);
    fields.extend_from_slice(extra);
    context(label, &fields)
}

impl VaultKey {
    pub fn generate(generation: u32) -> Result<Self> {
        Ok(Self { generation, key: Secret::random()? })
    }

    /// Enveloppe la clé pour la personne et pour le séquestre, puis signe le tout. Sans la
    /// signature, le serveur pourrait fournir une clé qu'il connaît, enveloppée par ses soins.
    pub fn publish(&self, identity: &Identity, owner: &Owner, escrow: &[u8; 32]) -> Result<KeyRecord> {
        let mine = public_key(&identity.exchange)?;
        let for_owner = hpke_seal(&mine, &record_context("vault-key/owner", owner, self.generation, &[]), self.key.expose())?;
        let for_escrow =
            hpke_seal(escrow, &record_context("vault-key/escrow", owner, self.generation, &[escrow]), self.key.expose())?;
        let signed = record_context("vault-key/record", owner, self.generation, &[&for_owner, &for_escrow, escrow]);
        Ok(KeyRecord {
            format: FORMAT,
            generation: self.generation,
            for_owner: encode(&for_owner),
            for_escrow: encode(&for_escrow),
            signature: encode(&identity.signer().sign(&signed).to_bytes()),
        })
    }

    /// `escrow` est la clé publique ÉPINGLÉE à l'enrôlement, pas celle que le serveur annonce.
    pub fn open(record: &KeyRecord, identity: &Identity, owner: &Owner, escrow: &[u8; 32]) -> Result<Self> {
        if record.format != FORMAT {
            return Err(CryptoError::Malformed);
        }
        let (for_owner, for_escrow) = (decode(&record.for_owner)?, decode(&record.for_escrow)?);
        let signed = record_context("vault-key/record", owner, record.generation, &[&for_owner, &for_escrow, escrow]);
        let signature = Signature::from_bytes(&decode_array(&record.signature)?);
        VerifyingKey::from(&identity.signer())
            .verify_strict(&signed, &signature)
            .map_err(|_| CryptoError::Signature)?;
        let key = hpke_open(&identity.exchange, &record_context("vault-key/owner", owner, record.generation, &[]), &for_owner)?;
        Self::from_plain(record.generation, &key)
    }

    /// Ouverture par le séquestre reconstitué. Lui ne peut pas vérifier la signature : il ne
    /// connaît pas la clé publique de la personne autrement que par le serveur.
    pub fn open_with_escrow(record: &KeyRecord, private: &[u8; 32], owner: &Owner) -> Result<Self> {
        if record.format != 1 {
            return Err(CryptoError::Malformed);
        }
        let escrow = public_key(private)?;
        let info = record_context("vault-key/escrow", owner, record.generation, &[&escrow]);
        Self::from_plain(record.generation, &hpke_open(private, &info, &decode(&record.for_escrow)?)?)
    }

    fn from_plain(generation: u32, plain: &[u8]) -> Result<Self> {
        Ok(Self { generation, key: Secret(plain.try_into().map_err(|_| CryptoError::Malformed)?) })
    }

    fn wrap_context(vault: Uuid, item: Uuid, mutation: Uuid, generation: u32) -> Vec<u8> {
        context("item-key", &[vault.as_bytes(), item.as_bytes(), mutation.as_bytes(), &generation.to_be_bytes()])
    }

    pub fn seal_item(&self, at: &ItemContext, plain: &[u8]) -> Result<SealedItem> {
        let key = Secret::random()?;
        let wrapped = self.key.seal(key.expose(), &Self::wrap_context(at.vault, at.item, at.mutation, self.generation))?;
        let content = key.seal(&pad(plain), &at.bytes())?;
        Ok(SealedItem { generation: self.generation, wrapped_key: encode(&wrapped), content: encode(&content) })
    }

    fn unwrap(&self, vault: Uuid, item: Uuid, mutation: Uuid, wrapped: &str) -> Result<Secret> {
        let plain = self.key.open(&decode(wrapped)?, &Self::wrap_context(vault, item, mutation, self.generation))?;
        Ok(Secret(plain.as_slice().try_into().map_err(|_| CryptoError::Malformed)?))
    }

    pub fn open_item(&self, at: &ItemContext, sealed: &SealedItem) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.generation != self.generation {
            return Err(CryptoError::Open);
        }
        let key = self.unwrap(at.vault, at.item, at.mutation, &sealed.wrapped_key)?;
        unpad(key.open(&decode(&sealed.content)?, &at.bytes())?)
    }

    /// Ré-enveloppe une clé de version pour `next`, sans toucher au contenu.
    pub fn rewrap(&self, next: &VaultKey, vault: Uuid, item: Uuid, mutation: Uuid, wrapped: &str) -> Result<String> {
        let key = self.unwrap(vault, item, mutation, wrapped)?;
        let context = Self::wrap_context(vault, item, mutation, next.generation);
        Ok(encode(&next.key.seal(key.expose(), &context)?))
    }
}

/// Tout ce qui situe une version de fiche. Modifier un seul champ la rend illisible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemContext {
    pub vault: Uuid,
    pub item: Uuid,
    pub mutation: Uuid,
    pub parent: Option<(Uuid, u64)>,
    pub trashed: bool,
}

impl ItemContext {
    fn bytes(&self) -> Vec<u8> {
        let (epoch, revision) = match &self.parent {
            Some((epoch, revision)) => (epoch.as_bytes().to_vec(), revision.to_be_bytes().to_vec()),
            None => (Vec::new(), Vec::new()),
        };
        let state: &[u8] = if self.trashed { b"trash" } else { b"live" };
        context("item", &[self.vault.as_bytes(), self.item.as_bytes(), self.mutation.as_bytes(), &epoch, &revision, state])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedItem {
    pub generation: u32,
    pub wrapped_key: String,
    pub content: String,
}

fn pad(plain: &[u8]) -> Zeroizing<Vec<u8>> {
    let size = (plain.len() + 4).next_multiple_of(PADDING);
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&(plain.len() as u32).to_be_bytes());
    out.extend_from_slice(plain);
    out.resize(size, 0);
    out
}

fn unpad(padded: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let (length, body) = padded.split_first_chunk::<4>().ok_or(CryptoError::Malformed)?;
    let body = body.get(..u32::from_be_bytes(*length) as usize).ok_or(CryptoError::Malformed)?;
    Ok(Zeroizing::new(body.to_vec()))
}

/// Empreinte lisible d'une clé publique de séquestre : 100 bits, à comparer à l'œil.
pub fn fingerprint(public: &[u8; 32]) -> String {
    let digest = Sha256::digest(context("escrow-fingerprint", &[public]));
    let text = data_encoding::BASE32_NOPAD.encode(&digest[..]);
    text.as_bytes()[..20].chunks(4).map(|c| std::str::from_utf8(c).expect("base 32")).collect::<Vec<_>>().join("-")
}
