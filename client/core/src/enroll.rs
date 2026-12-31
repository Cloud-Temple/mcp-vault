//! Premier contact d'un poste avec le serveur.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{AccountKey, Bundle, CryptoError, Identity, KdfParameters, KeyRecord, Owner, VaultKey, decode, fingerprint, random, unlock_key};
use crate::error::{Error, Result};
use crate::remote::{Remote, normalize_server};

pub const API: &str = "/personal/api/v1/";

/// Ce que l'administrateur, ou un autre poste, transmet à la personne.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Invitation {
    pub server: String,
    pub code: String,
    /// Empreinte du séquestre. Elle ne protège d'un serveur compromis que si l'administrateur l'a comparée à
    /// celle de la cérémonie avant d'envoyer le lien : c'est ce serveur qui compose le lien.
    pub escrow: Option<String>,
}

impl Invitation {
    pub fn parse(text: &str) -> Result<Self> {
        let bad = || Error::invalid("Lien d'invitation illisible");
        let url = url::Url::parse(text.trim()).map_err(|_| bad())?;
        if url.scheme() != "mcpvault" || url.host_str() != Some("rejoindre") {
            return Err(bad());
        }
        let mut found = [None, None, None];
        for (key, value) in url.query_pairs() {
            let slot = match key.as_ref() {
                "serveur" => 0,
                "code" => 1,
                "sequestre" => 2,
                _ => continue,
            };
            if found[slot].replace(value.into_owned()).is_some() {
                return Err(bad());
            }
        }
        let [server, code, escrow] = found;
        Ok(Self { server: normalize_server(&server.ok_or_else(bad)?)?, code: code.ok_or_else(bad)?, escrow })
    }

    pub fn link(&self) -> String {
        let mut url = url::Url::parse("mcpvault://rejoindre").expect("adresse constante");
        url.query_pairs_mut().append_pair("serveur", &self.server).append_pair("code", &self.code);
        if let Some(escrow) = &self.escrow {
            url.query_pairs_mut().append_pair("sequestre", escrow);
        }
        url.into()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Account {
    pub server: String,
    pub org_id: Uuid,
    pub org_name: String,
    pub principal_id: Uuid,
    pub display_name: String,
    pub email: String,
    pub vault_id: Uuid,
    /// Clé publique du séquestre, épinglée à l'enrôlement et jamais relue du serveur.
    pub escrow_public: String,
    pub escrow_threshold: u32,
    pub escrow_shares: u32,
    pub device_id: Uuid,
    pub device_name: String,
}

impl Account {
    pub fn owner(&self) -> Owner {
        Owner { org_id: self.org_id, principal_id: self.principal_id, vault_id: self.vault_id }
    }

    pub fn escrow(&self) -> Result<[u8; 32]> {
        decode(&self.escrow_public)?.try_into().map_err(|_| Error::Alert("clé du séquestre mal formée".into()))
    }

    pub fn escrow_fingerprint(&self) -> Result<String> {
        Ok(fingerprint(&self.escrow()?))
    }
}

/// Clés telles que le serveur les garde : chiffrées, sauf les numéros de version.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Keys {
    pub bundle: Bundle,
    /// 0 : créées sur ce poste, pas encore déposées sur le serveur (`Vault::publish`).
    pub bundle_version: u32,
    pub key_record: KeyRecord,
    pub key_generation: u32,
}

impl Keys {
    /// None : le coffre n'est pas encore créé.
    pub fn read(body: &Value) -> Result<Option<Self>> {
        if body["key_generation"] == 0 && body["bundle_version"] == 0 {
            return Ok(None);
        }
        let keys: Self = serde_json::from_value(json!({
            "bundle": body["bundle"], "bundle_version": body["bundle_version"],
            "key_record": body["key_record"], "key_generation": body["key_generation"]}))
        .map_err(|_| Error::Alert("clés illisibles".into()))?;
        if keys.key_record.generation != keys.key_generation {
            return Err(Error::Alert("génération de clé incohérente".into()));
        }
        // Non signé, et renvoyé au serveur : hors de ces bornes, il le refuserait pour toujours.
        if !(1..i32::MAX as u32).contains(&keys.bundle_version) || !(1..i32::MAX as u32).contains(&keys.key_generation) {
            return Err(Error::Alert("numéro de clés hors limites".into()));
        }
        Ok(Some(keys))
    }
}

/// Mauvais mot de passe, ou enveloppe que la personne n'a pas signée : ne jamais confondre les deux.
pub(crate) fn not_opened(error: CryptoError) -> Error {
    if error == CryptoError::Open { Error::WrongPassword } else { error.into() }
}

/// Texte du serveur destiné à être affiché, et parfois gardé : jamais plus de 300 caractères.
pub(crate) fn brief(value: &Value) -> String {
    value.as_str().unwrap_or_default().chars().take(300).collect()
}

pub(crate) fn refusal(status: u16, body: &Value) -> Error {
    let text = |name: &str| brief(&body[name]);
    let reason = text("error_type");
    if status == 401 && reason == "device_unknown" {
        return Error::Revoked;
    }
    // Issue inconnue, ou réponse d'un relais : la même demande sera rejouée.
    if status >= 500 || status == 429 || reason.is_empty() {
        return Error::Offline(if text("message").is_empty() { format!("réponse {status}") } else { text("message") });
    }
    Error::Refused { status, reason, message: text("message") }
}

pub(crate) fn call(remote: &dyn Remote, method: &str, route: &str, token: Option<&str>, body: Option<&str>) -> Result<Value> {
    let answer = remote.send(method, &format!("{API}{route}"), token, body)?;
    if answer.status == 200 { Ok(answer.body) } else { Err(refusal(answer.status, &answer.body)) }
}

/// Enrôlement en cours. Garder le même objet et rappeler `send` après une panne : le serveur
/// reconnaît le poste et rend la même réponse, sans consommer une seconde invitation.
pub struct Enrollment {
    invitation: Invitation,
    device_id: Uuid,
    device_name: String,
    platform: &'static str,
    token: Zeroizing<String>,
    welcome: Option<(Account, Option<Keys>)>,
}

impl Enrollment {
    pub fn new(invitation: Invitation, device_name: &str) -> Result<Self> {
        let platform = match std::env::consts::OS {
            "macos" => "macos",
            "windows" => "windows",
            "linux" => "linux",
            _ => "other",
        };
        Ok(Self {
            invitation,
            device_id: Uuid::new_v4(),
            device_name: device_name.trim().chars().take(80).collect(),
            platform,
            token: Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(&random::<32>()?)),
            welcome: None,
        })
    }

    /// Rend le compte, et si un coffre existe déjà (auquel cas la clé de compte sera demandée).
    pub fn send(&mut self, remote: &dyn Remote) -> Result<(&Account, bool)> {
        if self.welcome.is_none() {
            // Le serveur ne reçoit que l'empreinte du jeton.
            let hash = data_encoding::HEXLOWER.encode(&Sha256::digest(self.token.as_bytes()));
            let body = json!({"code": self.invitation.code, "device_id": self.device_id, "token_hash": hash,
                              "name": self.device_name, "platform": self.platform});
            let answer = call(remote, "POST", "enroll", None, Some(&body.to_string()))?;
            self.welcome = Some((self.read(&answer)?, Keys::read(&answer)?));
        }
        let (account, keys) = self.welcome.as_ref().expect("renseigné ci-dessus");
        Ok((account, keys.is_some()))
    }

    fn read(&self, answer: &Value) -> Result<Account> {
        let account: Account = serde_json::from_value(json!({
            "server": self.invitation.server, "org_id": answer["org"]["org_id"], "org_name": answer["org"]["name"],
            "principal_id": answer["principal"]["principal_id"], "display_name": answer["principal"]["display_name"],
            "email": answer["principal"]["email"], "vault_id": answer["vault_id"],
            "escrow_public": answer["org"]["escrow_public"], "escrow_threshold": answer["org"]["escrow_threshold"],
            "escrow_shares": answer["org"]["escrow_shares"], "device_id": self.device_id, "device_name": self.device_name}))
        .map_err(|_| Error::Alert("réponse d'enrôlement illisible".into()))?;
        // Gardés sur le poste et affichés à chaque ouverture ; le serveur en admet 254 au plus.
        if [&account.org_name, &account.display_name, &account.email].iter().any(|t| t.chars().count() > 1000) {
            return Err(Error::Alert("nom démesuré dans la réponse d'enrôlement".into()));
        }
        if !(2..=16).contains(&account.escrow_shares) || !(2..=account.escrow_shares).contains(&account.escrow_threshold) {
            return Err(Error::Alert("nombre de porteurs incohérent dans la réponse d'enrôlement".into()));
        }
        let actual = account.escrow_fingerprint()?;
        match &self.invitation.escrow {
            Some(expected) if clean(expected) != clean(&actual) => Err(Error::Alert(format!(
                "la clé de récupération présentée par le serveur ({actual}) n'est pas celle de l'invitation. Ne pas continuer, prévenir l'administrateur"))),
            _ => Ok(account),
        }
    }

    /// Connu après `send`.
    pub fn account(&self) -> Option<&Account> {
        self.welcome.as_ref().map(|(account, _)| account)
    }

    pub fn invitation(&self) -> &Invitation {
        &self.invitation
    }

    /// Jeton de ce poste, à ranger dans le trousseau une fois le coffre ouvert.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Sans empreinte dans l'invitation, la personne doit la comparer elle-même.
    pub fn escrow_was_checked(&self) -> bool {
        self.invitation.escrow.is_some()
    }

    /// Premier poste : crée l'identité et le coffre, sans rien envoyer. À enregistrer sur le poste
    /// (`Vault::install`) AVANT `Vault::publish` : si le serveur les acceptait et que sa réponse se
    /// perdait, ces clés n'existeraient nulle part ailleurs.
    pub fn create(&self, master: &str, kdf: KdfParameters) -> Result<(Account, Keys, AccountKey)> {
        let (account, keys) = self.welcome.clone().ok_or_else(|| Error::invalid("Enrôlement non terminé"))?;
        if keys.is_some() {
            return Err(Error::invalid("Le coffre existe déjà : le rejoindre"));
        }
        let (key, identity) = (AccountKey::generate()?, Identity::generate()?);
        let bundle = identity.seal(&unlock_key(master, &key, &account.owner(), &kdf)?, &account.owner(), &kdf, 1)?;
        let key_record = VaultKey::generate(1)?.publish(&identity, &account.owner(), &account.escrow()?)?;
        Ok((account, Keys { bundle, bundle_version: 0, key_record, key_generation: 1 }, key))
    }

    /// Poste suivant : ouvre le coffre existant.
    pub fn join(&self, master: &str, account_key: &str) -> Result<(Account, Keys, AccountKey)> {
        let (account, keys) = self.welcome.clone().ok_or_else(|| Error::invalid("Enrôlement non terminé"))?;
        let keys = keys.ok_or_else(|| Error::invalid("Le coffre n'existe pas encore"))?;
        let key = AccountKey::parse(account_key).map_err(|_| Error::invalid("Clé de compte mal recopiée"))?;
        let unlock = unlock_key(master, &key, &account.owner(), &keys.bundle.kdf)?;
        let identity = Identity::open(&keys.bundle, &unlock, &account.owner()).map_err(not_opened)?;
        // La signature couvre la clé du séquestre : si le serveur en montrait une autre ici,
        // elle ne correspondrait pas à ce que le premier poste a signé.
        VaultKey::open(&keys.key_record, &identity, &account.owner(), &account.escrow()?)
            .map_err(|_| Error::Alert("la clé du coffre ou du séquestre n'est pas celle signée par vos autres postes".into()))?;
        Ok((account, keys, key))
    }
}

fn clean(text: &str) -> String {
    text.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_uppercase()
}
