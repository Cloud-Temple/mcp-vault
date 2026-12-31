//! Échanges HTTPS avec MCP Vault.

use std::time::Duration;

use serde_json::Value;
use ureq::http::Request;
use ureq::tls::{RootCerts, TlsConfig};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Réponse la plus grande admise : une page de synchronisation (4 Mio de contenu et ses clés).
const MAX_RESPONSE: u64 = 16 * 1024 * 1024;

pub struct Answer {
    pub status: u16,
    pub body: Value,
}

/// Séparé pour que les essais puissent perdre une réponse après l'écriture.
pub trait Remote: Send + Sync {
    /// Une erreur signifie « issue inconnue » : la demande a pu être appliquée.
    fn send(&self, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> Result<Answer>;
}

pub struct Http {
    base: String,
    agent: ureq::Agent,
}

/// Adresse du serveur : HTTPS, sauf vers la machine elle-même.
pub fn normalize_server(text: &str) -> Result<String> {
    let text = text.trim();
    let text = if text.contains("://") { text.to_owned() } else { format!("https://{text}") };
    let url = Url::parse(&text).map_err(|_| Error::invalid("Adresse du serveur invalide"))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return Err(Error::invalid("L'adresse du serveur doit commencer par https://"));
    }
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err(Error::invalid("Adresse du serveur invalide"));
    }
    // Le chemin éventuel (/mcp, /admin) recopié du navigateur est ignoré.
    Ok(url.origin().ascii_serialization())
}

impl Http {
    pub fn new(server: &str) -> Result<Self> {
        let base = normalize_server(server)?;
        let config = ureq::Agent::config_builder()
            // Autorités du système : une autorité d'entreprise installée sur le poste suffit.
            .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
            .https_only(base.starts_with("https://"))
            // Une redirection enverrait le jeton ailleurs.
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_resolve(Some(Duration::from_secs(10)))
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_send_request(Some(Duration::from_secs(60)))
            // Par étape : 8 Mio de clés à envoyer ou 4 Mio de fiches à lire prennent des minutes sur une liaison lente.
            .timeout_send_body(Some(Duration::from_secs(300)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .timeout_recv_body(Some(Duration::from_secs(300)))
            .user_agent(concat!("mcp-vault-client/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Self { base, agent: config.new_agent() })
    }
}

impl Remote for Http {
    fn send(&self, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> Result<Answer> {
        let mut request = Request::builder().method(method).uri(format!("{}{path}", self.base));
        if let Some(token) = token {
            let value = Zeroizing::new(format!("Bearer {token}"));
            request = request.header("authorization", value.as_str());
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let unreachable = |e: ureq::Error| Error::Offline(e.to_string());
        let mut response = match body {
            Some(body) => self.agent.run(request.body(body.to_owned()).map_err(|_| Error::invalid("Requête invalide"))?),
            None => self.agent.run(request.body(()).map_err(|_| Error::invalid("Requête invalide"))?),
        }
        .map_err(unreachable)?;
        let status = response.status().as_u16();
        let text = response.body_mut().with_config().limit(MAX_RESPONSE).read_to_vec().map_err(unreachable)?;
        // Un portail captif ou un relais répond du HTML : ce n'est pas une réponse du serveur.
        let body = crate::json::parse(&text).ok_or_else(|| Error::Offline(format!("réponse illisible ({status})")))?;
        Ok(Answer { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_server;

    #[test]
    fn adresse_du_serveur() {
        assert_eq!(normalize_server("vault.exemple.fr/admin").unwrap(), "https://vault.exemple.fr");
        assert_eq!(normalize_server(" https://vault.exemple.fr:8443/mcp ").unwrap(), "https://vault.exemple.fr:8443");
        assert_eq!(normalize_server("http://localhost:8030").unwrap(), "http://localhost:8030");
        for bad in ["http://vault.exemple.fr", "ftp://x.fr", "https://", "https://moi:secret@x.fr", "http://localhost.exemple.fr"] {
            assert!(normalize_server(bad).is_err(), "{bad}");
        }
    }
}
