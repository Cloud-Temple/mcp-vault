use crate::crypto::CryptoError;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Coffre verrouillé")]
    Locked,
    #[error("Mot de passe maître ou clé de compte incorrect")]
    WrongPassword,
    #[error("Serveur injoignable : {0}")]
    Offline(String),
    #[error("Ce poste n'est plus autorisé par le serveur")]
    Revoked,
    /// Refus motivé du serveur ; rien n'a été appliqué.
    #[error("{message}")]
    Refused { status: u16, reason: String, message: String },
    /// Le serveur présente quelque chose qu'un serveur sain ne présenterait pas.
    #[error("Alerte de sécurité : {0}")]
    Alert(String),
    #[error("{0}")]
    Invalid(String),
    #[error("Stockage local : {0}")]
    Storage(String),
}

impl Error {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Locked => "locked",
            Self::WrongPassword => "wrong_password",
            Self::Offline(_) => "offline",
            Self::Revoked => "revoked",
            Self::Refused { reason, .. } => reason,
            Self::Alert(_) => "alert",
            Self::Invalid(_) => "invalid",
            Self::Storage(_) => "storage",
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<CryptoError> for Error {
    fn from(error: CryptoError) -> Self {
        Self::Alert(error.to_string())
    }
}
