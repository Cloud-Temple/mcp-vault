//! Partage de la clé privée du séquestre entre plusieurs porteurs (Shamir).
//!
//! Le texte d'une part se recopie à la main : une somme de contrôle signale une faute, et
//! l'empreinte du séquestre évite de mélanger les parts de deux organisations.

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{CryptoError, Result, fingerprint, public_key};

const PREFIX: &str = "MVSP1";

fn checksum(body: &[u8]) -> [u8; 4] {
    let digest = Sha256::digest([b"mcp-vault/share/".as_slice(), body].concat());
    [digest[0], digest[1], digest[2], digest[3]]
}

fn tag(public: &[u8; 32]) -> [u8; 4] {
    let digest = Sha256::digest(fingerprint(public));
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Découpe `private` : `threshold` parts quelconques parmi `count` la reconstituent.
pub fn split(private: &[u8; 32], threshold: u8, count: u8) -> Result<Vec<Zeroizing<String>>> {
    if threshold < 2 || count < threshold || count > 16 {
        return Err(CryptoError::Parameters);
    }
    let public = public_key(private)?;
    blahaj::Sharks(threshold)
        .dealer(private)
        .take(count.into())
        .map(|share| {
            let mut body = Zeroizing::new(vec![threshold]);
            body.extend_from_slice(&tag(&public));
            body.extend_from_slice(&Zeroizing::new(Vec::from(&share)));
            let sum = checksum(&body);
            body.extend_from_slice(&sum);
            let text = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&body));
            let mut out = Zeroizing::new(PREFIX.to_owned());
            for (i, c) in text.chars().enumerate() {
                if i % 5 == 0 {
                    out.push('-');
                }
                out.push(c);
            }
            Ok(out)
        })
        .collect()
}

struct Share {
    threshold: u8,
    tag: [u8; 4],
    body: Zeroizing<Vec<u8>>,
}

fn parse(text: &str) -> Result<Share> {
    let mut clean: String = text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_uppercase();
    let raw = clean
        .strip_prefix(PREFIX)
        .and_then(|b| data_encoding::BASE32_NOPAD.decode(b.replace('0', "O").replace('1', "I").as_bytes()).ok())
        .map(Zeroizing::new);
    clean.zeroize();
    let raw = raw.ok_or(CryptoError::Malformed)?;
    let (body, sum) = raw.split_last_chunk::<4>().ok_or(CryptoError::Malformed)?;
    if body.len() != 1 + 4 + 33 || checksum(body) != *sum {
        return Err(CryptoError::Malformed);
    }
    Ok(Share {
        threshold: body[0],
        tag: body[1..5].try_into().map_err(|_| CryptoError::Malformed)?,
        body: Zeroizing::new(body[5..].to_vec()),
    })
}

/// Vérifie une part à la saisie ; rend le nombre de parts nécessaires.
pub fn check(text: &str) -> Result<u8> {
    parse(text).map(|share| share.threshold)
}

/// Reconstitue la clé privée et vérifie qu'elle correspond à `public`.
pub fn combine(texts: &[Zeroizing<String>], public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut parts: Vec<Share> = texts.iter().map(|t| parse(t)).collect::<Result<_>>()?;
    // Une part saisie deux fois ne compte qu'une fois.
    parts.sort_by(|a, b| a.body.cmp(&b.body));
    parts.dedup_by(|a, b| a.body == b.body);
    let threshold = parts.first().ok_or(CryptoError::Malformed)?.threshold;
    if parts.len() < threshold.into() || parts.iter().any(|p| p.threshold != threshold || p.tag != tag(public)) {
        return Err(CryptoError::Parameters);
    }
    let shares: Vec<blahaj::Share> =
        parts.iter().map(|p| blahaj::Share::try_from(p.body.as_slice()).map_err(|_| CryptoError::Malformed)).collect::<Result<_>>()?;
    let secret = Zeroizing::new(blahaj::Sharks(threshold).recover(&shares).map_err(|_| CryptoError::Malformed)?);
    let private = Zeroizing::new(<[u8; 32]>::try_from(secret.as_slice()).map_err(|_| CryptoError::Malformed)?);
    if public_key(&private)? != *public {
        return Err(CryptoError::Open);
    }
    Ok(private)
}
