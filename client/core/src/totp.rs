//! Codes à usage unique (RFC 6238).

use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    digits: u32,
    period: u64,
    hash: Hash,
}

impl Totp {
    /// Lit une adresse `otpauth://totp/…` ou un secret base 32 seul.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (mut digits, mut period, mut hash) = (6, 30, Hash::Sha1);
        let mut secret = Zeroizing::new(text.to_owned());
        if text.get(..10).is_some_and(|start| start.eq_ignore_ascii_case("otpauth://")) {
            let url = url::Url::parse(text).ok()?;
            if url.host_str() != Some("totp") {
                return None;
            }
            secret.clear();
            for (key, value) in url.query_pairs() {
                match key.as_ref() {
                    "secret" => secret = Zeroizing::new(value.into_owned()),
                    "digits" => digits = value.parse().ok()?,
                    "period" => period = value.parse().ok()?,
                    "algorithm" => {
                        hash = match value.to_uppercase().as_str() {
                            "SHA1" => Hash::Sha1,
                            "SHA256" => Hash::Sha256,
                            "SHA512" => Hash::Sha512,
                            _ => return None,
                        }
                    }
                    _ => {}
                }
            }
        }
        let clean: Zeroizing<String> =
            Zeroizing::new(secret.chars().filter(|c| !matches!(c, ' ' | '-' | '=')).map(|c| c.to_ascii_uppercase()).collect());
        // Des services tirent le secret lettre par lettre : ses derniers bits, inutilisés, ne sont pas toujours nuls.
        let mut base32 = data_encoding::BASE32_NOPAD_VISUAL.specification();
        base32.check_trailing_bits = false;
        let secret = Zeroizing::new(base32.encoding().ok()?.decode(clean.as_bytes()).ok()?);
        ((6..=8).contains(&digits) && (5..=300).contains(&period) && !secret.is_empty()).then_some(Self { secret, digits, period, hash })
    }

    /// (code, secondes restantes)
    pub fn at(&self, unix: u64) -> (String, u64) {
        let counter = (unix / self.period).to_be_bytes();
        macro_rules! digest {
            ($hash:ty) => {{
                let mut mac = Hmac::<$hash>::new_from_slice(&self.secret).expect("HMAC accepte toute longueur de clé");
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }};
        }
        let digest = match self.hash {
            Hash::Sha1 => digest!(sha1::Sha1),
            Hash::Sha256 => digest!(sha2::Sha256),
            Hash::Sha512 => digest!(sha2::Sha512),
        };
        let offset = (digest[digest.len() - 1] & 15) as usize;
        let word = u32::from_be_bytes([digest[offset] & 127, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
        let code = word % 10u32.pow(self.digits);
        (format!("{code:0width$}", width = self.digits as usize), self.period - unix % self.period)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vecteurs de l'annexe B de la RFC 6238.
    #[test]
    fn vecteurs_de_la_rfc() {
        let uri = |secret: &str, hash: &str| {
            let secret = data_encoding::BASE32_NOPAD.encode(secret.as_bytes());
            Totp::parse(&format!("otpauth://totp/x?secret={secret}&digits=8&algorithm={hash}")).unwrap()
        };
        let long = "1234567890".repeat(7);
        for (time, sha1, sha256, sha512) in [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (20000000000, "65353130", "77737706", "47863826"),
        ] {
            assert_eq!(uri(&long[..20], "SHA1").at(time).0, sha1);
            assert_eq!(uri(&long[..32], "SHA256").at(time).0, sha256);
            assert_eq!(uri(&long[..64], "SHA512").at(time).0, sha512);
        }
    }

    /// Dix lettres tirées au hasard : 50 bits, dont deux en trop. D'autres applications les ignorent.
    #[test]
    fn derniers_bits_inutilises_ignores() {
        let code = |secret: &str| Totp::parse(secret).unwrap().at(59);
        assert_eq!(code("JBSWY3DPEH"), code("JBSWY3DPEE"));
        assert_ne!(code("JBSWY3DPEH"), code("JBSWY3DPAA"));
        assert_eq!(code("OTPAUTH://totp/x?secret=JBSWY3DPEH"), code("JBSWY3DPEH"));
    }

    #[test]
    fn saisies_courantes_et_refus() {
        let plain = Totp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(plain.at(59), ("287082".into(), 1));
        for bad in ["", "pas du base 32 !", "otpauth://hotp/x?secret=GEZDGNBV", "otpauth://totp/x?secret=GEZDGNBV&digits=30", "otpauth://totp/x?secret=GEZDGNBV&period=0"] {
            assert!(Totp::parse(bad).is_none(), "{bad}");
        }
    }
}
