//! Générateur et force des mots de passe.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, Result, random};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Recipe {
    /// Vrai : syllabes faciles à dicter. Faux : caractères quelconques.
    pub spoken: bool,
    /// Caractères, ou groupes de trois syllabes.
    pub length: usize,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for Recipe {
    fn default() -> Self {
        Self { spoken: false, length: 20, digits: true, symbols: true }
    }
}

/// Entier uniforme dans [0, bound) : les tirages qui créeraient un biais sont rejetés.
fn below(bound: usize) -> Result<usize> {
    let bound = bound as u32;
    let limit = u32::MAX - u32::MAX % bound;
    loop {
        let value = u32::from_le_bytes(random()?);
        if value < limit {
            return Ok((value % bound) as usize);
        }
    }
}

fn pick(set: &[u8]) -> Result<char> {
    Ok(set[below(set.len())?] as char)
}

// Sans l, I, O, 0 ni 1 : un mot de passe est parfois recopié à la main.
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!#$%&*+-./:;=?@^_~";

pub fn generate(recipe: &Recipe) -> Result<Zeroizing<String>> {
    if recipe.spoken { spoken(recipe) } else { characters(recipe) }
}

fn characters(recipe: &Recipe) -> Result<Zeroizing<String>> {
    if !(8..=128).contains(&recipe.length) {
        return Err(CryptoError::Parameters);
    }
    let mut sets = vec![LOWER, UPPER];
    if recipe.digits {
        sets.push(DIGITS);
    }
    if recipe.symbols {
        sets.push(SYMBOLS);
    }
    let all = sets.concat();
    // Tirage uniforme, recommencé tant qu'une famille manque : ne privilégie aucune position.
    loop {
        let mut out = Zeroizing::new(String::with_capacity(recipe.length));
        for _ in 0..recipe.length {
            out.push(pick(&all)?);
        }
        if sets.iter().all(|set| out.bytes().any(|b| set.contains(&b))) {
            return Ok(out);
        }
    }
}

fn spoken(recipe: &Recipe) -> Result<Zeroizing<String>> {
    if !(3..=12).contains(&recipe.length) {
        return Err(CryptoError::Parameters);
    }
    let mut out = Zeroizing::new(String::new());
    for group in 0..recipe.length {
        if group > 0 {
            out.push('-');
        }
        for _ in 0..3 {
            out.push(pick(b"bdfgjklmnprstvz")?);
            out.push(pick(b"aeiou")?);
        }
    }
    if recipe.digits {
        out.push('-');
        for _ in 0..3 {
            out.push(pick(DIGITS)?);
        }
    }
    Ok(out)
}

/// 0 (à éviter) à 4 (très fort), selon zxcvbn.
pub fn strength(password: &str, context: &[&str]) -> u8 {
    // Au-delà, l'estimation coûte cher et la réponse ne change plus.
    let head: Zeroizing<String> = Zeroizing::new(password.chars().take(72).collect());
    u8::from(zxcvbn::zxcvbn(&head, context).score())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chaque_famille_demandee_est_presente() {
        for _ in 0..300 {
            let out = generate(&Recipe { length: 8, ..Default::default() }).unwrap();
            assert_eq!(out.len(), 8);
            for set in [LOWER, UPPER, DIGITS, SYMBOLS] {
                assert!(out.bytes().any(|b| set.contains(&b)));
            }
        }
        let plain = generate(&Recipe { digits: false, symbols: false, length: 64, spoken: false }).unwrap();
        assert!(plain.bytes().all(|b| b.is_ascii_alphabetic()));
        assert!(generate(&Recipe { length: 4, ..Default::default() }).is_err());
    }

    #[test]
    fn tirage_sans_biais_visible() {
        let mut counts = [0u32; 24];
        for _ in 0..48_000 {
            counts[below(24).unwrap()] += 1;
        }
        // Attendu 2000, écart type 44 : 6 écarts types ne se produisent pas par hasard.
        assert!(counts.iter().all(|c| (1735..2265).contains(c)), "{counts:?}");
    }

    #[test]
    fn un_mot_de_passe_genere_est_juge_tres_fort() {
        assert_eq!(strength(&generate(&Recipe::default()).unwrap(), &[]), 4);
        assert_eq!(strength(&generate(&Recipe { spoken: true, length: 4, digits: true, symbols: false }).unwrap(), &[]), 4);
        assert!(strength("Exemple2024!", &["exemple"]) < 3);
        assert!(strength("password1", &[]) <= 1);
    }
}
