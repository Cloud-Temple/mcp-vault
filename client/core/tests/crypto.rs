//! Ce qu'un serveur malveillant, ou un voleur de base, ne doit pas pouvoir faire.

use mcp_vault_core::crypto::*;
use mcp_vault_core::shares;
use uuid::Uuid;

const MASTER: &str = "phrase de passe d'essai";

struct Person {
    owner: Owner,
    account: AccountKey,
    identity: Identity,
    bundle: Bundle,
    escrow_private: [u8; 32],
    escrow: [u8; 32],
    key: VaultKey,
    record: KeyRecord,
}

fn person() -> Person {
    let owner = Owner { org_id: Uuid::new_v4(), principal_id: Uuid::new_v4(), vault_id: Uuid::new_v4() };
    let account = AccountKey::generate().unwrap();
    let identity = Identity::generate().unwrap();
    let kdf = KdfParameters::with_cost(65_536, 2, 1).unwrap();
    let unlock = unlock_key(MASTER, &account, &owner, &kdf).unwrap();
    let bundle = identity.seal(&unlock, &owner, &kdf, 1).unwrap();
    let escrow_private: [u8; 32] = random().unwrap();
    let escrow = public_key(&escrow_private).unwrap();
    let key = VaultKey::generate(1).unwrap();
    let record = key.publish(&identity, &owner, &escrow).unwrap();
    Person { owner, account, identity, bundle, escrow_private, escrow, key, record }
}

fn context(p: &Person) -> ItemContext {
    ItemContext { vault: p.owner.vault_id, item: Uuid::new_v4(), mutation: Uuid::new_v4(), parent: Some((Uuid::new_v4(), 7)), trashed: false }
}

fn open_identity(p: &Person, master: &str, account: &AccountKey) -> Result<Identity> {
    Identity::open(&p.bundle, &unlock_key(master, account, &p.owner, &p.bundle.kdf)?, &p.owner)
}

#[test]
fn il_faut_le_mot_de_passe_et_la_cle_de_compte() {
    let p = person();
    assert!(open_identity(&p, MASTER, &p.account).is_ok());
    assert_eq!(open_identity(&p, "autre", &p.account).err(), Some(CryptoError::Open));
    assert_eq!(open_identity(&p, MASTER, &AccountKey::generate().unwrap()).err(), Some(CryptoError::Open));
}

#[test]
fn le_meme_mot_de_passe_saisi_sur_deux_systemes_ouvre() {
    let mut p = person();
    let composed = "caf\u{e9} \u{fb01}n"; // « é » d'un seul tenant, ligature « fi »
    let key = unlock_key(composed, &p.account, &p.owner, &p.bundle.kdf).unwrap();
    p.bundle = p.identity.seal(&key, &p.owner, &p.bundle.kdf, 1).unwrap();
    assert!(open_identity(&p, "cafe\u{301} fin", &p.account).is_ok());
}

#[test]
fn derivation_affaiblie_par_le_serveur_refusee() {
    let p = person();
    for (memory, iterations, lanes) in [(8, 2, 1), (65_535, 2, 1), (65_536, 1, 1), (4_000_000, 2, 1), (65_536, 2, 0)] {
        let mut kdf = p.bundle.kdf.clone();
        (kdf.memory_kib, kdf.iterations, kdf.parallelism) = (memory, iterations, lanes);
        assert_eq!(unlock_key(MASTER, &p.account, &p.owner, &kdf).err(), Some(CryptoError::Parameters));
    }
    let mut other = p.bundle.kdf.clone();
    other.name = "argon2i".into();
    assert!(unlock_key(MASTER, &p.account, &p.owner, &other).is_err());
}

/// Le rang décide de l'enveloppe à garder : personne d'autre ne doit pouvoir le changer.
#[test]
fn enveloppe_alteree_ou_signee_par_un_autre_refusee() {
    let p = person();
    let key = unlock_key(MASTER, &p.account, &p.owner, &p.bundle.kdf).unwrap();
    assert_eq!(p.identity.check(&p.bundle, &p.owner), Ok(()));
    let again = p.identity.seal(&key, &p.owner, &p.bundle.kdf, 2).unwrap();
    let rogue = Identity::generate().unwrap().seal(&key, &p.owner, &p.bundle.kdf, 2).unwrap();
    let kdf = KdfParameters { iterations: p.bundle.kdf.iterations + 1, ..p.bundle.kdf.clone() };
    for change in [
        Bundle { rank: 9, ..p.bundle.clone() },
        Bundle { sealed: again.sealed.clone(), ..p.bundle.clone() },
        Bundle { signature: again.signature.clone(), ..p.bundle.clone() },
        Bundle { kdf, ..p.bundle.clone() },
        rogue,
    ] {
        assert_eq!(p.identity.check(&change, &p.owner), Err(CryptoError::Signature));
    }
    assert_eq!(p.identity.check(&p.bundle, &person().owner), Err(CryptoError::Signature));
    // Un nouveau poste, qui n'a rien à comparer, refuse aussi un rang réécrit.
    assert_eq!(Identity::open(&Bundle { rank: 9, ..p.bundle.clone() }, &key, &p.owner).err(), Some(CryptoError::Signature));
}

#[test]
fn cle_de_coffre_fournie_par_le_serveur_refusee() {
    let p = person();
    let open = |record: &KeyRecord| VaultKey::open(record, &p.identity, &p.owner, &p.escrow).map(|k| k.generation);
    assert_eq!(open(&p.record), Ok(1));
    // Le serveur fabrique une clé qu'il connaît et la signe avec sa propre identité.
    let server = Identity::generate().unwrap();
    let forged = VaultKey::generate(1).unwrap().publish(&server, &p.owner, &p.escrow).unwrap();
    assert_eq!(open(&forged), Err(CryptoError::Signature));
    // Il garde la signature d'origine mais change un des champs signés.
    let other = VaultKey::generate(1).unwrap().publish(&p.identity, &p.owner, &p.escrow).unwrap();
    for change in [
        KeyRecord { for_owner: other.for_owner.clone(), ..p.record.clone() },
        KeyRecord { for_escrow: other.for_escrow.clone(), ..p.record.clone() },
        KeyRecord { generation: 2, ..p.record.clone() },
    ] {
        assert_eq!(open(&change), Err(CryptoError::Signature));
    }
}

#[test]
fn sequestre_remplace_par_le_serveur_refuse() {
    let p = person();
    let attacker = public_key(&random().unwrap()).unwrap();
    // Même signé par la personne : un autre poste a pu être trompé, celui-ci garde sa clé épinglée.
    let tricked = p.key.publish(&p.identity, &p.owner, &attacker).unwrap();
    assert_eq!(VaultKey::open(&tricked, &p.identity, &p.owner, &p.escrow).err(), Some(CryptoError::Signature));
    assert_ne!(fingerprint(&attacker), fingerprint(&p.escrow));
}

#[test]
fn coffre_d_une_autre_personne_refuse() {
    let (a, b) = (person(), person());
    assert_eq!(VaultKey::open(&a.record, &a.identity, &b.owner, &a.escrow).err(), Some(CryptoError::Signature));
    let key = unlock_key(MASTER, &a.account, &b.owner, &a.bundle.kdf).unwrap();
    assert!(Identity::open(&a.bundle, &key, &a.owner).is_err());
}

#[test]
fn fiche_deplacee_ou_alteree_illisible() {
    let p = person();
    let at = context(&p);
    let sealed = p.key.seal_item(&at, b"contenu").unwrap();
    assert_eq!(p.key.open_item(&at, &sealed).unwrap().as_slice(), b"contenu");
    let changed = [
        ItemContext { vault: Uuid::new_v4(), ..at.clone() },
        ItemContext { item: Uuid::new_v4(), ..at.clone() },
        ItemContext { mutation: Uuid::new_v4(), ..at.clone() },
        ItemContext { parent: None, ..at.clone() },
        ItemContext { parent: at.parent.map(|(e, r)| (e, r + 1)), ..at.clone() },
        ItemContext { parent: at.parent.map(|(_, r)| (Uuid::new_v4(), r)), ..at.clone() },
        // Le serveur ne peut pas mettre une fiche à la corbeille lui-même.
        ItemContext { trashed: true, ..at.clone() },
    ];
    for other in changed {
        assert_eq!(p.key.open_item(&other, &sealed).err(), Some(CryptoError::Open), "{other:?}");
    }
    // Contenu d'une version, clé d'une autre.
    let second = p.key.seal_item(&at, b"autre").unwrap();
    let mixed = SealedItem { content: second.content, ..sealed.clone() };
    assert!(p.key.open_item(&at, &mixed).is_err());
    // Un seul bit changé, où que ce soit.
    let raw = decode(&sealed.content).unwrap();
    for position in [0, 11, 12, raw.len() / 2, raw.len() - 1] {
        let mut bad = raw.clone();
        bad[position] ^= 1;
        assert!(p.key.open_item(&at, &SealedItem { content: encode(&bad), ..sealed.clone() }).is_err());
    }
}

#[test]
fn la_taille_ne_revele_pas_la_longueur() {
    let p = person();
    let size = |n: usize| decode(&p.key.seal_item(&context(&p), &vec![b'x'; n]).unwrap().content).unwrap().len();
    assert_eq!(size(1), size(200));
    assert_eq!(size(252), 256 + 28);
    assert_eq!(size(253), 512 + 28);
}

#[test]
fn changement_de_cle_garde_le_contenu_et_coupe_l_ancienne() {
    let p = person();
    let at = context(&p);
    let sealed = p.key.seal_item(&at, b"contenu").unwrap();
    let next = VaultKey::generate(2).unwrap();
    let wrapped = p.key.rewrap(&next, at.vault, at.item, at.mutation, &sealed.wrapped_key).unwrap();
    let moved = SealedItem { generation: 2, wrapped_key: wrapped, content: sealed.content.clone() };
    assert_eq!(next.open_item(&at, &moved).unwrap().as_slice(), b"contenu");
    assert!(p.key.open_item(&at, &moved).is_err());
    // Étiqueter l'ancienne enveloppe avec la nouvelle génération ne suffit pas.
    assert!(next.open_item(&at, &SealedItem { generation: 2, ..sealed }).is_err());
}

#[test]
fn cle_de_compte_recopiee_a_la_main() {
    let key = AccountKey::generate().unwrap();
    let text = key.to_text();
    assert!(AccountKey::parse(&text).unwrap() == key);
    assert!(AccountKey::parse(&text.to_lowercase().replace('-', " ")).unwrap() == key);
    let chars: Vec<char> = text.chars().collect();
    for (i, c) in chars.iter().enumerate().skip(4).filter(|(_, c)| **c != '-') {
        let mut bad = chars.clone();
        bad[i] = if *c == 'A' { 'B' } else { 'A' };
        assert!(AccountKey::parse(&bad.iter().collect::<String>()).is_err(), "faute non vue à la position {i}");
    }
    assert!(AccountKey::parse(&text[..text.len() - 1]).is_err());
}

#[test]
fn sequestre_reconstitue_par_n_importe_quels_porteurs() {
    let p = person();
    let parts = shares::split(&p.escrow_private, 3, 5).unwrap();
    for (a, b, c) in [(0, 1, 2), (4, 2, 0), (1, 3, 4)] {
        let chosen = [parts[a].clone(), parts[b].clone(), parts[c].clone()];
        let private = shares::combine(&chosen, &p.escrow).unwrap();
        let key = VaultKey::open_with_escrow(&p.record, &private, &p.owner).unwrap();
        let at = context(&p);
        assert_eq!(key.open_item(&at, &p.key.seal_item(&at, b"x").unwrap()).unwrap().as_slice(), b"x");
    }
    assert!(shares::combine(&parts[..2], &p.escrow).is_err());
    let twice = [parts[0].clone(), parts[0].clone(), parts[1].clone()];
    assert!(shares::combine(&twice, &p.escrow).is_err(), "une part saisie deux fois compte une fois");
    let foreign = shares::split(&random().unwrap(), 3, 5).unwrap();
    assert!(shares::combine(&[parts[0].clone(), parts[1].clone(), foreign[2].clone()], &p.escrow).is_err());
    assert!(shares::split(&p.escrow_private, 1, 5).is_err(), "un seul porteur ne doit jamais suffire");
}

/// Même vecteur que `tests/test_personal_unit_040.py` : la console et le poste doivent montrer la
/// même empreinte, sinon la comparaison demandée à la personne ne prouve rien.
#[test]
fn empreinte_identique_a_celle_du_serveur() {
    let public: [u8; 32] = decode("EnV1NZtmuZ+tRo3Z1MmIo1fh3BlNv/WrukDyDmypXig=").unwrap().try_into().unwrap();
    assert_eq!(fingerprint(&public), "XOJ7-6GNZ-TOE5-NLPE-K7CL");
}
