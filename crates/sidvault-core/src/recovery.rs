//! Clé de récupération et son encodage destiné au kit papier (spec §4.8).
//!
//! La clé ouvre le coffre **à elle seule** : sa sécurité tient entièrement
//! à ses 256 bits d'entropie et à son rangement physique hors ligne.

use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::rng::{random_array, Rng};
use crate::secret::SecretBytes;

/// Clé de récupération de 256 bits.
pub type RecoveryKey = SecretBytes<32>;

/// Nombre d'octets d'empreinte ajoutés pour détecter les fautes de frappe.
const CHECKSUM_LEN: usize = 3;
/// Nombre de caractères par groupe dans la présentation.
const TAILLE_GROUPE: usize = 7;
/// Nombre total de caractères Base32, hors tirets.
const CARACTERES: usize = 56;

/// Tire une clé de récupération aléatoire.
pub fn generate_recovery_key(rng: &mut impl Rng) -> RecoveryKey {
    RecoveryKey::new(random_array::<32>(rng))
}

fn empreinte(key: &RecoveryKey) -> [u8; CHECKSUM_LEN] {
    let condense = Sha256::digest(key.expose());
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&condense[..CHECKSUM_LEN]);
    out
}

/// Encode la clé pour impression : 8 groupes de 7 caractères séparés par des tirets.
pub fn encode_recovery_key(key: &RecoveryKey) -> Zeroizing<String> {
    let mut charge: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(32 + CHECKSUM_LEN));
    charge.extend_from_slice(key.expose());
    charge.extend_from_slice(&empreinte(key));

    let brut: Zeroizing<String> = Zeroizing::new(BASE32_NOPAD.encode(&charge));
    debug_assert_eq!(brut.len(), CARACTERES);

    Zeroizing::new(
        brut.as_bytes()
            .chunks(TAILLE_GROUPE)
            .map(|c| core::str::from_utf8(c).expect("Base32 est de l'ASCII"))
            .collect::<Vec<_>>()
            .join("-"),
    )
}

/// Analyse une clé recopiée à la main.
///
/// Tolère les minuscules, les espaces et l'absence de tirets. Rejette toute
/// saisie dont l'empreinte ne correspond pas — une faute de frappe est
/// signalée plutôt que de produire silencieusement une clé fausse.
pub fn parse_recovery_key(saisie: &str) -> Result<RecoveryKey> {
    let normalise: Zeroizing<String> = Zeroizing::new(
        saisie
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );

    if normalise.len() != CARACTERES {
        return Err(Error::MalformedRecoveryKey);
    }

    let charge: Zeroizing<Vec<u8>> = Zeroizing::new(
        BASE32_NOPAD
            .decode(normalise.as_bytes())
            .map_err(|_| Error::MalformedRecoveryKey)?,
    );

    if charge.len() != 32 + CHECKSUM_LEN {
        return Err(Error::MalformedRecoveryKey);
    }

    let mut octets = [0u8; 32];
    octets.copy_from_slice(&charge[..32]);
    let key = RecoveryKey::new(octets);
    // Effacé après construction de `key` : la clé doit être bâtie à partir
    // d'octets encore vivants, pas d'un tampon déjà remis à zéro.
    octets.zeroize();

    // Temps constant par cohérence avec la politique du crate (spec §4.4) :
    // l'empreinte est un condensé non inversible de la clé, pas la clé
    // elle-même, mais elle est comparée sur une frontière de confiance
    // (une saisie utilisateur) et rien ne justifie d'y faire exception.
    if empreinte(&key)[..].ct_eq(&charge[32..]).unwrap_u8() == 0 {
        return Err(Error::MalformedRecoveryKey);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;

    #[test]
    fn encodage_fait_8_groupes_de_7() {
        let k = generate_recovery_key(&mut TestRng::new(1));
        let s = encode_recovery_key(&k);
        let groupes: Vec<&str> = s.split('-').collect();
        assert_eq!(groupes.len(), 8, "obtenu : {}", *s);
        assert!(groupes.iter().all(|g| g.len() == 7), "obtenu : {}", *s);
        assert_eq!(s.len(), 8 * 7 + 7);
    }

    #[test]
    fn alphabet_sans_caracteres_ambigus() {
        let k = generate_recovery_key(&mut TestRng::new(2));
        let s = encode_recovery_key(&k);
        for c in s.chars().filter(|c| *c != '-') {
            assert!(
                c.is_ascii_uppercase() || ('2'..='7').contains(&c),
                "caractère {c} dans {}",
                *s
            );
        }
    }

    #[test]
    fn aller_retour_restitue_la_cle() {
        for graine in 0..16u8 {
            let k = generate_recovery_key(&mut TestRng::new(graine));
            assert_eq!(parse_recovery_key(&encode_recovery_key(&k)).unwrap(), k);
        }
    }

    #[test]
    fn analyse_tolerante_a_la_casse_aux_espaces_et_aux_tirets() {
        let k = generate_recovery_key(&mut TestRng::new(3));
        let canonique = encode_recovery_key(&k);
        for variante in [
            canonique.to_lowercase(),
            canonique.replace('-', ""),
            canonique.replace('-', " "),
            format!("  {}  ", *canonique),
            canonique.replace('-', " - "),
        ] {
            assert_eq!(
                parse_recovery_key(&variante).unwrap(),
                k,
                "variante : {variante}"
            );
        }
    }

    #[test]
    fn une_faute_de_frappe_est_detectee() {
        let k = generate_recovery_key(&mut TestRng::new(4));
        let s = encode_recovery_key(&k);
        let mut caracteres: Vec<char> = s.chars().collect();
        // Substitue le premier caractère alphanumérique par un autre.
        let position = caracteres.iter().position(|c| *c != '-').unwrap();
        caracteres[position] = if caracteres[position] == 'A' {
            'B'
        } else {
            'A'
        };
        let altere: String = caracteres.into_iter().collect();
        assert_eq!(
            parse_recovery_key(&altere),
            Err(Error::MalformedRecoveryKey),
            "faute de frappe non détectée : {altere}"
        );
    }

    #[test]
    fn saisies_invalides_rejetees() {
        for mauvaise in ["", "trop-court", "!!!!", &"A".repeat(56), &"A".repeat(200)] {
            assert_eq!(
                parse_recovery_key(mauvaise),
                Err(Error::MalformedRecoveryKey),
                "accepté à tort : {mauvaise}"
            );
        }
    }

    #[test]
    fn deux_cles_generees_different() {
        let a = generate_recovery_key(&mut TestRng::new(5));
        let b = generate_recovery_key(&mut TestRng::new(6));
        assert_ne!(a, b);
    }
}
