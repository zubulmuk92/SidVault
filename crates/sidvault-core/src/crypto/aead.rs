//! Chiffrement authentifié XChaCha20-Poly1305.
//!
//! Le nonce de 192 bits permet de tirer les nonces aléatoirement sans
//! risque de collision en pratique, ce qui supprime toute la classe de
//! bugs liée à la gestion d'un compteur de nonce (spec §4.4).

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};

use crate::error::{Error, Result};
use crate::rng::{random_array, Rng};
use crate::secret::Key;

/// Longueur d'un nonce XChaCha20, en octets.
pub const NONCE_LEN: usize = 24;

/// Longueur d'un tag Poly1305, en octets.
pub const TAG_LEN: usize = 16;

/// Tire un nonce aléatoire.
pub fn random_nonce(rng: &mut impl Rng) -> [u8; NONCE_LEN] {
    random_array::<NONCE_LEN>(rng)
}

/// Chiffre et authentifie `plaintext`, en liant `aad` au texte chiffré.
///
/// Le résultat fait `plaintext.len() + TAG_LEN` octets.
pub fn seal(key: &Key, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::IntegrityFailure)
}

/// Déchiffre et vérifie `ciphertext`.
///
/// Échoue avec [`Error::IntegrityFailure`] dès que la clé, le nonce, l'AAD
/// ou le texte chiffré ne correspondent pas — sans distinguer les cas, afin
/// de ne rien révéler à l'appelant.
pub fn open(key: &Key, nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::IntegrityFailure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{random_key, TestRng};

    fn fixture() -> (Key, [u8; NONCE_LEN], Vec<u8>, Vec<u8>) {
        let mut rng = TestRng::new(1);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        (
            key,
            nonce,
            b"en-tete-associee".to_vec(),
            b"mot de passe tres secret".to_vec(),
        )
    }

    #[test]
    fn aller_retour_restitue_le_clair() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        assert_ne!(chiffre, clair);
        assert_eq!(chiffre.len(), clair.len() + TAG_LEN);
        assert_eq!(open(&key, &nonce, &aad, &chiffre).unwrap(), clair);
    }

    #[test]
    fn un_octet_modifie_est_detecte() {
        let (key, nonce, aad, clair) = fixture();
        let mut chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        chiffre[0] ^= 0x01;
        assert_eq!(
            open(&key, &nonce, &aad, &chiffre),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn un_tag_modifie_est_detecte() {
        let (key, nonce, aad, clair) = fixture();
        let mut chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        let dernier = chiffre.len() - 1;
        chiffre[dernier] ^= 0x01;
        assert_eq!(
            open(&key, &nonce, &aad, &chiffre),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn un_aad_different_est_rejete() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        assert_eq!(
            open(&key, &nonce, b"autre-en-tete", &chiffre),
            Err(Error::IntegrityFailure),
            "l'AAD n'est pas réellement liée au texte chiffré"
        );
    }

    #[test]
    fn une_cle_differente_est_rejetee() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        let autre = random_key(&mut TestRng::new(99));
        assert_eq!(
            open(&autre, &nonce, &aad, &chiffre),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn un_nonce_different_est_rejete() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        let mut autre = nonce;
        autre[0] ^= 0xFF;
        assert_eq!(
            open(&key, &autre, &aad, &chiffre),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn deux_nonces_donnent_deux_textes_chiffres() {
        let (key, nonce, aad, clair) = fixture();
        let mut autre = nonce;
        autre[23] ^= 0x01;
        assert_ne!(
            seal(&key, &nonce, &aad, &clair).unwrap(),
            seal(&key, &autre, &aad, &clair).unwrap()
        );
    }

    #[test]
    fn texte_chiffre_trop_court_est_rejete() {
        let (key, nonce, aad, _) = fixture();
        assert_eq!(
            open(&key, &nonce, &aad, &[0u8; 4]),
            Err(Error::IntegrityFailure)
        );
        assert_eq!(open(&key, &nonce, &aad, &[]), Err(Error::IntegrityFailure));
    }

    #[test]
    fn clair_vide_est_accepte() {
        let (key, nonce, aad, _) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &[]).unwrap();
        assert_eq!(chiffre.len(), TAG_LEN);
        assert_eq!(
            open(&key, &nonce, &aad, &chiffre).unwrap(),
            Vec::<u8>::new()
        );
    }
}
