//! Dérivation HKDF-SHA256, utilisée pour la clé de récupération et pour le
//! secret scellé par Windows Hello.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::secret::{Key, SecretBytes};

/// Étiquette de contexte de la dérivation de récupération.
///
/// Le suffixe de version permet de changer la dérivation dans un format
/// ultérieur sans ambiguïté.
pub const RECOVERY_INFO: &[u8] = b"sidvault-recovery-v1";

/// Étiquette de contexte de la dérivation du keyslot Windows Hello.
///
/// Distincte de [`RECOVERY_INFO`] : les deux secrets ont la même forme (32
/// octets aléatoires), et une étiquette commune ferait qu'un même secret,
/// placé par erreur dans l'autre rôle, ouvrirait le slot de l'autre type.
pub const HELLO_INFO: &[u8] = b"sidvault-hello-v1";

/// Applique HKDF-SHA256 (extraction puis expansion) et remplit `out`.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| Error::InvalidKdfParams)
}

/// Dérive la clé qui enveloppe la clé de coffre dans le keyslot de récupération.
///
/// La clé de récupération portant déjà 256 bits d'entropie, un KDF coûteux
/// serait sans effet : HKDF suffit et reste instantané (spec §4.4).
pub fn derive_from_recovery_key(recovery: &SecretBytes<32>, salt: &[u8; 32]) -> Result<Key> {
    let mut sortie = Key::zeroed();
    hkdf_sha256(recovery.expose(), salt, RECOVERY_INFO, sortie.expose_mut())?;
    Ok(sortie)
}

/// Dérive la clé qui enveloppe la clé de coffre dans un keyslot Windows Hello.
///
/// Même raisonnement que pour la récupération : le secret est tiré du CSPRNG
/// sur 256 bits, Argon2id n'ajouterait que de la latence au geste Hello.
pub fn derive_from_hello_secret(secret: &[u8], salt: &[u8; 32]) -> Result<Key> {
    let mut sortie = Key::zeroed();
    hkdf_sha256(secret, salt, HELLO_INFO, sortie.expose_mut())?;
    Ok(sortie)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Décode une chaîne hexadécimale de test.
    fn hex(s: &str) -> Vec<u8> {
        assert!(
            s.len().is_multiple_of(2),
            "chaîne hexadécimale de longueur impaire"
        );
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hexadécimal invalide"))
            .collect()
    }

    /// RFC 5869, appendice A.1 — cas de test 1, HKDF-SHA256.
    ///
    /// Ce vecteur vérifie que l'on appelle bien HKDF complet (extraction
    /// puis expansion) avec SHA-256, et que le sel et l'info sont
    /// réellement pris en compte. NE JAMAIS ajuster les constantes pour
    /// faire passer le test : c'est le code qui doit changer.
    #[test]
    fn rfc5869_cas_de_test_1() {
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let attendu = hex(concat!(
            "3cb25f25faacd57a90434f64d0362f2a",
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
            "34007208d5b887185865",
        ));
        assert_eq!(attendu.len(), 42);

        let mut obtenu = vec![0u8; 42];
        hkdf_sha256(&ikm, &salt, &info, &mut obtenu).unwrap();
        assert_eq!(obtenu, attendu);
    }

    #[test]
    fn un_sel_different_change_la_sortie() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        hkdf_sha256(b"ikm", b"sel-a", b"info", &mut a).unwrap();
        hkdf_sha256(b"ikm", b"sel-b", b"info", &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn une_info_differente_change_la_sortie() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        hkdf_sha256(b"ikm", b"sel", b"info-a", &mut a).unwrap();
        hkdf_sha256(b"ikm", b"sel", b"info-b", &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn derive_from_recovery_key_est_deterministe() {
        let recovery = SecretBytes::<32>::new([0x5A; 32]);
        let salt = [0x11u8; 32];
        assert_eq!(
            derive_from_recovery_key(&recovery, &salt).unwrap(),
            derive_from_recovery_key(&recovery, &salt).unwrap()
        );
    }

    #[test]
    fn derive_from_recovery_key_depend_de_la_cle_et_du_sel() {
        let a = SecretBytes::<32>::new([0x5A; 32]);
        let b = SecretBytes::<32>::new([0x5B; 32]);
        let sel1 = [0x11u8; 32];
        let sel2 = [0x22u8; 32];

        let k_a1 = derive_from_recovery_key(&a, &sel1).unwrap();
        let k_b1 = derive_from_recovery_key(&b, &sel1).unwrap();
        let k_a2 = derive_from_recovery_key(&a, &sel2).unwrap();

        assert_ne!(
            k_a1, k_b1,
            "la clé de récupération n'est pas prise en compte"
        );
        assert_ne!(k_a1, k_a2, "le sel n'est pas pris en compte");
    }

    #[test]
    fn sortie_trop_longue_est_rejetee() {
        // HKDF-SHA256 plafonne à 255 * 32 = 8160 octets.
        let mut trop = vec![0u8; 8161];
        assert!(hkdf_sha256(b"ikm", b"sel", b"info", &mut trop).is_err());
    }
}
