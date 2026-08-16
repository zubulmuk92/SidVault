//! Entrées du coffre : métadonnées indexées et corps secret.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use super::ids::{EntryId, VaultId};

/// Nature d'une entrée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    /// Identifiant de connexion à un site ou service.
    Login,
    /// Note sécurisée libre.
    SecureNote,
}

/// Métadonnées d'une entrée : ce qui vit dans l'index.
///
/// L'index est déchiffré en bloc à l'ouverture du coffre, la recherche
/// instantanée l'exigeant. Ces champs sont donc en mémoire dès le
/// déverrouillage — aucun secret ne doit y figurer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMeta {
    /// Identifiant stable de l'entrée.
    pub id: EntryId,
    /// Nature de l'entrée.
    pub kind: EntryKind,
    /// Titre affiché.
    pub title: String,
    /// URLs associées, servant à la correspondance d'origine.
    pub urls: Vec<String>,
    /// Nom d'utilisateur, exposé aux clients pour départager plusieurs
    /// comptes sur un même site sans révéler de secret.
    pub username: Option<String>,
    /// Dossier de rangement.
    pub folder: Option<String>,
    /// Étiquettes libres.
    pub tags: Vec<String>,
    /// Date de création, en millisecondes Unix, fournie par l'appelant.
    pub created_at: i64,
    /// Date de dernière modification, en millisecondes Unix.
    pub updated_at: i64,
}

/// Fonction de condensation d'un générateur TOTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    /// SHA-1, valeur par défaut de la RFC 6238 et de tous les émetteurs courants.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

/// Paramètres d'un générateur TOTP.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    /// Secret partagé, déjà décodé depuis sa représentation Base32.
    pub secret: Vec<u8>,
    /// Nombre de chiffres du code, 6 ou 8.
    #[zeroize(skip)]
    pub digits: u8,
    /// Durée d'un pas, en secondes, généralement 30.
    #[zeroize(skip)]
    pub period_secs: u32,
    /// Fonction de condensation.
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
}

impl core::fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Corps secret d'une entrée : chiffré individuellement, déchiffré à la demande.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EntrySecret {
    /// Mot de passe, pour une entrée de type `Login`.
    pub password: Option<String>,
    /// Contenu libre, pour une entrée de type `SecureNote`.
    pub note: Option<String>,
    /// Générateur TOTP associé.
    pub totp: Option<TotpConfig>,
}

impl core::fmt::Debug for EntrySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntrySecret")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("note", &self.note.as_ref().map(|_| "[REDACTED]"))
            .field("totp", &self.totp)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;

    fn exemple() -> (EntryMeta, EntrySecret) {
        let mut rng = TestRng::new(1);
        let meta = EntryMeta {
            id: EntryId::generate(&mut rng),
            kind: EntryKind::Login,
            title: "Banque".to_owned(),
            urls: vec!["https://banque.example".to_owned()],
            username: Some("chris".to_owned()),
            folder: Some("Finance".to_owned()),
            tags: vec!["important".to_owned()],
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_000,
        };
        let secret = EntrySecret {
            password: Some("correct-cheval-batterie-agrafe".to_owned()),
            note: None,
            totp: Some(TotpConfig {
                secret: b"12345678901234567890".to_vec(),
                digits: 6,
                period_secs: 30,
                algorithm: TotpAlgorithm::Sha1,
            }),
        };
        (meta, secret)
    }

    #[test]
    fn metadonnees_font_un_aller_retour_cbor() {
        let (meta, _) = exemple();
        let mut octets = Vec::new();
        ciborium::into_writer(&meta, &mut octets).unwrap();
        let relu: EntryMeta = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(relu, meta);
    }

    #[test]
    fn secret_fait_un_aller_retour_cbor() {
        let (_, secret) = exemple();
        let mut octets = Vec::new();
        ciborium::into_writer(&secret, &mut octets).unwrap();
        let relu: EntrySecret = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(relu, secret);
    }

    #[test]
    fn debug_du_secret_ne_revele_rien() {
        let (_, secret) = exemple();
        let rendu = format!("{secret:?}");
        assert!(rendu.contains("REDACTED"), "rendu : {rendu}");
        assert!(!rendu.contains("cheval"), "le mot de passe a fuité : {rendu}");
        assert!(!rendu.contains("1234567890"), "le secret TOTP a fuité : {rendu}");
    }

    #[test]
    fn debug_des_metadonnees_reste_lisible() {
        // Les métadonnées ne sont pas des secrets : leur Debug doit rester
        // exploitable pour le diagnostic.
        let (meta, _) = exemple();
        let rendu = format!("{meta:?}");
        assert!(rendu.contains("Banque"), "rendu : {rendu}");
    }

    #[test]
    fn identifiants_generes_sont_distincts() {
        let mut rng = TestRng::new(7);
        let a = EntryId::generate(&mut rng);
        let b = EntryId::generate(&mut rng);
        assert_ne!(a, b);
        assert_eq!(a.as_bytes().len(), 16);
    }

    #[test]
    fn identifiants_font_un_aller_retour_binaire() {
        let mut rng = TestRng::new(8);
        let id = EntryId::generate(&mut rng);
        assert_eq!(EntryId::from_bytes(*id.as_bytes()), id);

        let vid = VaultId::generate(&mut rng);
        assert_eq!(VaultId::from_bytes(*vid.as_bytes()), vid);
        assert_eq!(vid.as_bytes().len(), 32);
    }

    #[test]
    fn le_secret_est_efface_a_la_destruction() {
        // On vérifie que le type porte bien ZeroizeOnDrop : sans lui, ce
        // code ne compilerait pas.
        fn exige_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let (_, secret) = exemple();
        exige_zeroize_on_drop(&secret);
    }
}
