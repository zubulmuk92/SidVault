//! Assemble une entrée à partir de valeurs déjà saisies.
//!
//! Séparé de la lecture au clavier (`commands::add`, `commands::edit`) pour
//! rester testable sans terminal : ces fonctions ne prennent que des
//! `String`/`Option<String>` déjà obtenus, jamais un flux d'entrée.

use sidvault_core::model::{EntryId, EntryKind, EntryMeta, EntrySecret, TotpAlgorithm, TotpConfig};
use sidvault_core::totp::{decode_base32_secret, parse_otpauth_uri};

use crate::errors::CliError;

/// Valeurs déjà résolues pour une entrée, prêtes à être assemblées.
///
/// Une chaîne vide (après suppression des espaces) équivaut à une absence :
/// c'est ce qui permet à `add` d'utiliser directement la saisie brute de
/// l'utilisateur sans lui imposer de convention spéciale pour « rien ».
#[derive(Debug, Clone, Default)]
pub struct EntryFields {
    /// Titre affiché. Ne peut pas être vide.
    pub title: String,
    /// Nom d'utilisateur, vide pour « aucun ».
    pub username: String,
    /// URL associée, vide pour « aucune ».
    pub url: String,
    /// Mot de passe en clair.
    pub password: String,
    /// Note libre, vide pour « aucune ».
    pub note: String,
    /// Secret TOTP tel que saisi — Base32 nu ou URI `otpauth://` — vide pour
    /// « aucun générateur ».
    pub totp_secret: String,
}

fn non_vide(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_owned())
    }
}

/// Décode un secret TOTP saisi, sous forme Base32 nue ou d'URI `otpauth://`.
pub fn parse_totp_field(raw: &str) -> Result<TotpConfig, CliError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("otpauth://") {
        let (_, config) = parse_otpauth_uri(trimmed).map_err(|_| CliError::InvalidTotpSecret)?;
        Ok(config)
    } else {
        let mut decode = decode_base32_secret(trimmed).map_err(|_| CliError::InvalidTotpSecret)?;
        // Le tampon décodé sort de son enveloppe `Zeroizing` sans être
        // copié : `TotpConfig` porte lui-même son secret et l'efface à sa
        // propre destruction (`ZeroizeOnDrop`).
        let secret = std::mem::take(&mut *decode);
        Ok(TotpConfig {
            secret,
            digits: 6,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        })
    }
}

/// Assemble les métadonnées et le secret d'une entrée depuis des champs
/// déjà résolus.
///
/// `kind` est fourni par l'appelant, jamais déduit : `commands::add` crée
/// toujours `EntryKind::Login` (seul type que ce formulaire construit), mais
/// `commands::edit` doit reconduire le type de l'entrée modifiée. Une
/// version antérieure fixait `EntryKind::Login` en dur ici, ce qui
/// reclassait silencieusement en `Login` toute entrée `SecureNote` ou
/// `CryptoWallet` passée par `sidvault edit` — une entrée de portefeuille
/// éditée une seule fois aurait perdu son type sans qu'aucun message ne le
/// signale.
pub fn assemble(
    fields: EntryFields,
    kind: EntryKind,
    id: EntryId,
    created_at: i64,
    updated_at: i64,
) -> Result<(EntryMeta, EntrySecret), CliError> {
    let title = non_vide(&fields.title).ok_or(CliError::EmptyTitle)?;

    let totp = match non_vide(&fields.totp_secret) {
        None => None,
        Some(raw) => Some(parse_totp_field(&raw)?),
    };

    let meta = EntryMeta {
        id,
        kind,
        title,
        urls: non_vide(&fields.url).into_iter().collect(),
        username: non_vide(&fields.username),
        folder: None,
        tags: vec![],
        created_at,
        updated_at,
    };
    let secret = EntrySecret {
        password: Some(fields.password),
        note: non_vide(&fields.note),
        totp,
    };
    Ok((meta, secret))
}

/// Valeurs déjà résolues pour un portefeuille crypto.
///
/// Distinct de [`EntryFields`] plutôt que d'y ajouter des champs qui
/// n'auraient de sens pour aucun autre type : ni mot de passe, ni URL, ni
/// générateur TOTP n'ont leur place ici, et un champ optionnel de plus dans
/// `EntryFields` serait une combinaison de plus à considérer pour `Login`.
#[derive(Debug, Clone, Default)]
pub struct WalletFields {
    /// Titre affiché. Ne peut pas être vide.
    pub title: String,
    /// Adresse publique du portefeuille — **pas un secret**, rangée dans
    /// `EntryMeta::username` comme un identifiant de connexion ordinaire.
    /// Vide pour « aucune » (une entrée créée avant que l'adresse ne soit
    /// connue, par exemple).
    pub address: String,
    /// Note libre, vide pour « aucune ».
    pub note: String,
}

/// Assemble les métadonnées et le secret d'un portefeuille crypto depuis des
/// champs déjà résolus.
///
/// Ne porte jamais la phrase mnémonique : voir `sidvault_core::wallet_seed`,
/// stockée à part par l'appelant.
pub fn assemble_wallet(
    fields: WalletFields,
    id: EntryId,
    created_at: i64,
    updated_at: i64,
) -> Result<(EntryMeta, EntrySecret), CliError> {
    let title = non_vide(&fields.title).ok_or(CliError::EmptyTitle)?;

    let meta = EntryMeta {
        id,
        kind: EntryKind::CryptoWallet,
        title,
        urls: vec![],
        username: non_vide(&fields.address),
        folder: None,
        tags: vec![],
        created_at,
        updated_at,
    };
    let secret = EntrySecret {
        password: None,
        note: non_vide(&fields.note),
        totp: None,
    };
    Ok((meta, secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::rng::TestRng;

    fn id() -> EntryId {
        EntryId::generate(&mut TestRng::new(1))
    }

    fn base_fields() -> EntryFields {
        EntryFields {
            title: "Banque".to_owned(),
            username: "chris".to_owned(),
            url: "https://banque.example".to_owned(),
            password: "correct-cheval".to_owned(),
            note: String::new(),
            totp_secret: String::new(),
        }
    }

    #[test]
    fn assemble_une_entree_complete() {
        let (meta, secret) = assemble(base_fields(), EntryKind::Login, id(), 10, 10).unwrap();
        assert_eq!(meta.title, "Banque");
        assert_eq!(meta.username.as_deref(), Some("chris"));
        assert_eq!(meta.urls, vec!["https://banque.example".to_owned()]);
        assert_eq!(secret.password.as_deref(), Some("correct-cheval"));
        assert!(secret.note.is_none());
        assert!(secret.totp.is_none());
    }

    #[test]
    fn titre_vide_est_refuse() {
        let mut champs = base_fields();
        champs.title = "   ".to_owned();
        assert!(matches!(
            assemble(champs, EntryKind::Login, id(), 0, 0),
            Err(CliError::EmptyTitle)
        ));

        let mut champs_vide = base_fields();
        champs_vide.title = String::new();
        assert!(matches!(
            assemble(champs_vide, EntryKind::Login, id(), 0, 0),
            Err(CliError::EmptyTitle)
        ));
    }

    #[test]
    fn champs_vides_deviennent_absents() {
        let mut champs = base_fields();
        champs.username = "   ".to_owned();
        champs.url = String::new();
        champs.note = "  ".to_owned();
        let (meta, secret) = assemble(champs, EntryKind::Login, id(), 0, 0).unwrap();
        assert!(meta.username.is_none());
        assert!(meta.urls.is_empty());
        assert!(secret.note.is_none());
    }

    #[test]
    fn secret_totp_base32_est_decode() {
        let mut champs = base_fields();
        // "12345678901234567890" en Base32 — même vecteur que
        // `sidvault_core::totp`.
        champs.totp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned();
        let (_, secret) = assemble(champs, EntryKind::Login, id(), 0, 0).unwrap();
        let totp = secret.totp.clone().expect("un générateur TOTP attendu");
        assert_eq!(totp.secret, b"12345678901234567890".to_vec());
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.period_secs, 30);
    }

    #[test]
    fn secret_totp_uri_otpauth_est_decode() {
        let mut champs = base_fields();
        champs.totp_secret =
            "otpauth://totp/Exemple?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60"
                .to_owned();
        let (_, secret) = assemble(champs, EntryKind::Login, id(), 0, 0).unwrap();
        let totp = secret.totp.clone().expect("un générateur TOTP attendu");
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period_secs, 60);
    }

    #[test]
    fn secret_totp_invalide_est_refuse() {
        let mut champs = base_fields();
        champs.totp_secret = "!!! pas du base32 !!!".to_owned();
        assert!(matches!(
            assemble(champs, EntryKind::Login, id(), 0, 0),
            Err(CliError::InvalidTotpSecret)
        ));
    }

    fn champs_portefeuille() -> WalletFields {
        WalletFields {
            title: "Portefeuille principal".to_owned(),
            address: "bc1qexempleadressepublique".to_owned(),
            note: "compte froid".to_owned(),
        }
    }

    #[test]
    fn assemble_wallet_produit_un_portefeuille_crypto() {
        let (meta, secret) = assemble_wallet(champs_portefeuille(), id(), 10, 10).unwrap();
        assert_eq!(meta.kind, EntryKind::CryptoWallet);
        assert_eq!(meta.title, "Portefeuille principal");
        assert_eq!(meta.username.as_deref(), Some("bc1qexempleadressepublique"));
        assert!(meta.urls.is_empty());
        assert!(secret.password.is_none());
        assert!(secret.totp.is_none());
        assert_eq!(secret.note.as_deref(), Some("compte froid"));
    }

    #[test]
    fn assemble_wallet_titre_vide_est_refuse() {
        let mut champs = champs_portefeuille();
        champs.title = "   ".to_owned();
        assert!(matches!(
            assemble_wallet(champs, id(), 0, 0),
            Err(CliError::EmptyTitle)
        ));
    }

    #[test]
    fn assemble_wallet_adresse_vide_devient_absente() {
        let mut champs = champs_portefeuille();
        champs.address = String::new();
        let (meta, _) = assemble_wallet(champs, id(), 0, 0).unwrap();
        assert!(meta.username.is_none());
    }
}
