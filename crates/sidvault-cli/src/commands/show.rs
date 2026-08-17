//! `sidvault show <sélecteur>` — une entrée. Le mot de passe part au
//! presse-papiers par défaut ; `--afficher` l'imprime.

use sidvault_core::totp::{seconds_remaining, totp_code};
use sidvault_core::UnlockedVault;

use crate::errors::CliError;
use crate::selector;

/// Code TOTP courant et secondes restantes avant son expiration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpDisplay {
    /// Code à l'instant demandé.
    pub code: String,
    /// Secondes restantes avant le prochain code.
    pub seconds_remaining: u32,
}

/// Contenu d'une entrée, prêt à être affiché ou copié.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownEntry {
    /// Titre affiché.
    pub title: String,
    /// Nom d'utilisateur.
    pub username: Option<String>,
    /// URLs associées.
    pub urls: Vec<String>,
    /// Note libre.
    pub note: Option<String>,
    /// Mot de passe, si l'entrée en porte un.
    pub password: Option<String>,
    /// Code TOTP courant, si l'entrée porte un générateur.
    pub totp: Option<TotpDisplay>,
}

/// Résout le sélecteur et déchiffre le corps de l'entrée trouvée.
pub fn show(
    vault: &UnlockedVault,
    selector_str: &str,
    now_unix_secs: i64,
) -> Result<ShownEntry, CliError> {
    let meta = selector::resolve(vault.list(), selector_str)?;
    let secret = vault.reveal(&meta.id)?;

    let totp = match &secret.totp {
        None => None,
        Some(cfg) => Some(TotpDisplay {
            code: totp_code(cfg, now_unix_secs)?,
            seconds_remaining: seconds_remaining(cfg, now_unix_secs)?,
        }),
    };

    Ok(ShownEntry {
        title: meta.title.clone(),
        username: meta.username.clone(),
        urls: meta.urls.clone(),
        note: secret.note.clone(),
        password: secret.password.clone(),
        totp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::model::{
        EntryId, EntryKind, EntryMeta, EntrySecret, TotpAlgorithm, TotpConfig,
    };
    use sidvault_core::rng::TestRng;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn coffre_avec_une_entree(rng: &mut TestRng, avec_totp: bool) -> UnlockedVault {
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre de test", &[7u8; 32], params(), 0, rng).unwrap();
        let meta = EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: "Banque".to_owned(),
            urls: vec!["https://banque.example".to_owned()],
            username: Some("chris".to_owned()),
            folder: None,
            tags: vec![],
            created_at: 0,
            updated_at: 0,
        };
        let totp = avec_totp.then(|| TotpConfig {
            secret: b"12345678901234567890".to_vec(),
            digits: 6,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        });
        coffre
            .upsert(
                meta,
                &EntrySecret {
                    password: Some("correct-cheval".to_owned()),
                    note: Some("une note".to_owned()),
                    totp,
                },
                0,
                rng,
            )
            .unwrap();
        coffre
    }

    #[test]
    fn affiche_une_entree_sans_totp() {
        let mut rng = TestRng::new(1);
        let coffre = coffre_avec_une_entree(&mut rng, false);
        let resultat = show(&coffre, "Banque", 1_000).unwrap();
        assert_eq!(resultat.title, "Banque");
        assert_eq!(resultat.password.as_deref(), Some("correct-cheval"));
        assert_eq!(resultat.note.as_deref(), Some("une note"));
        assert!(resultat.totp.is_none());
    }

    #[test]
    fn affiche_le_code_totp_courant() {
        let mut rng = TestRng::new(2);
        let coffre = coffre_avec_une_entree(&mut rng, true);
        // Vecteur RFC 6238 à t = 59 : code attendu "94287082" tronqué à 6
        // chiffres, soit ses six derniers caractères ("287082").
        let resultat = show(&coffre, "Banque", 59).unwrap();
        let totp = resultat.totp.expect("un code TOTP attendu");
        assert_eq!(totp.code, "287082");
        assert_eq!(totp.seconds_remaining, 1);
    }

    #[test]
    fn selecteur_introuvable_est_signale() {
        let mut rng = TestRng::new(3);
        let coffre = coffre_avec_une_entree(&mut rng, false);
        assert!(matches!(
            show(&coffre, "inexistant", 0),
            Err(CliError::SelectorNotFound(_))
        ));
    }
}
