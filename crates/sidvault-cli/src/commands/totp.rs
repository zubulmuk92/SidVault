//! `sidvault totp <sélecteur>` — code courant et secondes restantes.

use sidvault_core::totp::{seconds_remaining, totp_code};
use sidvault_core::UnlockedVault;

use crate::errors::CliError;
use crate::selector;

/// Code TOTP courant d'une entrée et secondes restantes avant expiration.
pub fn current(
    vault: &UnlockedVault,
    selector_str: &str,
    now_unix_secs: i64,
) -> Result<(String, u32), CliError> {
    let meta = selector::resolve(vault.list(), selector_str)?;
    let secret = vault.reveal(&meta.id)?;
    let config = secret.totp.clone().ok_or(CliError::NoTotp)?;
    let code = totp_code(&config, now_unix_secs)?;
    let restant = seconds_remaining(&config, now_unix_secs)?;
    Ok((code, restant))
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

    #[test]
    fn code_totp_correspond_au_vecteur_rfc() {
        let mut rng = TestRng::new(1);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, &mut rng).unwrap();
        let meta = EntryMeta {
            id: EntryId::generate(&mut rng),
            kind: EntryKind::Login,
            title: "Service".to_owned(),
            urls: vec![],
            username: None,
            folder: None,
            tags: vec![],
            created_at: 0,
            updated_at: 0,
        };
        coffre
            .upsert(
                meta,
                &EntrySecret {
                    password: Some("x".to_owned()),
                    note: None,
                    totp: Some(TotpConfig {
                        secret: b"12345678901234567890".to_vec(),
                        digits: 8,
                        period_secs: 30,
                        algorithm: TotpAlgorithm::Sha1,
                    }),
                },
                0,
                &mut rng,
            )
            .unwrap();

        let (code, restant) = current(&coffre, "Service", 59).unwrap();
        assert_eq!(code, "94287082");
        assert_eq!(restant, 1);
    }

    #[test]
    fn absence_de_generateur_est_signalee() {
        let mut rng = TestRng::new(2);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, &mut rng).unwrap();
        let meta = EntryMeta {
            id: EntryId::generate(&mut rng),
            kind: EntryKind::Login,
            title: "Sans TOTP".to_owned(),
            urls: vec![],
            username: None,
            folder: None,
            tags: vec![],
            created_at: 0,
            updated_at: 0,
        };
        coffre
            .upsert(
                meta,
                &EntrySecret {
                    password: Some("x".to_owned()),
                    note: None,
                    totp: None,
                },
                0,
                &mut rng,
            )
            .unwrap();

        assert!(matches!(
            current(&coffre, "Sans TOTP", 0),
            Err(CliError::NoTotp)
        ));
    }
}
