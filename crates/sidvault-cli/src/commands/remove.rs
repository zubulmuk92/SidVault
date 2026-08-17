//! `sidvault remove <sélecteur>` — supprime une entrée.
//!
//! La confirmation (`--oui`, ou une question posée dans le terminal) est
//! affaire de la couche interactive : cette fonction, elle, ne fait que la
//! suppression proprement dite, une fois la décision prise.

use sidvault_core::model::EntryId;
use sidvault_core::UnlockedVault;

use crate::errors::CliError;
use crate::selector;

/// Supprime l'entrée désignée par `selector_str` et renvoie son identifiant.
pub fn remove(vault: &mut UnlockedVault, selector_str: &str) -> Result<EntryId, CliError> {
    let id = selector::resolve(vault.list(), selector_str)?.id;
    vault.remove(&id)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::model::{EntryKind, EntryMeta, EntrySecret};
    use sidvault_core::rng::TestRng;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn coffre_avec_une_entree(rng: &mut TestRng) -> UnlockedVault {
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, rng).unwrap();
        let meta = EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: "A supprimer".to_owned(),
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
                rng,
            )
            .unwrap();
        coffre
    }

    #[test]
    fn suppression_retire_l_entree() {
        let mut rng = TestRng::new(1);
        let mut coffre = coffre_avec_une_entree(&mut rng);
        assert_eq!(coffre.list().len(), 1);

        let id = remove(&mut coffre, "A supprimer").unwrap();
        assert!(coffre.list().is_empty());
        assert!(coffre.reveal(&id).is_err());
    }

    #[test]
    fn selecteur_introuvable_ne_supprime_rien() {
        let mut rng = TestRng::new(2);
        let mut coffre = coffre_avec_une_entree(&mut rng);
        assert!(remove(&mut coffre, "inexistant").is_err());
        assert_eq!(coffre.list().len(), 1);
    }
}
