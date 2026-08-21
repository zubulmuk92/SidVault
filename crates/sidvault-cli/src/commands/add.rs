//! `sidvault add` — ajoute une entrée à partir de champs déjà résolus.

use sidvault_core::model::{EntryId, EntryKind};
use sidvault_core::rng::Rng;
use sidvault_core::UnlockedVault;

use crate::entry_input::{self, EntryFields};
use crate::errors::CliError;

/// Ajoute une nouvelle entrée au coffre et renvoie son identifiant.
pub fn add(
    vault: &mut UnlockedVault,
    fields: EntryFields,
    now_ms: i64,
    rng: &mut impl Rng,
) -> Result<EntryId, CliError> {
    let id = EntryId::generate(rng);
    let (meta, secret) = entry_input::assemble(fields, EntryKind::Login, id, now_ms, now_ms)?;
    vault.upsert(meta, &secret, now_ms, rng)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn champs() -> EntryFields {
        EntryFields {
            title: "Courriel".to_owned(),
            username: "chris@exemple.test".to_owned(),
            url: String::new(),
            password: "un-mot-de-passe-genere".to_owned(),
            note: String::new(),
            totp_secret: String::new(),
        }
    }

    #[test]
    fn ajouter_une_entree_la_rend_listable_et_revelable() {
        let mut rng = TestRng::new(1);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, &mut rng).unwrap();

        let id = add(&mut coffre, champs(), 1_000, &mut rng).unwrap();

        assert_eq!(coffre.list().len(), 1);
        assert_eq!(coffre.list()[0].id, id);
        assert_eq!(coffre.list()[0].title, "Courriel");
        assert_eq!(
            coffre.reveal(&id).unwrap().password.as_deref(),
            Some("un-mot-de-passe-genere")
        );
    }

    #[test]
    fn titre_vide_n_ajoute_rien() {
        let mut rng = TestRng::new(2);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, &mut rng).unwrap();

        let mut champs_invalides = champs();
        champs_invalides.title = String::new();
        assert!(add(&mut coffre, champs_invalides, 0, &mut rng).is_err());
        assert!(coffre.list().is_empty());
    }
}
