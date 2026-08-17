//! `sidvault edit <sélecteur>` — remplace le contenu d'une entrée existante.
//!
//! Le CLI (couche interactive, non testée ici) pré-remplit les invites avec
//! les valeurs actuelles ; cette fonction ne voit que le résultat déjà
//! résolu, exactement comme `commands::add`.

use sidvault_core::model::EntryId;
use sidvault_core::rng::Rng;
use sidvault_core::UnlockedVault;

use crate::entry_input::{self, EntryFields};
use crate::errors::CliError;
use crate::selector;

/// Remplace le contenu de l'entrée désignée par `selector_str`.
///
/// Conserve `created_at` de l'entrée d'origine ; `updated_at` est fixé par
/// `UnlockedVault::upsert` lui-même.
pub fn edit(
    vault: &mut UnlockedVault,
    selector_str: &str,
    fields: EntryFields,
    now_ms: i64,
    rng: &mut impl Rng,
) -> Result<EntryId, CliError> {
    let existante = selector::resolve(vault.list(), selector_str)?;
    let id = existante.id;
    let created_at = existante.created_at;

    let (meta, secret) = entry_input::assemble(fields, id, created_at, now_ms)?;
    vault.upsert(meta, &secret, now_ms, rng)?;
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

    fn coffre_avec_une_entree(rng: &mut TestRng) -> (UnlockedVault, EntryId) {
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, rng).unwrap();
        let id = EntryId::generate(rng);
        let meta = EntryMeta {
            id,
            kind: EntryKind::Login,
            title: "Ancien titre".to_owned(),
            urls: vec![],
            username: Some("ancien".to_owned()),
            folder: None,
            tags: vec![],
            created_at: 100,
            updated_at: 100,
        };
        coffre
            .upsert(
                meta,
                &EntrySecret {
                    password: Some("ancien-mdp".to_owned()),
                    note: None,
                    totp: None,
                },
                100,
                rng,
            )
            .unwrap();
        (coffre, id)
    }

    #[test]
    fn edition_remplace_le_contenu_sans_creer_de_doublon() {
        let mut rng = TestRng::new(1);
        let (mut coffre, id) = coffre_avec_une_entree(&mut rng);

        let nouveaux_champs = EntryFields {
            title: "Nouveau titre".to_owned(),
            username: "nouveau".to_owned(),
            url: String::new(),
            password: "nouveau-mdp".to_owned(),
            note: String::new(),
            totp_secret: String::new(),
        };
        let id_edite = edit(&mut coffre, "Ancien titre", nouveaux_champs, 500, &mut rng).unwrap();

        assert_eq!(id_edite, id, "l'identifiant doit être conservé");
        assert_eq!(coffre.list().len(), 1, "un doublon a été créé");
        assert_eq!(coffre.list()[0].title, "Nouveau titre");
        assert_eq!(
            coffre.list()[0].created_at,
            100,
            "la date de création a changé"
        );
        assert_eq!(coffre.list()[0].updated_at, 500);
        assert_eq!(
            coffre.reveal(&id).unwrap().password.as_deref(),
            Some("nouveau-mdp")
        );
    }

    #[test]
    fn selecteur_introuvable_n_edite_rien() {
        let mut rng = TestRng::new(2);
        let (mut coffre, _) = coffre_avec_une_entree(&mut rng);
        let champs = EntryFields {
            title: "X".to_owned(),
            ..Default::default()
        };
        assert!(edit(&mut coffre, "inexistant", champs, 0, &mut rng).is_err());
        assert_eq!(coffre.list()[0].title, "Ancien titre");
    }
}
