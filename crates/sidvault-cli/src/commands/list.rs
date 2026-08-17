//! `sidvault list` — titres, noms d'utilisateur, dossiers. Jamais un secret.

use sidvault_core::UnlockedVault;

use crate::selector::id_hex;

/// Une ligne de la liste : jamais de champ secret, par construction du type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    /// Identifiant hexadécimal complet.
    pub id: String,
    /// Titre affiché.
    pub title: String,
    /// Nom d'utilisateur, s'il y en a un.
    pub username: Option<String>,
    /// Dossier de rangement, s'il y en a un.
    pub folder: Option<String>,
}

/// Résume toutes les entrées du coffre, dans leur ordre de stockage.
pub fn summarize(vault: &UnlockedVault) -> Vec<EntrySummary> {
    vault
        .list()
        .iter()
        .map(|m| EntrySummary {
            id: id_hex(&m.id),
            title: m.title.clone(),
            username: m.username.clone(),
            folder: m.folder.clone(),
        })
        .collect()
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

    #[test]
    fn resume_ne_contient_jamais_de_mot_de_passe() {
        let mut rng = TestRng::new(1);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre de test", &[7u8; 32], params(), 0, &mut rng)
                .unwrap();
        let meta = EntryMeta {
            id: sidvault_core::model::EntryId::generate(&mut rng),
            kind: EntryKind::Login,
            title: "Banque".to_owned(),
            urls: vec![],
            username: Some("chris".to_owned()),
            folder: Some("Finance".to_owned()),
            tags: vec![],
            created_at: 0,
            updated_at: 0,
        };
        coffre
            .upsert(
                meta,
                &EntrySecret {
                    password: Some("secret-tres-sensible".to_owned()),
                    note: None,
                    totp: None,
                },
                0,
                &mut rng,
            )
            .unwrap();

        let resume = summarize(&coffre);
        assert_eq!(resume.len(), 1);
        assert_eq!(resume[0].title, "Banque");
        assert_eq!(resume[0].username.as_deref(), Some("chris"));
        assert_eq!(resume[0].folder.as_deref(), Some("Finance"));
        assert_eq!(resume[0].id.len(), 32, "identifiant hexadécimal complet");
    }
}
