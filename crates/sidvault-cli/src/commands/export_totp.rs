//! `sidvault export-totp` — réunit toutes les entrées TOTP du coffre pour un
//! feuillet de secours, réimprimable à tout moment, qui reconfigure une
//! application d'authentification tierce (`docs/totp-export-spec.md`).
//!
//! Comme `commands::show::show`, cette fonction est pure et testable sans
//! terminal ni fenêtre : `src/bin/sidvault.rs` s'occupe seul de l'affichage
//! (encodage QR, mise en page, fenêtre native).

use sidvault_core::totp::build_otpauth_uri;
use sidvault_core::UnlockedVault;

use crate::errors::CliError;

/// Titre et URI `otpauth://` d'une entrée TOTP du coffre, prêts à être
/// encodés en code QR par l'appelant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeTotpExport {
    /// Titre affiché sur le feuillet — le même que `sidvault list`, jamais
    /// un secret.
    pub titre: String,
    /// URI `otpauth://totp/...` complète, secret au même titre que le
    /// générateur TOTP dont elle est issue.
    pub uri: String,
}

/// Réunit toutes les entrées TOTP du coffre, dans l'ordre de `vault.list()`.
///
/// Ne filtre ni par dossier ni par entrée précise : `docs/totp-export-spec.md`
/// §3 exclut délibérément la sélection partielle de cette première version —
/// toutes les entrées TOTP sortent ensemble, ou aucune (coffre vide de ce
/// point de vue, ce que l'appelant traite comme un cas normal, pas une
/// erreur).
pub fn collecter_entrees_totp(vault: &UnlockedVault) -> Result<Vec<EntreeTotpExport>, CliError> {
    let mut sortie = Vec::new();
    for meta in vault.list() {
        let secret = vault.reveal(&meta.id)?;
        if let Some(config) = &secret.totp {
            sortie.push(EntreeTotpExport {
                titre: meta.title.clone(),
                uri: build_otpauth_uri(&meta.title, config),
            });
        }
    }
    Ok(sortie)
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

    fn ajouter_entree(coffre: &mut UnlockedVault, rng: &mut TestRng, titre: &str, avec_totp: bool) {
        let meta = EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: titre.to_owned(),
            urls: vec![],
            username: None,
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
                    password: None,
                    note: None,
                    totp,
                },
                0,
                rng,
            )
            .unwrap();
    }

    #[test]
    fn un_coffre_sans_entree_totp_ne_rend_aucune_entree() {
        let mut rng = TestRng::new(1);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp de test", &[1u8; 32], params(), 0, &mut rng).unwrap();
        ajouter_entree(&mut coffre, &mut rng, "Sans TOTP", false);

        let entrees = collecter_entrees_totp(&coffre).unwrap();
        assert!(entrees.is_empty());
    }

    #[test]
    fn un_coffre_vide_ne_rend_aucune_entree() {
        let mut rng = TestRng::new(4);
        let (coffre, _) =
            UnlockedVault::create(b"mdp de test", &[4u8; 32], params(), 0, &mut rng).unwrap();
        assert!(collecter_entrees_totp(&coffre).unwrap().is_empty());
    }

    #[test]
    fn seules_les_entrees_totp_apparaissent_parmi_les_autres() {
        let mut rng = TestRng::new(2);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp de test", &[2u8; 32], params(), 0, &mut rng).unwrap();
        ajouter_entree(&mut coffre, &mut rng, "Banque", false);
        ajouter_entree(&mut coffre, &mut rng, "Messagerie", true);
        ajouter_entree(&mut coffre, &mut rng, "Forum", false);
        ajouter_entree(&mut coffre, &mut rng, "Travail", true);

        let entrees = collecter_entrees_totp(&coffre).unwrap();
        let titres: Vec<&str> = entrees.iter().map(|e| e.titre.as_str()).collect();
        assert_eq!(titres, vec!["Messagerie", "Travail"]);
        for entree in &entrees {
            assert!(entree.uri.starts_with("otpauth://totp/"), "{}", entree.uri);
            assert!(entree.uri.contains("secret="));
        }
    }

    #[test]
    fn l_uri_produite_se_relit_par_parse_otpauth_uri() {
        use sidvault_core::totp::parse_otpauth_uri;

        let mut rng = TestRng::new(3);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp de test", &[3u8; 32], params(), 0, &mut rng).unwrap();
        ajouter_entree(&mut coffre, &mut rng, "Espace & Nom", true);

        let entrees = collecter_entrees_totp(&coffre).unwrap();
        assert_eq!(entrees.len(), 1);
        let (etiquette, config) = parse_otpauth_uri(&entrees[0].uri).unwrap();
        assert_eq!(etiquette, "Espace%20%26%20Nom");
        assert_eq!(config.digits, 6);
        assert_eq!(config.algorithm, TotpAlgorithm::Sha1);
    }
}
