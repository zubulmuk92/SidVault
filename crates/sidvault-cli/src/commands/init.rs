//! `sidvault init` — création du coffre.
//!
//! Séquence (`docs/j2a-spec.md` §6.5, adaptée au mode direct) : générer le
//! fichier-clé et la clé de récupération, les tenir en mémoire, présenter le
//! kit de récupération, exiger une confirmation explicite tapée par
//! l'utilisateur, et écrire seulement alors. Tant que la confirmation n'est
//! pas donnée, **rien n'est écrit sur disque** — pas même le fichier-clé.

use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::recovery::RecoveryKey;
use sidvault_core::rng::Rng;
use sidvault_core::UnlockedVault;

use crate::errors::CliError;
use crate::keyfile;
use crate::paths::VaultPaths;
use crate::vault_ops;

/// Phrase à taper exactement pour confirmer la création.
pub const CONFIRMATION_TOKEN: &str = "OUI JE CONFIRME";

/// Coffre préparé en mémoire, prêt à être confirmé puis écrit.
pub struct PreparedVault {
    /// Coffre déverrouillé, encore jamais sérialisé sur disque.
    pub vault: UnlockedVault,
    /// Clé de récupération — n'est jamais relisible une fois cette valeur
    /// perdue (`sidvault_core` ne la conserve que sous forme dérivée).
    pub recovery_key: RecoveryKey,
    /// Octets du fichier-clé, pas encore écrits.
    pub keyfile_bytes: [u8; keyfile::KEYFILE_LEN],
}

/// Prépare un coffre neuf en mémoire : keyslots mot de passe + fichier-clé
/// et récupération, sans toucher au disque.
pub fn prepare(
    master_password: &[u8],
    argon2: Argon2Params,
    now_ms: i64,
    rng: &mut impl Rng,
) -> Result<PreparedVault, CliError> {
    let keyfile_bytes = keyfile::generate();
    let (vault, recovery_key) =
        UnlockedVault::create(master_password, &keyfile_bytes, argon2, now_ms, rng)?;
    Ok(PreparedVault {
        vault,
        recovery_key,
        keyfile_bytes,
    })
}

/// Le jeton de confirmation saisi correspond-il ?
///
/// Fonction pure, séparée de la lecture au clavier : c'est elle que les
/// tests exercent, jamais une invite réelle.
pub fn confirmation_matches(input: &str) -> bool {
    input.trim() == CONFIRMATION_TOKEN
}

/// Écrit le fichier-clé puis le coffre, une fois la confirmation obtenue.
///
/// Refuse d'écrire si un coffre existe déjà à cet emplacement : `init` ne
/// remplace jamais un coffre existant.
pub fn commit(
    paths: &VaultPaths,
    mut prepared: PreparedVault,
    rng: &mut impl Rng,
) -> Result<Argon2Params, CliError> {
    if paths.vault().exists() {
        return Err(CliError::VaultAlreadyExists(paths.vault().to_path_buf()));
    }
    keyfile::write_new(paths.keyfile(), &prepared.keyfile_bytes)?;
    vault_ops::save_new(
        paths.vault(),
        &paths.backups_dir(),
        &mut prepared.vault,
        rng,
    )?;
    Ok(argon2_of(&prepared.vault))
}

/// Récupère les paramètres Argon2 réellement inscrits dans le coffre, pour
/// affichage — le premier keyslot (mot de passe + fichier-clé) les porte.
fn argon2_of(vault: &UnlockedVault) -> Argon2Params {
    vault
        .keyslots()
        .into_iter()
        .find_map(|k| k.argon2)
        .expect("un coffre fraîchement créé porte un keyslot mot de passe + fichier-clé")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::keyslot::Credentials;
    use sidvault_core::rng::TestRng;
    use sidvault_core::LockedVault;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    #[test]
    fn jeton_de_confirmation_exact_est_accepte() {
        assert!(confirmation_matches("OUI JE CONFIRME"));
        assert!(confirmation_matches("  OUI JE CONFIRME  "));
    }

    #[test]
    fn jeton_incorrect_est_refuse() {
        assert!(!confirmation_matches("oui je confirme"));
        assert!(!confirmation_matches("oui"));
        assert!(!confirmation_matches(""));
    }

    #[test]
    fn preparation_ne_touche_pas_le_disque() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let mut rng = TestRng::new(1);
        let _ = prepare(b"mot de passe maitre", params(), 0, &mut rng).unwrap();
        assert!(!vault_path.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn commit_ecrit_le_fichier_cle_et_le_coffre_ouvrables() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::resolve(
            Some(dir.path().join("vault.svault")),
            Some(dir.path().join("vault.keyfile")),
        )
        .unwrap();
        let mut rng = TestRng::new(2);
        let prepared = prepare(b"mot de passe maitre du test", params(), 0, &mut rng).unwrap();
        let mdp = b"mot de passe maitre du test".to_vec();

        let argon2 = commit(&paths, prepared, &mut rng).unwrap();
        assert_eq!(argon2, params());

        let octets = std::fs::read(paths.vault()).unwrap();
        let cle = std::fs::read(paths.keyfile()).unwrap();
        LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::PasswordKeyfile {
                password: &mdp,
                keyfile: &cle,
            })
            .unwrap();
    }

    #[test]
    fn commit_refuse_d_ecraser_un_coffre_existant() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::resolve(
            Some(dir.path().join("vault.svault")),
            Some(dir.path().join("vault.keyfile")),
        )
        .unwrap();
        std::fs::write(paths.vault(), b"deja la").unwrap();

        let mut rng = TestRng::new(3);
        let prepared = prepare(b"mdp", params(), 0, &mut rng).unwrap();
        assert!(matches!(
            commit(&paths, prepared, &mut rng),
            Err(CliError::VaultAlreadyExists(_))
        ));
        assert_eq!(std::fs::read(paths.vault()).unwrap(), b"deja la");
    }
}
