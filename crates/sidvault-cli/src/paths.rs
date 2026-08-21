//! Emplacement du coffre sur le disque.
//!
//! Racine par défaut : `%LOCALAPPDATA%\SidVault\` (`docs/j2a-spec.md` §2.1).
//! **Jamais `%APPDATA%`** : ce dossier est répliqué par les profils
//! itinérants Active Directory et la redirection de dossiers en entreprise,
//! ce qui ferait vivre chaque coffre professionnel dans un espace
//! synchronisé — exactement le scénario à deux écrivains que ce projet
//! cherche à éviter, puisque ce CLI, à la différence de l'agent complet, ne
//! détecte aucune écriture concurrente.

use std::path::{Path, PathBuf};

use crate::errors::CliError;

/// Nom de fichier du coffre.
pub const VAULT_FILE_NAME: &str = "vault.svault";

/// Nom du dossier de rotation des sauvegardes.
pub const BACKUPS_DIR_NAME: &str = "backups";

/// Nom de fichier des graines de portefeuille crypto, à côté du coffre.
///
/// Fichier distinct du coffre principal, jamais lu par l'agent
/// (`sidvault_core::wallet_seed`) : la rotation des sauvegardes ne le touche
/// pas non plus, à dessein — une graine perdue avec le fichier courant ne
/// doit pas se retrouver disséminée dans un historique de sauvegardes que
/// personne n'audite.
pub const WALLET_SEEDS_FILE_NAME: &str = "vault.walletseeds";

/// Nom par défaut du fichier-clé, à côté du coffre.
///
/// **Écart assumé par rapport à `docs/design.md` §7.5** : la spécification
/// pipe (`docs/j2a-spec.md` §6.5) laisse délibérément le fichier-clé sans
/// emplacement par défaut, pour ne pas annuler sa fonction de poivre en le
/// rangeant à côté de ce qu'il protège. La consigne de ce jalon demande
/// explicitement un défaut « à côté du coffre » pour `--fichier-cle` ; ce
/// choix est donc fait ici en connaissance de cette tension, et documenté
/// dans le rapport de ce jalon plutôt que passé sous silence. Un utilisateur
/// soucieux de préserver la séparation des deux facteurs doit fournir
/// `--fichier-cle` avec un chemin sur un support distinct.
pub const DEFAULT_KEYFILE_NAME: &str = "vault.keyfile";

/// Chemins résolus pour une invocation du CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPaths {
    vault: PathBuf,
    keyfile: PathBuf,
}

impl VaultPaths {
    /// Résout les chemins à partir des overrides `--coffre` / `--fichier-cle`
    /// éventuels, et de `%LOCALAPPDATA%` sinon.
    pub fn resolve(
        vault_override: Option<PathBuf>,
        keyfile_override: Option<PathBuf>,
    ) -> Result<Self, CliError> {
        let vault = match vault_override {
            Some(chemin) => chemin,
            None => default_root()?.join(VAULT_FILE_NAME),
        };
        let keyfile = match keyfile_override {
            Some(chemin) => chemin,
            None => vault
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(DEFAULT_KEYFILE_NAME),
        };
        Ok(Self { vault, keyfile })
    }

    /// Chemin du fichier coffre.
    pub fn vault(&self) -> &Path {
        &self.vault
    }

    /// Chemin du fichier-clé.
    pub fn keyfile(&self) -> &Path {
        &self.keyfile
    }

    /// Dossier de rotation des sauvegardes, à côté du coffre.
    pub fn backups_dir(&self) -> PathBuf {
        self.vault
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(BACKUPS_DIR_NAME)
    }

    /// Fichier des graines de portefeuille crypto, à côté du coffre.
    pub fn wallet_seeds(&self) -> PathBuf {
        self.vault
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(WALLET_SEEDS_FILE_NAME)
    }
}

/// `%LOCALAPPDATA%\SidVault\`.
fn default_root() -> Result<PathBuf, CliError> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
        CliError::Io(
            "la variable d'environnement LOCALAPPDATA est absente ; précisez --coffre".to_owned(),
        )
    })?;
    Ok(PathBuf::from(base).join("SidVault"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaut_keyfile_est_a_cote_du_coffre() {
        let p = VaultPaths::resolve(Some(PathBuf::from(r"C:\r\vault.svault")), None).unwrap();
        assert_eq!(p.keyfile(), Path::new(r"C:\r\vault.keyfile"));
    }

    #[test]
    fn backups_dir_est_a_cote_du_coffre() {
        let p = VaultPaths::resolve(Some(PathBuf::from(r"C:\r\vault.svault")), None).unwrap();
        assert_eq!(p.backups_dir(), Path::new(r"C:\r\backups"));
    }

    #[test]
    fn wallet_seeds_est_a_cote_du_coffre() {
        let p = VaultPaths::resolve(Some(PathBuf::from(r"C:\r\vault.svault")), None).unwrap();
        assert_eq!(p.wallet_seeds(), Path::new(r"C:\r\vault.walletseeds"));
    }

    #[test]
    fn overrides_explicites_respectes() {
        let p = VaultPaths::resolve(
            Some(PathBuf::from(r"D:\ailleurs\v.svault")),
            Some(PathBuf::from(r"E:\autre-support\v.keyfile")),
        )
        .unwrap();
        assert_eq!(p.vault(), Path::new(r"D:\ailleurs\v.svault"));
        assert_eq!(p.keyfile(), Path::new(r"E:\autre-support\v.keyfile"));
    }
}
