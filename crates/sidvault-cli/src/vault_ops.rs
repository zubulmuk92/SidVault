//! Ouverture et sauvegarde du coffre par ce CLI en mode direct.
//!
//! « Mode direct » : ce binaire lie `sidvault-core` et déchiffre le coffre
//! lui-même, ce que `docs/design.md` §5.2 point 3 autorise explicitement
//! pour un client `Terminal` — l'interdiction ne vise que l'interface
//! graphique et le proxy navigateur.

use std::path::Path;

use sidvault_core::keyslot::Credentials;
use sidvault_core::rng::Rng;
use sidvault_core::{LockedVault, UnlockedVault};

use crate::atomic_write::{self, WriteReport};
use crate::errors::CliError;
use crate::paths::VaultPaths;

/// Ouvre le coffre à `paths.vault()` avec le mot de passe maître et le
/// fichier-clé.
pub fn open(paths: &VaultPaths, master_password: &[u8]) -> Result<UnlockedVault, CliError> {
    if !paths.vault().exists() {
        return Err(CliError::VaultNotFound(paths.vault().to_path_buf()));
    }
    let octets = std::fs::read(paths.vault())?;
    let keyfile = crate::keyfile::read(paths.keyfile())?;

    let locked = LockedVault::parse(&octets)?;
    let creds = Credentials::PasswordKeyfile {
        password: master_password,
        keyfile: &keyfile,
    };
    let unlocked = locked.unlock(&creds)?;
    Ok(unlocked)
}

/// Sérialise et écrit le coffre, atomiquement, en sauvegardant l'ancien
/// contenu au préalable.
pub fn save(
    paths: &VaultPaths,
    vault: &mut UnlockedVault,
    rng: &mut impl Rng,
) -> Result<WriteReport, CliError> {
    let octets = vault.serialize(rng)?;
    let rapport =
        atomic_write::write_vault_atomically(paths.vault(), &paths.backups_dir(), &octets)?;
    Ok(rapport)
}

/// Écrit un coffre tout neuf (`init`) : pas de sauvegarde possible puisqu'il
/// n'existe encore aucun fichier à cet emplacement.
pub fn save_new(
    vault_path: &Path,
    backups_dir: &Path,
    vault: &mut UnlockedVault,
    rng: &mut impl Rng,
) -> Result<WriteReport, CliError> {
    if vault_path.exists() {
        return Err(CliError::VaultAlreadyExists(vault_path.to_path_buf()));
    }
    let octets = vault.serialize(rng)?;
    let rapport = atomic_write::write_vault_atomically(vault_path, backups_dir, &octets)?;
    Ok(rapport)
}
