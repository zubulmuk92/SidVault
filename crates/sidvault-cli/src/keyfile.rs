//! Fichier-clé : 256 bits générés à `init`, jamais dérivés d'autre chose.

use std::path::Path;

use sidvault_core::rng::{random_array, OsRng};
use zeroize::Zeroizing;

use crate::errors::CliError;

/// Longueur du fichier-clé, en octets (256 bits).
pub const KEYFILE_LEN: usize = 32;

/// Génère un nouveau fichier-clé aléatoire.
pub fn generate() -> [u8; KEYFILE_LEN] {
    random_array::<KEYFILE_LEN>(&mut OsRng)
}

/// Lit un fichier-clé existant.
///
/// Le contenu est rendu sous `Zeroizing` : c'est le poivre d'Argon2id
/// (`docs/design.md` §4.4), un secret au même titre que le mot de passe
/// maître, et il n'a aucune raison de survivre à sa destruction dans le tas
/// du processus (§4.7).
pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|_| CliError::KeyfileUnreadable(path.to_path_buf()))
}

/// Écrit un fichier-clé neuf. Refuse d'écraser un fichier existant : un
/// fichier-clé écrasé par erreur rendrait le coffre courant inouvrable sans
/// avertissement.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(bytes)?;
            f.sync_all()
        })
        .map_err(CliError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genere_deux_cles_distinctes_de_32_octets() {
        let a = generate();
        let b = generate();
        assert_eq!(a.len(), KEYFILE_LEN);
        assert_ne!(a, b);
    }

    #[test]
    fn ecriture_puis_lecture_font_un_aller_retour() {
        let dir = tempfile::tempdir().unwrap();
        let chemin = dir.path().join("sous-dossier").join("v.keyfile");
        let cle = generate();
        write_new(&chemin, &cle).unwrap();
        assert_eq!(*read(&chemin).unwrap(), cle.to_vec());
    }

    #[test]
    fn n_ecrase_jamais_un_fichier_cle_existant() {
        let dir = tempfile::tempdir().unwrap();
        let chemin = dir.path().join("v.keyfile");
        write_new(&chemin, &generate()).unwrap();
        assert!(write_new(&chemin, &generate()).is_err());
    }

    #[test]
    fn lecture_d_un_fichier_absent_est_une_erreur_claire() {
        let dir = tempfile::tempdir().unwrap();
        let chemin = dir.path().join("absent.keyfile");
        assert!(matches!(read(&chemin), Err(CliError::KeyfileUnreadable(_))));
    }
}
