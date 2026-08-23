//! Copie du fichier coffre chiffré vers une destination choisie par
//! l'utilisateur (`Request::ExportVault`).
//!
//! **Pas un réemploi de `crate::store::write_vault_atomically`** : cette
//! fonction-là est câblée sur `VaultPaths::vault()`, jamais un chemin
//! arbitraire, et elle sauvegarde l'ancien contenu avant d'écrire — une
//! destination d'export n'a pas d'« ancien contenu » à protéger de cette
//! façon : si un fichier existe déjà là, l'utilisateur vient de choisir de
//! l'écraser dans sa propre boîte de dialogue. Le schéma repris ici —
//! fichier temporaire adjacent, puis renommage — sert la même raison que
//! là-bas : ne jamais laisser un fichier partiel à la destination si
//! l'écriture est interrompue en chemin (disque plein, support amovible
//! éjecté).

use std::io;
use std::path::{Path, PathBuf};

/// Écrit `bytes` à `destination`, par un fichier temporaire adjacent puis un
/// renommage.
///
/// Le renommage a lieu dans le même dossier que `destination` : un
/// renommage entre deux volumes différents échoue sous Windows, et créer le
/// fichier temporaire à côté de la destination finale garantit qu'ils sont
/// toujours sur le même volume.
pub fn export_bytes(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = match destination.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, destination);
    let resultat =
        std::fs::write(&tmp_path, bytes).and_then(|()| std::fs::rename(&tmp_path, destination));
    if resultat.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    resultat
}

fn unique_temp_path(parent: &Path, destination: &Path) -> PathBuf {
    let nom = destination
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".to_owned());
    parent.join(format!(".{nom}.sidvault-export-tmp"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_contenu_copie_est_identique_a_l_octet_pres() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        let contenu = vec![0xDEu8, 0xAD, 0xBE, 0xEF, 0x00, 0xFFu8];

        export_bytes(&destination, &contenu).expect("l'export doit réussir");

        let relu = std::fs::read(&destination).expect("le fichier copié doit exister");
        assert_eq!(relu, contenu);
    }

    #[test]
    fn aucun_fichier_temporaire_ne_reste_apres_un_export_reussi() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        export_bytes(&destination, b"contenu").expect("l'export doit réussir");

        let fichiers: Vec<_> = std::fs::read_dir(dossier.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(fichiers, vec![std::ffi::OsString::from("copie.svault")]);
    }

    #[test]
    fn un_dossier_parent_inexistant_est_cree() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier
            .path()
            .join("sous-dossier/nouveau")
            .join("copie.svault");
        export_bytes(&destination, b"contenu").expect("les dossiers manquants doivent se créer");
        assert!(destination.exists());
    }

    #[test]
    fn ecraser_une_destination_existante_ne_laisse_pas_l_ancien_contenu() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        std::fs::write(&destination, b"ancien").unwrap();

        export_bytes(&destination, b"nouveau").expect("l'export doit réussir");

        assert_eq!(std::fs::read(&destination).unwrap(), b"nouveau");
    }

    #[test]
    fn un_contenu_binaire_arbitraire_ne_fait_pas_paniquer_l_export() {
        // Le contenu n'est jamais interprété : un coffre volontairement
        // corrompu doit s'exporter à l'identique, sans qu'aucun code de ce
        // fichier ne tente de le comprendre.
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        let octets: Vec<u8> = (0u16..=255).map(|b| b as u8).collect();
        export_bytes(&destination, &octets).expect("l'export doit réussir");
        assert_eq!(std::fs::read(&destination).unwrap(), octets);
    }
}
