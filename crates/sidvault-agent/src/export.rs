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

use crate::store::VaultPaths;

/// Écrit `bytes` à `destination`, par un fichier temporaire adjacent puis un
/// renommage.
///
/// Le renommage a lieu dans le même dossier que `destination` : un
/// renommage entre deux volumes différents échoue sous Windows, et créer le
/// fichier temporaire à côté de la destination finale garantit qu'ils sont
/// toujours sur le même volume.
///
/// Le dossier parent de `destination` doit déjà exister : cette fonction ne
/// le crée jamais (docs/conception/specs/2026-08-23-parametres-phase1-design.md
/// §5). Une destination dans un dossier inexistant échoue avec une erreur
/// `NotFound` — pas de création silencieuse de dossiers au nom de
/// l'utilisateur.
pub fn export_bytes(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = match destination.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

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

/// La destination résout-elle à l'intérieur de la racine du coffre — le
/// dossier qui porte `vault.svault`, ses sauvegardes et son fichier-clé
/// suggéré ?
///
/// Un export vers ce dossier écraserait potentiellement le coffre courant ou
/// une de ses sauvegardes : jamais un geste légitime d'export, toujours soit
/// une erreur de saisie, soit une tentative d'exploiter ce message au-delà
/// de ce qu'il promet. Comparaison faite après canonicalisation du premier
/// ancêtre de `destination` qui existe déjà — un chemin dont aucun ancêtre
/// n'existe encore ne peut de toute façon pas déjà être sous la racine du
/// coffre, et `export_bytes` le refusera de toute façon faute de dossier.
pub fn est_dans_la_racine_du_coffre(destination: &Path, paths: &VaultPaths) -> bool {
    let Some(racine) = paths.vault().parent().map(Path::to_path_buf) else {
        return false;
    };
    let Ok(racine_canon) = racine.canonicalize() else {
        return false;
    };
    let mut courant = destination.parent();
    while let Some(dossier) = courant {
        if let Ok(dossier_canon) = dossier.canonicalize() {
            return dossier_canon == racine_canon || dossier_canon.starts_with(&racine_canon);
        }
        courant = dossier.parent();
    }
    false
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
    fn un_dossier_parent_inexistant_est_refuse_sans_le_creer() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier
            .path()
            .join("sous-dossier/nouveau")
            .join("copie.svault");
        assert!(export_bytes(&destination, b"contenu").is_err());
        assert!(!destination.exists());
        assert!(!destination.parent().unwrap().exists());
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

    #[test]
    fn une_destination_dans_la_racine_du_coffre_est_detectee() {
        let racine = tempfile::tempdir().unwrap();
        let paths = crate::store::VaultPaths::at_root(racine.path().to_path_buf());
        std::fs::write(racine.path().join("marqueur"), b"x").unwrap(); // force la racine à exister sur disque
        let destination = racine.path().join("copie.svault");
        assert!(est_dans_la_racine_du_coffre(&destination, &paths));
    }

    #[test]
    fn une_destination_dans_un_sous_dossier_de_la_racine_est_detectee() {
        let racine = tempfile::tempdir().unwrap();
        let paths = crate::store::VaultPaths::at_root(racine.path().to_path_buf());
        let sous_dossier = racine.path().join("sauvegardes");
        std::fs::create_dir_all(&sous_dossier).unwrap();
        let destination = sous_dossier.join("copie.svault");
        assert!(est_dans_la_racine_du_coffre(&destination, &paths));
    }

    #[test]
    fn une_destination_ailleurs_n_est_pas_signalee() {
        let racine = tempfile::tempdir().unwrap();
        let paths = crate::store::VaultPaths::at_root(racine.path().to_path_buf());
        std::fs::write(racine.path().join("marqueur"), b"x").unwrap();
        let ailleurs = tempfile::tempdir().unwrap();
        let destination = ailleurs.path().join("copie.svault");
        assert!(!est_dans_la_racine_du_coffre(&destination, &paths));
    }
}
