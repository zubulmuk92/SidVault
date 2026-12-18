//! `sidvault lister-conflits`, `appliquer-conflit` et `ecarter-conflit` : la
//! résolution des fichiers de conflit que `docs/design.md` §13 renvoyait à
//! une interface qui n'existait pas.
//!
//! # D'où vient un fichier de conflit
//!
//! Juste avant de remplacer le coffre, l'agent relit la génération présente
//! sur le disque. Si un autre écrivain est passé entre-temps, il refuse
//! d'écraser et renomme son écriture en attente en
//! `vault.svault.conflict-<AAAAMMJJThhmmssZ>` (`docs/j2a-spec.md` §2.4) :
//! une **version complète du coffre**, chiffrée comme lui, qui porte les
//! changements que l'agent n'a pas pu appliquer. Rien ne la lit
//! automatiquement, et rien jusqu'ici ne permettait d'en faire quoi que ce
//! soit.
//!
//! # Les deux issues, et pourquoi aucune ne déchiffre
//!
//! - **Appliquer** : ce fichier devient le coffre courant, exactement comme
//!   une restauration de sauvegarde (`backup_restore`) : il est d'abord
//!   validé structurellement, le coffre courant est sauvegardé, puis
//!   remplacé. Le fichier de conflit disparaît ensuite, puisqu'il est devenu
//!   le coffre.
//! - **Écarter** : le coffre courant reste, et le fichier de conflit est
//!   **rangé** dans `backups\` sous un nom qui le dit, jamais supprimé. Un
//!   choix fait trop vite reste réversible.
//!
//! Aucune des deux ne demande de secret : elles déplacent des fichiers
//! chiffrés, comme la restauration. Comparer le contenu des deux versions
//! exigerait de les déchiffrer, donc le mot de passe maître ; ce module ne le
//! fait pas, et le dit plutôt que de le promettre.

use std::path::PathBuf;

use sidvault_core::LockedVault;

use crate::atomic_write::{self, WriteReport};
use crate::errors::CliError;
use crate::paths::VaultPaths;

/// Un fichier de conflit reconnu. Aucun secret : son nom, ce que ce nom
/// encode, et ce que l'en-tête en clair du fichier dit de sa génération.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InfoConflit {
    /// Nom exact du fichier, à côté du coffre.
    pub nom_fichier: String,
    /// `AAAAMMJJThhmmssZ`, moment où l'agent a refusé d'écraser.
    pub horodatage: String,
    /// Génération inscrite dans le fichier, ou `None` s'il ne se lit pas
    /// comme un coffre (et ne pourra donc pas être appliqué).
    pub generation: Option<u32>,
    /// Taille du fichier en octets.
    pub taille_octets: u64,
}

/// Préfixe des fichiers de conflit de ce coffre : `<nom du coffre>.conflict-`.
fn prefixe(paths: &VaultPaths) -> String {
    let nom = paths
        .vault()
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.svault");
    format!("{nom}.conflict-")
}

/// L'horodatage d'un nom de fichier de conflit, si le nom suit le motif
/// exact. Seize caractères `AAAAMMJJThhmmssZ`, rien d'autre : aucun
/// séparateur de chemin ne peut survivre à ce contrôle.
fn horodatage_de(paths: &VaultPaths, nom: &str) -> Option<String> {
    let reste = nom.strip_prefix(&prefixe(paths))?;
    let octets = reste.as_bytes();
    let valide = octets.len() == 16
        && octets[8] == b'T'
        && octets[15] == b'Z'
        && octets[..8].iter().all(u8::is_ascii_digit)
        && octets[9..15].iter().all(u8::is_ascii_digit);
    valide.then(|| reste.to_owned())
}

fn dossier_du_coffre(paths: &VaultPaths) -> PathBuf {
    paths
        .vault()
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Les fichiers de conflit de ce coffre, du plus récent au plus ancien.
pub fn lister_conflits(paths: &VaultPaths) -> Result<Vec<InfoConflit>, CliError> {
    let entrees = match std::fs::read_dir(dossier_du_coffre(paths)) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut trouves = Vec::new();
    for entree in entrees {
        let entree = entree?;
        let Some(nom) = entree.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(horodatage) = horodatage_de(paths, &nom) else {
            continue;
        };
        let taille_octets = entree.metadata().map(|m| m.len()).unwrap_or(0);
        let generation = std::fs::read(entree.path())
            .ok()
            .and_then(|octets| LockedVault::parse(&octets).ok().map(|v| v.generation()));
        trouves.push(InfoConflit {
            nom_fichier: nom,
            horodatage,
            generation,
            taille_octets,
        });
    }
    trouves.sort_by(|a, b| b.horodatage.cmp(&a.horodatage));
    Ok(trouves)
}

/// Chemin d'un fichier de conflit désigné par son nom, après contrôle du motif.
fn chemin_conflit(paths: &VaultPaths, nom: &str) -> Result<(PathBuf, String), CliError> {
    let horodatage =
        horodatage_de(paths, nom).ok_or_else(|| CliError::ConflitIntrouvable(nom.to_owned()))?;
    let chemin = dossier_du_coffre(paths).join(nom);
    if !chemin.is_file() {
        return Err(CliError::ConflitIntrouvable(nom.to_owned()));
    }
    Ok((chemin, horodatage))
}

/// Fait du fichier de conflit `nom` le coffre courant.
///
/// Dans l'ordre : motif du nom, présence du fichier, validation structurelle
/// (`LockedVault::parse`), puis l'écriture atomique commune à tout ce CLI,
/// qui sauvegarde le coffre courant avant de le remplacer. Le fichier de
/// conflit n'est retiré qu'une fois le coffre remplacé.
pub fn appliquer_conflit(paths: &VaultPaths, nom: &str) -> Result<WriteReport, CliError> {
    let (chemin, _) = chemin_conflit(paths, nom)?;
    let octets =
        std::fs::read(&chemin).map_err(|_| CliError::ConflitIntrouvable(nom.to_owned()))?;
    LockedVault::parse(&octets)?;
    let rapport =
        atomic_write::write_vault_atomically(paths.vault(), &paths.backups_dir(), &octets)?;
    // Le contenu est désormais le coffre : garder le fichier proposerait de
    // l'appliquer une seconde fois. Un échec ici ne défait rien et se dit.
    std::fs::remove_file(&chemin)?;
    Ok(rapport)
}

/// Range le fichier de conflit `nom` dans `backups\`, sans le supprimer.
///
/// Rend le chemin de rangement. Le nom de rangement ne suit **pas** le motif
/// des sauvegardes : la purge bornée ne touche qu'à ce qu'elle a écrit
/// (`sidvault_core::vault::backup`), et ce fichier ne doit ni être proposé
/// comme sauvegarde ni disparaître dans une rotation.
pub fn ecarter_conflit(paths: &VaultPaths, nom: &str) -> Result<PathBuf, CliError> {
    let (chemin, horodatage) = chemin_conflit(paths, nom)?;
    let dossier = paths.backups_dir();
    std::fs::create_dir_all(&dossier)?;
    let destination = dossier.join(format!("conflit-ecarte-{horodatage}.svault"));
    if destination.exists() {
        return Err(CliError::Io(format!(
            "{} existe déjà : rien n'a été déplacé",
            destination.display()
        )));
    }
    std::fs::rename(&chemin, &destination)?;
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::rng::TestRng;

    const MDP: &str = "le mot de passe maitre";

    fn params() -> sidvault_core::crypto::kdf::Argon2Params {
        sidvault_core::crypto::kdf::Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    struct Bac {
        dir: tempfile::TempDir,
        paths: VaultPaths,
    }

    fn bac() -> Bac {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::resolve(
            Some(dir.path().join("vault.svault")),
            Some(dir.path().join("vault.keyfile")),
        )
        .unwrap();
        let mut rng = TestRng::new(7);
        let prepared =
            crate::commands::init::prepare(MDP.as_bytes(), params(), 0, &mut rng).unwrap();
        crate::commands::init::commit(&paths, prepared, &mut rng).unwrap();
        Bac { dir, paths }
    }

    /// Pose un fichier de conflit qui est une copie du coffre courant.
    fn poser_conflit(bac: &Bac, horodatage: &str) -> String {
        let nom = format!("vault.svault.conflict-{horodatage}");
        std::fs::copy(bac.paths.vault(), bac.dir.path().join(&nom)).unwrap();
        nom
    }

    #[test]
    fn liste_les_conflits_du_plus_recent_au_plus_ancien_avec_leur_generation() {
        let bac = bac();
        poser_conflit(&bac, "20261201T080000Z");
        poser_conflit(&bac, "20261202T080000Z");
        let liste = lister_conflits(&bac.paths).unwrap();
        assert_eq!(liste.len(), 2);
        assert_eq!(liste[0].horodatage, "20261202T080000Z");
        assert!(liste[0].generation.is_some());
    }

    #[test]
    fn ignore_ce_qui_ne_suit_pas_le_motif() {
        let bac = bac();
        for nom in [
            "vault.svault.conflict-2026",
            "vault.svault.conflict-20261201T080000Z.bak",
            "autre.svault.conflict-20261201T080000Z",
            "vault.svault.tmp.abcd",
        ] {
            std::fs::write(bac.dir.path().join(nom), b"x").unwrap();
        }
        assert!(lister_conflits(&bac.paths).unwrap().is_empty());
    }

    #[test]
    fn appliquer_remplace_le_coffre_sauvegarde_l_ancien_et_retire_le_conflit() {
        let bac = bac();
        let nom = poser_conflit(&bac, "20261201T080000Z");
        let rapport = appliquer_conflit(&bac.paths, &nom).unwrap();
        assert!(rapport.had_previous);
        assert!(rapport.backup_ok);
        assert!(!bac.dir.path().join(&nom).exists());
        assert!(lister_conflits(&bac.paths).unwrap().is_empty());
    }

    #[test]
    fn appliquer_refuse_un_fichier_qui_n_est_pas_un_coffre_sans_rien_toucher() {
        let bac = bac();
        let avant = std::fs::read(bac.paths.vault()).unwrap();
        let nom = "vault.svault.conflict-20261201T080000Z";
        std::fs::write(bac.dir.path().join(nom), b"pas un coffre").unwrap();
        assert!(appliquer_conflit(&bac.paths, nom).is_err());
        assert_eq!(std::fs::read(bac.paths.vault()).unwrap(), avant);
        assert!(bac.dir.path().join(nom).exists());
    }

    #[test]
    fn ecarter_range_le_conflit_dans_les_sauvegardes_sans_toucher_au_coffre() {
        let bac = bac();
        let avant = std::fs::read(bac.paths.vault()).unwrap();
        let nom = poser_conflit(&bac, "20261201T080000Z");
        let destination = ecarter_conflit(&bac.paths, &nom).unwrap();
        assert!(destination.is_file());
        assert!(!bac.dir.path().join(&nom).exists());
        assert_eq!(std::fs::read(bac.paths.vault()).unwrap(), avant);
        // Pas proposé comme sauvegarde, et donc jamais purgé par la rotation.
        let sauvegardes = crate::commands::backup_restore::lister_sauvegardes(&bac.paths).unwrap();
        assert!(sauvegardes
            .iter()
            .all(|s| !s.nom_fichier.starts_with("conflit-ecarte")));
    }

    #[test]
    fn refuse_un_nom_qui_sortirait_du_dossier_du_coffre() {
        let bac = bac();
        for nom in [
            "..\\vault.svault.conflict-20261201T080000Z",
            "vault.svault.conflict-../../x",
            "C:\\vault.svault.conflict-20261201T080000Z",
        ] {
            assert!(appliquer_conflit(&bac.paths, nom).is_err(), "{nom}");
            assert!(ecarter_conflit(&bac.paths, nom).is_err(), "{nom}");
        }
    }
}
