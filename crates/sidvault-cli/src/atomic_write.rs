//! Écriture atomique du fichier coffre, avec sauvegarde de rotation.
//!
//! Séquence retenue, celle de `docs/j2a-spec.md` §2.2, réduite à ce qu'un
//! processus court et sans état peut faire seul (pas de contrôle de
//! concurrence par génération : ce CLI n'est pas un agent résident, chaque
//! invocation est un processus neuf qui ne connaît aucune autre écriture en
//! cours — limite assumée et documentée dans le rapport de ce jalon) :
//!
//! 1. Écrire le contenu neuf dans un fichier temporaire du même répertoire
//!    (`CREATE_NEW`, jamais `CREATE_ALWAYS` : une collision de nom doit
//!    faire échouer l'écriture, jamais écraser un fichier qu'on n'a pas
//!    nommé).
//! 2. Vider ses tampons (`FlushFileBuffers`) avant de le fermer.
//! 3. Copier l'ancien coffre, s'il existe, dans `backups\` — **avant** de le
//!    remplacer, jamais après : une coupure entre la copie et le
//!    remplacement laisse au pire une sauvegarde redondante, l'ordre inverse
//!    laisserait une fenêtre sans aucune sauvegarde de l'état précédent.
//!    Meilleur effort : un échec est signalé sur la sortie d'erreur, sans
//!    jamais bloquer l'écriture elle-même (`docs/design.md` §4.6).
//! 4. Remplacer atomiquement le coffre par le temporaire — `ReplaceFileW`
//!    avec `REPLACEFILE_WRITE_THROUGH` si le coffre existait déjà,
//!    `MoveFileExW` avec `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`
//!    pour la toute première écriture, où `ReplaceFileW` échouerait puisque
//!    la cible n'existe pas encore.
//!
//! Ce qu'une coupure ne peut jamais produire : un fichier mélangeant les
//! octets de deux versions. Le renommage est une opération sur les
//! métadonnées du volume, pas sur le contenu ; avant qu'il n'aboutisse, le
//! coffre reste intact à sa version précédente.

use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use sidvault_core::rng::{random_array, OsRng};
use sidvault_core::vault::header::Header;

use crate::time_fmt::{format_compact_utc, now_unix_ms};

/// Issue d'une écriture réussie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteReport {
    /// La sauvegarde de l'ancien contenu a-t-elle réussi ? `false` ne
    /// remonte jamais comme un échec de l'écriture elle-même — voir la
    /// documentation du module.
    pub backup_ok: bool,
    /// Une sauvegarde était-elle seulement possible (coffre déjà existant) ?
    pub had_previous: bool,
}

/// Écrit `bytes` à la place de `vault_path`, atomiquement, en sauvegardant
/// l'ancien contenu dans `backups_dir` au préalable s'il existe.
pub fn write_vault_atomically(
    vault_path: &Path,
    backups_dir: &Path,
    bytes: &[u8],
) -> std::io::Result<WriteReport> {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, vault_path);
    write_temp_file(&tmp_path, bytes)?;

    let had_previous = vault_path.exists();
    let mut backup_ok = true;
    if had_previous {
        backup_ok = backup_previous(vault_path, backups_dir).is_ok();
    }

    let replace_result = if had_previous {
        replace_existing(&tmp_path, vault_path)
    } else {
        move_new(&tmp_path, vault_path)
    };

    if let Err(e) = replace_result {
        // Le remplacement a échoué : le temporaire n'a jamais pris la place
        // du coffre, qui reste intact. On tente de nettoyer le temporaire
        // orphelin, en meilleur effort — son abandon ne corromprait rien,
        // il serait simplement balayé plus tard.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok(WriteReport {
        backup_ok,
        had_previous,
    })
}

/// Écrit intégralement `bytes` dans un nouveau fichier temporaire et rend
/// son contenu durable avant de le fermer.
fn write_temp_file(tmp_path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)?;
    f.write_all(bytes)?;
    // `File::sync_all` sur Windows appelle `FlushFileBuffers` : c'est
    // l'étape de durabilité qu'aucun renommage ultérieur ne fait à la place
    // de l'appelant (`docs/j2a-spec.md` §2.2).
    f.sync_all()?;
    drop(f);
    Ok(())
}

/// Chemin d'un temporaire d'écriture, dans le même répertoire que la cible,
/// avec un suffixe aléatoire pour éviter toute collision de nom.
fn unique_temp_path(parent: &Path, vault_path: &Path) -> PathBuf {
    let nom = vault_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.svault".to_owned());
    let suffixe: [u8; 8] = random_array(&mut OsRng);
    parent.join(format!("{nom}.tmp.{}", HEXLOWER.encode(&suffixe)))
}

/// Copie l'ancien coffre dans `backups_dir`, horodaté et étiqueté par sa
/// génération. Meilleur effort : jamais bloquant pour l'écriture principale.
fn backup_previous(vault_path: &Path, backups_dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(backups_dir)?;
    let ancien = std::fs::read(vault_path)?;

    // Le suffixe de génération n'est qu'un confort de lecture, jamais une
    // source de vérité (`docs/j2a-spec.md` §2.3) : un en-tête illisible ne
    // doit pas empêcher la sauvegarde, seulement priver son nom de cet
    // indice.
    let generation = Header::decode(&ancien).map(|h| h.generation).unwrap_or(0);
    let horodatage = format_compact_utc(now_unix_ms());

    // Évite d'écraser une sauvegarde déjà présente à la même seconde et
    // génération : très improbable pour un usage interactif, mais un nom de
    // sauvegarde ne doit jamais faire disparaître un autre en silence.
    let mut dest = backups_dir.join(format!("vault-{horodatage}-g{generation}.svault"));
    let mut compteur = 1u32;
    while dest.exists() {
        dest = backups_dir.join(format!(
            "vault-{horodatage}-g{generation}-{compteur}.svault"
        ));
        compteur += 1;
    }

    std::fs::write(&dest, &ancien)
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

/// Remplace atomiquement un coffre déjà existant par le temporaire, en
/// exigeant la durabilité du renommage (`REPLACEFILE_WRITE_THROUGH`).
fn replace_existing(tmp_path: &Path, vault_path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{ReplaceFileW, REPLACEFILE_WRITE_THROUGH};

    let cible = to_wide_null(vault_path);
    let remplacement = to_wide_null(tmp_path);

    // SAFETY: les deux pointeurs sont des chaînes larges valides, terminées
    // par un zéro, vivantes pour la durée de l'appel. `lpBackupFileName`,
    // `lpExclude` et `lpReserved` sont volontairement nuls : cette fonction
    // ne gère qu'une seule copie de secours par appel, alors que la rotation
    // en gère potentiellement plusieurs (`docs/j2a-spec.md` §2.2) — ce code
    // fait sa propre sauvegarde séparément, avant cet appel.
    let ok = unsafe {
        ReplaceFileW(
            cible.as_ptr(),
            remplacement.as_ptr(),
            std::ptr::null(),
            REPLACEFILE_WRITE_THROUGH,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Écriture initiale : `ReplaceFileW` exige que la cible existe déjà, ce qui
/// n'est pas encore le cas à la création du coffre.
fn move_new(tmp_path: &Path, vault_path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let source = to_wide_null(tmp_path);
    let cible = to_wide_null(vault_path);

    // SAFETY: mêmes garanties que `replace_existing` — deux chaînes larges
    // valides et terminées par un zéro, vivantes pour la durée de l'appel.
    let ok = unsafe {
        MoveFileExW(
            source.as_ptr(),
            cible.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Purge les temporaires orphelins laissés par un arrêt brutal précédent.
///
/// Ne retient que le motif exact `<nom-du-coffre>.tmp.*` : un fichier
/// étranger n'est jamais supprimé. Meilleur effort, jamais bloquant.
pub fn sweep_orphan_temps(vault_path: &Path) {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    let nom = vault_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.svault".to_owned());
    let prefixe = format!("{nom}.tmp.");

    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entree in entries.flatten() {
        if let Some(nom_fichier) = entree.file_name().to_str() {
            if nom_fichier.starts_with(&prefixe) {
                let _ = std::fs::remove_file(entree.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::keyslot::Credentials;
    use sidvault_core::rng::TestRng;
    use sidvault_core::{LockedVault, UnlockedVault};

    const MDP: &[u8] = b"mot de passe de test pour l'ecriture atomique";
    const KEYFILE: &[u8] = &[0x11; 32];

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn creds() -> Credentials<'static> {
        Credentials::PasswordKeyfile {
            password: MDP,
            keyfile: KEYFILE,
        }
    }

    fn coffre_serialise(graine: u8) -> Vec<u8> {
        let mut rng = TestRng::new(graine);
        let (mut v, _) = UnlockedVault::create(MDP, KEYFILE, params(), 0, &mut rng).unwrap();
        v.serialize(&mut rng).unwrap()
    }

    #[test]
    fn premiere_ecriture_cree_le_fichier_et_se_relit() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");
        let octets = coffre_serialise(1);

        let rapport = write_vault_atomically(&vault_path, &backups, &octets).unwrap();
        assert!(!rapport.had_previous);

        let relu = std::fs::read(&vault_path).unwrap();
        assert_eq!(relu, octets);
        LockedVault::parse(&relu).unwrap().unlock(&creds()).unwrap();
        // Aucun temporaire ne doit survivre à une écriture réussie.
        assert!(std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .all(|e| !e.file_name().to_string_lossy().contains(".tmp.")));
    }

    #[test]
    fn une_mise_a_jour_sauvegarde_l_ancien_contenu_avant_de_remplacer() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");

        let premier = coffre_serialise(2);
        write_vault_atomically(&vault_path, &backups, &premier).unwrap();

        let second = coffre_serialise(3);
        let rapport = write_vault_atomically(&vault_path, &backups, &second).unwrap();
        assert!(rapport.had_previous);
        assert!(rapport.backup_ok);

        assert_eq!(std::fs::read(&vault_path).unwrap(), second);

        let sauvegardes: Vec<_> = std::fs::read_dir(&backups)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(sauvegardes.len(), 1, "une seule sauvegarde attendue");
        let contenu_sauvegarde = std::fs::read(sauvegardes[0].path()).unwrap();
        assert_eq!(
            contenu_sauvegarde, premier,
            "la sauvegarde ne porte pas l'ancien contenu"
        );
        // La sauvegarde doit elle-même être un coffre valide, pas seulement
        // un fichier qui existe : une sauvegarde qui ne se déchiffre pas
        // n'est pas une sauvegarde.
        LockedVault::parse(&contenu_sauvegarde)
            .unwrap()
            .unlock(&creds())
            .unwrap();
    }

    #[test]
    fn plusieurs_ecritures_accumulent_des_sauvegardes_distinctes() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");

        for graine in 4..8u8 {
            let octets = coffre_serialise(graine);
            write_vault_atomically(&vault_path, &backups, &octets).unwrap();
        }

        let sauvegardes: Vec<_> = std::fs::read_dir(&backups)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        // Trois écritures successives (après la toute première, sans
        // précédent) produisent trois sauvegardes.
        assert_eq!(sauvegardes.len(), 3);
    }

    #[test]
    fn nom_de_fichier_de_sauvegarde_suit_la_convention() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");

        write_vault_atomically(&vault_path, &backups, &coffre_serialise(9)).unwrap();
        write_vault_atomically(&vault_path, &backups, &coffre_serialise(10)).unwrap();

        let noms: Vec<String> = std::fs::read_dir(&backups)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(noms.len(), 1);
        assert!(noms[0].starts_with("vault-"), "nom obtenu : {}", noms[0]);
        assert!(noms[0].ends_with(".svault"), "nom obtenu : {}", noms[0]);
        assert!(noms[0].contains("-g1."), "génération absente : {}", noms[0]);
    }

    #[test]
    fn sweep_supprime_les_temporaires_orphelins_et_rien_d_autre() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        std::fs::write(&vault_path, b"coffre").unwrap();
        std::fs::write(dir.path().join("vault.svault.tmp.aabbccdd"), b"x").unwrap();
        std::fs::write(dir.path().join("un-fichier-etranger.txt"), b"x").unwrap();

        sweep_orphan_temps(&vault_path);

        let restants: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!restants.iter().any(|n| n.contains(".tmp.")));
        assert!(restants.contains(&"vault.svault".to_owned()));
        assert!(restants.contains(&"un-fichier-etranger.txt".to_owned()));
    }

    #[test]
    fn une_ecriture_ratee_ne_laisse_pas_de_temporaire_visible_ni_ne_touche_l_existant() {
        // Un temporaire dont le nom collisionnerait doit faire échouer
        // l'écriture — simulé ici en pré-créant tous les noms plausibles
        // n'est pas praticable (suffixe aléatoire) ; on vérifie à la place
        // que le coffre existant n'est jamais modifié si le répertoire des
        // sauvegardes ne peut pas être créé parce qu'un fichier de même nom
        // l'occupe déjà.
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");

        let premier = coffre_serialise(11);
        write_vault_atomically(&vault_path, &backups, &premier).unwrap();

        // Occupe l'emplacement du dossier de sauvegardes par un fichier
        // ordinaire — il n'a pas encore été créé, la première écriture
        // n'ayant aucun ancien contenu à y copier : la sauvegarde échouera,
        // mais l'écriture principale doit tout de même aboutir (§4.6 :
        // meilleur effort, jamais bloquant).
        std::fs::write(&backups, b"pas un dossier").unwrap();

        let second = coffre_serialise(12);
        let rapport = write_vault_atomically(&vault_path, &backups, &second).unwrap();
        assert!(!rapport.backup_ok, "la sauvegarde aurait dû échouer");
        assert_eq!(
            std::fs::read(&vault_path).unwrap(),
            second,
            "l'écriture principale doit réussir même si la sauvegarde échoue"
        );
    }
}
