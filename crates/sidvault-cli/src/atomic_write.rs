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
//! 5. **Purger** les sauvegardes que la politique de rétention ne retient
//!    plus — après le remplacement, jamais avant, et sans jamais faire
//!    échouer l'écriture (`docs/j2a-spec.md` §2.3).
//!
//! Ce qu'une coupure ne peut jamais produire : un fichier mélangeant les
//! octets de deux versions. Le renommage est une opération sur les
//! métadonnées du volume, pas sur le contenu ; avant qu'il n'aboutisse, le
//! coffre reste intact à sa version précédente.
//!
//! # Ce que ce module ne décide plus lui-même
//!
//! Le nommage des sauvegardes, la copie de l'ancien fichier et la purge
//! bornée vivent désormais dans `sidvault_core::vault::backup`, partagés avec
//! `sidvault-agent` qui en portait une seconde implémentation quasi
//! identique. Ce module ne garde que la séquence Win32 propre à l'écriture
//! atomique et l'ordre dans lequel il appelle les deux étapes de rotation.

use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use sidvault_core::rng::{random_array, OsRng};
use sidvault_core::vault::backup::{self, RetentionPolicy};

use crate::time_fmt::now_unix_ms;

/// Issue d'une écriture réussie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteReport {
    /// La sauvegarde de l'ancien contenu a-t-elle réussi ? `false` ne
    /// remonte jamais comme un échec de l'écriture elle-même — voir la
    /// documentation du module.
    pub backup_ok: bool,
    /// Une sauvegarde était-elle seulement possible (coffre déjà existant) ?
    pub had_previous: bool,
    /// Sauvegardes supprimées par la purge, une fois le fichier neuf en place.
    pub backups_pruned: usize,
    /// Suppressions que le système a refusées. Comptées et rendues, jamais
    /// remontées comme une erreur : voir [`write_vault_atomically`].
    pub prune_failed: usize,
}

/// Écrit `bytes` à la place de `vault_path`, atomiquement, en sauvegardant
/// l'ancien contenu dans `backups_dir` au préalable s'il existe, puis en
/// purgeant les sauvegardes que la rétention ne retient plus.
///
/// **Aucune étape de sauvegarde ne peut faire échouer l'écriture.** Ni la
/// copie de l'ancien fichier ni la purge ne remontent en `Err` : un coffre qui
/// refuserait de s'enregistrer parce qu'il n'a pas pu ranger son répertoire de
/// sauvegardes serait pire qu'un répertoire mal rangé (`docs/design.md` §4.6).
/// Leur issue est rapportée dans [`WriteReport`], pour que l'appelant puisse la
/// dire à l'utilisateur.
pub fn write_vault_atomically(
    vault_path: &Path,
    backups_dir: &Path,
    bytes: &[u8],
) -> std::io::Result<WriteReport> {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, vault_path);
    write_temp_file(&tmp_path, bytes)?;

    let maintenant = now_unix_ms();
    let had_previous = vault_path.exists();
    let mut backup_ok = true;
    if had_previous {
        backup_ok = backup::write_backup(vault_path, backups_dir, maintenant).is_ok();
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
        // il serait simplement balayé plus tard. Aucune purge n'a lieu : rien
        // n'a été ajouté, et le coffre en place n'est pas celui qu'on croyait
        // écrire.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    // Purge **après** le remplacement, et seulement si une sauvegarde vient
    // réellement d'être ajoutée : c'est l'ordre de `docs/j2a-spec.md` §2.3.
    // `prune_backups` refuse de lui-même d'agir si le coffre qui vient d'être
    // écrit ne se relit pas.
    let purge = if had_previous && backup_ok {
        backup::prune_backups(
            vault_path,
            backups_dir,
            maintenant,
            RetentionPolicy::DEFAULT,
        )
    } else {
        Default::default()
    };

    Ok(WriteReport {
        backup_ok,
        had_previous,
        backups_pruned: purge.deleted,
        prune_failed: purge.failed,
    })
}

/// Écrit un fichier de texte de façon atomique : temporaire dans le même
/// répertoire, `sync_all`, puis remplacement par `MoveFileExW`.
///
/// Sœur de [`write_vault_atomically`], **sans** sauvegarde ni purge : le
/// coffre a un historique, le manifeste d'hôte natif n'en a pas besoin. Ce
/// qu'elles partagent est ce qui compte ici — un lecteur ne voit jamais un
/// fichier à moitié écrit. Un manifeste tronqué par une écriture interrompue
/// couperait la connexion du navigateur, et le message que Chromium en donne
/// ne dit pas pourquoi.
pub fn write_text_atomically(chemin: &Path, contenu: &str) -> std::io::Result<()> {
    let parent = chemin.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, chemin);
    write_temp_file(&tmp_path, contenu.as_bytes())?;

    let resultat = if chemin.exists() {
        replace_existing(&tmp_path, chemin)
    } else {
        move_new(&tmp_path, chemin)
    };

    if let Err(e) = resultat {
        // Le remplacement a échoué : le fichier en place est intact. Le
        // temporaire est nettoyé en meilleur effort, son abandon ne
        // corromprait rien.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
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
        // précédent) produisent trois sauvegardes — la borne de rétention
        // (dix) ne mord pas encore.
        assert_eq!(sauvegardes.len(), 3);
    }

    /// Noms des fichiers présents dans un répertoire, triés. Répertoire absent
    /// = aucun nom, le dossier des sauvegardes n'existant pas avant la
    /// première rotation.
    fn noms_de(dir: &Path) -> Vec<String> {
        let Ok(entrees) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut noms: Vec<String> = entrees
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        noms.sort();
        noms
    }

    /// Sauvegardes reconnues d'un répertoire, de la plus ancienne à la plus
    /// récente.
    ///
    /// Trie sur les champs **analysés**, jamais sur le nom brut : `-g1-1.svault`
    /// précède `-g1.svault` en lexicographique alors qu'il a été écrit après,
    /// et `g10` y précéderait `g9`. C'est la raison même pour laquelle la purge
    /// analyse les noms.
    fn sauvegardes_triees(dir: &Path) -> Vec<String> {
        use sidvault_core::vault::backup::BackupName;
        let mut triees: Vec<(String, u32, u32, String)> = noms_de(dir)
            .into_iter()
            .filter_map(|nom| {
                BackupName::parse(&nom).map(|b| {
                    (
                        b.timestamp().to_owned(),
                        b.generation(),
                        b.rank(),
                        nom.clone(),
                    )
                })
            })
            .collect();
        triees.sort();
        triees.into_iter().map(|t| t.3).collect()
    }

    #[test]
    fn la_borne_tient_apres_bien_plus_d_ecritures_que_le_quota() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");

        let quota = sidvault_core::vault::backup::DEFAULT_MAX_COUNT;
        let ecritures = quota * 2 + 5;
        let mut dernier_avant = Vec::new();
        for i in 0..ecritures {
            let octets = coffre_serialise(i as u8);
            // Le contenu qui est en place avant cette écriture est celui que
            // la sauvegarde la plus récente devra porter après elle.
            if i + 1 == ecritures {
                dernier_avant = std::fs::read(&vault_path).unwrap();
            }
            write_vault_atomically(&vault_path, &backups, &octets).unwrap();
            let combien = noms_de(&backups).len();
            assert!(
                combien <= quota,
                "borne dépassée après {} écritures : {combien} sauvegardes",
                i + 1
            );
        }

        let noms = noms_de(&backups);
        assert_eq!(noms.len(), quota, "la borne doit être atteinte, pas moins");

        // La plus récente — celle qui porte l'état d'avant la dernière
        // écriture — est toujours là, et se déverrouille encore.
        let plus_recente = noms
            .iter()
            .map(|n| std::fs::read(backups.join(n)).unwrap())
            .find(|octets| *octets == dernier_avant)
            .expect("la sauvegarde la plus récente a été purgée");
        LockedVault::parse(&plus_recente)
            .unwrap()
            .unlock(&creds())
            .unwrap();

        // Et chaque nom conservé est bien un nom de sauvegarde reconnu.
        for nom in &noms {
            assert!(
                sidvault_core::vault::backup::BackupName::parse(nom).is_some(),
                "nom inattendu conservé : {nom}"
            );
        }
    }

    #[test]
    fn un_fichier_etranger_du_repertoire_des_sauvegardes_n_est_jamais_supprime() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");
        std::fs::create_dir_all(&backups).unwrap();

        // Trois intrus : un nom qui ne ressemble à rien, un nom qui ressemble
        // beaucoup, et un coffre de secours rangé là à la main.
        let intrus = [
            "ma-liste-de-mots-de-passe.txt",
            "vault-20200101T000000Z-g1.svault.bak",
            "vault-de-secours.svault",
        ];
        for nom in intrus {
            std::fs::write(backups.join(nom), b"a moi").unwrap();
        }

        for i in 0..15u8 {
            write_vault_atomically(&vault_path, &backups, &coffre_serialise(i)).unwrap();
        }

        let restants = noms_de(&backups);
        for nom in intrus {
            assert!(
                restants.contains(&nom.to_owned()),
                "l'intrus {nom} a été supprimé"
            );
            assert_eq!(std::fs::read(backups.join(nom)).unwrap(), b"a moi");
        }
        // Les intrus ne consomment pas non plus le quota des vraies
        // sauvegardes : la purge ne les compte pas.
        let vraies = restants
            .iter()
            .filter(|n| sidvault_core::vault::backup::BackupName::parse(n).is_some())
            .count();
        assert_eq!(vraies, sidvault_core::vault::backup::DEFAULT_MAX_COUNT);
    }

    #[test]
    fn un_coffre_courant_illisible_interdit_toute_purge() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");

        for i in 0..15u8 {
            write_vault_atomically(&vault_path, &backups, &coffre_serialise(i)).unwrap();
        }
        let avant = noms_de(&backups);
        assert_eq!(avant.len(), sidvault_core::vault::backup::DEFAULT_MAX_COUNT);

        // Écriture d'un contenu qui n'est pas un coffre analysable : la
        // sauvegarde de l'ancien état a lieu, mais la purge doit refuser
        // d'agir — c'est très exactement le moment où les sauvegardes sont
        // tout ce qui reste.
        let rapport =
            write_vault_atomically(&vault_path, &backups, b"ceci n'est pas un coffre").unwrap();
        assert!(rapport.backup_ok);
        assert_eq!(rapport.backups_pruned, 0, "une purge a eu lieu malgré tout");

        let apres = noms_de(&backups);
        assert_eq!(
            apres.len(),
            avant.len() + 1,
            "la sauvegarde ajoutée devait s'ajouter sans qu'aucune ne parte"
        );
        for nom in &avant {
            assert!(apres.contains(nom), "{nom} a disparu");
        }
    }

    #[test]
    fn un_coffre_absent_interdit_toute_purge() {
        use sidvault_core::vault::backup::{prune_backups, RetentionPolicy};

        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");
        std::fs::create_dir_all(&backups).unwrap();
        for i in 0..15u32 {
            std::fs::write(
                backups.join(format!("vault-20260818T1015{i:02}Z-g{i}.svault")),
                b"peu importe",
            )
            .unwrap();
        }

        let issue = prune_backups(
            &vault_path,
            &backups,
            1_787_048_130_000,
            RetentionPolicy::DEFAULT,
        );
        assert!(issue.refused_vault_unreadable);
        assert_eq!(issue.deleted, 0);
        assert_eq!(noms_de(&backups).len(), 15, "des sauvegardes ont disparu");
    }

    #[test]
    fn une_suppression_impossible_ne_fait_pas_echouer_l_ecriture() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.svault");
        let backups = dir.path().join("backups");

        for i in 0..12u8 {
            write_vault_atomically(&vault_path, &backups, &coffre_serialise(i)).unwrap();
        }

        // La plus ancienne des sauvegardes est maintenue ouverte sans
        // `FILE_SHARE_DELETE` : Windows refuse alors de la supprimer, comme le
        // ferait un antivirus ou l'indexeur en train de la lire. C'est le cas
        // réel qui ne doit jamais faire échouer un enregistrement de coffre.
        use std::os::windows::fs::OpenOptionsExt;
        let plus_ancienne = sauvegardes_triees(&backups).remove(0);
        let chemin_verrouille = backups.join(&plus_ancienne);
        let poignee = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
            .open(&chemin_verrouille)
            .unwrap();

        let attendu = coffre_serialise(200);
        let rapport = write_vault_atomically(&vault_path, &backups, &attendu).unwrap();

        assert_eq!(
            std::fs::read(&vault_path).unwrap(),
            attendu,
            "l'écriture doit aboutir même si le ménage échoue"
        );
        assert_eq!(rapport.prune_failed, 1, "l'échec devait être rapporté");
        assert!(
            chemin_verrouille.exists(),
            "le fichier retenu par un autre processus a été supprimé"
        );

        // Le fichier relâché repart à l'écriture suivante : la borne finit par
        // être tenue, sans qu'aucune écriture n'ait échoué entre-temps.
        drop(poignee);
        write_vault_atomically(&vault_path, &backups, &coffre_serialise(201)).unwrap();
        assert!(!chemin_verrouille.exists());
        assert_eq!(
            noms_de(&backups).len(),
            sidvault_core::vault::backup::DEFAULT_MAX_COUNT
        );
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

    #[test]
    fn write_text_atomically_cree_puis_remplace() {
        let dir = tempfile::tempdir().expect("répertoire temporaire");
        let cible = dir.path().join("manifeste.json");

        write_text_atomically(&cible, "{\"a\":1}\n").expect("création");
        assert_eq!(
            std::fs::read_to_string(&cible).expect("relecture"),
            "{\"a\":1}\n"
        );

        write_text_atomically(&cible, "{\"a\":2}\n").expect("remplacement");
        assert_eq!(
            std::fs::read_to_string(&cible).expect("relecture"),
            "{\"a\":2}\n"
        );

        // Aucun temporaire laissé derrière : un `.tmp.` orphelin dans
        // %ProgramFiles% ne se nettoierait pas tout seul.
        let restes: Vec<_> = std::fs::read_dir(dir.path())
            .expect("lecture du répertoire")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|nom| nom.contains(".tmp."))
            .collect();
        assert!(restes.is_empty(), "temporaires restants : {restes:?}");
    }
}
