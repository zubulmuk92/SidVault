//! Cycle de vie du fichier coffre (`docs/j2a-spec.md` §2).
//!
//! **La duplication qui était consignée ici est résolue.** Ce module portait
//! une seconde implémentation de la rotation des sauvegardes, quasi identique
//! à celle de `crates/sidvault-cli/src/atomic_write.rs`, avec la note qu'un
//! jalon d'unification devrait « faire vivre cette logique dans
//! `sidvault-core` ou dans un crate neutre que les deux clients partagent ».
//! C'est fait : le nommage, la copie et la **purge bornée** vivent désormais
//! dans `sidvault_core::vault::backup`, que ce module et le CLI appellent tous
//! les deux. Il ne reste ici que la séquence Win32 propre à l'écriture
//! atomique (`docs/j2a-spec.md` §2.2), qui dépend d'appels système que le
//! noyau n'a pas à connaître.
//!
//! La purge qui manquait — « aucune purge par quota », disait cette note — est
//! donc en place, et elle n'est pas du ménage : une sauvegarde reste ouvrable
//! avec les facteurs valides au moment où elle a été écrite, de sorte qu'une
//! rotation non bornée garde indéfiniment lisible un coffre entier derrière un
//! mot de passe que son propriétaire a peut-être changé parce qu'il avait fui
//! (voir l'en-tête de `sidvault_core::vault::backup`).

use std::io;
use std::path::{Path, PathBuf};

use sidvault_core::rng::{random_array, OsRng};
use sidvault_core::vault::backup::{self, RetentionPolicy};

/// Nom de fichier du coffre.
pub const VAULT_FILE_NAME: &str = "vault.svault";

/// Nom du dossier de rotation des sauvegardes.
pub const BACKUPS_DIR_NAME: &str = "backups";

/// Nom du fichier-clé par défaut, à côté du coffre.
///
/// **Duplique délibérément `sidvault_cli::paths::DEFAULT_KEYFILE_NAME`** :
/// pour la même raison que le reste de ce module, l'agent ne dépend pas de
/// `sidvault-cli`. La valeur ne sert ici qu'à **proposer** un chemin dans la
/// fenêtre de déverrouillage native ; aucune décision de sécurité n'en
/// dépend, et un utilisateur qui range son fichier-clé ailleurs saisit son
/// chemin. Si les deux constantes divergeaient, la seule conséquence serait
/// un champ pré-rempli à tort — visible immédiatement, jamais silencieux.
pub const DEFAULT_KEYFILE_NAME: &str = "vault.keyfile";

/// Chemins résolus pour cette exécution de l'agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPaths {
    root: PathBuf,
}

impl VaultPaths {
    /// Résout `%LOCALAPPDATA%\SidVault\` comme racine — jamais `%APPDATA%`,
    /// répliqué par les profils itinérants (`docs/j2a-spec.md` §2.1).
    pub fn resolve() -> io::Result<Self> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "LOCALAPPDATA est absent de l'environnement",
            )
        })?;
        Ok(Self {
            root: PathBuf::from(base).join("SidVault"),
        })
    }

    /// Construit des chemins enracinés à `root`, pour les tests.
    pub fn at_root(root: PathBuf) -> Self {
        Self { root }
    }

    /// Chemin du fichier coffre.
    pub fn vault(&self) -> PathBuf {
        self.root.join(VAULT_FILE_NAME)
    }

    /// Dossier de rotation des sauvegardes.
    pub fn backups_dir(&self) -> PathBuf {
        self.root.join(BACKUPS_DIR_NAME)
    }

    /// Chemin de fichier-clé **proposé** par la fenêtre de déverrouillage
    /// native. Jamais lu sans que l'utilisateur ait validé la fenêtre : ce
    /// n'est qu'une suggestion d'emplacement, pas une source d'identifiants.
    pub fn default_keyfile(&self) -> PathBuf {
        self.root.join(DEFAULT_KEYFILE_NAME)
    }

    /// Secret Windows Hello scellé de cette machine (`crate::hello`). Propre
    /// à la machine : rien ne l'ouvre ailleurs, il n'est ni sauvegardé ni
    /// exporté avec le coffre.
    pub fn hello(&self) -> PathBuf {
        self.root.join("hello.bin")
    }
}

/// Le fichier coffre existe-t-il sur disque ?
pub fn vault_exists(paths: &VaultPaths) -> bool {
    paths.vault().exists()
}

/// Lit intégralement le fichier coffre.
pub fn read_vault_bytes(paths: &VaultPaths) -> io::Result<Vec<u8>> {
    std::fs::read(paths.vault())
}

/// Écrit `bytes` à la place du coffre, atomiquement, en sauvegardant
/// l'ancien contenu au préalable puis en purgeant les sauvegardes que la
/// rétention ne retient plus — meilleur effort, jamais bloquant
/// (`docs/j2a-spec.md` §2.2, §2.3).
///
/// `now_ms` est **injecté** : cet agent tient son horloge de
/// `crate::clock`, et rien dans le chemin de sauvegarde ne lit l'heure de
/// lui-même.
pub fn write_vault_atomically(paths: &VaultPaths, bytes: &[u8], now_ms: i64) -> io::Result<()> {
    let vault_path = paths.vault();
    let backups_dir = paths.backups_dir();
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, &vault_path);
    write_temp_file(&tmp_path, bytes)?;

    let had_previous = vault_path.exists();
    let mut sauvegarde_ok = false;
    if had_previous {
        // Meilleur effort, documenté : un échec ici ne doit jamais bloquer
        // l'écriture principale (`docs/j2a-spec.md` §2.3).
        sauvegarde_ok = backup::write_backup(&vault_path, &backups_dir, now_ms).is_ok();
    }

    let resultat = if had_previous {
        replace_existing(&tmp_path, &vault_path)
    } else {
        move_new(&tmp_path, &vault_path)
    };

    if let Err(e) = resultat {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    // Purge **après** que le fichier neuf est en place, et seulement si une
    // sauvegarde vient d'être ajoutée (`docs/j2a-spec.md` §2.3). Son issue est
    // volontairement ignorée : `prune_backups` ne rend jamais d'erreur, et un
    // ménage incomplet ne doit pas transformer un enregistrement réussi en
    // échec pour le client du pipe.
    if had_previous && sauvegarde_ok {
        let _ = backup::prune_backups(&vault_path, &backups_dir, now_ms, RetentionPolicy::DEFAULT);
    }
    Ok(())
}

fn write_temp_file(tmp_path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)?;
    f.write_all(bytes)?;
    // `File::sync_all` sur Windows appelle `FlushFileBuffers` : la
    // durabilité du contenu, avant tout renommage (`docs/j2a-spec.md` §2.2).
    f.sync_all()?;
    drop(f);
    Ok(())
}

fn unique_temp_path(parent: &Path, vault_path: &Path) -> PathBuf {
    let nom = vault_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| VAULT_FILE_NAME.to_owned());
    let suffixe: [u8; 8] = random_array(&mut OsRng);
    parent.join(format!(
        "{nom}.tmp.{}",
        data_encoding::HEXLOWER.encode(&suffixe)
    ))
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

fn replace_existing(tmp_path: &Path, vault_path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{ReplaceFileW, REPLACEFILE_WRITE_THROUGH};

    let cible = to_wide_null(vault_path);
    let remplacement = to_wide_null(tmp_path);

    // SAFETY: `cible` et `remplacement` sont des chaînes larges valides,
    // terminées par un zéro, vivantes pour la durée de l'appel.
    // `lpBackupFileName` est nul : la sauvegarde a déjà été faite
    // séparément, avant cet appel (`docs/j2a-spec.md` §2.2).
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
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn move_new(tmp_path: &Path, vault_path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let source = to_wide_null(tmp_path);
    let cible = to_wide_null(vault_path);

    // SAFETY: mêmes garanties que `replace_existing`.
    let ok = unsafe {
        MoveFileExW(
            source.as_ptr(),
            cible.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Purge les temporaires orphelins d'un arrêt brutal précédent — motif exact
/// uniquement, jamais un fichier étranger (`docs/j2a-spec.md` §2.1).
pub fn sweep_orphan_temps(paths: &VaultPaths) {
    let vault_path = paths.vault();
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    let nom = vault_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| VAULT_FILE_NAME.to_owned());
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

    const MDP: &[u8] = b"mot de passe de test pour le pipeline d'ecriture";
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
    fn premiere_ecriture_puis_relecture() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());
        assert!(!vault_exists(&paths));

        let octets = coffre_serialise(1);
        write_vault_atomically(&paths, &octets, 1_700_000_000_000).unwrap();
        assert!(vault_exists(&paths));

        let relu = read_vault_bytes(&paths).unwrap();
        assert_eq!(relu, octets);
        LockedVault::parse(&relu).unwrap().unlock(&creds()).unwrap();
    }

    #[test]
    fn une_mise_a_jour_sauvegarde_l_ancien_contenu() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());

        let premier = coffre_serialise(2);
        write_vault_atomically(&paths, &premier, 1_700_000_000_000).unwrap();
        let second = coffre_serialise(3);
        write_vault_atomically(&paths, &second, 1_700_000_060_000).unwrap();

        assert_eq!(read_vault_bytes(&paths).unwrap(), second);
        let sauvegardes: Vec<_> = std::fs::read_dir(paths.backups_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(sauvegardes.len(), 1);
        let contenu = std::fs::read(sauvegardes[0].path()).unwrap();
        assert_eq!(contenu, premier);
        LockedVault::parse(&contenu)
            .unwrap()
            .unlock(&creds())
            .unwrap();
    }

    #[test]
    fn sweep_supprime_les_temporaires_orphelins_et_rien_d_autre() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());
        std::fs::write(paths.vault(), b"coffre").unwrap();
        std::fs::write(dir.path().join("vault.svault.tmp.aabbccdd"), b"x").unwrap();
        std::fs::write(dir.path().join("un-fichier-etranger.txt"), b"x").unwrap();

        sweep_orphan_temps(&paths);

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
    fn le_nom_de_sauvegarde_ecrit_est_celui_que_la_purge_reconnait() {
        use sidvault_core::vault::backup::BackupName;

        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());
        write_vault_atomically(&paths, &coffre_serialise(20), 1_700_000_000_000).unwrap();
        write_vault_atomically(&paths, &coffre_serialise(21), 1_700_000_060_000).unwrap();

        let noms: Vec<String> = std::fs::read_dir(paths.backups_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(noms.len(), 1);
        // La propriété qui compte : ce que l'écrivain produit, la purge sait
        // l'analyser. Si les deux dérivaient, la rotation cesserait
        // silencieusement de borner quoi que ce soit.
        let analyse = BackupName::parse(&noms[0]).expect("nom non reconnu par la purge");
        // L'horodatage est celui de l'écriture qui a **produit** la
        // sauvegarde, la seconde, pas celui du contenu sauvegardé.
        assert_eq!(analyse.timestamp(), "20231114T221420Z");
        assert_eq!(analyse.file_name(), noms[0]);
    }

    /// La borne tient côté agent aussi, avec son horloge injectée — et la
    /// sauvegarde la plus récente survit.
    #[test]
    fn la_rotation_est_bornee_et_garde_la_plus_recente() {
        use sidvault_core::vault::backup::DEFAULT_MAX_COUNT;

        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());

        let ecritures = DEFAULT_MAX_COUNT * 2;
        let mut dernier_avant = Vec::new();
        for i in 0..ecritures {
            if i + 1 == ecritures {
                dernier_avant = read_vault_bytes(&paths).unwrap();
            }
            // Une seconde d'écart par écriture : l'horloge de l'agent est
            // injectée, donc entièrement maîtrisée par ce test.
            let quand = 1_700_000_000_000 + (i as i64) * 1_000;
            write_vault_atomically(&paths, &coffre_serialise(i as u8), quand).unwrap();
        }

        let sauvegardes: Vec<Vec<u8>> = std::fs::read_dir(paths.backups_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| std::fs::read(e.path()).ok())
            .collect();
        assert_eq!(sauvegardes.len(), DEFAULT_MAX_COUNT);
        assert!(
            sauvegardes.contains(&dernier_avant),
            "la sauvegarde la plus récente a été purgée"
        );
    }

    /// La borne d'âge s'applique aussi : dix écritures espacées d'un an ne
    /// laissent pas dix copies ouvrables derrière d'anciens facteurs.
    #[test]
    fn la_borne_d_age_s_applique_avec_l_horloge_injectee() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());

        let an_ms = 365 * 86_400_000i64;
        for i in 0..6 {
            write_vault_atomically(
                &paths,
                &coffre_serialise(30 + i as u8),
                1_700_000_000_000 + i * an_ms,
            )
            .unwrap();
        }

        let combien = std::fs::read_dir(paths.backups_dir()).unwrap().count();
        assert_eq!(
            combien, 1,
            "seule la sauvegarde de l'année en cours devait rester"
        );
    }
}
