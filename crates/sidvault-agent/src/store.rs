//! Cycle de vie du fichier coffre (`docs/j2a-spec.md` §2).
//!
//! **Duplication assumée et documentée.** `crates/sidvault-cli/src/atomic_write.rs`
//! implémente déjà une écriture atomique très proche de celle-ci pour le
//! CLI direct de J1. Ce jalon a pour consigne explicite de ne pas toucher
//! `sidvault-cli` — un autre agent y travaille en parallèle — et de ne pas
//! lui faire porter de dépendance nouvelle depuis `sidvault-agent`, ce qui
//! aurait couplé la compilation de cet agent à un crate en cours de
//! modification concurrente. Le pipeline ci-dessous est donc une seconde
//! implémentation de la même séquence Win32 (`docs/j2a-spec.md` §2.2),
//! volontairement réduite à ce que l'ossature de ce jalon exige : une seule
//! sauvegarde par écriture, meilleur effort, **aucune purge par quota**
//! (« rotation des sauvegardes au-delà de ce que le CLI fait déjà » est
//! explicitement hors périmètre — voir le rapport de ce jalon). Un futur
//! jalon qui unifierait les deux devrait faire vivre cette logique dans
//! `sidvault-core` ou dans un crate neutre que les deux clients partagent.

use std::io;
use std::path::{Path, PathBuf};

use sidvault_core::rng::{random_array, OsRng};
use sidvault_core::vault::header::Header;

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
}

/// Formate un instant Unix en millisecondes selon `AAAAMMJJThhmmssZ`
/// (`docs/j2a-spec.md` §2.3) : tri lexicographique = ordre chronologique.
fn format_compact_utc(unix_ms: i64) -> String {
    let total_secs = unix_ms.div_euclid(1000);
    // Algorithme civil de Howard Hinnant, sans dépendance externe : suffisant
    // pour horodater un nom de fichier, jamais utilisé pour une décision de
    // sécurité.
    let z = total_secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    let secs_of_day = total_secs.rem_euclid(86_400);
    let (h, mi, s) = (
        secs_of_day / 3600,
        (secs_of_day / 60) % 60,
        secs_of_day % 60,
    );
    format!("{y:04}{m:02}{d:02}T{h:02}{mi:02}{s:02}Z")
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
/// l'ancien contenu au préalable — meilleur effort, jamais bloquant
/// (`docs/j2a-spec.md` §2.2, §2.3).
pub fn write_vault_atomically(paths: &VaultPaths, bytes: &[u8], now_ms: i64) -> io::Result<()> {
    let vault_path = paths.vault();
    let backups_dir = paths.backups_dir();
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, &vault_path);
    write_temp_file(&tmp_path, bytes)?;

    let had_previous = vault_path.exists();
    if had_previous {
        // Meilleur effort, documenté : un échec ici ne doit jamais bloquer
        // l'écriture principale (`docs/j2a-spec.md` §2.3).
        let _ = backup_previous(&vault_path, &backups_dir, now_ms);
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

fn backup_previous(vault_path: &Path, backups_dir: &Path, now_ms: i64) -> io::Result<()> {
    std::fs::create_dir_all(backups_dir)?;
    let ancien = std::fs::read(vault_path)?;
    let generation = Header::decode(&ancien).map(|h| h.generation).unwrap_or(0);
    let horodatage = format_compact_utc(now_ms);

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
    fn le_format_d_horodatage_trie_dans_l_ordre_chronologique() {
        let a = format_compact_utc(1_700_000_000_000);
        let b = format_compact_utc(1_700_000_060_000);
        assert!(a < b, "{a} devrait précéder {b}");
    }
}
