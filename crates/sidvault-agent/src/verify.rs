//! Vérification d'une connexion à l'acceptation (`docs/j2a-spec.md` §4.2).
//!
//! Combine la résolution PID → chemin canonique → empreinte
//! (`crate::win32::process`) et le manifeste de développement
//! (`crate::manifest`) pour établir, une fois pour toute la durée d'une
//! connexion, la classe de confiance non falsifiable du client — ou refuser
//! la connexion avant qu'aucun message ne soit traité.

use sha2::{Digest, Sha256};
use sidvault_proto::TrustClass;

use crate::manifest::DevManifest;
use crate::win32::process::{self, ProcessHandle};

/// Raison du refus d'une connexion à la vérification.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// Le processus n'a pas pu être ouvert (déjà terminé, droits refusés).
    #[error("impossible d'ouvrir le processus client : {0}")]
    ProcessOpenFailed(std::io::Error),
    /// Le chemin canonique de l'exécutable n'a pas pu être résolu.
    #[error("impossible de résoudre le chemin de l'exécutable client : {0}")]
    PathResolutionFailed(std::io::Error),
    /// Le contenu de l'exécutable n'a pas pu être lu pour en calculer
    /// l'empreinte.
    #[error("impossible de lire l'exécutable client pour en calculer l'empreinte : {0}")]
    ReadFailed(std::io::Error),
    /// Le chemin canonique de l'exécutable n'est pas sous la racine de
    /// confiance retenue au démarrage (P14, `docs/j2a-spec.md` §4.2, §8.2).
    /// Vérifié **après** canonisation par `GetFinalPathNameByHandleW`, donc
    /// insensible à une jonction NTFS qui ferait apparaître un chemin brut
    /// comme sous cette racine alors qu'il pointe ailleurs.
    #[error("l'exécutable client n'est pas situé sous la racine de confiance de l'agent")]
    OutsideTrustRoot,
    /// L'empreinte calculée n'a aucune correspondance dans le manifeste.
    /// **Ce n'est pas nécessairement une attaque** : c'est aussi le
    /// symptôme normal d'une mise à jour manuelle du client pendant que
    /// l'agent tourne (`docs/j2a-spec.md` §4.2).
    #[error("empreinte inconnue du manifeste : le client a peut-être été mis à jour, redémarrez l'agent")]
    UnknownFingerprint,
}

/// Compare deux chemins déjà canonisés pour une relation de préfixe,
/// insensible à la casse (les chemins Windows le sont).
///
/// Compare par **composants** (`Path::starts_with`), jamais par octets bruts
/// d'une chaîne : une comparaison `str::starts_with` accepterait à tort
/// `C:\Foo-Malicieux\x.exe` comme « sous » `C:\Foo`, puisque la chaîne
/// `"c:\foo-malicieux\x.exe"` commence bien par `"c:\foo"` sans qu'aucun
/// séparateur ne sépare les deux noms de répertoire. `Path::starts_with`
/// compare la liste des composants (`C:\`, `Foo-Malicieux`, `x.exe` contre
/// `C:\`, `Foo`) et rejette ce cas, tout en acceptant toujours
/// `C:\Foo\x.exe` comme sous `C:\Foo`.
fn chemin_est_sous(chemin: &std::path::Path, racine: &std::path::Path) -> bool {
    let a = std::path::PathBuf::from(chemin.to_string_lossy().to_lowercase());
    let b = std::path::PathBuf::from(racine.to_string_lossy().to_lowercase());
    a.starts_with(&b)
}

/// Identité vérifiée d'une connexion acceptée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedClient {
    /// Classe de confiance, établie **uniquement** par le manifeste et
    /// l'empreinte — jamais auto-déclarée par le client.
    pub class: TrustClass,
}

/// Vérifie l'identité du processus dont le PID est fourni, et lui attribue
/// une classe de confiance d'après le manifeste.
///
/// `pid` doit être celui obtenu par `GetNamedPipeClientProcessId`
/// **immédiatement** après acceptation de la connexion
/// (`docs/j2a-spec.md` §4.2) — cette fonction ouvre elle-même le processus
/// pour toute la vérification, jamais par une résolution PID répétée.
pub fn verify_client_pid(pid: u32, manifest: &DevManifest) -> Result<VerifiedClient, VerifyError> {
    let handle: ProcessHandle =
        process::open_query_limited(pid).map_err(VerifyError::ProcessOpenFailed)?;
    verify_client_handle(&handle, manifest)
}

/// Même vérification qu'un `HANDLE` de processus déjà ouvert — utile pour
/// les tests qui vérifient leur propre processus ou un processus enfant
/// qu'ils ont eux-mêmes lancé, sans passer par un vrai pipe.
pub fn verify_client_handle(
    process: &ProcessHandle,
    manifest: &DevManifest,
) -> Result<VerifiedClient, VerifyError> {
    let chemin = process::canonical_exe_path(process).map_err(VerifyError::PathResolutionFailed)?;

    // P14 : quatre combinaisons (chemin sous la racine : oui/non) ×
    // (empreinte présente : oui/non), seule (oui, oui) est acceptée. Le
    // chemin est vérifié après canonisation, donc insensible à une jonction
    // NTFS qui ferait apparaître un chemin brut comme sous cette racine.
    if !chemin_est_sous(&chemin, manifest.root()) {
        return Err(VerifyError::OutsideTrustRoot);
    }

    let octets = process::read_exe_bytes(&chemin).map_err(VerifyError::ReadFailed)?;
    let empreinte: [u8; 32] = Sha256::digest(&octets).into();

    manifest
        .class_for(&empreinte)
        .map(|class| VerifiedClient { class })
        .ok_or(VerifyError::UnknownFingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::DevManifest;

    #[test]
    fn le_processus_de_test_lui_meme_est_rejete_hors_manifeste() {
        // Le binaire de test cargo tourne depuis `target/debug/deps/`, pas
        // depuis ce répertoire temporaire vide : rejeté avant même la
        // question de l'empreinte, pour ne pas être sous la racine de
        // confiance retenue. Ce test vérifie que le chemin d'échec ne
        // panique jamais et ne retourne jamais une classe par défaut.
        let dir = tempfile::tempdir().unwrap();
        let manifeste = DevManifest::scan(dir.path()).unwrap();
        let resultat = verify_client_pid(std::process::id(), &manifeste);
        assert!(matches!(resultat, Err(VerifyError::OutsideTrustRoot)));
    }

    #[test]
    fn un_binaire_copie_sous_un_nom_connu_obtient_sa_classe() {
        // On copie un exécutable système sous le nom `sidvault.exe` dans un
        // répertoire de manifeste dédié, puis on le lance comme processus
        // enfant de longue durée pour vérifier le chemin complet
        // PID → chemin canonique → empreinte → classe, avec de vrais
        // processus (`docs/j2a-spec.md` §8.1 : « aucune n'exige de bureau
        // interactif »). `cmd.exe` plutôt que le binaire de test lui-même :
        // ce dernier interpréterait un argument inconnu comme un filtre de
        // test et pourrait sortir avant que la vérification n'ait eu lieu.
        let dir = tempfile::tempdir().unwrap();
        let cible = dir.path().join("sidvault.exe");
        let source_systeme = std::env::var("SystemRoot")
            .map(|racine| {
                std::path::PathBuf::from(racine)
                    .join("System32")
                    .join("cmd.exe")
            })
            .unwrap_or_else(|_| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        std::fs::copy(&source_systeme, &cible).unwrap();

        let manifeste = DevManifest::scan(dir.path()).unwrap();

        let mut enfant = std::process::Command::new(&cible)
            .args(["/c", "ping -n 20 127.0.0.1 >NUL"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("le binaire copié doit pouvoir démarrer");

        let pid = enfant.id();
        let resultat = verify_client_pid(pid, &manifeste);
        let _ = enfant.kill();
        let _ = enfant.wait();

        assert_eq!(resultat.unwrap().class, TrustClass::Terminal);
    }

    #[test]
    fn un_repertoire_voisin_partageant_le_prefixe_n_est_pas_sous_la_racine() {
        // Régression : `chemin_est_sous` comparait autrefois par octets de
        // chaîne (`str::starts_with`), ce qui acceptait à tort un répertoire
        // voisin dont le nom canonisé partage le préfixe de la racine de
        // confiance — `SidVault-Malicieux` contre `SidVault` — sans qu'aucun
        // séparateur de chemin ne les distingue textuellement. On construit
        // ici exactement ce cas : deux répertoires temporaires côte à côte,
        // le second nommé en ajoutant un suffixe au nom du premier plutôt
        // qu'en repartant d'un nom indépendant, pour reproduire la collision
        // de préfixe qu'un `tempfile::tempdir()` isolé ne peut jamais
        // produire par construction.
        let racine = tempfile::tempdir().unwrap();
        let nom_voisin = format!(
            "{}-malicieux",
            racine.path().file_name().unwrap().to_string_lossy()
        );
        let voisin = racine.path().parent().unwrap().join(nom_voisin);
        std::fs::create_dir(&voisin).unwrap();

        let cible = voisin.join("sidvault.exe");
        let source_systeme = std::env::var("SystemRoot")
            .map(|r| std::path::PathBuf::from(r).join("System32").join("cmd.exe"))
            .unwrap_or_else(|_| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        std::fs::copy(&source_systeme, &cible).unwrap();

        let manifeste = DevManifest::scan(racine.path()).unwrap();

        let mut enfant = std::process::Command::new(&cible)
            .args(["/c", "ping -n 20 127.0.0.1 >NUL"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("le binaire copié doit pouvoir démarrer");

        let pid = enfant.id();
        let resultat = verify_client_pid(pid, &manifeste);
        let _ = enfant.kill();
        let _ = enfant.wait();
        let _ = std::fs::remove_dir_all(&voisin);

        assert!(matches!(resultat, Err(VerifyError::OutsideTrustRoot)));
    }
}
