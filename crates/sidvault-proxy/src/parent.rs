//! Vérifie que ce processus a été lancé par un navigateur, pas par un script.
//!
//! # Ce que ceci ferme, et ce que ça ne ferme pas
//!
//! Le test d'intrusion mené sur ce projet a exécuté avec succès le vecteur que
//! `docs/design.md` §5.2 nomme « le député embrouillé » : un processus
//! quelconque du même utilisateur, sans droit particulier, lance directement
//! `sidvault-proxy.exe` — le vrai binaire, non modifié — en lui passant en
//! argument l'origine d'extension autorisée, lisible dans le manifeste
//! d'hôte natif voisin du binaire (ce n'est pas un secret : Chrome doit
//! pouvoir la lire, donc tout processus du même compte le peut aussi). Le
//! relais servait alors n'importe quelle requête `FillCredential` pour
//! n'importe quelle entrée dont l'attaquant connaît déjà l'URL — connue
//! gratuitement par `ListEntries`, ouvert à la même classe.
//!
//! Ce module ferme précisément **ce geste-là** : lancer le relais directement
//! depuis un shell, un script ou un processus quelconque. Il vérifie que le
//! **parent direct** de ce processus est un exécutable de navigateur connu
//! (`chrome.exe` ou `msedge.exe`, les deux seuls navigateurs que ce projet
//! prend en charge) avant de servir la moindre requête.
//!
//! **Ce que ça ne ferme pas, à énoncer sans détour**, et la raison pour
//! laquelle `docs/design.md` §5.2 avait initialement écarté cette défense :
//!
//! - un attaquant qui **compromet déjà le navigateur lui-même** — extension
//!   malveillante avec `nativeMessaging`, injection dans le processus
//!   navigateur — a un parent légitime par construction ; cette vérification
//!   ne le voit pas ;
//! - un lanceur intermédiaire légitime (certains outils de virtualisation,
//!   un navigateur portable qui relance son propre processus) peut casser ce
//!   contrôle pour un usage honnête. C'est un compromis assumé : l'exigence de
//!   ce jalon est de fermer le vecteur *démontré*, pas d'atteindre un contrôle
//!   parfait qui n'existe pas sur cette plateforme ;
//! - le PID du parent peut en théorie être recyclé entre le moment où le
//!   navigateur lance ce processus et celui où cette vérification s'exécute.
//!   La fenêtre est de l'ordre de la milliseconde, au tout début du
//!   démarrage : rendue négligeable plutôt que nulle, comme le reste du
//!   projet le fait déjà pour des fenêtres similaires (`docs/design.md` §4.6
//!   sur le compteur de génération, par exemple).
//!
//! Ce module réduit donc la facilité du vecteur démontré ; il ne prétend pas
//! fermer la classe P2 (code hostile déjà exécuté sous le compte de
//! l'utilisateur) que `docs/design.md` §2 exclut explicitement du modèle de
//! menace v1.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Noms de fichier des navigateurs pris en charge, tels qu'annoncés par
/// `README.md` — « Chrome et Edge ». Comparaison insensible à la casse.
const NAVIGATEURS_CONNUS: &[&str] = &["chrome.exe", "msedge.exe"];

/// Nom de la variable d'environnement qui, **uniquement quand ce crate est
/// compilé avec la fonctionnalité `test-support`**, dispense
/// `tests/bout_en_bout.rs` d'un vrai navigateur pour parent. Absente de tout
/// binaire livré : voir `Cargo.toml` pour la raison vérifiable en compilant.
#[cfg(feature = "test-support")]
const VARIABLE_CONTOURNEMENT_TEST: &str = "SIDVAULT_PROXY_TEST_SKIP_PARENT_CHECK";

/// Vrai si le processus parent direct de celui-ci est un navigateur connu.
///
/// Toute impossibilité de trancher — instantané introuvable, parent déjà
/// terminé, chemin illisible — rend `false` : un doute se traduit en refus,
/// jamais en laissez-passer, comme partout ailleurs dans ce relais.
pub fn appelant_est_un_navigateur() -> bool {
    #[cfg(feature = "test-support")]
    if std::env::var_os(VARIABLE_CONTOURNEMENT_TEST).is_some() {
        return true;
    }

    match nom_du_parent() {
        Some(nom) => NAVIGATEURS_CONNUS
            .iter()
            .any(|connu| nom.eq_ignore_ascii_case(connu)),
        None => false,
    }
}

/// Nom de fichier (sans répertoire) de l'exécutable du parent direct de ce
/// processus, ou `None` si l'un des maillons de la chaîne échoue.
fn nom_du_parent() -> Option<String> {
    let pid_parent = pid_du_parent()?;
    let chemin = chemin_de_l_executable(pid_parent)?;
    chemin
        .file_name()
        .map(|nom| nom.to_string_lossy().into_owned())
}

/// PID du processus parent direct de ce processus.
///
/// Windows n'a pas d'appel qui rende directement « qui m'a lancé » : il faut
/// parcourir un instantané de tous les processus du système et y chercher sa
/// propre entrée, qui porte le PID de son parent
/// (`docs/design.md` n'a pas de précédent pour cette API précise, mais le
/// motif — instantané, recherche, fermeture — est celui déjà employé côté
/// agent pour la vérification de binaire client, `crates/sidvault-agent/src/
/// win32/process.rs`).
fn pid_du_parent() -> Option<u32> {
    // SAFETY: `TH32CS_SNAPPROCESS` sans PID cible instantanée tous les
    // processus du système ; le HANDLE renvoyé est vérifié avant usage et
    // fermé dans tous les chemins de sortie de cette fonction.
    let instantane = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if instantane == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return None;
    }

    // SAFETY: aucune précondition au-delà d'un HANDLE courant — pas de
    // paramètres, appelable depuis n'importe quel thread.
    let pid_courant = unsafe { GetCurrentProcessId() };

    let mut entree = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        cntUsage: 0,
        th32ProcessID: 0,
        th32DefaultHeapID: 0,
        th32ModuleID: 0,
        cntThreads: 0,
        th32ParentProcessID: 0,
        pcPriClassBase: 0,
        dwFlags: 0,
        szExeFile: [0; 260],
    };

    // SAFETY: `instantane` est un HANDLE valide vérifié ci-dessus ; `entree`
    // est initialisée avec `dwSize` posé comme l'exige cette API, condition
    // que `Process32FirstW` documente pour reconnaître la structure.
    let mut trouve = unsafe { Process32FirstW(instantane, &mut entree) };
    let mut resultat = None;
    while trouve != 0 {
        if entree.th32ProcessID == pid_courant {
            resultat = Some(entree.th32ParentProcessID);
            break;
        }
        // SAFETY: mêmes garanties que l'appel précédent, à l'itération
        // suivante du même instantané.
        trouve = unsafe { Process32NextW(instantane, &mut entree) };
    }

    // SAFETY: `instantane` est le HANDLE ouvert au tout début de cette
    // fonction, jamais fermé ailleurs.
    unsafe { CloseHandle(instantane) };
    resultat
}

/// Chemin complet de l'exécutable d'un processus désigné par son PID.
///
/// Pas de canonisation par jonction ici, à la différence de la vérification
/// de binaire client côté agent (`crates/sidvault-agent/src/win32/
/// process.rs`) : cette fonction ne fonde aucune décision d'octroi de
/// confiance forte, seulement une heuristique de nom de fichier — voir la
/// documentation de ce module pour ses limites assumées.
fn chemin_de_l_executable(pid: u32) -> Option<PathBuf> {
    // SAFETY: `pid` est un identifiant de processus quelconque ; `OpenProcess`
    // rend NULL en cas d'échec (parent déjà terminé, PID recyclé en un
    // processus d'un autre utilisateur), vérifié ci-dessous.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut tampon = vec![0u16; 32768];
    let mut taille = tampon.len() as u32;
    // SAFETY: `handle` vient d'être ouvert avec succès ci-dessus ; `tampon`
    // est un tampon valide de `taille` éléments `u16`.
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, tampon.as_mut_ptr(), &mut taille)
    };

    // SAFETY: `handle` a été ouvert par l'appel `OpenProcess` ci-dessus,
    // jamais fermé ailleurs dans cette fonction.
    unsafe { CloseHandle(handle) };

    if ok == 0 {
        return None;
    }
    tampon.truncate(taille as usize);
    Some(PathBuf::from(OsString::from_wide(&tampon)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Verrou mutuel entre les tests de ce module qui interrogent
    /// `appelant_est_un_navigateur()` pendant qu'un autre pose ou retire
    /// `VARIABLE_CONTOURNEMENT_TEST` : les variables d'environnement sont
    /// globales au **processus**, jamais par thread. Sans lui,
    /// `la_variable_de_contournement_ne_vaut_que_sous_test_support` (qui pose
    /// la variable le temps de son assertion) peut s'exécuter en parallèle
    /// avec `le_parent_du_processus_de_test_n_est_pas_un_navigateur` sur un
    /// autre thread du même harnais — cargo les répartit ainsi par défaut —
    /// et faire échouer celui-ci par contamination, de façon intermittente
    /// selon l'ordonnancement. Reproduit en CI et localement avec
    /// `cargo test --all-features`, seule combinaison qui active
    /// `test-support` et fait donc exister les deux tests à la fois.
    static VERROU_VARIABLE_ENV: Mutex<()> = Mutex::new(());

    /// Prend le verrou sans jamais paniquer sur un empoisonnement : un test
    /// précédent qui aurait paniqué en tenant ce verrou ne doit pas faire
    /// échouer tous les suivants en cascade — même raisonnement que
    /// `crate::tray::verrou` côté agent.
    fn verrou() -> std::sync::MutexGuard<'static, ()> {
        VERROU_VARIABLE_ENV
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn le_parent_du_processus_de_test_n_est_pas_un_navigateur() {
        let _garde = verrou();
        // Le harnais de test cargo est lancé par cargo lui-même (ou par
        // l'exécuteur de la suite), jamais par chrome.exe ni msedge.exe :
        // ce test épingle le comportement de refus par défaut sans avoir à
        // simuler un vrai navigateur.
        assert!(!appelant_est_un_navigateur());
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn la_variable_de_contournement_ne_vaut_que_sous_test_support() {
        let _garde = verrou();
        // Sans elle, un test lancé par cargo (parent non navigateur) échoue
        // par construction — cette variable est ce qui rend
        // `tests/bout_en_bout.rs` exécutable sans vrai navigateur. Posée ici
        // via `temp-env`-like scope manuel : retirée avant la fin du test
        // pour ne pas fuiter vers les autres tests de ce binaire.
        std::env::set_var(VARIABLE_CONTOURNEMENT_TEST, "1");
        assert!(appelant_est_un_navigateur());
        std::env::remove_var(VARIABLE_CONTOURNEMENT_TEST);
    }

    #[test]
    fn resoudre_le_pid_du_parent_ne_panique_jamais() {
        // Pas d'assertion sur la valeur : selon l'environnement (conteneur,
        // service, débogueur attaché), le parent peut être introuvable. Ce
        // test garantit seulement l'absence de panique et de fuite de
        // handle détectable par un plantage.
        let _ = pid_du_parent();
    }
}
