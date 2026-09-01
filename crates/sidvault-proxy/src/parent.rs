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
//! **parent effectif** de ce processus est un exécutable de navigateur connu
//! (`chrome.exe`, `msedge.exe` ou `opera.exe`, les seuls navigateurs que ce
//! projet prend en charge) avant de servir la moindre requête.
//!
//! # « Direct » ne l'est pas : l'interposition `cmd.exe` de Chromium
//!
//! Constaté en observant un vrai lancement, par Chrome comme par Opera, sur
//! cette plateforme : le parent **direct** de `sidvault-proxy.exe` n'est
//! jamais le navigateur, mais un `cmd.exe` intermédiaire —
//! `cmd.exe /d /s /c "<hôte> <origine> --parent-window=…" <
//! \\.\pipe\chrome.nativeMessaging.in.* > \\.\pipe\chrome.nativeMessaging.out.*`
//! — que Chromium utilise sur Windows pour rediriger l'entrée et la sortie
//! standard du processus fils vers les tubes du native messaging. Une
//! vérification arrêtée au parent direct refuserait donc **tout** navigateur
//! sans exception, ce qui a été le cas jusqu'à ce que ce point soit constaté :
//! `docs/extension.md` documentait explicitement que cette chaîne n'avait
//! encore jamais été exercée depuis un vrai navigateur, et c'est précisément
//! ce qui a laissé passer l'écart. Ce module remonte donc d'un rang avant de
//! comparer le nom obtenu à `NAVIGATEURS_CONNUS` — mais sous deux conditions,
//! parce que ce rang supplémentaire n'est vérifié par rien : le parent direct
//! est vivant et tient nos tubes, tandis que le grand-parent n'est qu'un
//! numéro inscrit dans un champ que Windows fige à la création et ne corrige
//! jamais quand ce processus meurt.
//!
//! 1. **Le parent direct doit être exactement le `cmd.exe` de `System32`**,
//!    chemin complet comparé, pas seulement un fichier portant ce nom :
//!    reconnaître `cmd.exe` n'est pas un constat parmi d'autres, c'est le
//!    jeton qui autorise à ignorer le parent réel et à en juger un autre.
//! 2. **Le grand-parent doit être né avant lui** (`GetProcessTimes`). C'est le
//!    seul fait qu'un recyclage de PID ne peut pas falsifier, et la même
//!    exigence est posée entre le parent direct et ce processus-ci.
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
//! - le recyclage de PID **est** fermé, mais par l'ordre de création seul
//!   (condition 2 ci-dessus), pas par un handle conservé comme le fait
//!   l'agent (`docs/design.md` §5.2 point 2) : ce processus n'existait pas au
//!   moment où le navigateur l'a lancé, il ne peut donc épingler après coup
//!   aucun de ses ancêtres. Un attaquant qui parviendrait à faire naître son
//!   faux navigateur **avant** le `cmd.exe` qu'il prétend avoir engendré
//!   passerait — mais il lui faut alors deviner à l'avance un PID pas encore
//!   attribué, ce que l'ordre de création ne lui donne pas ;
//! - **rien n'empêche un processus du même compte de se déclarer engendré par
//!   le navigateur** : `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` le permet en un
//!   attribut de `CreateProcess`, sans course ni recyclage, dès lors qu'il
//!   obtient `PROCESS_CREATE_PROCESS` sur `chrome.exe` — ce qu'un processus du
//!   même utilisateur obtient. Cette brèche-ci n'est ni un navigateur
//!   compromis ni un lanceur intermédiaire : c'est la limite de fond de toute
//!   vérification de parenté sur cette plateforme, et la raison pour laquelle
//!   la ligne qui suit n'est pas une formule de politesse ;
//!
//! Ce module réduit donc la facilité du vecteur démontré ; il ne prétend pas
//! fermer la classe P2 (code hostile déjà exécuté sous le compte de
//! l'utilisateur) que `docs/design.md` §2 exclut explicitement du modèle de
//! menace v1.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Noms de fichier des navigateurs pris en charge, tels qu'annoncés par
/// `README.md` — « Chrome, Edge et Opera ». Comparaison insensible à la
/// casse.
///
/// Opera n'a pas sa propre déclaration de native messaging dans
/// `scripts/install.ps1` : constaté en usage, il relit la même clé de
/// registre que Chrome (`HKCU\...\Google\Chrome\NativeMessagingHosts`), ce
/// qui suffit à ce qu'il trouve le manifeste. Sans cette entrée-ci, le
/// relais le refuserait quand même une fois lancé : `opera.exe` n'étant pas
/// un navigateur connu, `Diagnostic::ParentNonNavigateur`.
const NAVIGATEURS_CONNUS: &[&str] = &["chrome.exe", "msedge.exe", "opera.exe"];

/// Nom de l'interposition que Chromium place entre le navigateur et l'hôte
/// natif sur Windows. Voir la documentation de ce module.
const RELAIS_CMD: &str = "cmd.exe";

/// Nom de la variable d'environnement qui, **uniquement quand ce crate est
/// compilé avec la fonctionnalité `test-support`**, dispense
/// `tests/bout_en_bout.rs` d'un vrai navigateur pour parent. Absente de tout
/// binaire livré : voir `Cargo.toml` pour la raison vérifiable en compilant.
#[cfg(feature = "test-support")]
const VARIABLE_CONTOURNEMENT_TEST: &str = "SIDVAULT_PROXY_TEST_SKIP_PARENT_CHECK";

/// Vrai si le parent effectif de ce processus (voir la documentation de ce
/// module pour ce que « effectif » recouvre) est un navigateur connu.
///
/// Toute impossibilité de trancher — instantané introuvable, parent déjà
/// terminé, chemin illisible — rend `false` : un doute se traduit en refus,
/// jamais en laissez-passer, comme partout ailleurs dans ce relais.
pub fn appelant_est_un_navigateur() -> bool {
    #[cfg(feature = "test-support")]
    if std::env::var_os(VARIABLE_CONTOURNEMENT_TEST).is_some() {
        return true;
    }

    let Some(pid_parent) = pid_du_parent() else {
        return false;
    };

    // SAFETY: aucune précondition au-delà d'un HANDLE courant — pas de
    // paramètres, appelable depuis n'importe quel thread.
    let pid_courant = unsafe { GetCurrentProcessId() };

    // Le PID du parent vient d'un champ que Windows fige à la création de ce
    // processus : il dit qui nous a lancés, pas qui porte ce numéro
    // maintenant. Exiger que le parent soit né avant nous coûte deux appels
    // et referme le recyclage — un processus réattribué sur un numéro libéré
    // est nécessairement né *après* son prétendu enfant.
    if !engendre_avant(pid_parent, pid_courant) {
        return false;
    }

    match resoudre_parent_effectif(pid_parent) {
        Some(nom) => est_navigateur_connu(&nom),
        None => false,
    }
}

/// `nom` (nom de fichier seul, avec extension) désigne-t-il un navigateur de
/// `NAVIGATEURS_CONNUS` ? Extrait de [`appelant_est_un_navigateur`] pour être
/// testable sans dépendre du vrai arbre de processus.
fn est_navigateur_connu(nom: &str) -> bool {
    NAVIGATEURS_CONNUS
        .iter()
        .any(|connu| nom.eq_ignore_ascii_case(connu))
}

/// Nom de fichier (sans répertoire) de l'exécutable du parent à considérer
/// comme « le navigateur » : celui de `pid`, sauf si `pid` désigne
/// l'interposition `cmd.exe` de Chromium — auquel cas c'est le parent de
/// `pid` qui est résolu à sa place. Rend `None` si l'un des maillons de la
/// chaîne échoue.
///
/// Les deux conditions posées avant d'accepter de remonter d'un rang tiennent
/// à ce que ce rang-là n'est vérifié par rien : le parent direct est vivant et
/// tient nos tubes, tandis que le grand-parent n'est qu'un numéro inscrit dans
/// un champ figé à la création et jamais corrigé quand ce processus meurt.
/// C'est le maillon le plus faible de ce module, et le seul dont l'attaquant
/// choisit librement le moment.
fn resoudre_parent_effectif(pid: u32) -> Option<String> {
    let chemin = chemin_de_l_executable(pid)?;
    let nom = chemin.file_name()?.to_string_lossy().into_owned();
    if !est_l_interposition_de_chromium(&chemin) {
        return Some(nom);
    }
    let pid_au_dessus = pid_parent_de(pid)?;
    if !engendre_avant(pid_au_dessus, pid) {
        return None;
    }
    nom_du_processus(pid_au_dessus)
}

/// `chemin` désigne-t-il exactement le `cmd.exe` du répertoire système ?
///
/// Le nom de fichier ne suffit pas ici, à la différence du nom du navigateur.
/// Reconnaître `cmd.exe` n'est pas un constat parmi d'autres : c'est le jeton
/// qui autorise à **ignorer le parent réel et à en juger un autre**. Le
/// laisser au nom seul offrirait la remontée d'un rang à qui sait copier un
/// fichier dans `%TEMP%`. Le `cmd.exe` que Chromium interpose est toujours
/// celui de `System32`, donc la contrainte ne coûte rien en usage légitime.
fn est_l_interposition_de_chromium(chemin: &Path) -> bool {
    match chemin_systeme_de_cmd() {
        Some(attendu) => chemin
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&attendu.as_os_str().to_string_lossy()),
        None => false,
    }
}

/// Chemin complet du `cmd.exe` du répertoire système, ou `None` si Windows
/// refuse de nommer ce répertoire.
fn chemin_systeme_de_cmd() -> Option<PathBuf> {
    let mut tampon = [0u16; 260];
    // SAFETY: `tampon` est un tampon valide de `len()` éléments `u16`. L'API
    // rend le nombre de caractères écrits (hors NUL), ou zéro en cas d'échec,
    // ou une valeur supérieure à la taille demandée si le tampon était trop
    // petit — les trois cas sont traités juste en dessous.
    let ecrits = unsafe { GetSystemDirectoryW(tampon.as_mut_ptr(), tampon.len() as u32) } as usize;
    if ecrits == 0 || ecrits >= tampon.len() {
        return None;
    }
    let mut chemin = PathBuf::from(OsString::from_wide(&tampon[..ecrits]));
    chemin.push(RELAIS_CMD);
    Some(chemin)
}

/// `pid_ancetre` a-t-il été créé avant `pid_descendant` ?
///
/// C'est le seul fait qu'un recyclage de PID ne peut pas falsifier : un
/// processus réattribué sur un numéro libéré est nécessairement né **après**
/// celui qu'il prétend avoir engendré. `docs/design.md` §5.2 pose déjà le
/// principe pour la vérification de binaire client — « un PID est recyclable,
/// un handle ne l'est pas » — et l'ordre de création en est l'approximation la
/// moins chère là où l'on ne peut conserver aucun handle, faute d'avoir été
/// présent au moment du lancement.
///
/// Rend `false` dès qu'une des deux dates manque : un doute se traduit en
/// refus, jamais en laissez-passer, comme partout ailleurs dans ce relais.
fn engendre_avant(pid_ancetre: u32, pid_descendant: u32) -> bool {
    match (
        date_de_creation(pid_ancetre),
        date_de_creation(pid_descendant),
    ) {
        (Some(ancetre), Some(descendant)) => ancetre <= descendant,
        _ => false,
    }
}

/// Date de création d'un processus, en unités de 100 ns depuis 1601 — la seule
/// des quatre horloges que rend `GetProcessTimes` qui nous intéresse. Comparée
/// telle quelle, jamais convertie en date civile.
fn date_de_creation(pid: u32) -> Option<u64> {
    // SAFETY: `pid` est un identifiant de processus quelconque ; `OpenProcess`
    // rend NULL en cas d'échec (processus déjà terminé, PID appartenant à un
    // autre utilisateur), vérifié ci-dessous.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut creation = zero;
    // Les trois autres horloges (sortie, noyau, utilisateur) sont exigées par
    // l'API mais ne servent à rien ici.
    let mut ignorees = [zero; 3];
    // SAFETY: `handle` vient d'être ouvert avec succès ci-dessus ; les quatre
    // pointeurs désignent des `FILETIME` valides et distincts, que l'API
    // remplit sans jamais les lire.
    let ok = unsafe {
        GetProcessTimes(
            handle,
            &mut creation,
            &mut ignorees[0],
            &mut ignorees[1],
            &mut ignorees[2],
        )
    };

    // SAFETY: `handle` a été ouvert par l'appel `OpenProcess` ci-dessus,
    // jamais fermé ailleurs dans cette fonction.
    unsafe { CloseHandle(handle) };

    if ok == 0 {
        return None;
    }
    Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// Nom de fichier (sans répertoire) de l'exécutable d'un processus désigné
/// par son PID.
fn nom_du_processus(pid: u32) -> Option<String> {
    chemin_de_l_executable(pid).and_then(|chemin| {
        chemin
            .file_name()
            .map(|nom| nom.to_string_lossy().into_owned())
    })
}

/// PID du processus parent direct de ce processus.
fn pid_du_parent() -> Option<u32> {
    // SAFETY: aucune précondition au-delà d'un HANDLE courant — pas de
    // paramètres, appelable depuis n'importe quel thread.
    let pid_courant = unsafe { GetCurrentProcessId() };
    pid_parent_de(pid_courant)
}

/// PID du parent direct de `pid_cible`, ou `None` si l'instantané est
/// introuvable ou que `pid_cible` n'y figure pas (processus déjà terminé).
///
/// Windows n'a pas d'appel qui rende directement « qui a lancé ce PID » : il
/// faut parcourir un instantané de tous les processus du système et y
/// chercher l'entrée demandée, qui porte le PID de son parent
/// (`docs/design.md` n'a pas de précédent pour cette API précise, mais le
/// motif — instantané, recherche, fermeture — est celui déjà employé côté
/// agent pour la vérification de binaire client, `crates/sidvault-agent/src/
/// win32/process.rs`). Généralisée à un PID quelconque, et pas seulement au
/// processus courant, pour pouvoir remonter au-delà de l'interposition
/// `cmd.exe` de Chromium (voir la documentation de ce module).
fn pid_parent_de(pid_cible: u32) -> Option<u32> {
    // SAFETY: `TH32CS_SNAPPROCESS` sans PID cible instantanée tous les
    // processus du système ; le HANDLE renvoyé est vérifié avant usage et
    // fermé dans tous les chemins de sortie de cette fonction.
    let instantane = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if instantane == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return None;
    }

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
        if entree.th32ProcessID == pid_cible {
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
    fn les_trois_navigateurs_pris_en_charge_sont_reconnus_sans_egard_a_la_casse() {
        for nom in [
            "chrome.exe",
            "CHROME.EXE",
            "msedge.exe",
            "MsEdge.exe",
            "opera.exe",
            "Opera.EXE",
        ] {
            assert!(est_navigateur_connu(nom), "{nom}");
        }
    }

    #[test]
    fn un_navigateur_hors_liste_est_refuse() {
        for nom in ["firefox.exe", "vivaldi.exe", "brave.exe", "cmd.exe", ""] {
            assert!(!est_navigateur_connu(nom), "{nom}");
        }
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

    /// Reproduit la forme réelle observée d'un lancement par Chrome comme par
    /// Opera sur ce poste (voir la documentation de ce module) : un vrai
    /// `cmd.exe`, dont le parent direct est ce binaire de test — exactement
    /// le rôle que joue le navigateur dans la vraie chaîne. Sans le
    /// correctif, `resoudre_parent_effectif` se serait arrêté à `"cmd.exe"`
    /// lui-même, jamais remonté à son ancêtre — exactement le défaut qui a
    /// fait refuser Chrome, Edge et Opera sans exception jusqu'à ce que la
    /// chaîne soit exercée depuis un vrai navigateur.
    ///
    /// `ping`, pas `timeout`, en argument de `/c` : `timeout.exe` vérifie que
    /// son entrée standard est une vraie console et s'arrête immédiatement
    /// sinon, ce qui est précisément le cas d'un test lancé par un harnais
    /// qui redirige l'entrée standard. `ping` ne regarde pas l'entrée
    /// standard, et sa seule utilité ici est de garder `cmd.exe` en vie
    /// pendant que l'assertion s'exécute.
    #[test]
    fn le_parent_effectif_traverse_l_interposition_cmd_exe() {
        let mut cmd = std::process::Command::new("cmd")
            .args(["/c", "ping", "-n", "6", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("cmd.exe doit se lancer");
        let pid_cmd = cmd.id();

        let nom_attendu = std::env::current_exe()
            .expect("le binaire de test doit connaître son propre chemin")
            .file_name()
            .expect("un chemin d'exécutable porte un nom de fichier")
            .to_string_lossy()
            .into_owned();

        // C'est exactement l'appel que ferait `sidvault-proxy.exe` avec le
        // PID de son propre parent direct : ici, celui de `cmd.exe`.
        assert_eq!(
            resoudre_parent_effectif(pid_cmd).as_deref(),
            Some(nom_attendu.as_str()),
            "le parent effectif doit remonter jusqu'à ce binaire de test, pas s'arrêter à cmd.exe"
        );

        let _ = cmd.kill();
        let _ = cmd.wait();
    }

    /// Le pivot qui autorise la remontée d'un rang est un chemin, pas un nom :
    /// un `cmd.exe` déposé ailleurs — dans `%TEMP%`, par exemple — ne doit
    /// jamais l'ouvrir, sans quoi la remontée s'offre à qui sait copier un
    /// fichier.
    #[test]
    fn seul_le_cmd_exe_de_system32_ouvre_la_remontee_d_un_rang() {
        let systeme = chemin_systeme_de_cmd().expect("Windows doit nommer son répertoire système");
        assert!(est_l_interposition_de_chromium(&systeme));

        // La casse ne doit pas décider : Windows n'en tient pas compte.
        let en_capitales = PathBuf::from(systeme.as_os_str().to_string_lossy().to_uppercase());
        assert!(est_l_interposition_de_chromium(&en_capitales));

        for imposteur in [
            r"C:\Users\quelqu-un\AppData\Local\Temp\cmd.exe",
            r"C:\cmd.exe",
            r"C:\Windows\System32\notepad.exe",
        ] {
            assert!(
                !est_l_interposition_de_chromium(Path::new(imposteur)),
                "{imposteur}"
            );
        }
    }

    /// L'ordre de création est ce qui reste quand le PID ne prouve plus rien.
    /// Un vrai enfant suffit à l'exercer : il naît nécessairement après son
    /// parent, et la relation inverse doit être refusée.
    #[test]
    fn l_ordre_de_creation_distingue_l_ancetre_du_descendant() {
        let mut enfant = std::process::Command::new("cmd")
            .args(["/c", "ping", "-n", "6", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("cmd.exe doit se lancer");
        let pid_enfant = enfant.id();
        let pid_moi = std::process::id();

        assert!(
            engendre_avant(pid_moi, pid_enfant),
            "ce binaire de test est né avant l'enfant qu'il vient de lancer"
        );
        assert!(
            !engendre_avant(pid_enfant, pid_moi),
            "un enfant ne peut pas avoir engendré son parent"
        );

        let _ = enfant.kill();
        let _ = enfant.wait();
    }

    /// Un PID qui ne désigne aucun processus ne doit pas se traduire en
    /// laissez-passer : les deux dates manquent, donc le verdict est le refus.
    #[test]
    fn un_pid_introuvable_est_refuse_et_non_ignore() {
        // 0 est le « processus inactif du système » : jamais ouvrable avec
        // `PROCESS_QUERY_LIMITED_INFORMATION`, et le plus sûr des PID absents.
        assert!(!engendre_avant(0, std::process::id()));
        assert!(!engendre_avant(std::process::id(), 0));
    }
}
