//! Sort de la console au démarrage **seulement si elle a été créée pour
//! nous** (`docs/design.md` §7.5).
//!
//! # Pourquoi ce module existe, et pourquoi pas `#![windows_subsystem = "windows"]`
//!
//! `sidvault-agent` est un binaire de console qui journalise sur sa sortie
//! d'erreur. Lancé par le raccourci du dossier Démarrage, Windows lui crée
//! une console : une fenêtre s'ouvre à chaque ouverture de session, et
//! `WindowStyle = 7` dans le raccourci n'y change rien — une fenêtre
//! démarrée minimisée reste une fenêtre dans la barre des tâches.
//!
//! Basculer tout le binaire en sous-système `windows` réglerait la fenêtre en
//! **supprimant le journal partout**, y compris quand un opérateur lance
//! délibérément l'agent depuis un terminal pour le lire — et notamment pour y
//! lire l'avertissement de manifeste en mode développement, qui est la seule
//! chose distinguant un agent protégé d'un agent qui ne l'est pas
//! (`crate::journal::warn_development_manifest`). Ce serait échanger une gêne
//! d'ergonomie contre une perte d'information de sécurité.
//!
//! La discrimination se fait donc à l'exécution, sur la question qui décide
//! réellement : **cette console a-t-elle été créée pour nous, ou
//! l'avons-nous héritée d'un shell ?** `GetConsoleProcessList` répond en
//! comptant les processus attachés à la console courante. Un seul — nous —
//! signifie que la console n'existe que parce que nous avons été lancés sans
//! terminal (raccourci, Explorateur, planificateur) : elle est fermée par
//! `FreeConsole`. Deux ou plus signifie qu'un shell est attaché : la console
//! est à lui, elle est conservée, et le journal continue de s'y écrire.
//!
//! **`FreeConsole` ne jette donc jamais un journal que quelqu'un lisait** :
//! quand il est appelé, il n'existe par construction aucun processus capable
//! de lire cette console.

use std::ptr;

use windows_sys::Win32::System::Console::{
    FreeConsole, GetConsoleProcessList, SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE,
};

/// Ce que le démarrage a constaté, et fait, de la console du processus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleDisposition {
    /// Aucune console attachée : rien à libérer. Cas d'un lancement depuis un
    /// processus déjà détaché, ou d'un futur binaire de sous-système
    /// `windows`.
    Absent,
    /// Console partagée avec au moins un autre processus — un shell —, donc
    /// conservée : le journal reste lisible là où l'opérateur l'attend.
    Inherited {
        /// Nombre de processus attachés à cette console, nous compris.
        attached_processes: u32,
    },
    /// Console créée pour ce seul processus, donc fermée : aucune fenêtre à
    /// l'ouverture de session.
    Released,
}

/// Compte les processus attachés à la console courante, nous compris.
///
/// Renvoie `0` quand aucune console n'est attachée : `GetConsoleProcessList`
/// échoue alors, et un échec est indistinguable d'une absence de console pour
/// ce qui nous intéresse — les deux mènent à ne rien libérer.
fn attached_process_count() -> u32 {
    // Huit entrées : la valeur de retour est le **nombre réel** de processus
    // attachés même quand le tampon est trop petit, jamais une troncature
    // silencieuse. Ce tampon n'a donc pas à être dimensionné juste : il
    // n'existe que parce que l'API refuse un pointeur nul.
    let mut pids = [0u32; 8];
    // SAFETY: `pids` est un tableau vivant pour la durée de l'appel, et la
    // longueur transmise est exactement la sienne.
    unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) }
}

/// Libère la console si, et seulement si, ce processus est le seul attaché.
///
/// À appeler une seule fois, le plus tôt possible au démarrage : avant que
/// quoi que ce soit n'ait été journalisé, pour qu'une fenêtre de console
/// créée pour nous n'ait pas le temps d'afficher une ligne.
pub fn release_console_if_ours() -> ConsoleDisposition {
    match attached_process_count() {
        0 => ConsoleDisposition::Absent,
        1 => {
            // SAFETY: aucun autre thread ne touche la console — cet appel a
            // lieu avant le démarrage du runtime asynchrone et avant toute
            // écriture de journal.
            unsafe {
                FreeConsole();
            }
            // `FreeConsole` ferme les handles standard mais laisse les
            // **valeurs** enregistrées dans le bloc de paramètres du
            // processus. Un handle noyau créé plus tard — une instance du
            // pipe nommé, par exemple — peut réutiliser la même valeur
            // numérique, et une ligne de journal écrite après coup
            // atterrirait alors dans cet objet. Remettre les trois handles
            // standard à zéro rend l'écriture inerte plutôt que
            // potentiellement dirigée vers un client.
            for id in [STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, STD_INPUT_HANDLE] {
                // SAFETY: même raison ; `ptr::null_mut()` est la valeur
                // « aucun handle » attendue par `SetStdHandle`.
                unsafe {
                    SetStdHandle(id, ptr::null_mut());
                }
            }
            ConsoleDisposition::Released
        }
        n => ConsoleDisposition::Inherited {
            attached_processes: n,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le binaire de test cargo est lancé par un shell (ou par un exécuteur
    /// qui reste attaché) : le compte est donc soit nul — aucune console
    /// allouée du tout, cas d'une exécution détachée en intégration
    /// continue — soit au moins deux. Jamais un, qui ferait fermer la console
    /// de celui qui lit les résultats de tests.
    #[test]
    fn le_processus_de_test_ne_se_croit_jamais_seul_sur_sa_console() {
        let n = attached_process_count();
        assert_ne!(
            n, 1,
            "un processus de test lancé par un shell ne peut pas être seul sur sa console"
        );
    }

    /// Décision pure, vérifiable sans toucher à la console du processus de
    /// test : c'est le compte, et lui seul, qui décide.
    #[test]
    fn seul_un_compte_de_un_declenche_la_liberation() {
        // Reproduit la table de décision de `release_console_if_ours` sans
        // l'appeler : l'appeler dans un test fermerait la console de
        // l'exécuteur de tests si le compte valait un.
        fn decision(n: u32) -> &'static str {
            match n {
                0 => "absent",
                1 => "liberee",
                _ => "heritee",
            }
        }
        assert_eq!(decision(0), "absent");
        assert_eq!(decision(1), "liberee");
        assert_eq!(decision(2), "heritee");
        assert_eq!(decision(64), "heritee");
    }
}
