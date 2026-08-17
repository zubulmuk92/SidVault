//! Presse-papiers : copie d'un secret, exclue de l'historique et de la
//! synchronisation cloud, effacée après un délai (`docs/design.md` §7.4).
//!
//! **Ce module écrit directement les appels Win32** plutôt que de passer par
//! une bibliothèque tierce comme `arboard`, dont l'API ne permet pas de
//! poser les formats d'exclusion `ExcludeClipboardContentFromMonitorProcessing`
//! et `CanIncludeInClipboardHistory=0` qu'exige ce jalon : sans eux,
//! l'historique du presse-papiers de Windows — et sa synchronisation cloud
//! si elle est active — archiverait les mots de passe copiés en clair. Ce
//! choix évite en outre une dépendance de plus pour une poignée d'appels.
//!
//! **Effacement après vingt secondes, depuis un processus séparé.** Ce CLI
//! est un processus court : il ne peut pas rester vivant vingt secondes
//! après avoir répondu à l'utilisateur sans le faire attendre inutilement.
//! Après avoir posé le secret, il note le numéro de séquence du
//! presse-papiers puis relance discrètement sa propre commande cachée
//! `__clipboard-clear` en processus détaché ; ce second processus attend le
//! délai puis n'efface que si le presse-papiers n'a pas changé entre-temps
//! (comparaison du numéro de séquence), pour ne jamais écraser ce que
//! l'utilisateur aurait copié depuis.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GHND};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

use crate::errors::CliError;

/// Délai avant effacement automatique, en secondes (`docs/design.md` §7.4).
pub const CLEAR_AFTER_SECS: u64 = 20;

/// Drapeau interne à Windows de suppression du fichier créé pour un
/// processus détaché (aucune fenêtre, aucune console visible).
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Copie `text` dans le presse-papiers, marqué exclu de l'historique du
/// presse-papiers Windows et du traitement par les moniteurs (Cortana, la
/// synchronisation cloud). Renvoie le numéro de séquence du presse-papiers
/// juste après la copie, à réutiliser pour un effacement sûr.
pub fn copy_excluded(text: &str) -> Result<u32, CliError> {
    // SAFETY: `OpenClipboard(0)` associe le presse-papiers au thread courant
    // sans fenêtre propriétaire ; correct pour un processus console de
    // courte durée. Chaque appel Win32 ci-dessous est vérifié et l'échec
    // remonte une erreur claire ; `CloseClipboard` est appelé sur tous les
    // chemins de sortie.
    unsafe {
        if OpenClipboard(0 as HWND) == 0 {
            return Err(CliError::ClipboardUnavailable(
                "impossible d'ouvrir le presse-papiers".to_owned(),
            ));
        }

        let resultat = copier_le_texte(text).and_then(|()| exclure_de_l_historique());

        // Le numéro de séquence est lu avant la fermeture : il change à
        // chaque modification du propriétaire du presse-papiers, y compris
        // la nôtre.
        let sequence = GetClipboardSequenceNumber();
        CloseClipboard();

        resultat?;
        Ok(sequence)
    }
}

/// Place le texte en `CF_UNICODETEXT`. Appelant : presse-papiers déjà ouvert.
unsafe fn copier_le_texte(text: &str) -> Result<(), CliError> {
    let large = to_wide_null(text);
    let taille_octets = large.len() * std::mem::size_of::<u16>();

    let hmem = GlobalAlloc(GHND, taille_octets);
    if hmem.is_null() {
        return Err(CliError::ClipboardUnavailable(
            "allocation mémoire du presse-papiers échouée".to_owned(),
        ));
    }

    let dest = GlobalLock(hmem);
    if dest.is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(
            "verrouillage mémoire du presse-papiers échoué".to_owned(),
        ));
    }
    std::ptr::copy_nonoverlapping(large.as_ptr() as *const c_void, dest, taille_octets);
    GlobalUnlock(hmem);

    if EmptyClipboard() == 0 {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(
            "vidage du presse-papiers échoué".to_owned(),
        ));
    }

    // À partir d'ici, en cas de succès, le système possède `hmem` : il ne
    // faut plus jamais le libérer nous-mêmes.
    if SetClipboardData(CF_UNICODETEXT as u32, hmem as HANDLE).is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(
            "dépôt du texte dans le presse-papiers échoué".to_owned(),
        ));
    }
    Ok(())
}

/// Pose les deux formats d'exclusion (`docs/design.md` §7.4). Un échec ici
/// n'annule pas la copie déjà faite — le texte reste utilisable — mais est
/// remonté pour que l'appelant puisse le signaler.
unsafe fn exclure_de_l_historique() -> Result<(), CliError> {
    poser_format_marqueur("ExcludeClipboardContentFromMonitorProcessing")?;
    poser_format_dword_zero("CanIncludeInClipboardHistory")?;
    poser_format_dword_zero("CanUploadToCloudClipboard")?;
    Ok(())
}

/// Enregistre un format d'exclusion et y dépose un handle non nul, sans
/// contenu significatif : seule la présence du format compte pour ces
/// moniteurs (`ExcludeClipboardContentFromMonitorProcessing`).
unsafe fn poser_format_marqueur(nom: &str) -> Result<(), CliError> {
    let format = RegisterClipboardFormatW(to_wide_null(nom).as_ptr());
    if format == 0 {
        return Err(CliError::ClipboardUnavailable(format!(
            "format « {nom} » non enregistré"
        )));
    }
    let hmem = GlobalAlloc(GHND, 1);
    if hmem.is_null() {
        return Err(CliError::ClipboardUnavailable(format!(
            "allocation pour le format « {nom} » échouée"
        )));
    }
    if SetClipboardData(format, hmem as HANDLE).is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(format!(
            "dépôt du format « {nom} » échoué"
        )));
    }
    Ok(())
}

/// Enregistre un format et y dépose un `DWORD` à zéro — convention Windows
/// pour `CanIncludeInClipboardHistory` / `CanUploadToCloudClipboard`
/// (`docs/design.md` §7.4).
unsafe fn poser_format_dword_zero(nom: &str) -> Result<(), CliError> {
    let format = RegisterClipboardFormatW(to_wide_null(nom).as_ptr());
    if format == 0 {
        return Err(CliError::ClipboardUnavailable(format!(
            "format « {nom} » non enregistré"
        )));
    }
    let hmem = GlobalAlloc(GHND, std::mem::size_of::<u32>());
    if hmem.is_null() {
        return Err(CliError::ClipboardUnavailable(format!(
            "allocation pour le format « {nom} » échouée"
        )));
    }
    let dest = GlobalLock(hmem);
    if dest.is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(format!(
            "verrouillage mémoire pour le format « {nom} » échoué"
        )));
    }
    std::ptr::write(dest as *mut u32, 0u32);
    GlobalUnlock(hmem);

    if SetClipboardData(format, hmem as HANDLE).is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(format!(
            "dépôt du format « {nom} » échoué"
        )));
    }
    Ok(())
}

/// Numéro de séquence courant du presse-papiers.
pub fn sequence_number() -> u32 {
    // SAFETY: lecture pure, sans état partagé au-delà du retour.
    unsafe { GetClipboardSequenceNumber() }
}

/// Vide le presse-papiers **si et seulement si** son numéro de séquence est
/// toujours celui attendu — c'est-à-dire si personne n'y a rien copié depuis.
/// Renvoie si l'effacement a eu lieu.
pub fn clear_if_unchanged(expected_sequence: u32) -> Result<bool, CliError> {
    unsafe {
        if OpenClipboard(0 as HWND) == 0 {
            return Err(CliError::ClipboardUnavailable(
                "impossible d'ouvrir le presse-papiers pour l'effacement".to_owned(),
            ));
        }
        let inchange = GetClipboardSequenceNumber() == expected_sequence;
        let mut efface = false;
        if inchange {
            efface = EmptyClipboard() != 0;
        }
        CloseClipboard();
        Ok(efface)
    }
}

/// Relance ce même exécutable en processus détaché pour effacer le
/// presse-papiers après [`CLEAR_AFTER_SECS`], si et seulement s'il n'a pas
/// changé entre-temps. Ne bloque jamais l'appelant.
pub fn schedule_clear(expected_sequence: u32) -> Result<(), CliError> {
    let exe = std::env::current_exe().map_err(|e| CliError::Io(e.to_string()))?;
    spawn_detached_clear(&exe, expected_sequence, CLEAR_AFTER_SECS)
}

fn spawn_detached_clear(
    exe: &Path,
    expected_sequence: u32,
    delay_secs: u64,
) -> Result<(), CliError> {
    Command::new(exe)
        .arg("__clipboard-clear")
        .arg(expected_sequence.to_string())
        .arg(delay_secs.to_string())
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .spawn()
        .map(|_| ())
        .map_err(|e| CliError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ces tests manipulent le presse-papiers réel de la session. `OpenClipboard`
    // exige une station de fenêtrage interactive (`WinSta0\Default`) ; un
    // exécuteur entièrement détaché de toute session (certains conteneurs,
    // certains harnais d'automatisation sans bureau) ne l'a pas, et
    // `OpenClipboard` y échoue systématiquement — pas seulement au premier
    // appel. Ce n'est pas le comportement à vérifier : ces tests
    // s'auto-ignorent proprement dans ce cas précis plutôt que d'échouer sur
    // un environnement qui n'a jamais promis de presse-papiers, tout en
    // échouant fort sur n'importe quel autre échec (régression réelle).
    fn presse_papiers_disponible() -> bool {
        match copy_excluded("sidvault-sonde-presse-papiers") {
            Ok(_) => true,
            Err(CliError::ClipboardUnavailable(detail))
                if detail.contains("impossible d'ouvrir le presse-papiers") =>
            {
                eprintln!(
                    "presse-papiers indisponible dans cet environnement (pas de station de \
                     fenêtrage interactive) : test ignoré"
                );
                false
            }
            Err(e) => panic!("échec inattendu du presse-papiers : {e}"),
        }
    }

    #[test]
    fn copier_puis_lire_le_numero_de_sequence_progresse() {
        if !presse_papiers_disponible() {
            return;
        }
        let avant = sequence_number();
        let sequence = copy_excluded("sidvault-test-presse-papiers").unwrap();
        assert!(sequence >= avant);
        assert_eq!(sequence_number(), sequence);
    }

    #[test]
    fn effacement_refuse_si_le_presse_papiers_a_change() {
        if !presse_papiers_disponible() {
            return;
        }
        let sequence = copy_excluded("sidvault-test-a-effacer").unwrap();
        // Quelqu'un (nous) recopie autre chose : le numéro change.
        let _ = copy_excluded("autre-chose-a-ete-copie");
        let efface = clear_if_unchanged(sequence).unwrap();
        assert!(!efface, "l'effacement n'aurait pas dû avoir lieu");
    }

    #[test]
    fn effacement_a_lieu_si_rien_n_a_change() {
        if !presse_papiers_disponible() {
            return;
        }
        let sequence = copy_excluded("sidvault-test-encore-a-effacer").unwrap();
        let efface = clear_if_unchanged(sequence).unwrap();
        assert!(efface, "l'effacement aurait dû avoir lieu");
    }
}
