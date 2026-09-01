//! Le processus courant est-il élevé ?
//!
//! Une seule question, posée par `sidvault declarer-extension` avant de
//! tenter d'écrire sous `%ProgramFiles%`. La poser plutôt que de découvrir
//! l'échec dans un code d'erreur Win32 permet de rendre une phrase qui dit
//! quoi faire, au lieu d'un « accès refusé » que l'utilisateur devra
//! interpréter.

#![allow(unsafe_code)]

/// Vrai si le jeton du processus courant est élevé.
///
/// Rend `false` sur toute impossibilité de trancher — jeton illisible,
/// information refusée. Un doute se traduit en « non élevé », donc en refus
/// avec une phrase utile, jamais en tentative d'écriture optimiste.
pub fn processus_eleve() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut jeton: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess` rend un pseudo-handle qui n'a pas à être
    // fermé ; `jeton` est un pointeur valide où écrire le handle obtenu, et
    // l'échec est vérifié avant tout usage.
    let ouvert = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut jeton) };
    if ouvert == 0 {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut rendus: u32 = 0;
    // SAFETY: `jeton` vient d'être ouvert avec succès ; le pointeur désigne un
    // `TOKEN_ELEVATION` valide dont la taille est passée à l'API, qui le
    // remplit sans le lire.
    let lu = unsafe {
        GetTokenInformation(
            jeton,
            TokenElevation,
            std::ptr::from_mut(&mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut rendus,
        )
    };

    // SAFETY: `jeton` a été ouvert par l'appel ci-dessus, jamais fermé
    // ailleurs dans cette fonction.
    unsafe { CloseHandle(jeton) };

    lu != 0 && elevation.TokenIsElevated != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ne_panique_jamais_et_rend_un_booleen() {
        // Pas d'assertion sur la valeur : la suite de tests peut tourner
        // élevée comme non élevée selon la machine, et l'un ou l'autre est
        // légitime. Ce test garantit l'absence de panique et de fuite de
        // handle détectable par un plantage — même forme que
        // `sidvault_proxy::parent::resoudre_le_pid_du_parent_ne_panique_jamais`.
        let _ = processus_eleve();
    }

    #[test]
    fn le_verdict_est_stable_sur_plusieurs_appels() {
        // L'élévation d'un processus ne change pas de son vivant : deux
        // appels doivent s'accorder. Un désaccord signalerait un handle mal
        // fermé ou une lecture non initialisée.
        assert_eq!(processus_eleve(), processus_eleve());
    }
}
