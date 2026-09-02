//! Lancer un exécutable avec élévation, et savoir ce qu'il en est advenu.
//!
//! Cette fenêtre tourne sans élévation, et c'est voulu. Une seule chose lui
//! échappe pour cette raison : écrire le manifeste d'hôte natif, qui vit sous
//! %ProgramFiles% précisément pour qu'aucun programme du compte de
//! l'utilisateur ne puisse y déclarer sa propre extension. Elle délègue donc
//! cette écriture à `sidvault declarer-extension`, lancée élevée.
//!
//! **Elle attend la fin du processus.** Sans cela, elle ne pourrait rien dire
//! d'autre que « lancé », et l'utilisateur devrait deviner. Attendre permet de
//! distinguer les trois issues qui ne veulent pas dire la même chose : réussi,
//! invite UAC refusée, échec de la commande.

#![allow(unsafe_code)]

use std::path::Path;

/// Ce qu'un lancement élevé a produit.
#[derive(Debug, PartialEq, Eq)]
pub enum LancementEleve {
    /// Le processus s'est terminé avec un code nul.
    Reussi,
    /// L'utilisateur a refusé l'invite UAC. **Ce n'est pas une panne**, c'est
    /// une décision, et le message qui en découle ne doit pas ressembler à une
    /// erreur.
    RefusUac,
    /// Le processus a été lancé mais s'est terminé sur un code non nul.
    EchecSortie(u32),
}

/// Lance `executable` avec le verbe `runas`, fenêtre masquée, et attend sa fin.
pub fn lancer_eleve(executable: &Path, arguments: &str) -> std::io::Result<LancementEleve> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn large(valeur: &std::ffi::OsStr) -> Vec<u16> {
        valeur.encode_wide().chain(std::iter::once(0)).collect()
    }

    // `ShellExecuteExW` avec le verbe `runas` confond les deux : sur une cible
    // introuvable, il rend `ERROR_CANCELLED` — exactement le code d'un refus
    // d'invite UAC — sans jamais afficher quoi que ce soit. Sans ce contrôle,
    // une installation cassée (binaire absent) s'afficherait comme si
    // l'utilisateur avait dit non, ce qui est précisément la confusion que ce
    // module existe pour empêcher.
    if !executable.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("« {} » est introuvable", executable.display()),
        ));
    }

    let verbe = large(std::ffi::OsStr::new("runas"));
    let fichier = large(executable.as_os_str());
    let parametres = large(std::ffi::OsStr::new(arguments));

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lpVerb: verbe.as_ptr(),
        lpFile: fichier.as_ptr(),
        lpParameters: parametres.as_ptr(),
        lpDirectory: std::ptr::null(),
        // `SW_HIDE` est en 0.59 un `SHOW_WINDOW_CMD`, alias nu de `i32` — pas
        // un type enveloppé. Pas de `.0` : le compilateur le refuserait.
        nShow: SW_HIDE,
        hInstApp: std::ptr::null_mut(),
        lpIDList: std::ptr::null_mut(),
        lpClass: std::ptr::null(),
        hkeyClass: std::ptr::null_mut(),
        dwHotKey: 0,
        Anonymous: unsafe { std::mem::zeroed() },
        hProcess: std::ptr::null_mut(),
    };

    // SAFETY: `info` est entièrement initialisée, `cbSize` posé comme l'exige
    // cette API, et les trois chaînes larges vivent jusqu'à la fin de l'appel.
    let lance = unsafe { ShellExecuteExW(&mut info) };
    if lance == 0 {
        let erreur = std::io::Error::last_os_error();
        // Le refus de l'invite UAC arrive ici, et ce n'est pas une panne.
        if erreur.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Ok(LancementEleve::RefusUac);
        }
        return Err(erreur);
    }

    if info.hProcess.is_null() {
        // Lancé sans handle : rien à attendre, et rien à conclure. Traité en
        // échec plutôt qu'en succès supposé.
        return Ok(LancementEleve::EchecSortie(0));
    }

    // SAFETY: `hProcess` est non nul, obtenu par `SEE_MASK_NOCLOSEPROCESS`.
    let attente = unsafe { WaitForSingleObject(info.hProcess, INFINITE) };
    let mut code: u32 = 0;
    // SAFETY: même handle, toujours ouvert ; `code` est un pointeur valide.
    let lu = unsafe { GetExitCodeProcess(info.hProcess, &mut code) };

    // **L'erreur se capture avant de fermer le handle.** Un `CloseHandle` qui
    // réussit écrase le dernier code d'erreur du thread : lue après lui,
    // `last_os_error()` rendait « L'opération a réussi », présenté comme un
    // échec. Une panne rare, mais dont le message rendait le diagnostic
    // impossible — ce qui est pire que la panne.
    let echec_attente = if attente != WAIT_OBJECT_0 || lu == 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };

    // SAFETY: le handle a été obtenu ci-dessus et n'est fermé qu'ici.
    unsafe { CloseHandle(info.hProcess) };

    if let Some(erreur) = echec_attente {
        return Err(erreur);
    }
    if code == 0 {
        Ok(LancementEleve::Reussi)
    } else {
        Ok(LancementEleve::EchecSortie(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_executable_introuvable_rend_une_erreur_et_ne_panique_pas() {
        // Pas d'élévation réelle exercée ici : une invite UAC ne peut pas
        // apparaître dans une suite de tests. Ce qui se vérifie est le chemin
        // d'échec, seul atteignable sans interaction.
        let resultat = lancer_eleve(
            Path::new(r"C:\ceci\n-existe\pas\sidvault.exe"),
            "declarer-extension abcdefghijklmnopabcdefghijklmnop",
        );
        assert!(resultat.is_err(), "un exécutable absent doit rendre Err");
    }

    #[test]
    fn les_trois_issues_sont_distinctes() {
        // Les confondre est le défaut que ce type existe pour empêcher : un
        // refus d'UAC affiché comme une erreur ferait chercher une panne
        // là où l'utilisateur a simplement dit non.
        assert_ne!(LancementEleve::Reussi, LancementEleve::RefusUac);
        assert_ne!(LancementEleve::RefusUac, LancementEleve::EchecSortie(1));
        assert_ne!(LancementEleve::Reussi, LancementEleve::EchecSortie(0));
    }
}
