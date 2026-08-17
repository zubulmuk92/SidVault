//! Vérification du binaire client (`docs/j2a-spec.md` §4.2).
//!
//! **Le chemin est canonisé avant comparaison, jamais comparé par préfixe de
//! chaîne.** Le chemin renvoyé par `QueryFullProcessImageNameW` peut
//! traverser une jonction NTFS ou un lien symbolique pointant hors de la
//! racine attendue vers un emplacement inscriptible par l'utilisateur.
//! `GetFinalPathNameByHandleW` résout ces indirections vers leur cible
//! réelle avant toute comparaison.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Handle de processus RAII, fermé à la destruction.
///
/// `docs/j2a-spec.md` §4.2 : le `HANDLE` est ouvert **une fois**, dès
/// l'acceptation, et conservé pour toute la durée de la connexion — jamais
/// une nouvelle résolution par PID, qui serait vulnérable au recyclage d'un
/// PID terminé entre-temps.
pub struct ProcessHandle(windows_sys::Win32::Foundation::HANDLE);

// SAFETY: un HANDLE de processus Win32 n'est pas lié à un thread particulier
// et peut être utilisé depuis n'importe quel thread ; ce type ne fait
// qu'encapsuler sa fermeture.
unsafe impl Send for ProcessHandle {}
unsafe impl Sync for ProcessHandle {}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` a été ouvert avec succès par `OpenProcess` dans
        // `open_query_limited`, jamais fermé ailleurs (ce type le possède
        // seul).
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// PID du processus qui vient de se connecter à l'extrémité serveur d'un
/// pipe nommé.
///
/// # Safety
///
/// `pipe_handle` doit être un `HANDLE` valide vers l'extrémité serveur d'un
/// pipe nommé, actuellement connecté, et rester valide pour la durée de cet
/// appel.
pub unsafe fn client_process_id(
    pipe_handle: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<u32> {
    let mut pid: u32 = 0;
    // SAFETY: précondition de cette fonction, reportée à son appelant.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut pid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// Ouvre un processus avec les seuls droits nécessaires à sa vérification.
///
/// `docs/j2a-spec.md` §4.2 : ouvert **immédiatement** après acceptation de
/// la connexion ; toute vérification ultérieure passe par ce même `HANDLE`,
/// jamais par une nouvelle résolution par PID.
pub fn open_query_limited(pid: u32) -> io::Result<ProcessHandle> {
    // SAFETY: `pid` est un identifiant de processus fourni par l'appelant ;
    // `OpenProcess` renvoie NULL en cas d'échec, vérifié ci-dessous.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(ProcessHandle(handle))
}

/// Résout le chemin canonique de l'exécutable d'un processus déjà ouvert, et
/// lit son contenu pour en calculer l'empreinte.
///
/// La canonisation passe par l'ouverture du fichier exécutable lui-même
/// (`CreateFileW` puis `GetFinalPathNameByHandleW`), pas seulement par le
/// chemin brut de `QueryFullProcessImageNameW` : c'est ce qui résout une
/// jonction NTFS ou un lien symbolique vers sa cible réelle avant toute
/// comparaison (`docs/j2a-spec.md` §4.2).
pub fn canonical_exe_path(process: &ProcessHandle) -> io::Result<PathBuf> {
    let mut tampon = vec![0u16; 32768]; // `\\?\` + chemin long, marge large.
    let mut taille = tampon.len() as u32;
    // SAFETY: `process.0` est un HANDLE de processus valide, ouvert avec
    // `PROCESS_QUERY_LIMITED_INFORMATION` (suffisant pour cette requête) ;
    // `tampon` est un tampon valide de `taille` éléments `u16`.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process.0,
            PROCESS_NAME_WIN32,
            tampon.as_mut_ptr(),
            &mut taille,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    tampon.truncate(taille as usize);
    let chemin_brut = PathBuf::from(OsString::from_wide(&tampon));

    canonicalize_via_handle(&chemin_brut)
}

/// Ouvre `chemin` puis résout son chemin final par `GetFinalPathNameByHandleW`,
/// ce qui traverse jonctions et liens symboliques vers leur cible réelle.
fn canonicalize_via_handle(chemin: &std::path::Path) -> io::Result<PathBuf> {
    // `std::fs::File` sur Windows ouvre déjà via `CreateFileW` avec
    // `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` — les mêmes
    // droits de partage qu'exigerait un appel manuel, sans bloc `unsafe`
    // supplémentaire pour cette seule ouverture.
    use std::os::windows::io::AsRawHandle;
    let fichier = std::fs::File::open(chemin)?;
    let handle = fichier.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;

    let mut tampon = vec![0u16; 32768];
    // SAFETY: `handle` provient d'un `std::fs::File` ouvert avec succès et
    // vivant pour la durée de cet appel ; `tampon` est un tampon valide de
    // sa longueur en éléments `u16`.
    let longueur = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            tampon.as_mut_ptr(),
            tampon.len() as u32,
            FILE_NAME_NORMALIZED,
        )
    };
    if longueur == 0 || longueur as usize > tampon.len() {
        return Err(io::Error::last_os_error());
    }
    tampon.truncate(longueur as usize);
    Ok(PathBuf::from(OsString::from_wide(&tampon)))
}

/// Lit intégralement le contenu du fichier exécutable désigné par un chemin
/// déjà canonisé, pour en calculer l'empreinte.
pub fn read_exe_bytes(chemin_canonique: &std::path::Path) -> io::Result<Vec<u8>> {
    std::fs::read(chemin_canonique)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_processus_courant_se_resout_lui_meme() {
        let pid = std::process::id();
        let handle = open_query_limited(pid).unwrap();
        let chemin = canonical_exe_path(&handle).unwrap();
        assert!(
            chemin.exists(),
            "chemin résolu inexistant : {}",
            chemin.display()
        );

        // Le chemin courant, canonisé par `std::fs::canonicalize`, doit
        // correspondre au même fichier réel — comparaison par contenu, pas
        // par forme de chaîne, puisque `GetFinalPathNameByHandleW` peut
        // produire un préfixe `\\?\` que `std::env::current_exe` n'a pas.
        let attendu = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(std::fs::canonicalize(&chemin).unwrap(), attendu);
    }

    #[test]
    fn lire_les_octets_de_l_executable_courant_reussit() {
        let chemin = std::env::current_exe().unwrap();
        let octets = read_exe_bytes(&chemin).unwrap();
        assert!(!octets.is_empty());
    }
}
