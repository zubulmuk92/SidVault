//! Mutex d'instance unique (`docs/j2a-spec.md` §2.7).
//!
//! Un mutex noyau nommé plutôt qu'un fichier verrou porteur d'un PID : il
//! est libéré par le noyau quelle que soit la façon dont son propriétaire se
//! termine, y compris un `panic = "abort"` — aucun code de nettoyage,
//! aucun état résiduel possible.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;

use super::to_wide_null;

/// Mutex d'instance unique, détenu tant que cette valeur vit. Libéré par le
/// noyau à sa destruction, quelle que soit la façon dont le processus se
/// termine.
pub struct InstanceMutex(HANDLE);

// SAFETY: un HANDLE de mutex Win32 n'est lié à aucun thread particulier.
unsafe impl Send for InstanceMutex {}
unsafe impl Sync for InstanceMutex {}

impl Drop for InstanceMutex {
    fn drop(&mut self) {
        // SAFETY: `self.0` a été créé avec succès par `CreateMutexW`
        // ci-dessous, jamais fermé ailleurs (ce type le possède seul).
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Tente d'acquérir le mutex d'instance unique nommé `name`.
///
/// Renvoie `Ok(None)` si une autre instance le détient déjà
/// (`ERROR_ALREADY_EXISTS`) : l'appelant doit alors quitter immédiatement,
/// sans ouvrir le pipe ni toucher au coffre (`docs/j2a-spec.md` §2.7).
pub fn acquire_single_instance(name: &str) -> io::Result<Option<InstanceMutex>> {
    let nom_large = to_wide_null(name);
    // SAFETY: `nom_large` est une chaîne large valide, terminée par un
    // zéro, vivante pour la durée de l'appel ; `lpMutexAttributes` nul
    // demande les attributs de sécurité par défaut, suffisants pour un
    // objet scopé par session utilisateur (`Local\...`).
    let handle = unsafe { CreateMutexW(ptr::null(), 1, nom_large.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    if unsafe { windows_sys::Win32::Foundation::GetLastError() } == ERROR_ALREADY_EXISTS {
        // Un second processus n'a rien à faire de ce handle : il ferme
        // celui qu'il vient d'obtenir sur le mutex déjà détenu ailleurs, et
        // signale l'échec d'acquisition à l'appelant.
        unsafe { CloseHandle(handle) };
        return Ok(None);
    }
    Ok(Some(InstanceMutex(handle)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn une_seconde_acquisition_du_meme_nom_echoue() {
        let nom = format!("Local\\SidVault-Test-Instance-{}", std::process::id());
        let premiere = acquire_single_instance(&nom).unwrap();
        assert!(premiere.is_some());

        let seconde = acquire_single_instance(&nom).unwrap();
        assert!(
            seconde.is_none(),
            "une seconde acquisition n'aurait pas dû réussir"
        );

        drop(premiere);
        let troisieme = acquire_single_instance(&nom).unwrap();
        assert!(
            troisieme.is_some(),
            "le mutex libéré aurait dû redevenir acquérable"
        );
    }
}
