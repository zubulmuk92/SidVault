//! SID de l'utilisateur courant et nom du pipe nommé de l'agent.
//!
//! **Quatrième copie assumée de ces quelques lignes.** `sidvault-agent`
//! (`src/win32/security.rs`, `src/pipe.rs`), `sidvault-cli`
//! (`src/agent/sid.rs`) et `sidvault-ui` (`src/agent/sid.rs`) calculent déjà le
//! même SID et le même nom de pipe. Ce module ne réutilise aucun des trois, et
//! chacun pour une raison distincte :
//!
//! - dépendre de `sidvault-agent` inverserait la relation client-serveur que
//!   toute l'architecture existe pour tenir (`docs/design.md` §3) ;
//! - dépendre de `sidvault-cli` ferait entrer dans l'image d'un processus lancé
//!   par le navigateur tout le code du client terminal — `sidvault-core`,
//!   lecture du fichier-clé, invite de mot de passe maître — c'est-à-dire
//!   exactement ce que la classe `Browser` n'a pas le droit d'avoir
//!   (`docs/design.md` §5.2 point 3) ;
//! - dépendre de `sidvault-ui` ferait entrer WebView2 dans un relais de
//!   quelques centaines de kilooctets, ce qui serait absurde.
//!
//! Ce qui est réellement partagé est une donnée du système — le SID de
//! l'utilisateur et la forme du nom de pipe — pas du code. Les quatre côtés
//! doivent la calculer identiquement, et le test de ce module épingle la forme
//! exacte pour qu'une divergence se voie ici plutôt que sous la forme d'un
//! « aucun agent ne tourne » inexplicable. Supprimer cette quadruple écriture
//! relèverait d'un crate neutre lié par les quatre, jamais d'une dépendance de
//! l'un vers l'autre.

#![allow(unsafe_code)]

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Nom du pipe nommé de l'agent pour le SID donné, avec l'étiquette
/// d'instance si elle n'est pas vide.
///
/// **Construction identique à celle de l'agent**, à la lettre : c'est la seule
/// chose qui permette à un client de le trouver, et une divergence d'un seul
/// caractère se traduirait par « aucun agent ne tourne » plutôt que par une
/// erreur lisible.
pub fn pipe_name(sid: &str, instance_tag: &str) -> String {
    if instance_tag.is_empty() {
        format!(r"\\.\pipe\sidvault-{sid}")
    } else {
        format!(r"\\.\pipe\sidvault-{sid}-{instance_tag}")
    }
}

/// SID de l'utilisateur exécutant le processus courant, sous sa forme
/// textuelle (`S-1-5-21-...`).
///
/// Résolu à l'exécution et jamais codé en dur : c'est ce qui nomme le pipe de
/// l'agent, scopé par session utilisateur (`docs/j2a-spec.md` §4.1).
pub fn current_user_sid_string() -> io::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` renvoie un pseudo-handle qui n'a pas à être
    // fermé ; `OpenProcessToken` reçoit un pointeur valide vers `token`, où il
    // écrit le HANDLE de résultat en cas de succès.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // À partir d'ici, `token` est un HANDLE valide qu'il faut fermer sur tout
    // chemin de sortie.
    let resultat = read_user_sid_string(token);
    // SAFETY: `token` vient d'être ouvert avec succès ci-dessus, et n'est
    // fermé qu'ici.
    unsafe { CloseHandle(token) };
    resultat
}

/// Lit et convertit le SID porté par un jeton déjà ouvert avec `TOKEN_QUERY`.
fn read_user_sid_string(token: HANDLE) -> io::Result<String> {
    // Tampon de `u64` et non de `u8` : `TOKEN_USER` porte un pointeur
    // (`PSID`), qui exige un alignement de 8 octets sur une cible 64 bits —
    // un `[u8; N]` n'offre qu'un alignement de 1. 256 octets tiennent très
    // largement un `TOKEN_USER` suivi de son SID pour tout SID Windows réel.
    let mut tampon = [0u64; 32];
    let taille_octets = std::mem::size_of_val(&tampon) as u32;
    let mut retour: u32 = 0;
    // SAFETY: `token` est un HANDLE de jeton valide (précondition de
    // l'appelant) ; `tampon` est un tampon valide de `taille_octets` octets,
    // aligné à 8 par construction ; `retour` pointe vers un `u32` valide.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            tampon.as_mut_ptr().cast(),
            taille_octets,
            &mut retour,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: l'appel ci-dessus a réussi et a écrit un `TOKEN_USER` valide
    // dans les premiers octets de `tampon`, que ce cast réinterprète sans
    // copie ; l'alignement du tampon satisfait celui de `TOKEN_USER`. Le SID
    // pointé suit dans ce même tampon, encore vivant à cet instant.
    let sid = unsafe { (*tampon.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut texte_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` est un PSID valide obtenu ci-dessus ; `texte_ptr` reçoit
    // un pointeur alloué en interne par `LocalAlloc`, à libérer par
    // `LocalFree`.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut texte_ptr) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `texte_ptr` vient d'être rempli par un appel réussi : c'est une
    // chaîne large valide, terminée par un zéro.
    let texte = unsafe { from_wide_null(texte_ptr) };
    // SAFETY: `texte_ptr` a été alloué par `ConvertSidToStringSidW` via
    // `LocalAlloc` ; `LocalFree` est la libération documentée par Microsoft
    // pour ce résultat.
    unsafe { LocalFree(texte_ptr.cast()) };
    Ok(texte)
}

/// Lit une chaîne large terminée par un zéro depuis un pointeur Win32.
///
/// # Safety
///
/// `ptr` doit pointer vers une suite de `u16` valide, terminée par un zéro, et
/// rester valide pendant tout l'appel.
unsafe fn from_wide_null(ptr: *const u16) -> String {
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Régression : cette forme doit rester **exactement** celle que
    /// `sidvault-agent` construit (`crates/sidvault-agent/src/pipe.rs`). Les
    /// tests jumeaux y vivent avec les mêmes valeurs attendues, ainsi que dans
    /// `sidvault-cli` et `sidvault-ui` ; si l'un des quatre change, les autres
    /// doivent changer aussi, sans quoi ce relais cherchera un pipe que
    /// personne n'ouvre.
    #[test]
    fn le_nom_du_pipe_incorpore_le_sid_et_l_etiquette() {
        assert_eq!(pipe_name("S-1-5-21-1", ""), r"\\.\pipe\sidvault-S-1-5-21-1");
        assert_eq!(
            pipe_name("S-1-5-21-1", "test42"),
            r"\\.\pipe\sidvault-S-1-5-21-1-test42"
        );
    }

    #[test]
    fn le_sid_courant_a_la_forme_attendue() {
        let sid = current_user_sid_string().unwrap();
        assert!(sid.starts_with("S-1-"), "SID obtenu : {sid}");
    }
}
