//! SID de l'utilisateur courant et descripteur de sécurité du pipe.
//!
//! `docs/j2a-spec.md` §4.1 : il n'existe pas d'API sûre de haut niveau pour
//! poser une ACL personnalisée sur un pipe nommé — le passage par un
//! descripteur de sécurité brut est un `unsafe` assumé, isolé ici.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{from_wide_null, to_wide_null};

/// SID de l'utilisateur exécutant le processus courant, sous sa forme
/// textuelle (`S-1-5-21-...`).
///
/// Résolu à l'exécution et jamais codé en dur : c'est ce qui nomme à la fois
/// le pipe (`sidvault-<SID>`) et le mutex d'instance unique
/// (`SidVault-Agent-<SID>`), scopés par session utilisateur sans exiger une
/// identité de chaîne commune entre les deux (`docs/j2a-spec.md` §2.7,
/// §4.1).
pub fn current_user_sid_string() -> io::Result<String> {
    // SAFETY: `GetCurrentProcess` ne renvoie jamais NULL et n'a pas besoin
    // d'être fermé (pseudo-handle) ; `OpenProcessToken` reçoit un pointeur
    // valide vers `token` pour recevoir le HANDLE de résultat.
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // À partir d'ici, `token` est un HANDLE valide qui doit être fermé sur
    // tout chemin de sortie.
    let resultat = read_user_sid_string(token);
    // SAFETY: `token` vient d'être ouvert avec succès ci-dessus.
    unsafe { CloseHandle(token) };
    resultat
}

/// Lit et convertit le SID porté par un jeton déjà ouvert avec `TOKEN_QUERY`.
fn read_user_sid_string(token: HANDLE) -> io::Result<String> {
    // Un `TOKEN_USER` suivi de son SID variable tient très largement dans
    // 256 octets pour tout SID Windows réel ; `GetTokenInformation` indique
    // la taille réellement nécessaire si ce tampon s'avérait trop court.
    //
    // Le tampon est un tableau de `u64`, jamais de `u8` : `TOKEN_USER`
    // porte un pointeur (`PSID`), qui exige un alignement de 8 octets sur
    // une cible 64 bits. Un `[u8; N]` n'offre qu'un alignement de 1, ce qui
    // a produit un déréférencement non aligné à l'exécution avant cette
    // correction.
    let mut tampon = [0u64; 32];
    let mut retour: u32 = 0;
    // SAFETY: `token` est un HANDLE de jeton valide (précondition de
    // l'appelant) ; `tampon` est un tampon valide de `taille_octets` octets,
    // aligné à 8 par construction ; `retour` est un pointeur valide vers un
    // `u32`.
    let taille_octets = std::mem::size_of_val(&tampon) as u32;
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
    // copie ; l'alignement de `tampon` (8 octets, tableau de `u64`) satisfait
    // celui de `TOKEN_USER`. `TOKEN_USER::User.Sid` pointe vers le SID qui
    // suit dans ce même tampon, encore vivant à cet instant.
    let sid = unsafe { (*tampon.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut texte_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` est un PSID valide obtenu ci-dessus ; `texte_ptr` reçoit
    // un pointeur alloué par `LocalAlloc` en interne, à libérer par
    // `LocalFree`.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut texte_ptr) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `texte_ptr` vient d'être rempli par un appel réussi
    // ci-dessus : c'est une chaîne large valide, terminée par un zéro.
    let texte = unsafe { from_wide_null(texte_ptr) };
    // SAFETY: `texte_ptr` a été alloué par `ConvertSidToStringSidW` via
    // `LocalAlloc` ; `LocalFree` est la libération documentée par Microsoft
    // pour ce résultat.
    unsafe { LocalFree(texte_ptr.cast()) };
    Ok(texte)
}

/// Descripteur de sécurité auto-relatif construit pour restreindre un objet
/// noyau au SID donné, et sa mémoire associée.
///
/// Conservé en vie pour toute la durée d'utilisation de
/// [`SECURITY_ATTRIBUTES::lpSecurityDescriptor`] qui y pointe : le libérer
/// plus tôt rendrait ce pointeur pendant.
pub struct OwnedSecurityDescriptor {
    ptr: PSECURITY_DESCRIPTOR,
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` a été alloué par
        // `ConvertStringSecurityDescriptorToSecurityDescriptorW` via
        // `LocalAlloc`, jamais libéré ailleurs (ce type le possède seul).
        unsafe {
            LocalFree(self.ptr.cast());
        }
    }
}

/// Descripteur de sécurité et attributs de sécurité prêts pour
/// `CreateNamedPipeW`, restreignant l'accès complet au seul SID fourni.
///
/// `lpSecurityDescriptor` de la valeur renvoyée pointe dans
/// [`OwnedSecurityDescriptor`] : les deux doivent être conservés ensemble et
/// libérés ensemble, ce que le couple renvoyé exprime directement.
pub fn pipe_security_attributes(
    sid_string: &str,
) -> io::Result<(SECURITY_ATTRIBUTES, OwnedSecurityDescriptor)> {
    // `D:` introduit une DACL ; `(A;;GA;;;<SID>)` accorde
    // `GENERIC_ALL` au SID donné, et à lui seul — aucun `SYSTEM` ni
    // `Administrators` implicite n'est ajouté par cette chaîne.
    let sddl = format!("D:(A;;GA;;;{sid_string})");
    let sddl_wide = to_wide_null(&sddl);

    let mut descripteur: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_wide` est une chaîne large valide, terminée par un zéro,
    // vivante pour la durée de l'appel ; `descripteur` reçoit un pointeur
    // alloué par `LocalAlloc` en interne.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descripteur,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let garde = OwnedSecurityDescriptor { ptr: descripteur };
    let attributs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descripteur,
        bInheritHandle: 0,
    };
    Ok((attributs, garde))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_sid_courant_a_la_forme_attendue() {
        let sid = current_user_sid_string().unwrap();
        assert!(sid.starts_with("S-1-"), "SID obtenu : {sid}");
    }

    #[test]
    fn les_attributs_de_securite_se_construisent_pour_le_sid_courant() {
        let sid = current_user_sid_string().unwrap();
        let (attributs, _garde) = pipe_security_attributes(&sid).unwrap();
        assert!(!attributs.lpSecurityDescriptor.is_null());
        assert_eq!(attributs.bInheritHandle, 0);
    }
}
