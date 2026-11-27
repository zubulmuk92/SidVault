//! Liaisons Win32 brutes.
//!
//! Chaque sous-module isole un unique domaine `unsafe`, avec un commentaire
//! `// SAFETY:` sur chaque appel disant quelle précondition il honore
//! (`docs/j2a-implementation-plan.md`, contraintes globales). Rien en dehors
//! de ces sous-modules n'appelle une fonction Win32 directement.

pub mod console;
pub mod hello;
pub mod idle;
pub mod instance;
pub mod mitigation;
pub mod process;
pub mod restricted_token;
pub mod security;
pub mod tray;
pub mod unlock_window;

/// Encode une chaîne Rust en chaîne large terminée par un zéro, pour les
/// API Win32 qui attendent un `PCWSTR`.
pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Lit une chaîne large terminée par un zéro depuis un pointeur Win32.
///
/// # Safety
///
/// `ptr` doit pointer vers une suite de `u16` valide, terminée par un zéro,
/// et rester valide pendant tout l'appel.
pub(crate) unsafe fn from_wide_null(ptr: *const u16) -> String {
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}
