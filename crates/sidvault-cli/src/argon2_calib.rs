//! Calibration Argon2id sur la machine courante.
//!
//! `sidvault_core::crypto::kdf::calibrate` ne lit jamais l'horloge : c'est à
//! l'appelant de mesurer. Ce module fournit la mesure (via `Instant`) et le
//! budget mémoire (via `GlobalMemoryStatusEx`), pour une cible d'environ 1,5
//! seconde (`docs/design.md` §4.4).

use std::time::Instant;

use sidvault_core::crypto::kdf::{calibrate, derive_master_key, Argon2Params};

/// Cible de calibration par défaut, en millisecondes.
pub const TARGET_MS: u64 = 1_500;

/// Calibre les paramètres Argon2id pour cette machine.
pub fn calibrate_for_this_machine() -> Argon2Params {
    calibrate_with_target(TARGET_MS)
}

/// Calibre pour une cible explicite — séparé de [`calibrate_for_this_machine`]
/// pour que les tests puissent viser une cible bien plus courte que 1,5 s.
pub fn calibrate_with_target(target_ms: u64) -> Argon2Params {
    let ram_mib = detect_ram_mib().unwrap_or(2048);
    calibrate(target_ms, ram_mib, mesure)
}

/// Mesure le temps de dérivation pour un jeu de paramètres donné, sur un
/// mot de passe et un sel de test — jamais de secret réel.
fn mesure(params: &Argon2Params) -> u64 {
    let debut = Instant::now();
    // Le résultat n'est pas exploité : seule la durée compte. Un échec de
    // dérivation à cette étape (paramètres hors bornes) ne devrait jamais se
    // produire puisque `calibrate` ne présente que des valeurs qu'il a
    // lui-même construites dans les bornes valides.
    let _ = derive_master_key(
        b"calibration-sidvault",
        &[0u8; 32],
        Some(&[0u8; 32]),
        params,
    );
    debut.elapsed().as_millis() as u64
}

/// Mémoire physique totale de la machine, en mébioctets.
fn detect_ram_mib() -> Option<u32> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: `status` est correctement dimensionné (`dwLength` déjà posé)
    // et vit pour la durée de l'appel ; `GlobalMemoryStatusEx` ne fait que
    // remplir cette structure.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        None
    } else {
        Some((status.ullTotalPhys / (1024 * 1024)) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calibration_reelle_produit_des_parametres_valides() {
        // Cible volontairement très courte pour que le test reste rapide :
        // ce test vérifie la validité des paramètres et le câblage réel de
        // la RAM détectée, pas la précision de la cible (déjà testée dans
        // `sidvault_core::crypto::kdf`).
        let p = calibrate_with_target(50);
        assert_eq!(p.validate(), Ok(()));
    }

    #[test]
    fn detection_de_ram_reussit_sur_cette_machine() {
        let ram = detect_ram_mib();
        assert!(ram.is_some());
        assert!(ram.unwrap() > 0);
    }
}
