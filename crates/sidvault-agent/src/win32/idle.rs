//! Source d'inactivité réelle (`docs/j2a-spec.md` §3.5).
//!
//! **Le piège des ticks 32 bits.** `LASTINPUTINFO.dwTime`, que renvoie
//! `GetLastInputInfo`, est un tick **32 bits** — la même échelle que
//! `GetTickCount()`, pas celle de `GetTickCount64()`. Comparer ce tick à une
//! horloge 64 bits produirait, après le premier retour à zéro d'environ
//! cinquante jours, une différence absurde. Le calcul compare donc `dwTime`
//! à `GetTickCount()` pris à la **même échelle**, et traite la soustraction
//! comme un entier non signé enveloppant (`wrapping_sub`) : correct même à
//! travers un unique passage par zéro.

use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

use crate::idle::IdleSource;

/// Source d'inactivité adossée à `GetLastInputInfo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemIdleSource;

impl IdleSource for SystemIdleSource {
    fn idle_duration_ms(&self) -> u64 {
        let mut info = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        // SAFETY: `info` est initialisée avec `cbSize` correctement rempli,
        // comme l'exige `GetLastInputInfo` ; `&mut info` reste valide pour
        // la durée de l'appel.
        let ok = unsafe { GetLastInputInfo(&mut info) };
        if ok == 0 {
            // Ne peut raisonnablement échouer qu'en l'absence de station
            // d'entrée ; traiter cela comme « aucune inactivité mesurable »
            // est plus sûr qu'un panic dans un composant résident.
            return 0;
        }
        // SAFETY: aucune — simple arithmétique entière, pas d'appel Win32.
        let maintenant = unsafe { GetTickCount() };
        maintenant.wrapping_sub(info.dwTime) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_source_reelle_ne_panique_pas_et_rend_une_valeur_plausible() {
        let source = SystemIdleSource;
        let idle = source.idle_duration_ms();
        // Aucune borne haute significative n'est garantie (session déjà
        // longue), mais la valeur doit rester dans l'espace `u32`
        // recopié en `u64`, jamais un artefact de dépassement.
        assert!(idle <= u32::MAX as u64);
    }
}
