//! Source d'inactivité injectée.
//!
//! `docs/j2a-spec.md` §3.5 : `GetLastInputInfo` mesure la dernière entrée
//! clavier ou souris à l'échelle de la session Windows entière. L'implémen-
//! tation réelle vit dans `crate::win32::idle` ; ce module ne porte que le
//! trait et le double de test, pour que le contrôle périodique
//! (`crate::actor`) reste déterministe sous test.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Source de la durée d'inactivité de l'utilisateur.
pub trait IdleSource: Send + Sync {
    /// Durée écoulée depuis la dernière entrée clavier ou souris, en
    /// millisecondes, à l'échelle de la session Windows entière — jamais
    /// seulement celle du processus appelant (`docs/j2a-spec.md` §3.5).
    fn idle_duration_ms(&self) -> u64;
}

/// Source d'inactivité imposée pour les tests : ne change que sur demande
/// explicite.
#[derive(Debug, Clone)]
pub struct TestIdleSource {
    idle_ms: Arc<AtomicU64>,
}

impl TestIdleSource {
    /// Source démarrant à `idle_ms` millisecondes d'inactivité.
    pub fn new(idle_ms: u64) -> Self {
        Self {
            idle_ms: Arc::new(AtomicU64::new(idle_ms)),
        }
    }

    /// Impose une nouvelle durée d'inactivité.
    pub fn set_idle_ms(&self, valeur: u64) {
        self.idle_ms.store(valeur, Ordering::SeqCst);
    }
}

impl IdleSource for TestIdleSource {
    fn idle_duration_ms(&self) -> u64 {
        self.idle_ms.load(Ordering::SeqCst)
    }
}

/// Compare la durée d'inactivité mesurée au seuil configuré.
///
/// Fonction pure, séparée du contrôle périodique lui-même : c'est elle que
/// les tests exercent pour toutes les combinaisons de valeurs, sans avoir à
/// faire progresser un vrai minuteur (`docs/j2a-spec.md` §3.5, §8.2 P6).
pub fn should_lock_for_idle(idle_ms: u64, timeout_ms: u64) -> bool {
    idle_ms >= timeout_ms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seuil_strictement_respecte() {
        assert!(!should_lock_for_idle(999, 1000));
        assert!(should_lock_for_idle(1000, 1000));
        assert!(should_lock_for_idle(1001, 1000));
    }

    #[test]
    fn la_source_de_test_ne_change_que_sur_demande() {
        let source = TestIdleSource::new(0);
        assert_eq!(source.idle_duration_ms(), 0);
        source.set_idle_ms(42);
        assert_eq!(source.idle_duration_ms(), 42);
    }
}
