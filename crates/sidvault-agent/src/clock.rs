//! Horloge injectée.
//!
//! `docs/j2a-spec.md` §1.2 : l'agent a une vraie horloge, mais rien de sa
//! logique ne doit la lire directement — sans quoi le minuteur d'inactivité
//! et l'horodatage des sauvegardes redeviendraient non déterministes sous
//! test, exactement le défaut que `sidvault-core` (J1) évite déjà pour le
//! temps et l'aléa.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

/// Source de temps, en millisecondes depuis l'epoch Unix.
pub trait Clock: Send + Sync {
    /// Instant courant, en millisecondes depuis 1970-01-01T00:00:00Z.
    fn now_ms(&self) -> i64;
}

/// Horloge de production, adossée à l'horloge système.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// Horloge manipulable pour les tests : ne progresse que sur demande
/// explicite (`set_ms` / `advance_ms`), jamais toute seule.
#[derive(Debug, Clone)]
pub struct TestClock {
    now_ms: Arc<AtomicI64>,
}

impl TestClock {
    /// Construit une horloge de test partant de `initial_ms`.
    pub fn new(initial_ms: i64) -> Self {
        Self {
            now_ms: Arc::new(AtomicI64::new(initial_ms)),
        }
    }

    /// Impose une nouvelle valeur.
    pub fn set_ms(&self, valeur: i64) {
        self.now_ms.store(valeur, Ordering::SeqCst);
    }

    /// Avance l'horloge de `delta_ms`, y compris un saut brusque simulant
    /// une veille prolongée (P6, `docs/j2a-spec.md` §8.2).
    pub fn advance_ms(&self, delta_ms: i64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l_horloge_de_test_ne_bouge_que_sur_demande() {
        let horloge = TestClock::new(1_000);
        assert_eq!(horloge.now_ms(), 1_000);
        horloge.advance_ms(500);
        assert_eq!(horloge.now_ms(), 1_500);
        horloge.set_ms(9_999);
        assert_eq!(horloge.now_ms(), 9_999);
    }

    #[test]
    fn l_horloge_systeme_avance() {
        let horloge = SystemClock;
        let a = horloge.now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = horloge.now_ms();
        assert!(b >= a);
    }
}
