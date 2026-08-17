//! `sidvault generate` — mot de passe ou phrase de passe.

use sidvault_core::generator::{
    generate_passphrase as core_generate_passphrase, generate_password as core_generate_password,
    PassphrasePolicy, PasswordPolicy,
};
use sidvault_core::rng::Rng;
use zeroize::Zeroizing;

use crate::errors::CliError;

/// Longueur par défaut d'un mot de passe généré.
pub const DEFAULT_PASSWORD_LENGTH: usize = 20;
/// Nombre de mots par défaut d'une phrase de passe générée.
pub const DEFAULT_WORD_COUNT: usize = 6;

/// Génère un mot de passe aléatoire de la longueur donnée.
pub fn password(length: usize, rng: &mut impl Rng) -> Result<Zeroizing<String>, CliError> {
    let policy = PasswordPolicy {
        length,
        ..PasswordPolicy::default()
    };
    core_generate_password(&policy, rng).map_err(CliError::from)
}

/// Génère une phrase de passe du nombre de mots donné.
pub fn passphrase(word_count: usize, rng: &mut impl Rng) -> Result<Zeroizing<String>, CliError> {
    let policy = PassphrasePolicy {
        word_count,
        ..PassphrasePolicy::default()
    };
    core_generate_passphrase(&policy, rng).map_err(CliError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::rng::TestRng;

    #[test]
    fn mot_de_passe_a_la_longueur_demandee() {
        let mut rng = TestRng::new(1);
        let m = password(24, &mut rng).unwrap();
        assert_eq!(m.chars().count(), 24);
    }

    #[test]
    fn phrase_de_passe_au_nombre_de_mots_demande() {
        let mut rng = TestRng::new(2);
        let p = passphrase(8, &mut rng).unwrap();
        assert_eq!(p.split('.').count(), 8);
    }

    #[test]
    fn longueur_invalide_est_signalee() {
        let mut rng = TestRng::new(3);
        assert!(matches!(
            password(0, &mut rng),
            Err(CliError::InvalidGeneratorParams)
        ));
    }

    #[test]
    fn nombre_de_mots_invalide_est_signale() {
        let mut rng = TestRng::new(4);
        assert!(matches!(
            passphrase(0, &mut rng),
            Err(CliError::InvalidGeneratorParams)
        ));
    }
}
