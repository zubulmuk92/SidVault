//! Saisie du mot de passe maître.
//!
//! **Règle absolue (consigne du jalon, `docs/j2a-spec.md` §6.1) : le mot de
//! passe maître ne vient jamais d'un argument, d'une variable
//! d'environnement, d'un fichier ou d'un tube — seulement d'une invite
//! masquée dans un vrai terminal.** `rpassword`, sur Windows, lit
//! directement le périphérique console (`CONIN$`), pas l'entrée standard
//! telle qu'un script pourrait la rediriger ; mais pour que le refus soit
//! net et le message clair plutôt qu'une erreur système obscure, ce module
//! vérifie explicitement `stdin().is_terminal()` avant même d'appeler
//! `rpassword` — c'est ce test, et non le comportement interne de la
//! bibliothèque, qui ferme la porte à toute automatisation.
//!
//! Ce module ne fait que lire : toute la logique qui utilise le mot de passe
//! une fois obtenu vit dans des fonctions qui le reçoivent déjà en
//! paramètre (`&[u8]` / `&str`), pour rester testables sans terminal réel
//! (consigne de méthode du jalon).

use zeroize::Zeroizing;

use crate::errors::CliError;
use crate::terminal::require_terminal_stdin;

/// Lit le mot de passe maître une seule fois, masqué.
pub fn read_once(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    require_terminal_stdin()?;
    // L'invite est affichée par `crate::terminal`, jamais par `rpassword` :
    // voir `read_masked_with_prompt` pour la raison — les accents y seraient
    // rendus selon la page de codes de la console, et « maître » s'affichait
    // « ma├«tre » à l'endroit précis où l'on réclame le mot de passe maître.
    crate::terminal::read_masked_with_prompt(prompt).map(Zeroizing::new)
}

/// Lit le mot de passe maître deux fois et vérifie qu'elles correspondent —
/// utilisé à la création du coffre, où une faute de frappe non détectée
/// verrouillerait le coffre derrière un mot de passe que personne ne connaît.
pub fn read_with_confirmation(prompt1: &str, prompt2: &str) -> Result<Zeroizing<String>, CliError> {
    require_terminal_stdin()?;
    let premiere = crate::terminal::read_masked_with_prompt(prompt1)?;
    let seconde = crate::terminal::read_masked_with_prompt(prompt2)?;
    if !passwords_match(&premiere, &seconde) {
        return Err(CliError::PasswordConfirmationMismatch);
    }
    Ok(Zeroizing::new(premiere))
}

/// Compare deux saisies de mot de passe.
///
/// Fonction pure séparée de la lecture pour rester testable sans terminal.
/// Pas de comparaison en temps constant ici : les deux valeurs viennent du
/// même utilisateur dans la même session interactive, ce n'est pas une
/// vérification contre un secret stocké (`sidvault_core::secret` réserve
/// cette discipline aux comparaisons qui, elles, exposent un oracle).
pub fn passwords_match(a: &str, b: &str) -> bool {
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saisies_identiques_correspondent() {
        assert!(passwords_match(
            "correct cheval batterie",
            "correct cheval batterie"
        ));
    }

    #[test]
    fn saisies_differentes_ne_correspondent_pas() {
        assert!(!passwords_match("un mot de passe", "un autre mot de passe"));
    }

    #[test]
    fn sensible_a_la_casse() {
        assert!(!passwords_match("MotDePasse", "motdepasse"));
    }
}
