//! Journal minimal de l'agent, vers la sortie d'erreur.
//!
//! **Aucun secret n'entre jamais dans ce journal.** Ce module n'accepte que
//! des catégories d'erreur, des identifiants de corrélation, des noms
//! d'état, des chemins de fichiers non secrets et des messages fixes. Aucune
//! fonction de ce module ne prend un `SecretText`, un `SecretBlob`, un
//! `Credentials` ou une clé de coffre en paramètre — la garantie est
//! structurelle, pas seulement une discipline d'appel.
//!
//! **Un échec d'écriture n'est jamais fatal.** `eprintln!` **panique** si
//! l'écriture sur la sortie d'erreur échoue, et l'agent tourne en
//! `panic = "abort"` (`docs/design.md` §8) : une console libérée au démarrage
//! parce qu'elle avait été créée pour nous
//! (`crate::win32::console::release_console_if_ours`) suffirait alors à faire
//! avorter le processus à sa première ligne de journal. L'écriture passe donc
//! par `writeln!` dont le résultat est délibérément ignoré : sans console, le
//! journal n'a personne à qui parler, et c'est un non-événement.

use std::io::Write;

fn ecrire(ligne: &str) {
    let _ = writeln!(std::io::stderr(), "{ligne}");
}

/// Journalise une ligne informative.
pub fn info(message: &str) {
    ecrire(&format!("[sidvault-agent] {message}"));
}

/// Journalise une ligne d'avertissement, visible même sans filtrage.
pub fn warn(message: &str) {
    ecrire(&format!("[sidvault-agent] AVERTISSEMENT : {message}"));
}

/// Journalise une erreur locale, avec l'identifiant de corrélation de la
/// requête fautive quand il y en a un — jamais le détail d'un secret.
pub fn error_correlated(correlation_id: u64, categorie: &str) {
    ecrire(&format!(
        "[sidvault-agent] erreur (corr={correlation_id}) : {categorie}"
    ));
}

/// Journalise, au niveau d'alerte le plus visible, que l'agent tourne en
/// mode développement contre un manifeste reconstruit à chaque démarrage.
///
/// `docs/j2a-spec.md` §4.2.1 : ce n'est pas une trace de mise au point,
/// c'est la seule chose qui distingue, pour qui lit un journal, un agent
/// protégé d'un agent qui ne l'est pas.
pub fn warn_development_manifest(root: &std::path::Path, accepted_count: usize) {
    warn(&format!(
        "mode développement : le manifeste d'empreintes est reconstruit à chaque démarrage par \
         balayage de {}, {accepted_count} binaire(s) accepté(s) — AUCUNE garantie contre un \
         attaquant capable d'écrire à côté de l'agent (docs/j2a-spec.md §4.2.1)",
        root.display()
    ));
}
