//! Petites primitives d'entrée-sortie terminal, partagées par les commandes
//! interactives.
//!
//! Ce module fait la lecture ; toute la logique qui utilise ce qui est lu
//! vit ailleurs, dans des fonctions qui reçoivent des valeurs déjà obtenues
//! (`crate::entry_input`, `crate::commands`) — c'est ce qui les garde
//! testables sans terminal réel.

use std::io::{IsTerminal, Write};

use zeroize::Zeroizing;

use crate::errors::CliError;

/// Vérifie que l'entrée standard est un terminal, sans rien lire.
pub fn require_terminal_stdin() -> Result<(), CliError> {
    if std::io::stdin().is_terminal() {
        Ok(())
    } else {
        Err(CliError::StdinNotATerminal)
    }
}

/// Affiche une invite sans retour à la ligne, en vidant immédiatement la
/// sortie — sans quoi elle resterait bloquée dans le tampon jusqu'à la
/// prochaine ligne complète.
pub(crate) fn print_prompt(prompt: &str) {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
}

/// Lit une ligne masquée en affichant l'invite **soi-même**.
///
/// **Pourquoi ne pas laisser `rpassword` afficher l'invite.** Sur Windows, la
/// sortie standard de Rust reconnaît une console et y écrit par
/// `WriteConsoleW`, donc en UTF-16 : les caractères accentués s'affichent
/// correctement quelle que soit la page de codes active. `rpassword`, lui,
/// ouvre la console comme un fichier et y écrit les octets UTF-8 bruts de
/// l'invite, que la console interprète alors selon sa page de codes — CP850 ou
/// CP437 par défaut en français. « Nouveau mot de passe maître : » s'affichait
/// ainsi « mot de passe ma├«tre », et seulement sur les invites masquées,
/// pendant que le reste du texte passait sans encombre.
///
/// Ce n'est pas seulement inélégant : le tout premier texte que lit
/// l'utilisateur au moment de saisir son mot de passe maître doit être
/// irréprochable. Une invite abîmée à cet instant précis ressemble à un
/// programme qui ne maîtrise pas ce qu'il fait — là où il demande justement
/// qu'on lui confie tous ses secrets.
///
/// L'invite passe donc par `print_prompt`, et `rpassword` n'en reçoit aucune.
pub(crate) fn read_masked_with_prompt(prompt: &str) -> Result<String, CliError> {
    print_prompt(prompt);
    rpassword::prompt_password("").map_err(|e| CliError::Io(e.to_string()))
}

/// Lit une ligne de texte, sans masquage. La fin de ligne est retirée.
pub fn read_line(prompt: &str) -> Result<String, CliError> {
    print_prompt(prompt);
    let mut ligne = String::new();
    std::io::stdin().read_line(&mut ligne)?;
    Ok(ligne.trim_end_matches(['\r', '\n']).to_owned())
}

/// Lit une ligne masquée (mot de passe d'entrée, jamais le mot de passe
/// maître — voir `crate::master_password` pour celui-ci).
pub fn read_masked(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    require_terminal_stdin()?;
    read_masked_with_prompt(prompt).map(Zeroizing::new)
}

/// Pose une question fermée. Une réponse vide vaut `default_yes`.
pub fn read_yes_no(prompt: &str, default_yes: bool) -> Result<bool, CliError> {
    let suffixe = if default_yes { "[O/n]" } else { "[o/N]" };
    let reponse = read_line(&format!("{prompt} {suffixe} "))?;
    let reponse = reponse.trim().to_lowercase();
    Ok(match reponse.as_str() {
        "" => default_yes,
        "o" | "oui" | "y" | "yes" => true,
        _ => false,
    })
}

// `read_line`/`read_masked`/`read_yes_no` exigent une entrée réelle et ne
// sont donc pas couvertes par des tests automatisés dans ce module : la
// logique qui compte est ailleurs et testée sans terminal (voir
// `crate::master_password::passwords_match`, `crate::entry_input`).
