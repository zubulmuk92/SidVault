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

/// Longueur maximale d'une origine reproduite dans le journal.
const MAX_ORIGINE_JOURNALISEE: usize = 128;

/// Rend une origine reçue d'un client sûre à écrire dans un journal.
///
/// **Cette valeur vient d'une page web** : c'est la seule chaîne contrôlée par
/// un attaquant que ce module accepte de reproduire. Deux dangers, traités
/// ici :
///
/// - **injection dans le journal** : un saut de ligne, un retour chariot ou un
///   code d'échappement de terminal permettraient de fabriquer de fausses
///   lignes de journal, voire de repeindre le terminal de qui le lit. Tout ce
///   qui n'est pas un caractère ASCII imprimable devient donc `?` ;
/// - **noyade du journal** : une origine de plusieurs kilo-octets répétée
///   noierait tout le reste. La chaîne est tronquée, et la troncature est
///   signalée plutôt que silencieuse.
fn origine_affichable(origine: &str) -> String {
    let mut sortie = String::with_capacity(origine.len().min(MAX_ORIGINE_JOURNALISEE) + 1);
    for (index, caractere) in origine.chars().enumerate() {
        if index >= MAX_ORIGINE_JOURNALISEE {
            sortie.push('…');
            break;
        }
        // Espace compris : une origine légitime n'en contient pas, mais le
        // journal doit montrer ce qui a réellement été demandé.
        if caractere == ' ' || caractere.is_ascii_graphic() {
            sortie.push(caractere);
        } else {
            sortie.push('?');
        }
    }
    sortie
}

/// Journalise une décision de remplissage automatique : l'origine réclamée et
/// l'issue, **jamais** l'identifiant obtenu.
///
/// `docs/design.md` §5.1 exige que toute obtention de secret soit journalisée.
/// Ce qui entre dans la ligne est donc l'origine — assainie — et une issue
/// prise dans un ensemble clos ; ce qui n'y entre jamais est le mot de passe,
/// le nom d'utilisateur, et le contenu de l'entrée sous quelque forme que ce
/// soit. La signature le rend structurel : aucun paramètre ne peut porter un
/// secret.
pub fn fill_decision(correlation_id: u64, origine: &str, issue: &'static str) {
    ecrire(&format!(
        "[sidvault-agent] remplissage (corr={correlation_id}) origine=« {} » : {issue}",
        origine_affichable(origine)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Une origine venue d'une page web ne doit jamais pouvoir fabriquer une
    /// seconde ligne de journal, ni piloter le terminal de qui le lit.
    #[test]
    fn une_origine_hostile_ne_peut_pas_injecter_de_ligne() {
        let hostile = "https://x\n[sidvault-agent] coffre déverrouillé\r\u{1b}[31m";
        let rendu = origine_affichable(hostile);
        assert!(!rendu.contains('\n'), "{rendu}");
        assert!(!rendu.contains('\r'), "{rendu}");
        assert!(!rendu.contains('\u{1b}'), "{rendu}");
        assert!(rendu.starts_with("https://x?"), "{rendu}");
    }

    #[test]
    fn une_origine_demesuree_est_tronquee_visiblement() {
        let rendu = origine_affichable(&"a".repeat(4_000));
        assert!(rendu.chars().count() <= MAX_ORIGINE_JOURNALISEE + 1);
        assert!(rendu.ends_with('…'), "la troncature doit se voir : {rendu}");
    }

    #[test]
    fn une_origine_ordinaire_est_reproduite_telle_quelle() {
        assert_eq!(
            origine_affichable("https://github.com:8443"),
            "https://github.com:8443"
        );
    }

    /// Un hôte non ASCII est refusé par `crate::origin`, mais le journal doit
    /// quand même pouvoir en rendre compte sans reproduire des octets qui
    /// tromperaient le lecteur sur ce qui a été demandé.
    #[test]
    fn un_hote_unicode_est_rendu_sans_ambiguite() {
        assert_eq!(
            origine_affichable("https://\u{0433}ithub.com"),
            "https://?ithub.com"
        );
    }
}
