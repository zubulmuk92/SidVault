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

/// Longueur maximale d'une chaîne venue d'un client reproduite dans le
/// journal.
const MAX_ORIGINE_JOURNALISEE: usize = 128;

/// Rend une origine reçue d'un client sûre à écrire dans un journal.
///
/// Enveloppe nommée de [`assaini`], conservée pour que le point d'appel se lise
/// comme ce qu'il est.
fn origine_affichable(origine: &str) -> String {
    assaini(origine)
}

/// Rend une chaîne reçue d'un client sûre à écrire dans un journal.
///
/// **Cette valeur vient d'un client, parfois d'une page web** : ce sont les
/// seules chaînes contrôlées par un attaquant que ce module accepte de
/// reproduire. Deux dangers, traités ici :
///
/// - **injection dans le journal** : un saut de ligne, un retour chariot ou un
///   code d'échappement de terminal permettraient de fabriquer de fausses
///   lignes de journal, voire de repeindre le terminal de qui le lit. Tout ce
///   qui n'est pas un caractère ASCII imprimable devient donc `?` ;
/// - **noyade du journal** : une origine de plusieurs kilo-octets répétée
///   noierait tout le reste. La chaîne est tronquée, et la troncature est
///   signalée plutôt que silencieuse.
fn assaini(origine: &str) -> String {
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

/// Journalise une décision sur un code TOTP : la classe du demandeur, l'origine
/// qu'il a déclarée, l'entrée visée et l'issue. **Jamais le code, jamais la
/// graine.**
///
/// Un code à usage unique est un secret : c'est lui, et non la graine, qui sert à
/// se connecter (`docs/design.md` §6.2 point 6). La signature rend structurel
/// qu'il n'entre pas ici — aucun paramètre ne peut porter un `SecretText`, et le
/// seul champ libre est une origine, qui passe par [`assaini`]. Sa longueur non
/// plus n'est pas écrite : elle est de six ou huit chiffres selon le générateur,
/// donc la journaliser dirait quelque chose de l'entrée sans rien apporter.
///
/// `origines` vaut `None` quand le demandeur n'en a déclaré **aucune** — le cas
/// normal des classes `Terminal` et `Renderer` — et la ligne le dit
/// explicitement plutôt que d'écrire une origine vide, qu'un lecteur
/// confondrait avec une origine illisible. Les **deux** origines y figurent
/// quand il y en a, cadre et document de premier niveau : c'est leur différence
/// qui distingue une iframe tierce d'un formulaire de premier niveau, et une
/// ligne de journal qui n'en montrerait qu'une ne permettrait pas de relire le
/// refus.
pub fn totp_decision(
    correlation_id: u64,
    classe: &'static str,
    origines: Option<(&str, &str)>,
    entree: Option<&str>,
    issue: &'static str,
) {
    let origines = match origines {
        Some((cadre, sommet)) => format!(
            "cadre=« {} » sommet=« {} »",
            origine_affichable(cadre),
            origine_affichable(sommet)
        ),
        None => "origine=(non déclarée)".to_owned(),
    };
    let entree = match entree {
        Some(id) => assaini(id),
        None => "(inconnue)".to_owned(),
    };
    ecrire(&format!(
        "[sidvault-agent] code TOTP (corr={correlation_id}) classe={classe} \
         {origines} entrée={entree} : {issue}"
    ));
}

/// Journalise une décision de tri par origine sur `ListEntries` : la classe du
/// demandeur, l'origine qu'il a déclarée, combien d'entrées avaient passé les
/// filtres `folder`/`tag`/`search` avant ce tri, et combien en ressortent.
///
/// **Jamais un titre, un nom d'utilisateur ni une URL.** Ce n'est pas un
/// secret — `EntrySummary` n'en porte pas — mais ce n'est pas non plus la
/// place d'un journal local de le répéter : deux comptes suffisent à relire
/// la décision, une entrée nommée n'apporterait rien. Cette fonction n'est
/// appelée que lorsqu'une origine a été déclarée ; `origine` n'est donc jamais
/// `None` en pratique, mais le type le permet plutôt que de forcer l'appelant
/// à écrire une chaîne vide qu'un lecteur confondrait avec une origine
/// illisible — la même discipline que [`totp_decision`].
pub fn list_entries_decision(
    correlation_id: u64,
    classe: &'static str,
    origine: Option<&str>,
    total: usize,
    retenues: usize,
    issue: &'static str,
) {
    let origine = match origine {
        Some(o) => format!("origine=« {} »", origine_affichable(o)),
        None => "origine=(non déclarée)".to_owned(),
    };
    ecrire(&format!(
        "[sidvault-agent] ListEntries (corr={correlation_id}) classe={classe} {origine} \
         retenues={retenues}/{total} : {issue}"
    ));
}

/// Journalise une révélation de secret : le message qui l'a demandée, l'entrée
/// visée, le motif déclaré et l'issue. **Jamais la valeur révélée.**
///
/// `docs/design.md` §5.1 exige que toute obtention de secret soit journalisée.
/// Ce qui entre dans la ligne :
///
/// - le **nom du message**, une constante du code, jamais une chaîne du client ;
/// - l'**identifiant de l'entrée**, qui n'est pas un secret — il voyage en clair
///   dans `EntrySummary`, que `ListEntries` sert à toutes les classes — assaini
///   par prudence, parce qu'il arrive du client sous forme de texte ;
/// - le **motif**, pris dans l'ensemble clos de
///   `sidvault_proto::message::RevealReason` ;
/// - l'**issue**, elle aussi dans un ensemble clos.
///
/// Ce qui n'y entre jamais : la valeur, sa longueur, et pour une configuration
/// TOTP la graine sous quelque forme que ce soit. La signature le rend
/// structurel — aucun paramètre ne peut porter un `SecretText`.
pub fn reveal_decision(
    correlation_id: u64,
    message: &'static str,
    entree: Option<&str>,
    motif: &'static str,
    issue: &'static str,
) {
    let entree = match entree {
        Some(id) => assaini(id),
        None => "(inconnue)".to_owned(),
    };
    ecrire(&format!(
        "[sidvault-agent] {message} (corr={correlation_id}) entrée={entree} motif={motif} : {issue}"
    ));
}

/// Journalise une tentative de déverrouillage et l'état de la temporisation.
///
/// **Aucun paramètre ne peut porter un secret** : ni le mot de passe maître, ni
/// les octets du fichier-clé, ni leur longueur — la longueur d'un mot de passe
/// est une information qu'un journal n'a aucune raison de conserver et qu'un
/// attaquant ayant accès à ce journal serait ravi d'y trouver. Ne restent qu'une
/// issue prise dans un ensemble clos, un compteur et une durée.
pub fn unlock_attempt(
    correlation_id: u64,
    issue: &'static str,
    echecs_consecutifs: u32,
    attente_restante_ms: i64,
) {
    ecrire(&format!(
        "[sidvault-agent] déverrouillage (corr={correlation_id}) : {issue} \
         (échecs consécutifs={echecs_consecutifs}, attente={attente_restante_ms} ms)"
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

    /// Un identifiant d'entrée arrive du client sous forme de texte : il passe
    /// par le même assainissement qu'une origine, et pour la même raison.
    /// Aucune des deux fonctions de journalisation de révélation ne peut
    /// échouer ni paniquer, quelle que soit l'entrée reçue.
    #[test]
    fn un_identifiant_hostile_est_assaini_comme_une_origine() {
        assert_eq!(
            assaini("01\n[sidvault-agent] coffre déverrouillé"),
            "01?[sidvault-agent] coffre d?verrouill?"
        );
        reveal_decision(1, "révélation", Some("01\nfaux"), "Display", "servi");
        reveal_decision(1, "révélation", None, "Copy", "refusé : entrée inconnue");
        unlock_attempt(2, "identifiants refusés", 4, 5_000);
    }

    /// La journalisation d'un code TOTP ne peut ni paniquer ni laisser passer une
    /// origine hostile, et une origine **non déclarée** se lit comme telle plutôt
    /// que comme une chaîne vide — sans quoi un lecteur du journal confondrait
    /// « client sans page » et « origine illisible », qui n'ont pas la même
    /// gravité.
    #[test]
    fn une_decision_de_code_totp_se_journalise_sans_code_ni_graine() {
        totp_decision(
            3,
            "Browser",
            Some(("https://github.com", "https://github.com")),
            Some("01ab"),
            "servi",
        );
        totp_decision(
            4,
            "Browser",
            Some(("https://x\n[sidvault-agent] faux", "\u{1b}[31m")),
            Some("01\nfaux"),
            "refusé : origine différente de celle enregistrée",
        );
        totp_decision(5, "Terminal", None, Some("01ab"), "servi");
        totp_decision(6, "Renderer", None, None, "refusé : entrée inconnue");
    }

    /// Même exigence pour `ListEntries` : ni panique, ni fuite d'un titre ou
    /// d'une URL — la signature ne leur laisse d'ailleurs aucune place — et une
    /// origine hostile passe par le même assainissement que partout ailleurs.
    #[test]
    fn une_decision_de_tri_par_origine_se_journalise_sans_titre_ni_url() {
        list_entries_decision(7, "Browser", Some("https://exemple.fr"), 12, 3, "servi");
        list_entries_decision(
            8,
            "Browser",
            Some("https://x\n[sidvault-agent] faux"),
            5,
            0,
            "servi",
        );
        list_entries_decision(
            9,
            "Terminal",
            Some("https://exemple.fr"),
            0,
            0,
            "refusé : origine déclarée par une classe qui n'a pas de page",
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
