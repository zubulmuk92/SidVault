//! Surveillance de l'agent : un fil, une connexion dédiée, aucune scrutation.
//!
//! # Pourquoi cette pièce existe
//!
//! L'agent se verrouille tout seul — inactivité, verrouillage de la station,
//! mise en veille (`docs/design.md` §7.3) — et il l'annonce par un événement
//! `StateChanged` diffusé à tous ses clients connectés. Une fenêtre qui
//! ignorerait cet événement continuerait d'afficher une entrée, voire un secret
//! révélé, sur un coffre déjà refermé. C'est précisément ce que ce fil empêche :
//! il apprend le verrouillage dans l'instant et la fenêtre revient à son écran
//! d'accueil en effaçant ce qui était affiché.
//!
//! # Un fil bloqué en lecture, jamais une interrogation périodique
//!
//! Tant que l'agent est là, ce fil dort dans un `read` bloquant : zéro réveil,
//! zéro requête, zéro coût. Il ne consomme quelque chose que lorsqu'il n'y a
//! personne au bout du pipe, et encore : une tentative d'ouverture de fichier,
//! espacée d'un délai qui double jusqu'à trente secondes. Un agent absent au
//! lancement de la fenêtre est le cas ordinaire, pas une anomalie ; s'y reprendre
//! en silence vaut mieux qu'exiger de relancer la fenêtre.

use std::time::Duration;

use sidvault_proto::{Event, VaultState};

use crate::agent::client::{AgentClient, HandshakeFailure};

/// Premier délai entre deux tentatives de connexion.
const DELAI_INITIAL: Duration = Duration::from_secs(2);

/// Plafond du délai entre deux tentatives.
const DELAI_MAX: Duration = Duration::from_secs(30);

/// Ce que le fil de surveillance apprend, et que la fenêtre doit savoir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notification {
    /// Une connexion de surveillance vient d'être établie. La fenêtre doit
    /// redemander l'état : un agent qui vient de démarrer démarre verrouillé
    /// (`docs/design.md` §7.5), et l'écran affiché avant sa disparition ne
    /// décrit plus rien.
    AgentJoignable,
    /// La machine à états de l'agent a changé d'état.
    Etat(VaultState),
    /// La connexion de surveillance est tombée : l'agent s'est arrêté, ou nous
    /// refuse désormais.
    AgentPerdu,
}

/// Délai avant la prochaine tentative, à partir de celui qui vient d'échouer.
///
/// Doublement plafonné plutôt que délai fixe : un agent qui nous refuse — parce
/// que les binaires ont été recompilés et que son manifeste ne les connaît
/// plus — refusera aussi les mille tentatives suivantes, et chacune laisse une
/// trace dans son journal. Insister toutes les deux secondes pour l'éternité
/// serait du bruit.
fn prochain_delai(actuel: Duration) -> Duration {
    (actuel * 2).min(DELAI_MAX)
}

/// Lance le fil de surveillance. Rend la main immédiatement.
///
/// Le fil est **détaché** : il n'est jamais joint, et s'arrête avec le
/// processus. Une lecture bloquante sur un pipe nommé ne s'interrompt pas de
/// l'extérieur, et lui inventer un mécanisme d'arrêt n'aurait servi qu'à la
/// fermeture de la fenêtre — instant où le processus se termine de toute façon.
pub fn spawn(nom_pipe: String, notifier: impl Fn(Notification) + Send + 'static) {
    let lancement = std::thread::Builder::new()
        .name("sidvault-moniteur-agent".to_owned())
        .spawn(move || boucle(&nom_pipe, notifier));
    if lancement.is_err() {
        // Sans ce fil, la fenêtre reste utilisable : chaque requête découvre
        // l'état courant et l'écran suit. Ce qu'elle perd est la réaction
        // *immédiate* à un verrouillage venu d'ailleurs. Rien à journaliser —
        // ce processus n'écrit aucun journal (`docs/design.md` §8).
    }
}

fn boucle(nom_pipe: &str, notifier: impl Fn(Notification)) {
    let mut delai = DELAI_INITIAL;
    loop {
        match AgentClient::connect(nom_pipe) {
            Ok(mut client) => {
                delai = DELAI_INITIAL;
                notifier(Notification::AgentJoignable);
                // Bloqué ici tant que l'agent vit et se tait.
                while let Ok(Event::StateChanged { state }) = client.next_event() {
                    notifier(Notification::Etat(state));
                }
                notifier(Notification::AgentPerdu);
            }
            Err(HandshakeFailure::NoAgent) => {}
            Err(_) => {
                // Refus, version incompatible, transport : la conduite est la
                // même — réessayer plus tard, en espaçant.
            }
        }
        std::thread::sleep(delai);
        delai = prochain_delai(delai);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_delai_double_puis_plafonne() {
        assert_eq!(prochain_delai(DELAI_INITIAL), Duration::from_secs(4));
        assert_eq!(prochain_delai(Duration::from_secs(16)), DELAI_MAX);
        assert_eq!(prochain_delai(DELAI_MAX), DELAI_MAX, "plafond stable");
    }

    #[test]
    fn le_delai_ne_depasse_jamais_le_plafond_en_iterant() {
        let mut delai = DELAI_INITIAL;
        for _ in 0..64 {
            delai = prochain_delai(delai);
            assert!(delai <= DELAI_MAX, "délai obtenu : {delai:?}");
            assert!(delai >= DELAI_INITIAL);
        }
    }

    /// La branche que la boucle emprunte quand personne n'écoute : elle doit
    /// être reconnue comme telle et non comme un refus, sans quoi le délai
    /// s'allongerait dès le premier tour alors que l'agent est simplement en
    /// train de démarrer.
    #[test]
    fn un_pipe_inexistant_est_reconnu_comme_une_absence_d_agent() {
        match AgentClient::connect(r"\\.\pipe\sidvault-aucun-agent-9f2b7c1e") {
            Ok(_) => panic!("un agent répond sur un nom de pipe réservé aux tests"),
            Err(HandshakeFailure::NoAgent) => {}
            Err(autre) => panic!("échec inattendu : {autre:?}"),
        }
    }
}
