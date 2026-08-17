//! Ce que la fenêtre affiche, en fonction de l'état de l'agent.
//!
//! # La contrainte qui décide de tout ce module
//!
//! Cette fenêtre linke WebView2 : elle est de classe `Renderer`
//! (`docs/design.md` §5.2 point 3). Le §7.1 lui interdit, **dans les deux
//! sens**, de porter le mot de passe maître, les octets du fichier-clé ou la
//! clé de récupération. Elle ne peut donc pas déverrouiller le coffre, et
//! n'offre aucun champ où l'on pourrait taper un mot de passe maître : un champ
//! qui « ne fait que transmettre la valeur » ferait précisément traverser
//! WebView2 au secret, ce que cette règle existe pour empêcher.
//!
//! Sur un coffre fermé, la seule chose honnête qu'une fenêtre de classe
//! `Renderer` puisse faire est donc de le dire et d'indiquer où le
//! déverrouillage se fait réellement : la fenêtre native de l'agent, qu'elle
//! peut lui demander d'afficher sans porter aucun secret
//! ([`crate::agent::liaison::Liaison::demander_la_fenetre_de_deverrouillage`]),
//! ou un terminal.

use serde::Serialize;
use sidvault_proto::{ManifestMode, VaultState};

use crate::errors::UiError;

/// Écran que la fenêtre doit montrer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Screen {
    /// Aucun agent joignable : rien n'est possible avant qu'il tourne.
    AgentAbsent,
    /// Aucun coffre sur cette machine.
    NoVault,
    /// Coffre présent, fermé.
    Locked,
    /// Coffre ouvert : la liste des entrées.
    Unlocked,
}

impl Screen {
    /// Les quatre écrans, pour les tests exhaustifs.
    pub const ALL: [Screen; 4] = [
        Self::AgentAbsent,
        Self::NoVault,
        Self::Locked,
        Self::Unlocked,
    ];
}

/// Écran correspondant à un état de l'agent.
///
/// `Locked` et `SessionLocked` mènent au **même** écran : la distinction porte
/// sur le déclencheur (`docs/design.md` §7.2) et sert à l'agent pour savoir, en
/// J2b, quand proposer Windows Hello seul. Elle n'apprend rien à un
/// propriétaire qui regarde sa fenêtre, et la conduite à tenir est identique.
pub fn screen_for(state: VaultState) -> Screen {
    match state {
        VaultState::NoVault => Screen::NoVault,
        VaultState::Locked | VaultState::SessionLocked => Screen::Locked,
        VaultState::Unlocked => Screen::Unlocked,
    }
}

/// Titre de l'écran d'accueil correspondant.
pub fn title_for(screen: Screen) -> &'static str {
    match screen {
        Screen::AgentAbsent => "Agent SidVault introuvable",
        Screen::NoVault => "Aucun coffre sur cette machine",
        Screen::Locked => "Coffre verrouillé",
        Screen::Unlocked => "Coffre déverrouillé",
    }
}

/// Ce que le propriétaire peut faire, écran par écran.
///
/// Sur l'écran verrouillé, cette phrase est la **seule** issue proposée, et
/// elle nomme la vraie raison : ce n'est pas une limitation temporaire, c'est
/// la contrainte du §7.1.
pub fn guidance_for(screen: Screen) -> &'static str {
    match screen {
        Screen::AgentAbsent => {
            "L'agent résident détient seul la clé du coffre ; sans lui, cette fenêtre n'a rien à \
             montrer. Lancez « sidvault-agent » depuis un terminal, ou ouvrez votre session à \
             nouveau si vous l'avez installé au démarrage, puis revérifiez."
        }
        Screen::NoVault => {
            "La création d'un coffre produit un fichier-clé et une clé de récupération, deux \
             secrets qui n'ont pas le droit de traverser un moteur de rendu web : cette fenêtre ne \
             peut donc pas la faire. Créez le coffre depuis un terminal avec « sidvault init », \
             puis revérifiez."
        }
        Screen::Locked => {
            "Cette fenêtre ne recevra jamais votre mot de passe maître, et c'est délibéré : elle \
             affiche ses pages dans un moteur de rendu web, où un tel secret n'a pas le droit \
             d'entrer. Elle n'offre donc aucun champ pour le saisir. « Déverrouiller » demande à \
             l'agent d'afficher sa propre fenêtre native — une requête qui ne porte aucun secret, \
             dans aucun sens : vous tapez votre mot de passe dans une fenêtre qui appartient à \
             l'agent, et il ne quitte pas son processus. Un terminal fait aussi bien l'affaire : \
             « sidvault list » suffit."
        }
        Screen::Unlocked => {
            "Le coffre est ouvert. Chaque secret reste chez l'agent jusqu'à ce que vous le \
             demandiez nommément."
        }
    }
}

/// Avertissement à afficher lorsque l'agent tourne contre un manifeste de
/// développement.
///
/// `docs/j2a-spec.md` §4.2.1 veut que ce mode soit **relayé** au propriétaire
/// plutôt que tu par le client : la vérification d'empreinte ne défend alors
/// contre aucun attaquant, et laisser croire à une protection absente est pire
/// que de l'annoncer.
pub fn manifest_warning(mode: ManifestMode) -> Option<&'static str> {
    match mode {
        ManifestMode::Installed => None,
        ManifestMode::Development => Some(
            "Cet agent tourne contre un manifeste d'empreintes de développement, reconstruit à son \
             démarrage depuis son propre répertoire. La vérification des binaires clients n'y \
             défend contre aucun attaquant capable d'écrire à côté de l'agent : elle garantit \
             seulement leur cohérence.",
        ),
    }
}

/// État de l'agent, tel que la fenêtre le reçoit.
#[derive(Debug, Clone, Serialize)]
pub struct AgentStatus {
    /// Écran à montrer.
    pub screen: Screen,
    /// Titre de cet écran.
    pub title: &'static str,
    /// Conduite à tenir.
    pub guidance: &'static str,
    /// Version du binaire de l'agent, si la poignée de main a abouti. Non
    /// secrète.
    pub agent_version: Option<String>,
    /// Avertissement de manifeste de développement, s'il y a lieu.
    pub manifest_warning: Option<&'static str>,
    /// Nom du pipe visé, pour le diagnostic. Contient le SID de
    /// l'utilisateur — une donnée que la page ne montre que sur demande, et
    /// jamais un secret.
    pub pipe: String,
    /// Détail de l'échec quand aucun agent n'a répondu.
    pub failure: Option<String>,
}

impl AgentStatus {
    /// Construit l'état à partir d'une réponse `Status` de l'agent.
    pub fn from_agent(
        state: VaultState,
        manifest_mode: ManifestMode,
        agent_version: String,
        pipe: String,
    ) -> Self {
        let screen = screen_for(state);
        Self {
            screen,
            title: title_for(screen),
            guidance: guidance_for(screen),
            agent_version: Some(agent_version),
            manifest_warning: manifest_warning(manifest_mode),
            pipe,
            failure: None,
        }
    }

    /// Construit l'état quand l'agent n'a pas répondu.
    ///
    /// **Le titre distingue trois situations que l'écran ne distingue pas.**
    /// « Personne n'écoute » et « quelqu'un écoute et nous refuse » mènent au
    /// même écran, parce que la fenêtre n'a rien à montrer dans les deux cas ;
    /// mais annoncer « agent introuvable » à quelqu'un dont l'agent tourne
    /// serait faux, et l'enverrait chercher la panne au mauvais endroit.
    pub fn unreachable(pipe: String, erreur: &UiError) -> Self {
        let (title, guidance) = match erreur {
            UiError::AgentRefus(_) => (
                "Cette fenêtre est refusée par l'agent",
                "Un agent SidVault tourne, mais il n'accepte pas cette fenêtre : son manifeste \
                 d'empreintes ne reconnaît pas ce binaire. C'est le cas ordinaire juste après une \
                 recompilation — l'agent construit son manifeste à son démarrage, et il ne le \
                 relit jamais ensuite. Redémarrez-le, puis revérifiez.",
            ),
            UiError::VersionProtocole => (
                "Versions incompatibles",
                "L'agent qui écoute ne parle pas la même version du protocole que cette fenêtre. \
                 Les deux se mettent à jour ensemble, jamais l'une sans l'autre : réinstallez la \
                 même version des deux, puis redémarrez l'agent.",
            ),
            _ => (
                title_for(Screen::AgentAbsent),
                guidance_for(Screen::AgentAbsent),
            ),
        };
        Self {
            screen: Screen::AgentAbsent,
            title,
            guidance,
            agent_version: None,
            manifest_warning: None,
            pipe,
            failure: Some(erreur.message()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_deux_verrouillages_menent_au_meme_ecran() {
        assert_eq!(screen_for(VaultState::Locked), Screen::Locked);
        assert_eq!(screen_for(VaultState::SessionLocked), Screen::Locked);
    }

    #[test]
    fn chaque_etat_du_protocole_a_un_ecran() {
        for etat in VaultState::ALL {
            let ecran = screen_for(etat);
            // Aucun état ne mène à la liste des entrées sauf `Unlocked` :
            // c'est ce qui garantit qu'aucun écran d'entrées ne s'affiche sur
            // un coffre fermé.
            assert_eq!(
                ecran == Screen::Unlocked,
                etat == VaultState::Unlocked,
                "{etat:?}"
            );
        }
    }

    #[test]
    fn chaque_ecran_dit_quoi_faire() {
        for ecran in Screen::ALL {
            assert!(!title_for(ecran).is_empty(), "{ecran:?}");
            let consigne = guidance_for(ecran);
            assert!(
                consigne.len() > 60,
                "un écran doit expliquer, pas nommer un état : {ecran:?}"
            );
        }
    }

    /// Le point de tout ce module : sur un coffre fermé, la consigne nomme les
    /// deux seules voies possibles — la fenêtre native de l'agent et le
    /// terminal — et dit **pourquoi** aucune saisie n'a lieu ici
    /// (`docs/design.md` §7.1).
    #[test]
    fn l_ecran_verrouille_nomme_la_fenetre_native_et_le_terminal_en_disant_pourquoi() {
        let consigne = guidance_for(Screen::Locked);
        assert!(consigne.contains("fenêtre native"), "{consigne}");
        assert!(consigne.contains("terminal"), "{consigne}");
        assert!(consigne.contains("moteur de rendu web"), "{consigne}");
        assert!(consigne.contains("sidvault list"), "{consigne}");
        assert!(
            consigne.contains("aucun champ"),
            "l'absence de champ de saisie doit être dite, pas seulement constatée : {consigne}"
        );
    }

    /// Aucune consigne ne doit inviter à taper un mot de passe maître dans
    /// cette fenêtre : ce test échouerait si une rédaction ultérieure y
    /// introduisait un champ de saisie et sa phrase d'accompagnement.
    #[test]
    fn aucune_consigne_n_invite_a_saisir_le_mot_de_passe_maitre_ici() {
        for ecran in Screen::ALL {
            let consigne = guidance_for(ecran).to_lowercase();
            for interdit in ["saisissez votre mot de passe", "entrez le mot de passe"] {
                assert!(
                    !consigne.contains(interdit),
                    "{ecran:?} invite à saisir un secret dans la fenêtre"
                );
            }
        }
    }

    #[test]
    fn le_mode_developpement_est_relaye_et_le_mode_installe_reste_muet() {
        assert!(manifest_warning(ManifestMode::Development).is_some());
        assert!(manifest_warning(ManifestMode::Installed).is_none());
    }

    #[test]
    fn l_etat_construit_reprend_le_titre_et_la_consigne_de_son_ecran() {
        let etat = AgentStatus::from_agent(
            VaultState::Unlocked,
            ManifestMode::Development,
            "0.1.0".to_owned(),
            r"\\.\pipe\sidvault-S-1-5-21-1".to_owned(),
        );
        assert_eq!(etat.screen, Screen::Unlocked);
        assert_eq!(etat.title, title_for(Screen::Unlocked));
        assert!(etat.manifest_warning.is_some());
        assert_eq!(etat.agent_version.as_deref(), Some("0.1.0"));
        assert!(etat.failure.is_none());
    }

    #[test]
    fn un_agent_injoignable_ne_pretend_aucune_version() {
        let etat = AgentStatus::unreachable("pipe".to_owned(), &UiError::AgentAbsent);
        assert_eq!(etat.screen, Screen::AgentAbsent);
        assert_eq!(etat.title, title_for(Screen::AgentAbsent));
        assert!(etat.agent_version.is_none());
        assert!(etat.failure.is_some());
    }

    /// Un agent qui tourne et nous refuse ne doit pas être annoncé comme
    /// introuvable : le propriétaire chercherait la panne au mauvais endroit.
    #[test]
    fn un_refus_ne_se_raconte_pas_comme_une_absence() {
        let refus = AgentStatus::unreachable(
            "pipe".to_owned(),
            &UiError::AgentRefus("empreinte inconnue".to_owned()),
        );
        assert_eq!(refus.screen, Screen::AgentAbsent, "même écran");
        assert_ne!(refus.title, title_for(Screen::AgentAbsent), "autre titre");
        assert!(
            refus.guidance.contains("recompilation"),
            "{}",
            refus.guidance
        );
        assert!(refus
            .failure
            .as_deref()
            .is_some_and(|f| f.contains("empreinte inconnue")));

        let version = AgentStatus::unreachable("pipe".to_owned(), &UiError::VersionProtocole);
        assert_ne!(version.title, refus.title);
        assert_ne!(version.title, title_for(Screen::AgentAbsent));
    }
}
