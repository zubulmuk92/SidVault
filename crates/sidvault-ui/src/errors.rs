//! Erreurs de l'interface, et leur traduction pour la fenêtre.
//!
//! # Deux exigences se croisent ici
//!
//! La fenêtre doit **réagir** à certaines erreurs — un coffre verrouillé
//! renvoie à l'écran de verrouillage, pas à une bannière rouge — et
//! l'utilisateur doit **lire** une phrase française qui lui dit quoi faire.
//! Chaque erreur porte donc les deux : un `code` stable, destiné au code de la
//! page, et un `message`, destiné à l'humain. La page ne compare jamais des
//! messages pour décider quoi afficher.
//!
//! # Aucun secret, par construction
//!
//! Aucune variante ne porte de champ recopié d'une requête ou d'une réponse
//! contenant un secret : les seuls textes libres viennent de `std::io::Error`
//! (état du tube, jamais son contenu) et de `sidvault_proto::ErrorKind`, dont
//! les messages sont des constantes. C'est la raison pour laquelle il n'existe
//! ici aucune variante « échec sur cette valeur » qui recopierait le champ
//! fautif (`docs/design.md` §8).

use serde::Serialize;
use sidvault_proto::ErrorKind;

use crate::agent::client::HandshakeFailure;

/// Échec d'une opération demandée par la fenêtre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiError {
    /// Aucun agent n'écoute sur le pipe.
    AgentAbsent,
    /// Un agent écoute mais a refusé cette connexion — typiquement, notre
    /// empreinte n'est pas dans son manifeste.
    AgentRefus(String),
    /// L'agent ne parle pas la même version du protocole.
    VersionProtocole,
    /// Le transport a échoué autrement qu'en refus net.
    Transport(String),
    /// Le nom du pipe n'a pas pu être construit : sans SID, pas de pipe.
    PipeNonResolu(String),
    /// Échec métier renvoyé par l'agent, qui reste seul à décider.
    Coffre(ErrorKind),
    /// L'agent a répondu autre chose que la réponse attendue pour ce message.
    /// Le nom du message est une constante du programme, jamais une donnée.
    ReponseInattendue(&'static str),
    /// Le presse-papiers Windows n'a pas pu recevoir le secret, ou ses
    /// marqueurs d'exclusion n'ont pas pu être posés (`docs/design.md` §7.4).
    PressePapiers(String),
    /// La fenêtre a soumis une saisie que l'agent refuserait, ou dont le sens
    /// se perdrait en chemin. Détectée ici pour l'expliquer en français plutôt
    /// que de la faire revenir en « paramètres invalides ».
    SaisieInvalide(&'static str),
    /// L'entrée porte un générateur TOTP et le protocole ne permet pas de
    /// relire ses paramètres : la modifier depuis cette fenêtre le casserait.
    TotpNonModifiable,
    /// La réparation de l'hôte de native messaging du relais navigateur a
    /// échoué : registre inaccessible, ou manifeste absent à côté de cette
    /// fenêtre.
    Reparation(String),
    /// L'identifiant saisi n'est pas un identifiant d'extension Chromium.
    /// Vérifié ici pour éviter une invite UAC sur une faute de frappe — la
    /// décision reste celle du CLI, qui le revalide.
    IdentifiantExtensionInvalide,
    /// La déclaration a échoué. Le code de sortie de « declarer-extension »
    /// est rapporté tel quel : c'est un entier du programme, jamais une donnée.
    DeclarationExtension(u32),
    /// Lister ou restaurer une sauvegarde a échoué. Le détail est une phrase
    /// de ce programme (`crate::sauvegardes`), jamais un contenu de fichier.
    Sauvegarde(String),
}

impl UiError {
    /// Code stable, destiné au code de la page. Jamais affiché tel quel.
    pub fn code(&self) -> &'static str {
        match self {
            Self::AgentAbsent => "agent-absent",
            Self::AgentRefus(_) => "agent-refus",
            Self::VersionProtocole => "version-protocole",
            Self::Transport(_) => "transport",
            Self::PipeNonResolu(_) => "pipe-non-resolu",
            Self::Coffre(ErrorKind::VaultLocked) => "coffre-verrouille",
            Self::Coffre(ErrorKind::NoVault) => "aucun-coffre",
            Self::Coffre(ErrorKind::EntryNotFound) => "entree-introuvable",
            Self::Coffre(ErrorKind::ClientNotAllowed) => "client-non-autorise",
            Self::Coffre(ErrorKind::InvalidGeneratorParams) => "parametres-generation",
            Self::Coffre(_) => "erreur-agent",
            Self::ReponseInattendue(_) => "reponse-inattendue",
            Self::PressePapiers(_) => "presse-papiers",
            Self::SaisieInvalide(_) => "saisie-invalide",
            Self::TotpNonModifiable => "totp-non-modifiable",
            Self::Reparation(_) => "reparation-echouee",
            Self::IdentifiantExtensionInvalide => "identifiant-extension-invalide",
            Self::DeclarationExtension(_) => "declaration-extension-echouee",
            Self::Sauvegarde(_) => "sauvegarde-echouee",
        }
    }

    /// Phrase française : ce qui a échoué, et ce que le propriétaire peut y
    /// faire.
    pub fn message(&self) -> String {
        match self {
            Self::AgentAbsent => "Aucun agent SidVault n'écoute. Lancez « sidvault-agent », puis \
                                  revérifiez."
                .to_owned(),
            Self::AgentRefus(detail) => format!(
                "Un agent SidVault écoute mais a refusé cette fenêtre ({detail}). Si les \
                 exécutables viennent d'être recompilés, redémarrez l'agent pour qu'il reprenne \
                 leurs empreintes."
            ),
            Self::VersionProtocole => {
                "L'agent ne parle pas la même version du protocole que cette \
                                      fenêtre. Mettez les deux à jour ensemble, puis redémarrez \
                                      l'agent."
                    .to_owned()
            }
            Self::Transport(detail) => {
                format!("La liaison avec l'agent a échoué ({detail}).")
            }
            Self::PipeNonResolu(detail) => format!(
                "Le nom du pipe de l'agent n'a pas pu être construit ({detail}) : aucun agent n'a \
                 été contacté."
            ),
            Self::Coffre(ErrorKind::VaultLocked) => {
                "Le coffre est verrouillé : l'agent n'a rien à en montrer.".to_owned()
            }
            Self::Coffre(ErrorKind::NoVault) => {
                "Aucun coffre n'existe sur cette machine. Créez-le \
                                                 depuis un terminal avec « sidvault init » : cette \
                                                 fenêtre ne crée pas de coffre."
                    .to_owned()
            }
            Self::Coffre(ErrorKind::EntryNotFound) => {
                "Cette entrée n'existe plus, ou ne porte pas ce champ. Rafraîchissez la liste."
                    .to_owned()
            }
            Self::Coffre(ErrorKind::ClientNotAllowed) => {
                "L'agent refuse cette opération à cette fenêtre. C'est une limite voulue de sa \
                 classe de confiance, pas une panne."
                    .to_owned()
            }
            Self::Coffre(erreur) => format!("L'agent a refusé l'opération : {erreur}."),
            Self::ReponseInattendue(message) => format!(
                "Réponse inattendue de l'agent à « {message} » : opération abandonnée sans rien \
                 changer."
            ),
            Self::PressePapiers(detail) => format!(
                "Copie annulée : {detail}. Le presse-papiers a été vidé plutôt que de conserver un \
                 secret sans ses marqueurs d'exclusion, que l'historique de Windows archiverait."
            ),
            Self::SaisieInvalide(detail) => detail.to_string(),
            Self::TotpNonModifiable => "Cette entrée porte un générateur TOTP. Le protocole ne \
                                        permet pas d'en relire les paramètres, et les réécrire aux \
                                        valeurs standard casserait un générateur à huit chiffres \
                                        ou en SHA-256 sans que rien ne le signale. Modifiez-la \
                                        depuis un terminal : « sidvault edit »."
                .to_owned(),
            Self::Reparation(detail) => format!(
                "La réparation a échoué ({detail}). Réinstallez avec « scripts\\install.ps1 » si \
                 le problème persiste."
            ),
            Self::IdentifiantExtensionInvalide => {
                "Cet identifiant ne ressemble pas à un identifiant d'extension Chromium (32 \
                 lettres entre a et p, tel qu'affiché dans chrome://extensions). Rien n'a été \
                 déclaré."
                    .to_owned()
            }
            // Les deux codes que « sidvault declarer-extension » rend
            // réellement ici, chacun avec sa conduite à tenir. Le texte
            // précédent envoyait vérifier que « sidvault.exe » est installé à
            // côté de cette fenêtre — la seule chose qui ne peut pas être en
            // cause, puisque `commands::declarer_extension` a déjà résolu ce
            // chemin et contrôlé son existence avant de lancer quoi que ce
            // soit. La spec §4.6 veut que ce texte renvoie au diagnostic, qui
            // est la seule source de vérité sur l'état de l'installation.
            Self::DeclarationExtension(1) => "La déclaration a échoué : le manifeste d'hôte natif \
                                              n'a pas pu être lu ou réécrit (code 1). Lancez « \
                                              Diagnostiquer… » ci-dessus : il dira si ce \
                                              manifeste est absent, illisible, ou déjà correct."
                .to_owned(),
            Self::DeclarationExtension(9) => "La déclaration a échoué : « sidvault \
                                              declarer-extension » a refusé cet identifiant \
                                              (code 9). Reprenez-le dans chrome://extensions — \
                                              32 lettres entre a et p — puis réessayez. Rien n'a \
                                              été modifié."
                .to_owned(),
            Self::DeclarationExtension(code) => format!(
                "La déclaration a échoué (code {code}). Lancez « Diagnostiquer… » ci-dessus pour \
                 voir l'état du manifeste et des clés de registre."
            ),
            Self::Sauvegarde(detail) => format!("Sauvegardes : {detail}."),
        }
    }

    /// L'agent est-il hors d'atteinte, ou son coffre fermé ? Dans ces deux cas
    /// la fenêtre ne montre pas une erreur mais revient à son écran d'accueil,
    /// qui explique l'état et ce qu'il faut faire.
    pub fn ramene_a_l_accueil(&self) -> bool {
        matches!(
            self,
            Self::AgentAbsent
                | Self::AgentRefus(_)
                | Self::VersionProtocole
                | Self::Transport(_)
                | Self::PipeNonResolu(_)
                | Self::Coffre(ErrorKind::VaultLocked)
                | Self::Coffre(ErrorKind::NoVault)
        )
    }

    /// Traduit un échec de poignée de main.
    pub fn from_handshake(echec: HandshakeFailure) -> Self {
        match echec {
            HandshakeFailure::NoAgent => Self::AgentAbsent,
            HandshakeFailure::Rejected(detail) => Self::AgentRefus(detail),
            HandshakeFailure::VersionMismatch => Self::VersionProtocole,
            HandshakeFailure::Unexpected(detail) => Self::Transport(detail),
        }
    }

    /// Traduit une erreur d'entrée-sortie du tube.
    ///
    /// Un tube coupé n'est pas rangé en « transport » mais en « agent absent » :
    /// c'est ce que produit un agent qui vient de s'arrêter, et la conduite à
    /// tenir est la même que s'il n'avait jamais tourné.
    pub fn from_io(erreur: &std::io::Error) -> Self {
        match erreur.kind() {
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::NotFound => Self::AgentAbsent,
            _ => Self::Transport(erreur.to_string()),
        }
    }
}

/// Forme sérialisée d'une erreur, telle que la fenêtre la reçoit.
///
/// Type distinct plutôt qu'une sérialisation dérivée de [`UiError`] : ce qui
/// traverse l'IPC est exactement ces trois champs, et rien d'un `enum` interne
/// ne peut s'y ajouter par inadvertance au fil des versions.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorPayload {
    /// Code stable, pour le code de la page.
    pub code: &'static str,
    /// Phrase française, pour le propriétaire.
    pub message: String,
    /// La fenêtre doit-elle revenir à son écran d'accueil ?
    pub accueil: bool,
}

impl From<UiError> for ErrorPayload {
    fn from(erreur: UiError) -> Self {
        Self {
            code: erreur.code(),
            message: erreur.message(),
            accueil: erreur.ramene_a_l_accueil(),
        }
    }
}

impl serde::Serialize for UiError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ErrorPayload::from(self.clone()).serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toutes() -> Vec<UiError> {
        let mut liste = vec![
            UiError::AgentAbsent,
            UiError::AgentRefus("empreinte inconnue".to_owned()),
            UiError::VersionProtocole,
            UiError::Transport("tube coupé".to_owned()),
            UiError::PipeNonResolu("SID illisible".to_owned()),
            UiError::ReponseInattendue("ListEntries"),
            UiError::PressePapiers("format non enregistré".to_owned()),
            UiError::SaisieInvalide("Le titre est obligatoire."),
            UiError::TotpNonModifiable,
            UiError::Reparation("manifeste introuvable".to_owned()),
            UiError::IdentifiantExtensionInvalide,
            // Les trois formes du message de déclaration : les deux codes que
            // le CLI rend réellement (1 : manifeste inutilisable, 9 :
            // identifiant refusé), et le cas général, chacun devant rester
            // une phrase française achevée.
            UiError::DeclarationExtension(1),
            UiError::DeclarationExtension(9),
            UiError::DeclarationExtension(42),
        ];
        liste.extend(ErrorKind::ALL.into_iter().map(UiError::Coffre));
        liste.push(UiError::Coffre(ErrorKind::Internal));
        liste
    }

    #[test]
    fn chaque_erreur_a_un_code_et_une_phrase_utile() {
        for erreur in toutes() {
            let code = erreur.code();
            assert!(!code.is_empty(), "{erreur:?}");
            assert!(
                code.chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-' || c.is_ascii_digit()),
                "un code doit rester lisible par le code de la page : {code}"
            );
            let message = erreur.message();
            assert!(
                message.len() > 20,
                "une phrase doit dire quoi faire, pas nommer la panne : {message}"
            );
            assert!(
                message.ends_with('.'),
                "phrase inachevée pour {code} : {message}"
            );
        }
    }

    #[test]
    fn le_coffre_verrouille_ramene_a_l_accueil_et_pas_une_entree_introuvable() {
        assert!(UiError::Coffre(ErrorKind::VaultLocked).ramene_a_l_accueil());
        assert!(UiError::Coffre(ErrorKind::NoVault).ramene_a_l_accueil());
        assert!(UiError::AgentAbsent.ramene_a_l_accueil());
        // Une entrée disparue est une erreur d'opération, pas une perte de
        // coffre : la liste reste affichée.
        assert!(!UiError::Coffre(ErrorKind::EntryNotFound).ramene_a_l_accueil());
        assert!(!UiError::TotpNonModifiable.ramene_a_l_accueil());
        assert!(!UiError::PressePapiers("x".to_owned()).ramene_a_l_accueil());
    }

    #[test]
    fn la_declaration_echouee_renvoie_au_diagnostic_et_pas_a_l_installation() {
        // `commands::declarer_extension` résout le chemin de « sidvault.exe »
        // depuis le répertoire de cette fenêtre et contrôle son existence
        // **avant** de l'élever : un binaire absent à côté de la fenêtre est
        // donc la seule cause que ce code de sortie ne peut pas avoir, et
        // c'est celle que l'ancien texte envoyait vérifier. La spec §4.6 veut
        // que ce message renvoie au diagnostic.
        for code in [1u32, 9, 42] {
            let message = UiError::DeclarationExtension(code).message();
            assert!(
                !message.contains("à côté de cette fenêtre"),
                "code {code} : ce message décrit une cause impossible — {message}"
            );
        }
        for code in [1u32, 42] {
            assert!(
                UiError::DeclarationExtension(code)
                    .message()
                    .contains("Diagnostiquer"),
                "code {code} : le texte doit renvoyer au diagnostic"
            );
        }
        // Le code 9 est un identifiant refusé : il se corrige dans
        // chrome://extensions, pas dans un diagnostic qui n'en dirait rien.
        assert!(UiError::DeclarationExtension(9)
            .message()
            .contains("chrome://extensions"));
    }

    #[test]
    fn les_codes_distinguent_ce_que_la_page_doit_distinguer() {
        assert_eq!(
            UiError::Coffre(ErrorKind::VaultLocked).code(),
            "coffre-verrouille"
        );
        assert_eq!(UiError::Coffre(ErrorKind::NoVault).code(), "aucun-coffre");
        assert_eq!(
            UiError::Coffre(ErrorKind::EntryNotFound).code(),
            "entree-introuvable"
        );
        // Les erreurs qui n'apprennent rien d'actionnable partagent un code :
        // la page les affiche toutes de la même façon.
        assert_eq!(UiError::Coffre(ErrorKind::Internal).code(), "erreur-agent");
        assert_eq!(
            UiError::Coffre(ErrorKind::MalformedFrame).code(),
            "erreur-agent"
        );
    }

    #[test]
    fn un_tube_coupe_est_lu_comme_une_absence_d_agent() {
        for genre in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::NotConnected,
            std::io::ErrorKind::NotFound,
        ] {
            let erreur = UiError::from_io(&std::io::Error::new(genre, "coupé"));
            assert_eq!(erreur, UiError::AgentAbsent, "{genre:?}");
        }
        assert!(matches!(
            UiError::from_io(&std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusé"
            )),
            UiError::Transport(_)
        ));
    }

    #[test]
    fn les_quatre_echecs_de_poignee_de_main_sont_distingues() {
        assert_eq!(
            UiError::from_handshake(HandshakeFailure::NoAgent),
            UiError::AgentAbsent
        );
        assert_eq!(
            UiError::from_handshake(HandshakeFailure::VersionMismatch),
            UiError::VersionProtocole
        );
        assert!(matches!(
            UiError::from_handshake(HandshakeFailure::Rejected("x".to_owned())),
            UiError::AgentRefus(_)
        ));
        assert!(matches!(
            UiError::from_handshake(HandshakeFailure::Unexpected("x".to_owned())),
            UiError::Transport(_)
        ));
    }

    #[test]
    fn la_charge_utile_serialisee_ne_porte_que_trois_champs() {
        let charge = ErrorPayload::from(UiError::Coffre(ErrorKind::VaultLocked));
        assert_eq!(charge.code, "coffre-verrouille");
        assert!(charge.accueil);
        assert!(!charge.message.is_empty());
    }
}
