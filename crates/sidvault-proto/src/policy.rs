//! Table d'autorisation du §5.2, sous forme de données.
//!
//! Cette table **décrit**, elle ne décide pas : l'agent est le seul à en
//! faire une décision, et il est le seul à connaître la classe réelle d'une
//! connexion. Elle vit ici pour qu'un client puisse anticiper un refus, et
//! surtout pour qu'elle soit exhaustivement testable et fuzzable sans
//! démarrer d'agent.

use crate::message::RequestKind;
use crate::response::ErrorKind;
use crate::vocabulary::{TrustClass, VaultState};

/// État exigé par un message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredState {
    /// Aucun : le message est servi dans tous les états.
    Any,
    /// Verrouillé ou verrouillé-session.
    LockedFamily,
    /// Déverrouillé.
    Unlocked,
}

/// Verdict de l'examen d'état, avant tout traitement métier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateVerdict {
    /// L'état convient : traiter la requête.
    Proceed,
    /// L'état est déjà celui que la requête cherchait à atteindre. Seul cas :
    /// `Unlock` sur un coffre déjà déverrouillé, servi de façon idempotente.
    AlreadySatisfied,
    /// Refuser, avec cette erreur.
    Refuse(ErrorKind),
}

/// Seul message de cette ossature qui porte, dans un sens ou dans l'autre,
/// le mot de passe maître ou les octets du fichier-clé.
///
/// `docs/j2a-spec.md` §5.2 en réserve sept à `Terminal` ; six sont différés
/// dans cette ossature (`CreateVault`, `ConfirmVaultCreation`, `AddKeyslot`,
/// `RemoveKeyslot`, `ChangeMasterPassword`, `RenewRecoveryKey`). Seul
/// `Unlock` reste, et pour la même raison qu'eux : il porte le secret qu'un
/// moteur de rendu web ne doit jamais voir.
pub fn is_terminal_only(kind: RequestKind) -> bool {
    matches!(kind, RequestKind::Unlock)
}

/// La classe donnée peut-elle envoyer ce message ?
pub fn is_allowed(kind: RequestKind, class: TrustClass) -> bool {
    use RequestKind as K;
    use TrustClass as C;
    match kind {
        // Le seul message réservé de cette ossature.
        K::Unlock => class == C::Terminal,

        // Gestion et exposition dont `docs/design.md` §5.1 et §6.6 excluent
        // une page web, sans qu'un secret de classe supérieure soit en jeu.
        K::RevealSecret | K::DeleteEntry => matches!(class, C::Terminal | C::Renderer),

        // Ouverts à toutes les classes.
        K::Hello
        | K::Status
        | K::Lock
        | K::ListEntries
        | K::ListKeyslots
        | K::TotpCode
        | K::GeneratePassword
        | K::GeneratePassphrase
        | K::CreateEntry
        | K::UpdateEntry => true,
    }
}

/// État exigé par ce message.
pub fn required_state(kind: RequestKind) -> RequiredState {
    use RequestKind as K;
    match kind {
        K::Hello | K::Status | K::Lock | K::GeneratePassword | K::GeneratePassphrase => {
            RequiredState::Any
        }
        K::Unlock => RequiredState::LockedFamily,
        K::ListEntries
        | K::ListKeyslots
        | K::RevealSecret
        | K::TotpCode
        | K::CreateEntry
        | K::UpdateEntry
        | K::DeleteEntry => RequiredState::Unlocked,
    }
}

/// Confronte le message à l'état courant.
pub fn state_verdict(kind: RequestKind, state: VaultState) -> StateVerdict {
    match required_state(kind) {
        RequiredState::Any => StateVerdict::Proceed,

        RequiredState::LockedFamily => match state {
            s if s.is_locked_family() => StateVerdict::Proceed,
            // Déverrouiller un coffre déjà ouvert n'est pas une erreur.
            VaultState::Unlocked => StateVerdict::AlreadySatisfied,
            // `NoVault` : aucun fichier coffre à ouvrir.
            _ => StateVerdict::Refuse(ErrorKind::NoVault),
        },

        // P3 : la **même** erreur dans les trois états autres que
        // déverrouillé (`NoVault` compris) — cette ossature n'a pas d'état
        // « création en attente » qui porterait un quatrième cas.
        RequiredState::Unlocked => {
            if state == VaultState::Unlocked {
                StateVerdict::Proceed
            } else {
                StateVerdict::Refuse(ErrorKind::VaultLocked)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_est_le_seul_message_reserve_de_cette_ossature() {
        assert!(is_allowed(RequestKind::Unlock, TrustClass::Terminal));
        assert!(!is_allowed(RequestKind::Unlock, TrustClass::Renderer));
        assert!(!is_allowed(RequestKind::Unlock, TrustClass::Browser));
        assert!(is_terminal_only(RequestKind::Unlock));

        let compte = RequestKind::ALL
            .iter()
            .filter(|k| is_terminal_only(**k))
            .count();
        assert_eq!(compte, 1);
    }

    #[test]
    fn la_table_couvre_les_treize_messages_pour_les_trois_classes() {
        for kind in RequestKind::ALL {
            for classe in TrustClass::ALL {
                // Aucune panique, aucun trou : la table est totale.
                let _ = is_allowed(kind, classe);
            }
            let _ = required_state(kind);
        }
    }

    #[test]
    fn tout_message_exigeant_le_deverrouillage_repond_pareil_dans_les_trois_autres_etats() {
        // P3 réduite à quatre états : jamais un message qui distinguerait
        // « coffre absent » de « coffre présent verrouillé ».
        for kind in RequestKind::ALL {
            if required_state(kind) != RequiredState::Unlocked {
                continue;
            }
            for etat in VaultState::ALL {
                let verdict = state_verdict(kind, etat);
                if etat == VaultState::Unlocked {
                    assert_eq!(verdict, StateVerdict::Proceed, "{kind:?}");
                } else {
                    assert_eq!(
                        verdict,
                        StateVerdict::Refuse(ErrorKind::VaultLocked),
                        "{kind:?} en {etat:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn deverrouiller_un_coffre_deja_ouvert_est_idempotent() {
        assert_eq!(
            state_verdict(RequestKind::Unlock, VaultState::Unlocked),
            StateVerdict::AlreadySatisfied
        );
        assert_eq!(
            state_verdict(RequestKind::Unlock, VaultState::NoVault),
            StateVerdict::Refuse(ErrorKind::NoVault)
        );
        assert_eq!(
            state_verdict(RequestKind::Unlock, VaultState::Locked),
            StateVerdict::Proceed
        );
        assert_eq!(
            state_verdict(RequestKind::Unlock, VaultState::SessionLocked),
            StateVerdict::Proceed
        );
    }

    #[test]
    fn deux_messages_sont_ouverts_a_terminal_et_renderer_seulement() {
        for kind in [RequestKind::RevealSecret, RequestKind::DeleteEntry] {
            assert!(is_allowed(kind, TrustClass::Terminal), "{kind:?}");
            assert!(is_allowed(kind, TrustClass::Renderer), "{kind:?}");
            assert!(!is_allowed(kind, TrustClass::Browser), "{kind:?}");
        }
    }
}
