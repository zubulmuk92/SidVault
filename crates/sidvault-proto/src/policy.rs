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
///
/// **`RequestUnlockWindow` n'en fait pas partie**, et l'opposition entre les
/// deux messages est le cœur du §7.1 de `docs/design.md` : l'un transporte le
/// mot de passe maître, l'autre demande à l'agent de le saisir lui-même.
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

        // Le fichier copié reste chiffré à chaque étape : ce n'est pas le
        // mot de passe maître qui traverserait `Renderer`, seulement des
        // octets déjà scellés. `Browser` est exclu parce qu'aucune
        // extension n'a besoin d'exporter le coffre — ouvrir cette capacité
        // à une page web serait une surface sans aucun usage en face.
        K::ExportVault => matches!(class, C::Terminal | C::Renderer),

        // Aucun secret ne transite, mais activer Hello retire le mot de
        // passe de la porte d'entrée du coffre : c'est un réglage du
        // propriétaire, que l'application expose et qu'aucune page web n'a
        // à toucher. L'invite Windows Hello affichée à la création de la
        // clé tient lieu de consentement.
        K::EnableHello | K::DisableHello => matches!(class, C::Terminal | C::Renderer),

        // **Ouvert à toutes les classes, `Browser` comprise**, et c'est un
        // choix, pas un oubli (`docs/j2a-spec.md` §5.2). Le calcul n'a rien
        // à voir avec celui de `RevealSecret` : le demandeur ne reçoit aucun
        // secret, et n'en envoie aucun. Il ne peut pas non plus apprendre le
        // mot de passe maître par ce chemin — la saisie a lieu dans la
        // fenêtre native de l'agent, dans le processus de l'agent. Ce qu'un
        // client obtient en l'envoyant est exactement ce que l'utilisateur
        // obtiendrait en cliquant lui-même sur l'icône de barre système.
        //
        // Ce qu'un client hostile peut en faire est donc borné à une
        // nuisance — faire surgir une fenêtre — que l'agent limite par
        // ailleurs : une seule fenêtre à la fois, et un minuteur qui la
        // referme (`sidvault_agent::unlock_prompt`). Restreindre ce message
        // à `Terminal` ne défendrait aucun actif et fermerait la **seule**
        // voie de déverrouillage de `Renderer` et de `Browser`
        // (`docs/design.md` §7.1).
        K::RequestUnlockWindow => true,

        // **Réservé à `Browser`, et c'est une décision, pas une symétrie
        // oubliée.** Le remplissage existe pour résoudre une contradiction :
        // `RevealSecret` est refusé à `Browser` afin qu'une extension ou un
        // proxy compromis ne puisse pas énumérer le coffre, mais un
        // remplissage a besoin d'un identifiant en clair sur la page. La
        // sortie est un message qui ne sert qu'une entrée à la fois, et
        // seulement si son origine enregistrée correspond exactement à
        // l'origine déclarée (`sidvault_agent::origin`).
        //
        // Pourquoi ni `Terminal` ni `Renderer` : `docs/j2a-spec.md` §5.2 est
        // normatif — « l'origine est obligatoire pour un client `Browser` et
        // **interdite** pour un client `Terminal` ou `Renderer`, dont aucun
        // n'a de notion de page ». Que `sidvault-ui` linke un moteur de rendu
        // web ne lui donne pas d'origine à déclarer : sa fenêtre est celle de
        // SidVault, pas celle d'un site, et lui ouvrir ce message reviendrait
        // à lui offrir un champ où mentir sur un contexte qu'elle n'a pas. Ces
        // deux classes ne perdent d'ailleurs aucune capacité : `RevealSecret`
        // leur est déjà ouvert, et il est strictement plus puissant.
        K::FillCredential => class == C::Browser,

        // **Même partage que `RevealSecret` — `Terminal` et `Renderer`, jamais
        // `Browser` — et le raisonnement est plus fort ici, pas plus faible.**
        //
        // Une graine TOTP est un second facteur d'authentification : elle a le
        // poids d'un mot de passe, avec une différence qui joue contre elle. Un
        // mot de passe divulgué se change en une opération sur le site
        // concerné ; une graine divulguée ne se « change » qu'en réenrôlant le
        // second facteur auprès du service, ce que beaucoup de services rendent
        // pénible et que certains ne proposent pas du tout. La fuite est donc
        // plus durable que celle d'un mot de passe, et sa détection plus
        // improbable — un attaquant qui détient la graine produit indéfiniment
        // des codes valides sans jamais toucher au coffre.
        //
        // Ouvrir ce message à `Browser` rendrait donc à une extension ou à un
        // proxy compromis exactement la capacité que la fermeture de
        // `RevealSecret` lui refuse : énumérer les secrets du coffre. Et cela
        // pour aucun gain — un remplissage automatique n'a jamais besoin de la
        // graine, il a besoin du **code** (`TotpCode`, ouvert à tous, qui rend
        // six ou huit chiffres valables trente secondes). C'est la même
        // distinction que celle qui fonde `FillCredential` : servir la valeur
        // d'usage, jamais la matière qui la fabrique.
        K::RevealTotpConfig => matches!(class, C::Terminal | C::Renderer),

        // **Ouvert aux trois classes, et cette ouverture est désormais
        // conditionnelle — mais la condition ne vit pas dans cette table.**
        //
        // Un remplissage automatique a besoin du code, donc fermer ce message à
        // `Browser` fermerait l'usage. Mais un code à usage unique est le second
        // facteur d'authentification : c'est lui, et non la graine, qui sert à se
        // connecter. Servi sans condition, il faisait de l'agent un oracle à
        // seconds facteurs pour un client `Browser`, qui obtient déjà les
        // identifiants d'entrée par `ListEntries`.
        //
        // La correction est la symétrie avec `FillCredential`, et elle est
        // **inexprimable ici** : cette table est indexée par type de message et
        // par classe, et ne voit ni les champs de la requête, ni les URLs de
        // l'entrée. C'est donc `sidvault_agent::actor::handle_totp` qui, pour un
        // client `Browser` et pour lui seul, applique
        // `sidvault_agent::origin::verdict` avant de rendre un code — les mêmes
        // règles, le même refus, que pour un mot de passe (`docs/design.md` §6.2
        // point 6).
        //
        // Resserrer cette ligne à `Terminal | Renderer` serait donc une erreur
        // de diagnostic : cela ne protégerait pas mieux le code, cela
        // supprimerait le remplissage du second facteur.
        K::TotpCode => true,

        // Ouverts à toutes les classes.
        K::Hello
        | K::Status
        | K::Lock
        | K::ListEntries
        | K::ListKeyslots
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
        K::Hello
        | K::Status
        | K::Lock
        | K::GeneratePassword
        | K::GeneratePassphrase
        | K::ExportVault => RequiredState::Any,
        // Même état exigé que `Unlock`, dont il n'est qu'une autre porte
        // d'entrée : sur un coffre déjà déverrouillé, il est idempotent
        // (`StateVerdict::AlreadySatisfied`) plutôt qu'une erreur, et sans
        // coffre il n'y a rien à ouvrir.
        K::Unlock | K::RequestUnlockWindow => RequiredState::LockedFamily,
        K::ListEntries
        | K::ListKeyslots
        | K::RevealSecret
        | K::TotpCode
        | K::CreateEntry
        | K::UpdateEntry
        | K::DeleteEntry
        | K::FillCredential
        | K::RevealTotpConfig
        | K::EnableHello
        | K::DisableHello => RequiredState::Unlocked,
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

    /// La demande de fenêtre native est ouverte aux trois classes, et ne
    /// compte pas parmi les messages réservés à `Terminal` : c'est le pendant
    /// exact du test ci-dessus, et ensemble ils épinglent la distinction que
    /// `docs/design.md` §7.1 fonde — porter un secret contre en demander la
    /// saisie ailleurs.
    #[test]
    fn la_demande_de_fenetre_est_ouverte_aux_trois_classes() {
        for classe in TrustClass::ALL {
            assert!(
                is_allowed(RequestKind::RequestUnlockWindow, classe),
                "{classe:?} devrait pouvoir demander la fenêtre native"
            );
        }
        assert!(!is_terminal_only(RequestKind::RequestUnlockWindow));
    }

    /// Un `Renderer` ne peut pas déverrouiller en portant des identifiants,
    /// mais n'est pas pour autant sans voie de déverrouillage : les deux
    /// moitiés de la règle, dans un seul test, pour qu'on ne puisse pas en
    /// casser une sans voir l'autre.
    #[test]
    fn un_renderer_n_a_qu_une_voie_de_deverrouillage() {
        assert!(!is_allowed(RequestKind::Unlock, TrustClass::Renderer));
        assert!(is_allowed(
            RequestKind::RequestUnlockWindow,
            TrustClass::Renderer
        ));
    }

    /// Le cœur du compromis anti-hameçonnage, en un seul test : la classe la
    /// plus restreinte ne peut **pas** révéler un secret nominativement, mais
    /// peut demander un remplissage — et les deux autres classes, qui ont déjà
    /// `RevealSecret`, ne peuvent **pas** demander de remplissage, faute
    /// d'avoir une origine à déclarer (`docs/j2a-spec.md` §5.2). Casser l'une
    /// de ces quatre affirmations fait tomber ce test.
    #[test]
    fn le_remplissage_et_la_revelation_sont_exactement_complementaires() {
        assert!(!is_allowed(RequestKind::RevealSecret, TrustClass::Browser));
        assert!(is_allowed(RequestKind::FillCredential, TrustClass::Browser));
        for classe in [TrustClass::Terminal, TrustClass::Renderer] {
            assert!(is_allowed(RequestKind::RevealSecret, classe), "{classe:?}");
            assert!(
                !is_allowed(RequestKind::FillCredential, classe),
                "{classe:?} n'a pas d'origine à déclarer et ne doit pas pouvoir remplir"
            );
        }
        // Le remplissage ne porte aucun secret **vers** l'agent : il n'est
        // donc pas réservé à `Terminal` au sens de `is_terminal_only`, qui ne
        // parle que des messages transportant le mot de passe maître ou le
        // fichier-clé.
        assert!(!is_terminal_only(RequestKind::FillCredential));
    }

    /// Un remplissage n'a de sens que sur un coffre ouvert, et il ne doit
    /// jamais distinguer « coffre absent » de « coffre verrouillé » — c'est
    /// P3, déjà couvert globalement, épinglé ici nommément parce que ce
    /// message est le seul qu'une page web peut déclencher.
    #[test]
    fn le_remplissage_exige_un_coffre_deverrouille() {
        assert_eq!(
            required_state(RequestKind::FillCredential),
            RequiredState::Unlocked
        );
        for etat in [
            VaultState::NoVault,
            VaultState::Locked,
            VaultState::SessionLocked,
        ] {
            assert_eq!(
                state_verdict(RequestKind::FillCredential, etat),
                StateVerdict::Refuse(ErrorKind::VaultLocked),
                "{etat:?}"
            );
        }
    }

    /// La graine TOTP suit exactement le partage du mot de passe, et n'atteint
    /// jamais la classe la plus exposée. Ce que `Browser` garde, c'est le
    /// **code** — la valeur d'usage, périssable en trente secondes — jamais la
    /// matière qui la fabrique.
    #[test]
    fn la_graine_totp_suit_le_partage_du_mot_de_passe_et_pas_celui_du_code() {
        for classe in [TrustClass::Terminal, TrustClass::Renderer] {
            assert!(
                is_allowed(RequestKind::RevealTotpConfig, classe),
                "{classe:?} devrait pouvoir relire un générateur qu'elle peut déjà réécrire"
            );
        }
        assert!(!is_allowed(
            RequestKind::RevealTotpConfig,
            TrustClass::Browser
        ));
        // Le code, lui, reste ouvert à `Browser` : c'est la valeur d'usage.
        assert!(is_allowed(RequestKind::TotpCode, TrustClass::Browser));

        // La graine ne voyage que de l'agent vers le client, jamais l'inverse :
        // ce message n'est donc pas réservé à `Terminal` au sens de
        // `is_terminal_only`, qui ne parle que du mot de passe maître et du
        // fichier-clé.
        assert!(!is_terminal_only(RequestKind::RevealTotpConfig));
    }

    /// `TotpCode` reste ouvert aux **trois** classes, et ce test existe pour que
    /// personne ne « corrige » l'asymétrie du second facteur en le fermant à
    /// `Browser` : cela ne protégerait pas le code, cela supprimerait le
    /// remplissage du second facteur, qui est la raison d'être du message.
    ///
    /// Ce que la fermeture d'un message ne peut pas exprimer — un contrôle
    /// d'origine — est appliqué par l'agent, pour la seule classe `Browser`
    /// (`sidvault_agent::actor::handle_totp`, `docs/design.md` §6.2 point 6).
    /// Cette table est indexée par message et par classe : elle ne voit ni les
    /// champs de la requête, ni les URLs de l'entrée, donc elle ne peut pas
    /// porter cette décision.
    #[test]
    fn le_code_totp_reste_ouvert_aux_trois_classes_et_sa_condition_vit_ailleurs() {
        for classe in TrustClass::ALL {
            assert!(
                is_allowed(RequestKind::TotpCode, classe),
                "{classe:?} doit pouvoir demander un code TOTP : la restriction \
                 est un contrôle d'origine côté agent, pas une fermeture de message"
            );
        }
        // Le code ne voyage que de l'agent vers le client : ce message ne porte
        // ni mot de passe maître ni fichier-clé, donc il n'est pas réservé à
        // `Terminal` au sens de `is_terminal_only`.
        assert!(!is_terminal_only(RequestKind::TotpCode));
        // Et il exige un coffre ouvert, comme le remplissage.
        assert_eq!(
            required_state(RequestKind::TotpCode),
            RequiredState::Unlocked
        );
    }

    /// Exactement les classes qui peuvent **écrire** un générateur
    /// (`UpdateEntry`) peuvent le **relire**. C'est la propriété qui rend une
    /// édition non destructrice possible, et elle vaut d'être épinglée : une
    /// classe qui pourrait réécrire sans pouvoir relire réécrirait aux valeurs
    /// par défaut, ce qui est exactement le défaut que ce message répare.
    #[test]
    fn qui_peut_reecrire_un_generateur_peut_le_relire() {
        for classe in TrustClass::ALL {
            if is_allowed(RequestKind::RevealTotpConfig, classe) {
                assert!(
                    is_allowed(RequestKind::UpdateEntry, classe),
                    "{classe:?} peut relire un générateur sans pouvoir l'écrire"
                );
            }
        }
        // L'inverse n'est pas vrai, et c'est assumé : `Browser` peut écrire une
        // entrée (proposition d'enregistrement à la soumission d'un formulaire)
        // sans pouvoir relire une graine. Une écriture depuis cette classe qui
        // omet le générateur l'efface — c'est un défaut réel, à corriger dans
        // `sidvault-proxy` en n'offrant pas cette édition, jamais en ouvrant la
        // graine à une page web.
        assert!(is_allowed(RequestKind::UpdateEntry, TrustClass::Browser));
    }

    #[test]
    fn la_table_couvre_les_seize_messages_pour_les_trois_classes() {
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

    #[test]
    fn export_vault_est_ouvert_a_terminal_et_renderer_mais_pas_a_browser() {
        use RequestKind as K;
        use TrustClass as C;
        assert!(is_allowed(K::ExportVault, C::Terminal));
        assert!(is_allowed(K::ExportVault, C::Renderer));
        assert!(!is_allowed(K::ExportVault, C::Browser));
    }

    #[test]
    fn hello_s_active_depuis_terminal_ou_renderer_sur_un_coffre_ouvert() {
        for kind in [RequestKind::EnableHello, RequestKind::DisableHello] {
            assert!(is_allowed(kind, TrustClass::Terminal), "{kind:?}");
            assert!(is_allowed(kind, TrustClass::Renderer), "{kind:?}");
            assert!(!is_allowed(kind, TrustClass::Browser), "{kind:?}");
            assert_eq!(required_state(kind), RequiredState::Unlocked, "{kind:?}");
        }
    }

    #[test]
    fn export_vault_ne_requiert_aucun_etat() {
        assert_eq!(required_state(RequestKind::ExportVault), RequiredState::Any);
    }
}
