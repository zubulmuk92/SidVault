//! Machine à états de verrouillage — **fonction pure**.
//!
//! `docs/j2a-spec.md` §3 : `transition` ne voit rien d'autre que l'état
//! courant et l'événement reçu, et renvoie le nouvel état accompagné de la
//! liste des effets à exécuter. Elle ne fait elle-même aucune entrée-sortie,
//! ne détient aucun secret, et ne lit ni horloge ni système de fichiers :
//! c'est ce qui rend le produit état × déclencheur énumérable et testable
//! exhaustivement (`crate::actor` exécute les effets, jamais cette
//! fonction).
//!
//! # Ossature réduite
//!
//! Cette machine ne porte que les **quatre** états de
//! [`sidvault_proto::VaultState`] retenus par cette ossature : l'état
//! « Création en attente » de `docs/j2a-spec.md` §3.1, et les transitions
//! `CreateVault` / `ConfirmVaultCreation` qui en sont l'unique porte d'entrée
//! et de sortie, sont différés (voir le rapport de ce jalon). L'agent
//! suppose un coffre déjà présent ou absent au démarrage — jamais en cours
//! de construction.
//!
//! Le déclencheur « redémarrage du processus » (T11) n'est volontairement
//! pas un événement de cette fonction : aucun chemin de démarrage ne
//! restaure un état déverrouillé, par construction — l'agent choisit son
//! état initial (`NoVault` ou `Locked`) au démarrage, en dehors de cette
//! machine, jamais `transition`.

use sidvault_proto::{TrustClass, VaultState};

/// Événement reçu par la machine à états.
///
/// **La classe de confiance de l'émetteur d'un `Lock` est portée par
/// l'événement lui-même, jamais déduite d'un contexte extérieur.** Elle
/// n'est jamais auto-déclarée par un client — c'est le serveur de pipe qui
/// l'attache, à partir de la vérification faite à l'acceptation de la
/// connexion (`crate::verify`) — mais elle **doit** transiter par ce type
/// pour que la règle de `docs/j2a-spec.md` §3.2 sur `Lock` en état
/// « Création en attente » soit énonçable par la fonction pure elle-même.
///
/// **Dans cette ossature, la classe ne change actuellement aucun verdict** :
/// l'état qu'elle protégeait (« Création en attente », où verrouiller
/// détruirait irrémédiablement une clé de récupération non réémise) est
/// différé. Un verrouillage manuel reste ouvert à toutes les classes en
/// dehors de cet état, parce qu'un verrouillage défensif immédiat — qui ne
/// fait que redemander une authentification — ne coûte rien à personne
/// (`docs/j2a-spec.md` §5.2). Le champ est néanmoins conservé sur
/// l'événement, prêt à reprendre son rôle de garde-fou le jour où l'état
/// différé revient : voir `is_authorized_to_lock` ci-dessous, qui centralise
/// cette décision plutôt que de la disperser, et le rapport de ce jalon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockEvent {
    /// Un déverrouillage vient de réussir : les facteurs fournis ont ouvert
    /// le coffre.
    UnlockSucceeded,
    /// Une tentative de déverrouillage a échoué (mauvais mot de passe ou
    /// mauvais fichier-clé). Auto-boucle sur l'état verrouillé (T8).
    AuthFailure,
    /// Verrouillage, portant la classe de confiance de qui l'a envoyé.
    Lock {
        /// Classe de confiance de la connexion émettrice, établie par le
        /// serveur à l'acceptation — jamais auto-déclarée.
        class: TrustClass,
    },
    /// Le seuil d'inactivité configuré est dépassé alors que le coffre est
    /// déverrouillé (T3).
    IdleTimeout,
}

/// Effet à exécuter par l'appelant. La fonction pure ne fait rien
/// elle-même : elle ne fait que décrire ce qui doit se produire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Détruire tout secret résident (clé de coffre en mémoire, et tout ce
    /// que `crate::actor` tient d'autre pour la session en cours).
    DestroyVault,
    /// Diffuser `Event::StateChanged` à tous les clients connectés
    /// (`docs/j2a-spec.md` §5.2.1). Émis uniquement quand l'état de
    /// destination diffère de l'état de départ.
    EmitStateChanged(VaultState),
}

/// Est-ce que la classe donnée est autorisée à faire produire son effet
/// destructeur à un `Lock` reçu dans l'état courant ?
///
/// Centralisé ici plutôt que dispersé dans `transition`, pour que la règle
/// soit un seul point de vérité même si elle ne distingue aujourd'hui aucune
/// classe (voir la documentation de [`LockEvent::Lock`]).
fn is_authorized_to_lock(_class: TrustClass, _state: VaultState) -> bool {
    // Aucune restriction dans cette ossature : l'état où la spécification
    // distingue les classes (« Création en attente ») est différé.
    true
}

/// Transition pure de la machine à états.
///
/// Ne fait aucune entrée-sortie, ne lit ni horloge ni système de fichiers,
/// et ne détient aucun secret. Appelée pour **chaque** événement, y compris
/// ceux qui laissent l'état inchangé (T8, `Lock` sur un état déjà
/// verrouillé) : c'est justement ce qui rend `EmitStateChanged` correct —
/// il n'apparaît dans les effets que lorsque l'état de destination diffère
/// réellement de l'état de départ (`docs/j2a-spec.md` §5.2.1).
pub fn transition(state: VaultState, event: LockEvent) -> (VaultState, Vec<Effect>) {
    match state {
        // Rien à verrouiller, rien à déverrouiller : tout événement reçu en
        // `NoVault` est un no-op. `CreateVault` — seule sortie de cet état —
        // est différé dans cette ossature (voir la documentation du module).
        VaultState::NoVault => (VaultState::NoVault, Vec::new()),

        VaultState::Locked | VaultState::SessionLocked => match event {
            LockEvent::UnlockSucceeded => (
                VaultState::Unlocked,
                vec![Effect::EmitStateChanged(VaultState::Unlocked)],
            ),
            // T8 : un échec d'authentification laisse l'état inchangé, sans
            // panique et sans retour furtif à déverrouillé (P5). Auto-boucle
            // : aucun `StateChanged` émis.
            LockEvent::AuthFailure => (state, Vec::new()),
            // `Lock` reçu alors que le coffre est déjà dans la famille
            // verrouillée est idempotent : P5 exige qu'il y reste, sans
            // préciser lequel des deux membres — cette ossature ne force
            // donc aucune escalade de `SessionLocked` vers `Locked`.
            LockEvent::Lock { .. } => (state, Vec::new()),
            // Le minuteur d'inactivité ne s'applique qu'en `Unlocked`
            // (`docs/j2a-spec.md` §3.5) : reçu ici, c'est un no-op.
            LockEvent::IdleTimeout => (state, Vec::new()),
        },

        VaultState::Unlocked => match event {
            LockEvent::Lock { class } => {
                if is_authorized_to_lock(class, state) {
                    (
                        VaultState::Locked,
                        vec![
                            Effect::DestroyVault,
                            Effect::EmitStateChanged(VaultState::Locked),
                        ],
                    )
                } else {
                    (state, Vec::new())
                }
            }
            LockEvent::IdleTimeout => (
                VaultState::SessionLocked,
                vec![
                    Effect::DestroyVault,
                    Effect::EmitStateChanged(VaultState::SessionLocked),
                ],
            ),
            // Un coffre déjà déverrouillé qui reçoit un succès de
            // déverrouillage ou un échec d'authentification ne peut se
            // produire par le chemin normal — `docs/j2a-spec.md` §5.2
            // (`policy::state_verdict`) rend `Unlock` idempotent avant même
            // d'atteindre cette fonction. Définis ici pour la totalité de la
            // fonction sur le produit état × événement (§8.1) : sans effet,
            // sans changement d'état.
            LockEvent::UnlockSucceeded | LockEvent::AuthFailure => (state, Vec::new()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tous_les_evenements() -> Vec<LockEvent> {
        let mut v = vec![
            LockEvent::UnlockSucceeded,
            LockEvent::AuthFailure,
            LockEvent::IdleTimeout,
        ];
        for classe in TrustClass::ALL {
            v.push(LockEvent::Lock { class: classe });
        }
        v
    }

    /// Le produit état × événement est fini : ce test l'énumère
    /// **exhaustivement**, comme l'exige `docs/j2a-spec.md` §8.1 — c'est
    /// tout l'intérêt d'une fonction pure sur un domaine fini.
    #[test]
    fn totalite_sur_le_produit_etat_x_evenement() {
        for etat in VaultState::ALL {
            for evenement in tous_les_evenements() {
                let _ = transition(etat, evenement); // ne doit jamais paniquer
            }
        }
    }

    #[test]
    fn no_vault_est_un_puits_absorbant_dans_cette_ossature() {
        for evenement in tous_les_evenements() {
            let (nouvel_etat, effets) = transition(VaultState::NoVault, evenement);
            assert_eq!(nouvel_etat, VaultState::NoVault, "{evenement:?}");
            assert!(effets.is_empty(), "{evenement:?}");
        }
    }

    #[test]
    fn t1_deverrouillage_reussi_depuis_verrouille() {
        let (etat, effets) = transition(VaultState::Locked, LockEvent::UnlockSucceeded);
        assert_eq!(etat, VaultState::Unlocked);
        assert_eq!(effets, vec![Effect::EmitStateChanged(VaultState::Unlocked)]);
    }

    #[test]
    fn t9_prime_deverrouillage_reussi_depuis_verrouille_session() {
        let (etat, effets) = transition(VaultState::SessionLocked, LockEvent::UnlockSucceeded);
        assert_eq!(etat, VaultState::Unlocked);
        assert_eq!(effets, vec![Effect::EmitStateChanged(VaultState::Unlocked)]);
    }

    #[test]
    fn t8_echec_d_authentification_est_une_auto_boucle_sans_evenement() {
        for etat in [VaultState::Locked, VaultState::SessionLocked] {
            let (nouvel_etat, effets) = transition(etat, LockEvent::AuthFailure);
            assert_eq!(nouvel_etat, etat);
            assert!(
                effets.is_empty(),
                "un T8 ne doit émettre aucun StateChanged"
            );
        }
    }

    #[test]
    fn t3_inactivite_depuis_deverrouille_mene_a_verrouille_session() {
        let (etat, effets) = transition(VaultState::Unlocked, LockEvent::IdleTimeout);
        assert_eq!(etat, VaultState::SessionLocked);
        assert_eq!(
            effets,
            vec![
                Effect::DestroyVault,
                Effect::EmitStateChanged(VaultState::SessionLocked)
            ]
        );
    }

    #[test]
    fn t6_verrouillage_manuel_depuis_deverrouille_mene_a_verrouille() {
        for classe in TrustClass::ALL {
            let (etat, effets) =
                transition(VaultState::Unlocked, LockEvent::Lock { class: classe });
            assert_eq!(etat, VaultState::Locked, "{classe:?}");
            assert_eq!(
                effets,
                vec![
                    Effect::DestroyVault,
                    Effect::EmitStateChanged(VaultState::Locked)
                ],
                "{classe:?}"
            );
        }
    }

    /// Règle non négociable de ce jalon : l'événement `Lock` porte la classe
    /// de son émetteur. Cette ossature n'ayant pas l'état où la
    /// spécification restreint cette classe (« Création en attente »), les
    /// trois classes doivent produire **exactement** le même effet — un
    /// verrouillage défensif ne coûte rien à personne
    /// (`docs/j2a-spec.md` §5.2) — ce qui est vérifié explicitement plutôt
    /// que supposé.
    #[test]
    fn les_trois_classes_verrouillent_identiquement_hors_creation_en_attente() {
        let resultats: Vec<_> = TrustClass::ALL
            .iter()
            .map(|&classe| transition(VaultState::Unlocked, LockEvent::Lock { class: classe }))
            .collect();
        assert!(resultats.windows(2).all(|paire| paire[0] == paire[1]));
    }

    #[test]
    fn p5_un_declencheur_recu_en_etat_deja_verrouille_l_y_laisse() {
        // P5 porte sur le cas « double déclencheur » — un déclencheur qui
        // *n'est pas* un déverrouillage reçu alors que l'état est déjà
        // verrouillé. `UnlockSucceeded` est volontairement exclu : c'est
        // l'événement dont le rôle est justement de faire sortir de cette
        // famille (T1/T9'), pas un cas où il faudrait y rester.
        for etat in [VaultState::Locked, VaultState::SessionLocked] {
            for evenement in tous_les_evenements()
                .into_iter()
                .filter(|e| *e != LockEvent::UnlockSucceeded)
            {
                let (nouvel_etat, _) = transition(etat, evenement);
                assert!(
                    nouvel_etat.is_locked_family(),
                    "état {etat:?} + {evenement:?} a fui la famille verrouillée vers {nouvel_etat:?}"
                );
            }
        }
    }

    #[test]
    fn p4_tout_declencheur_depuis_deverrouille_mene_a_la_famille_verrouillee_ou_y_reste() {
        // Réduit à ce que cette ossature peut exercer : `UnlockSucceeded` et
        // `AuthFailure` ne se produisent jamais réellement en `Unlocked`
        // (la table d'autorisation les intercepte avant), mais la fonction
        // reste totale sur eux — ils ne doivent jamais faire fuir l'état
        // hors de `Unlocked` de façon incohérente.
        for evenement in [
            LockEvent::IdleTimeout,
            LockEvent::Lock {
                class: TrustClass::Browser,
            },
        ] {
            let (nouvel_etat, _) = transition(VaultState::Unlocked, evenement);
            assert!(
                nouvel_etat.is_locked_family(),
                "{evenement:?} -> {nouvel_etat:?}"
            );
        }
    }

    #[test]
    fn emit_state_changed_n_apparait_que_si_l_etat_change_reellement() {
        for etat in VaultState::ALL {
            for evenement in tous_les_evenements() {
                let (nouvel_etat, effets) = transition(etat, evenement);
                let a_emis = effets
                    .iter()
                    .any(|e| matches!(e, Effect::EmitStateChanged(_)));
                if nouvel_etat == etat {
                    assert!(
                        !a_emis,
                        "état inchangé mais StateChanged émis : {etat:?} + {evenement:?}"
                    );
                }
            }
        }
    }
}
