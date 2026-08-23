//! Kit de récupération : une surface **native** qui affiche et imprime, au
//! moment de la création du coffre, ce qui permettra de le rouvrir sans le
//! mot de passe maître ni le fichier-clé (`docs/design.md` §4.8).
//!
//! # Le problème que ce module ferme
//!
//! Avant lui, `sidvault init` imprimait la clé de récupération dans le
//! terminal, une fois, en texte. Elle restait donc dans l'historique de
//! défilement de la console — et parfois dans le fichier d'historique du shell
//! — et surtout : elle **ne pouvait plus jamais être réaffichée**, le coffre
//! ne conservant que le keyslot que cette clé ouvre, jamais la clé. Fermer la
//! fenêtre du terminal sans l'avoir recopiée, et le seul chemin de retour
//! hors ligne dans le coffre disparaissait.
//!
//! **Ce qui reste impossible, et que ce module ne promet donc pas** :
//! réafficher une clé de récupération existante. Elle n'est pas récupérable
//! depuis le fichier coffre. La perdre n'a qu'un remède, qui est une autre
//! tâche : en tirer une **nouvelle** et réemballer son keyslot. Le kit est
//! établi à l'instant de la création, et pas une seconde plus tard.
//!
//! # Pourquoi ce code vit dans `sidvault-cli`, et non dans `sidvault-agent`
//!
//! La règle de `docs/design.md` §7.1 est une règle de **capacité** : ni le mot
//! de passe maître, ni les octets du fichier-clé, ni la clé de récupération ne
//! traversent un moteur de rendu web, dans aucun sens. Elle interdit donc
//! `sidvault-ui`, qui linke WebView2 ; elle n'interdit rien à un client de
//! classe `Terminal`, et §5.2 point 3 autorise explicitement celui-ci à
//! « recevoir le fichier-clé et la clé de récupération à la création du
//! coffre ». `sidvault` ne linke aucun moteur de rendu web : la surface est
//! conforme ici comme elle le serait dans l'agent.
//!
//! Trois raisons de ne pas la mettre dans l'agent, alors que §7.1 le cite en
//! exemple :
//!
//! 1. **À `init`, il n'y a pas d'agent.** Le coffre n'existe pas encore, donc
//!    l'agent n'a rien à servir ; sur une machine neuve il n'a même jamais été
//!    lancé. Faire dépendre la création du coffre d'un processus résident
//!    absent ajouterait un mode de panne à l'opération la moins rattrapable du
//!    produit.
//! 2. **L'agent ne sait délibérément pas créer de coffre.** `CreateVault` et
//!    `ConfirmVaultCreation` sont différés côté agent
//!    (`crates/sidvault-agent/src/lib.rs`) : aucun message du protocole ne
//!    peut lui faire produire un kit, et lui en ajouter un ferait entrer la
//!    clé de récupération dans le pipe pour rien.
//! 3. **La dépendance irait à l'envers.** `sidvault-cli` ne dépend pas de
//!    `sidvault-agent` — c'est écrit et motivé dans son `Cargo.toml` : un
//!    client ne linke pas son serveur. Le kit est donc écrit ici, en Win32
//!    brut, sur le modèle de la fenêtre de déverrouillage de l'agent
//!    (`crates/sidvault-agent/src/win32/unlock_window.rs`).
//!
//! Le jour où l'agent apprendra à créer un coffre, `sheet`, `qr` et `draw`
//! sont purs ou n'exigent que GDI : ils s'y déplacent sans rien réécrire.
//!
//! # Découpage
//!
//! - [`sheet`] : le contenu et sa disposition, en unités abstraites. Pur,
//!   testé sans écran — c'est là que se vérifie que rien ne sort de la page.
//! - [`qr`] : le code QR du fichier-clé, encodeur Rust pur.
//! - [`draw`] : le dessin GDI, **le même** pour l'écran et pour l'imprimante.
//! - [`window`] : la fenêtre Win32, sa boucle de messages, et l'impression par
//!   la boîte de dialogue commune.
//!
//! # Ce qui n'est jamais écrit sur disque
//!
//! Rien. L'impression passe par `PrintDlgW` et par GDI : la feuille est
//! rendue dans le contexte de périphérique de l'imprimante, page par page. Il
//! n'y a **aucun** fichier intermédiaire — ni PDF, ni image, ni fichier
//! temporaire — parce qu'un tel fichier porterait la clé de récupération en
//! clair sur le disque dont la perte est précisément le scénario que ce kit
//! couvre. Voir la note d'en-tête de [`draw`].

pub mod draw;
pub mod qr;
pub mod sheet;
pub mod window;
pub mod window_totp;

#[cfg(feature = "devtest")]
pub mod devtest;

use sidvault_core::encode_recovery_key;
use sidvault_core::recovery::RecoveryKey;

use crate::errors::CliError;
use crate::time_fmt;

pub use window::{afficher, KitHandle, KitOutcome};
pub use window_totp::afficher_export;

/// Nombre de groupes de la clé de récupération par ligne imprimée.
const GROUPES_PAR_LIGNE: usize = 4;

/// Tout ce que porte la feuille, prêt à être dessiné.
///
/// Construit une fois, à la création du coffre, et détruit — donc effacé —
/// quand la fenêtre se referme.
pub struct Kit {
    contenu: sheet::Contenu,
    qr: qr::QrMatrix,
}

impl Kit {
    /// Établit le kit d'un coffre qui vient d'être préparé en mémoire.
    ///
    /// `vault_id` n'est pas un secret : il est en clair dans l'en-tête du
    /// fichier coffre. Il est là pour qu'un kit dise quel coffre il ouvre —
    /// un kit muet sur ce point est un kit que quelqu'un rangera à côté du
    /// mauvais.
    pub fn etablir(
        recovery_key: &RecoveryKey,
        keyfile: &[u8],
        vault_id: &[u8; 32],
        maintenant_ms: i64,
    ) -> Result<Self, CliError> {
        let qr = qr::encoder_fichier_cle(keyfile)?;
        let encodee = encode_recovery_key(recovery_key);
        let contenu = sheet::Contenu {
            identifiant: sheet::identifiant_abrege(vault_id),
            date: format!("Kit établi le {}", time_fmt::format_day_utc(maintenant_ms)),
            lignes_de_cle: sheet::lignes_de_cle(&encodee, GROUPES_PAR_LIGNE),
            note_technique_qr: format!(
                "Symbole de {} modules de côté, correction d'erreur 25 %.",
                qr.cote()
            ),
        };
        // `encodee` est un `Zeroizing<String>` : sa destruction ici efface la
        // seule copie linéaire de la clé, les lignes découpées prenant le
        // relais sous la même protection.
        drop(encodee);
        Ok(Self { contenu, qr })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::recovery::generate_recovery_key;
    use sidvault_core::rng::TestRng;

    fn kit_de_test() -> Kit {
        let cle = generate_recovery_key(&mut TestRng::new(9));
        Kit::etablir(&cle, &[0x5A; 32], &[0x11; 32], 1_787_048_130_000).unwrap()
    }

    #[test]
    fn le_kit_porte_la_cle_en_deux_lignes_le_coffre_et_la_date() {
        let kit = kit_de_test();
        assert_eq!(kit.contenu.lignes_de_cle.len(), 2);
        assert_eq!(kit.contenu.identifiant, "1111-1111-1111-1111");
        assert_eq!(kit.contenu.date, "Kit établi le 2026-08-18 (UTC)");
        assert!(kit.qr.cote() >= 21);
    }

    #[test]
    fn les_lignes_de_cle_reconstituent_exactement_la_cle_encodee() {
        let cle = generate_recovery_key(&mut TestRng::new(4));
        let kit = Kit::etablir(&cle, &[0u8; 32], &[0u8; 32], 0).unwrap();
        let attendu: String = encode_recovery_key(&cle)
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        let obtenu: String = kit
            .contenu
            .lignes_de_cle
            .join("")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        assert_eq!(obtenu, attendu);
    }

    #[test]
    fn un_fichier_cle_de_taille_inattendue_ne_fait_pas_paniquer_l_etablissement() {
        let cle = generate_recovery_key(&mut TestRng::new(2));
        for taille in [0usize, 1, 16, 64, 512] {
            let octets = vec![0xA5u8; taille];
            assert!(
                Kit::etablir(&cle, &octets, &[0u8; 32], 0).is_ok(),
                "taille {taille} refusée"
            );
        }
    }
}
