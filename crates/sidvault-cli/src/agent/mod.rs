//! Mode agent : parler au `sidvault-agent` résident plutôt qu'ouvrir le
//! coffre soi-même.
//!
//! # Ce que ce mode change, et ce qu'il ne change pas
//!
//! Ce qui change est le **transport** : quand un agent tourne et détient déjà
//! la clé de coffre, le CLI lui envoie des messages du protocole
//! (`sidvault-proto`) au lieu de lire, déchiffrer et réécrire le fichier
//! lui-même. Le bénéfice est unique et c'est tout l'objet de ce mode : le mot
//! de passe maître est tapé **une fois par déverrouillage**, plus une fois par
//! commande.
//!
//! Ce qui ne change pas : l'analyse des arguments, les invites du terminal, la
//! résolution du sélecteur, le presse-papiers et l'affichage. Les deux modes
//! alimentent le même code de rendu, en produisant les mêmes types
//! (`crate::commands::list::EntrySummary`,
//! `crate::commands::show::ShownEntry`).
//!
//! # Choix du mode, et pourquoi il n'est jamais silencieux
//!
//! [`choisir`] tente d'ouvrir le pipe et d'y faire la poignée de main. Elle
//! renvoie toujours une **annonce** à afficher, y compris en cas de succès :
//! `docs/design.md` (§4.3, §7.1) interdit la dégradation silencieuse, et un
//! utilisateur qui croit son coffre confiné dans l'agent doit apprendre que
//! cette commande-là ne l'a pas été. Le repli en mode direct n'est pas un
//! affaiblissement — le mode direct exige lui aussi le mot de passe maître —
//! mais il déplace la clé de coffre dans ce processus-ci, et cela se dit.
//!
//! **L'agent n'est jamais démarré automatiquement.** Faire résider un
//! processus de fond est une décision de l'utilisateur, pas un effet de bord
//! de `sidvault list` : quand aucun agent ne tourne, l'annonce le mentionne
//! une fois, brièvement, et rien de plus.

pub mod client;
pub mod session;
pub mod sid;

use std::path::Path;

use sidvault_proto::PROTOCOL_VERSION;

use crate::agent::client::{AgentClient, HandshakeFailure};
use crate::agent::session::AgentSession;
use crate::paths::VaultPaths;

/// Mode retenu pour cette invocation, avec la phrase qui l'explique.
pub struct Choix {
    /// Session ouverte avec l'agent, ou `None` pour le mode direct.
    pub session: Option<AgentSession>,
    /// Phrase à afficher à l'utilisateur : quel mode a été retenu, et pourquoi
    /// si ce n'est pas le mode agent. Jamais vide.
    pub annonce: String,
}

/// Pourquoi le mode direct a été retenu.
enum RaisonDuDirect {
    /// Personne n'écoute : aucun agent ne tourne pour cet utilisateur.
    AucunAgent,
    /// Un agent écoute mais nous refuse.
    Refus(String),
    /// L'agent ne parle pas la même version du protocole.
    VersionIncompatible,
    /// Le transport a échoué autrement qu'en refus net.
    Transport(String),
    /// Le nom du pipe n'a pas pu être construit : sans SID, pas de pipe.
    PipeNonResolu(String),
    /// La commande porte sur un autre coffre que celui que l'agent sert.
    CoffreHorsAgent {
        /// Coffre demandé par la ligne de commande.
        demande: String,
        /// Coffre que l'agent sert, résolu par la même règle que la sienne.
        servi: String,
    },
}

/// Tente le mode agent, et retombe en mode direct en disant pourquoi.
///
/// `instance_tag` suit la convention de l'agent (`--instance-tag`) : un
/// suffixe qui permet à un exécuteur de tests de faire coexister un agent
/// isolé sans toucher à celui de l'utilisateur.
pub fn choisir(paths: &VaultPaths, instance_tag: &str) -> Choix {
    let sid = match sid::current_user_sid_string() {
        Ok(sid) => sid,
        Err(e) => {
            return direct(
                &RaisonDuDirect::PipeNonResolu(e.to_string()),
                "(nom du pipe inconnu)",
            )
        }
    };
    let nom_pipe = sid::pipe_name(&sid, instance_tag);

    // Vérifié **avant** toute connexion : l'agent résout le coffre qu'il sert
    // par sa propre règle (`%LOCALAPPDATA%\SidVault\vault.svault`) et aucun
    // message du protocole ne porte de chemin de fichier — il n'existe donc
    // aucun moyen de lui demander d'ouvrir le coffre désigné par `--coffre`,
    // ni même de vérifier après coup lequel il sert. Servir une commande
    // portant sur un autre coffre reviendrait à opérer silencieusement sur le
    // mauvais fichier.
    if let Err(raison) = coffre_servi_par_l_agent(paths) {
        return direct(&raison, &nom_pipe);
    }

    match AgentClient::connect(&nom_pipe) {
        Ok(client) => {
            let session = AgentSession::new(client);
            let annonce = format!(
                "Mode agent : commande servie par sidvault-agent {} sur {nom_pipe}.",
                session.agent_version()
            );
            Choix {
                session: Some(session),
                annonce,
            }
        }
        Err(echec) => direct(&raison_du_direct(echec), &nom_pipe),
    }
}

fn raison_du_direct(echec: HandshakeFailure) -> RaisonDuDirect {
    match echec {
        HandshakeFailure::NoAgent => RaisonDuDirect::AucunAgent,
        HandshakeFailure::Rejected(detail) => RaisonDuDirect::Refus(detail),
        HandshakeFailure::VersionMismatch => RaisonDuDirect::VersionIncompatible,
        HandshakeFailure::Unexpected(detail) => RaisonDuDirect::Transport(detail),
    }
}

/// Le coffre visé par cette invocation est-il celui que l'agent sert ?
///
/// La comparaison est faite sur le chemin résolu, jamais sur la présence de
/// `--coffre` : un `--coffre` qui désigne exactement le coffre par défaut n'a
/// aucune raison de priver l'utilisateur du mode agent. À l'inverse, deux
/// écritures différentes du même chemin réel font retenir le mode direct, ce
/// qui est le sens sûr de l'erreur.
fn coffre_servi_par_l_agent(paths: &VaultPaths) -> Result<(), RaisonDuDirect> {
    let defaut = VaultPaths::resolve(None, None)
        .map_err(|e| RaisonDuDirect::PipeNonResolu(e.to_string()))?;
    if memes_chemins(paths.vault(), defaut.vault()) {
        Ok(())
    } else {
        Err(RaisonDuDirect::CoffreHorsAgent {
            demande: paths.vault().display().to_string(),
            servi: defaut.vault().display().to_string(),
        })
    }
}

/// Compare deux chemins Windows sans casse. Ne résout ni les liens, ni les
/// chemins relatifs : rien ici n'a besoin de décider qu'ils sont le même
/// fichier, seulement qu'ils sont manifestement le même chemin.
fn memes_chemins(a: &Path, b: &Path) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

fn direct(raison: &RaisonDuDirect, nom_pipe: &str) -> Choix {
    Choix {
        session: None,
        annonce: annonce_du_direct(raison, nom_pipe),
    }
}

/// Phrase du mode direct : ce qui a été fait, pourquoi, et ce que cela coûte.
fn annonce_du_direct(raison: &RaisonDuDirect, nom_pipe: &str) -> String {
    let entete = "Mode direct : ce processus ouvre le coffre lui-même et demande le mot de passe \
                  maître.";
    match raison {
        RaisonDuDirect::AucunAgent => format!(
            "{entete} Aucun agent SidVault n'écoute sur {nom_pipe} ; lancer « sidvault-agent » \
             évite de retaper ce mot de passe à chaque commande."
        ),
        RaisonDuDirect::Refus(detail) => format!(
            "{entete} Un agent SidVault écoute sur {nom_pipe} mais a refusé cette connexion \
             ({detail}) : il ne détient donc pas le coffre pour cette commande. Si « sidvault » \
             vient d'être recompilé ou mis à jour, redémarrez l'agent pour qu'il en reprenne \
             l'empreinte."
        ),
        RaisonDuDirect::VersionIncompatible => format!(
            "{entete} L'agent qui écoute sur {nom_pipe} ne parle pas la version {PROTOCOL_VERSION} \
             du protocole, seule version que ce client sache parler : redémarrez l'agent après \
             l'avoir mis à jour en même temps que ce client."
        ),
        RaisonDuDirect::Transport(detail) => {
            format!("{entete} La liaison avec l'agent sur {nom_pipe} a échoué ({detail}).")
        }
        RaisonDuDirect::PipeNonResolu(detail) => format!(
            "{entete} Le nom du pipe de l'agent n'a pas pu être construit ({detail}), donc aucun \
             agent n'a été contacté."
        ),
        RaisonDuDirect::CoffreHorsAgent { demande, servi } => format!(
            "{entete} La commande porte sur {demande}, alors que l'agent ne sert que {servi} — \
             aucun message du protocole ne permet de lui désigner un autre fichier."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn chaque_repli_dit_quel_mode_a_ete_retenu_et_pourquoi() {
        let raisons = [
            RaisonDuDirect::AucunAgent,
            RaisonDuDirect::Refus("empreinte inconnue".to_owned()),
            RaisonDuDirect::VersionIncompatible,
            RaisonDuDirect::Transport("tube coupé".to_owned()),
            RaisonDuDirect::PipeNonResolu("SID illisible".to_owned()),
            RaisonDuDirect::CoffreHorsAgent {
                demande: r"D:\ailleurs\v.svault".to_owned(),
                servi: r"C:\defaut\vault.svault".to_owned(),
            },
        ];
        for raison in &raisons {
            let phrase = annonce_du_direct(raison, r"\\.\pipe\sidvault-S-1-5-21-1");
            assert!(
                phrase.starts_with("Mode direct :"),
                "le mode retenu doit être nommé le premier : {phrase}"
            );
            assert!(
                phrase.len() > "Mode direct :".len() + 40,
                "une raison doit être donnée, pas seulement le mode : {phrase}"
            );
        }
    }

    #[test]
    fn l_absence_d_agent_suggere_l_agent_sans_le_demarrer() {
        let phrase = annonce_du_direct(&RaisonDuDirect::AucunAgent, r"\\.\pipe\sidvault-x");
        assert!(
            phrase.contains("sidvault-agent"),
            "l'utilisateur doit apprendre l'existence de l'agent : {phrase}"
        );
    }

    #[test]
    fn un_coffre_explicite_ailleurs_ecarte_le_mode_agent() {
        let ailleurs = VaultPaths::resolve(Some(PathBuf::from(r"D:\ailleurs\v.svault")), None)
            .expect("un chemin explicite se résout sans LOCALAPPDATA");
        assert!(matches!(
            coffre_servi_par_l_agent(&ailleurs),
            Err(RaisonDuDirect::CoffreHorsAgent { .. })
        ));
    }

    #[test]
    fn le_coffre_par_defaut_reste_eligible_meme_ecrit_a_la_main() {
        let defaut = VaultPaths::resolve(None, None).expect("LOCALAPPDATA est présent ici");
        let a_la_main = VaultPaths::resolve(Some(defaut.vault().to_path_buf()), None).unwrap();
        assert!(coffre_servi_par_l_agent(&a_la_main).is_ok());
    }

    #[test]
    fn la_comparaison_de_chemins_ignore_la_casse() {
        assert!(memes_chemins(
            &PathBuf::from(r"C:\Users\X\vault.svault"),
            &PathBuf::from(r"c:\users\x\VAULT.SVAULT")
        ));
        assert!(!memes_chemins(
            &PathBuf::from(r"C:\a\vault.svault"),
            &PathBuf::from(r"C:\b\vault.svault")
        ));
    }
}
