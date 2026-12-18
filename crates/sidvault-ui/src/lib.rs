//! `sidvault-ui` — la fenêtre de bureau de SidVault, client d'un coffre **déjà
//! déverrouillé**.
//!
//! # La contrainte, avant tout le reste
//!
//! Cette application est bâtie sur Tauri, donc elle linke WebView2, donc elle est
//! de classe `Renderer` au sens de `docs/design.md` §5.2 point 3. La règle du
//! §7.1 s'applique alors sans exception et **dans les deux sens** :
//!
//! > Ni le mot de passe maître, ni les octets du fichier-clé, ni la clé de
//! > récupération ne transitent jamais par un moteur de rendu web.
//!
//! Ce crate ne collecte donc pas le mot de passe maître et **n'offre aucun champ
//! pour le saisir**. Un champ qui « ne ferait que transmettre la valeur » est
//! exactement ce que cette règle interdit — la valeur traverserait WebView2, et
//! toute l'architecture perdrait son objet.
//!
//! La seule voie de déverrouillage ouverte à cette classe est donc indirecte :
//! demander à l'agent d'afficher **sa propre** fenêtre native, par une requête
//! qui ne porte aucun secret dans aucun sens
//! ([`agent::liaison::Liaison::demander_la_fenetre_de_deverrouillage`]). Le mot
//! de passe est saisi dans une fenêtre qui appartient à l'agent et ne quitte
//! jamais son processus. Un agent plus ancien, qui ne connaît pas ce message,
//! n'est pas une panne : la fenêtre le dit et renvoie au terminal
//! (`crate::etat`).
//!
//! Deux autres conséquences se lisent dans les dépendances de ce crate plutôt que
//! dans ses commentaires : il ne dépend ni de `sidvault-core` — aucune
//! cryptographie de coffre dans l'image d'un processus qui héberge un moteur de
//! rendu — ni de `sidvault-cli`, dont il aurait fait entrer la lecture du
//! fichier-clé et l'invite de mot de passe maître.
//!
//! # Ce que la fenêtre sait faire
//!
//! Lister les entrées (métadonnées seules), en révéler un champ secret sur un
//! clic explicite, le copier par le presse-papiers Win32 exclu de l'historique de
//! Windows, afficher le code TOTP courant calculé par l'agent, créer, modifier et
//! supprimer une entrée, faire tirer un mot de passe par le générateur de
//! l'agent, et refermer le coffre. Rien de plus : chaque geste est une commande
//! nommée (`crate::commands`), et l'agent décide de chacun.
//!
//! # Zéro appel réseau
//!
//! Aucune ressource distante : la page, sa feuille de style et son script sont
//! embarqués dans l'exécutable, et une Content-Security-Policy stricte
//! (`tauri.conf.json`) interdit au moteur de rendu de charger quoi que ce soit
//! d'ailleurs — `default-src 'none'`, `connect-src` restreint au canal IPC de
//! Tauri. Aucune vérification de mise à jour, aucune télémétrie, aucune police
//! téléchargée.

#![deny(clippy::all)]
#![warn(missing_docs)]

pub mod agent;
pub mod clipboard;
pub mod commands;
pub mod diagnostic;
mod elevation;
pub mod errors;
pub mod etat;
mod extension_id;
pub mod filtre;
pub mod format;
pub mod moniteur;
pub mod registre;
pub mod saisie;
pub mod sauvegardes;
pub mod vue;

use tauri::{Emitter, Manager, RunEvent};

use crate::commands::{AgentEvent, Etat};

/// Options de démarrage, extraites de la ligne de commande.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// Suffixe distinguant le pipe de l'agent visé, exactement comme
    /// `sidvault-agent --instance-tag` et `sidvault --instance-tag`. Vide par
    /// défaut : la fenêtre parle alors à l'agent ordinaire de l'utilisateur.
    ///
    /// Cette option n'existe que pour qu'un agent isolé — celui d'une
    /// vérification ou d'un test — puisse être visé sans toucher à celui de
    /// l'utilisateur. Elle ne porte aucun secret et ne change aucune
    /// autorisation.
    pub instance_tag: String,
}

impl Options {
    /// Analyse les arguments. Toute forme non reconnue est ignorée plutôt que de
    /// faire échouer le démarrage : cette fenêtre n'a pas vocation à être un
    /// outil en ligne de commande, et refuser de s'ouvrir à cause d'un argument
    /// inconnu serait la pire façon de le signaler.
    pub fn parse(args: &[String]) -> Self {
        let mut options = Self::default();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if let Some(valeur) = arg.strip_prefix("--instance-tag=") {
                options.instance_tag = valeur.to_owned();
            } else if arg == "--instance-tag" {
                if let Some(valeur) = iter.next() {
                    options.instance_tag = valeur.clone();
                }
            }
        }
        options
    }
}

/// Ouvre la fenêtre et rend la main quand elle se ferme.
///
/// Le processus se termine à la fermeture de la fenêtre (`docs/design.md` §7.5) ;
/// l'effacement du presse-papiers encore en attente est exécuté à cet instant
/// plutôt qu'abandonné.
pub fn run() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let options = Options::parse(&arguments);
    let pipe = agent::resolve_pipe_name(&options.instance_tag);

    tauri::Builder::default()
        .manage(Etat::new(pipe.clone()))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::etat_agent,
            commands::lister_entrees,
            commands::reveler,
            commands::copier,
            commands::copier_identifiant,
            commands::code_totp,
            commands::generer_mot_de_passe,
            commands::generer_phrase_de_passe,
            commands::enregistrer_entree,
            commands::supprimer_entree,
            commands::verrouiller,
            commands::demander_deverrouillage,
            commands::lister_machines,
            commands::exporter_coffre,
            commands::etat_hello,
            commands::basculer_hello,
            commands::reparer_hote_natif,
            commands::diagnostiquer,
            commands::ouvrir_ajout_portefeuille,
            commands::ouvrir_revelation_portefeuille,
            commands::ouvrir_verification_portefeuille,
            commands::ouvrir_remplacement_portefeuille,
            commands::lister_portefeuilles,
            commands::declarer_extension,
            commands::lister_sauvegardes,
            commands::restaurer_sauvegarde,
            commands::lister_conflits,
            commands::resoudre_conflit,
            commands::changer_facteur,
        ])
        .setup(move |app| {
            // Le fil de surveillance apprend les verrouillages venus d'ailleurs
            // — inactivité, veille, verrouillage manuel depuis un terminal — et
            // les pousse à la page, qui efface alors ce qu'elle affichait.
            if let Ok(nom_pipe) = &pipe {
                let poignee = app.handle().clone();
                moniteur::spawn(nom_pipe.clone(), move |notification| {
                    // Un échec d'émission signifie que la fenêtre n'est plus là :
                    // il n'y a personne à prévenir, et rien à journaliser.
                    let _ = poignee.emit(
                        AgentEvent::NAME,
                        AgentEvent::from_notification(notification),
                    );
                });
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("la fenêtre SidVault n'a pas pu être construite")
        .run(|app, evenement| {
            if matches!(evenement, RunEvent::Exit) {
                // Vingt secondes de minuteur n'ont plus de processus où courir :
                // ce qui restait à effacer l'est maintenant, plutôt que de laisser
                // un mot de passe dans le presse-papiers (`docs/design.md` §7.4).
                app.state::<Etat>().clipboard.flush_now();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(liste: &[&str]) -> Vec<String> {
        liste.iter().map(|a| (*a).to_owned()).collect()
    }

    #[test]
    fn sans_argument_l_agent_ordinaire_est_vise() {
        assert_eq!(Options::parse(&[]).instance_tag, "");
    }

    #[test]
    fn l_etiquette_d_instance_se_lit_dans_les_deux_ecritures() {
        assert_eq!(
            Options::parse(&args(&["--instance-tag", "verif"])).instance_tag,
            "verif"
        );
        assert_eq!(
            Options::parse(&args(&["--instance-tag=verif"])).instance_tag,
            "verif"
        );
    }

    #[test]
    fn un_argument_inconnu_n_empeche_pas_l_ouverture() {
        let options = Options::parse(&args(&["--inconnu", "x", "--instance-tag", "verif"]));
        assert_eq!(options.instance_tag, "verif");
    }

    #[test]
    fn une_etiquette_manquante_laisse_la_valeur_par_defaut() {
        assert_eq!(Options::parse(&args(&["--instance-tag"])).instance_tag, "");
    }

    #[test]
    fn la_derniere_etiquette_donnee_gagne() {
        let options = Options::parse(&args(&["--instance-tag", "a", "--instance-tag=b"]));
        assert_eq!(options.instance_tag, "b");
    }
}
