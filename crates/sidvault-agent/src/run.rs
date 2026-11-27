//! Assemblage du binaire de l'agent : arguments, démarrage, boucle
//! d'acceptation.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sidvault_proto::ManifestMode;

use crate::actor::{self, ActorConfig};
use crate::idle::IdleSource;
use crate::manifest;
use crate::store::VaultPaths;
use crate::unlock_prompt::{ActorUnlockAttempt, PromptSettings, UnlockPrompt};
use crate::win32::idle::SystemIdleSource;
use crate::win32::instance::acquire_single_instance;
use crate::win32::security::current_user_sid_string;
use crate::win32::unlock_window::Win32UnlockWindow;
use crate::{clock, journal, pipe, store, tray, unlock_prompt, win32};

/// Délai d'inactivité par défaut en état déverrouillé : dix minutes
/// (`docs/j2a-spec.md` §2.6). Aucune configuration externe dans cette
/// ossature — `config.toml` est explicitement hors périmètre.
const DEFAULT_IDLE_TIMEOUT_MS: u64 = 600_000;

/// Période du contrôle d'inactivité périodique : vingt secondes, dans la
/// fourchette de 15 à 30 s de `docs/j2a-spec.md` §3.5.
const IDLE_CHECK_PERIOD: Duration = Duration::from_secs(20);

/// Options de démarrage, extraites des arguments de la ligne de commande.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartupOptions {
    /// Suffixe distinguant le pipe et le mutex d'instance unique, pour
    /// qu'un exécuteur de tests puisse faire coexister plusieurs agents
    /// (`docs/j2a-implementation-plan.md`, décision 6). Vide par défaut :
    /// dans ce cas les noms sont exactement ceux de la spécification.
    pub instance_tag: String,
}

impl StartupOptions {
    /// Analyse les arguments de la ligne de commande. Toute forme non
    /// reconnue est ignorée plutôt que de faire échouer le démarrage : ce
    /// binaire n'a pas de vocation d'outil en ligne de commande riche.
    pub fn parse(args: &[String]) -> Self {
        let mut options = Self::default();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if arg == "--instance-tag" {
                if let Some(valeur) = iter.next() {
                    options.instance_tag = valeur.clone();
                }
            }
        }
        options
    }
}

/// Point d'entrée synchrone du binaire : construit son propre runtime tokio
/// et bloque jusqu'à l'arrêt du service (normalement jamais, sauf échec
/// irrécupérable).
pub fn main(args: Vec<String>) -> std::process::ExitCode {
    // Avant absolument tout le reste — avant même le durcissement par
    // politiques de mitigation, qui s'appliquerait de toute façon en pure
    // perte à un processus sur le point de se terminer : si ce processus
    // n'a pas encore été relancé sous un jeton dépourvu de privilèges
    // (`crate::win32::restricted_token`), la tentative se fait ici, et un
    // succès rend la main immédiatement — le nouveau processus, restreint,
    // reprend tout le démarrage depuis le début avec le même argument plus
    // le garde-fou de relance. Un échec n'est pas fatal : voir la
    // documentation du module.
    let deja_restreint = win32::restricted_token::deja_restreint(&args);
    let echec_relance_jeton = if deja_restreint {
        None
    } else {
        match win32::restricted_token::relancer_sous_jeton_restreint(&args) {
            Ok(()) => return std::process::ExitCode::SUCCESS,
            Err(e) => Some(e),
        }
    };

    // Avant absolument tout le reste, y compris la gestion de la console : une
    // politique d'atténuation posée après coup ne défait pas ce qu'une DLL ou
    // une police déjà chargée a pu faire (`crate::win32::mitigation`).
    // Meilleur effort par construction — le résultat n'est journalisé qu'une
    // fois la console (donc le journal lui-même) disponible, quelques lignes
    // plus bas.
    let durcissement = win32::mitigation::appliquer_les_politiques_de_durcissement();

    // Avant tout le reste, y compris la première ligne de journal : si la
    // console a été créée pour nous — raccourci du dossier Démarrage,
    // Explorateur —, elle est fermée sans avoir rien affiché. Si elle
    // appartient à un shell, elle est conservée et tout ce qui suit s'y écrit
    // (`crate::win32::console`).
    let console = win32::console::release_console_if_ours();

    let options = StartupOptions::parse(&args);

    if let win32::console::ConsoleDisposition::Inherited { attached_processes } = console {
        journal::info(&format!(
            "journal actif sur la sortie d'erreur de ce terminal ({attached_processes} processus \
             attachés à la console)"
        ));
    }

    if durcissement.echecs.is_empty() {
        journal::info(&format!(
            "durcissement du processus : {}/{} politiques posées",
            durcissement.reussies, durcissement.total
        ));
    } else {
        // Jamais fatal : voir `crate::win32::mitigation` pour pourquoi.
        journal::warn(&format!(
            "durcissement du processus : {}/{} politiques posées, refusées : {}",
            durcissement.reussies,
            durcissement.total,
            durcissement.echecs.join(", ")
        ));
    }

    match (deja_restreint, echec_relance_jeton) {
        (true, _) => journal::info(
            "jeton restreint : actif (tous les privilèges désactivables ont été retirés)",
        ),
        (false, Some(e)) => journal::warn(&format!(
            "jeton restreint : relance refusée, l'agent continue sous son jeton d'origine ({e})"
        )),
        (false, None) => {
            unreachable!("une relance réussie rend la main avant ce point")
        }
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            journal::warn(&format!(
                "impossible de démarrer le runtime asynchrone : {e}"
            ));
            return std::process::ExitCode::FAILURE;
        }
    };

    runtime.block_on(run(options))
}

async fn run(options: StartupOptions) -> std::process::ExitCode {
    let sid = match current_user_sid_string() {
        Ok(sid) => sid,
        Err(e) => {
            journal::warn(&format!(
                "impossible de résoudre le SID de l'utilisateur courant : {e}"
            ));
            return std::process::ExitCode::FAILURE;
        }
    };

    // Instance unique (`docs/j2a-spec.md` §2.7) : un nom distinct de celui
    // du pipe, tant par le stem que par la casse.
    let mutex_name = if options.instance_tag.is_empty() {
        format!(r"Local\SidVault-Agent-{sid}")
    } else {
        format!(r"Local\SidVault-Agent-{sid}-{}", options.instance_tag)
    };
    let _mutex = match acquire_single_instance(&mutex_name) {
        Ok(Some(mutex)) => mutex,
        Ok(None) => {
            journal::info(
                "une instance de l'agent tourne déjà pour cet utilisateur : arrêt immédiat",
            );
            return std::process::ExitCode::SUCCESS;
        }
        Err(e) => {
            journal::warn(&format!(
                "impossible d'acquérir le mutex d'instance unique : {e}"
            ));
            return std::process::ExitCode::FAILURE;
        }
    };

    let repertoire_agent = match agent_directory() {
        Ok(d) => d,
        Err(e) => {
            journal::warn(&format!(
                "impossible de résoudre le répertoire de l'agent : {e}"
            ));
            return std::process::ExitCode::FAILURE;
        }
    };

    let manifest::Resolution { manifest, mode } = match manifest::resolve(&repertoire_agent) {
        Ok(r) => r,
        Err(e) => {
            // P19, et le refus volontaire de dégrader un manifeste installé
            // malformé vers le mode développement (`crate::manifest`) : dans
            // les deux cas, l'agent ne démarre pas plutôt que de choisir une
            // classe ou un mode arbitrairement.
            journal::warn(&format!(
                "manifeste d'empreintes invalide, l'agent ne démarre pas : {e}"
            ));
            return std::process::ExitCode::FAILURE;
        }
    };
    match mode {
        ManifestMode::Development => {
            journal::warn_development_manifest(&repertoire_agent, manifest.accepted_count())
        }
        ManifestMode::Installed => journal::info(&format!(
            "mode installé : manifeste d'empreintes chargé depuis {}, {} binaire(s) accepté(s)",
            manifest.root().display(),
            manifest.accepted_count()
        )),
    }

    let paths = match VaultPaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            journal::warn(&format!(
                "impossible de résoudre l'emplacement du coffre : {e}"
            ));
            return std::process::ExitCode::FAILURE;
        }
    };
    store::sweep_orphan_temps(&paths);
    journal::info(&format!(
        "coffre {} à {}",
        if store::vault_exists(&paths) {
            "présent"
        } else {
            "absent"
        },
        paths.vault().display()
    ));

    let systeme_horloge = Arc::new(clock::SystemClock);
    let systeme_inactivite: Arc<dyn IdleSource> = Arc::new(SystemIdleSource);

    let keyfile_par_defaut = paths.default_keyfile();

    let handle = actor::spawn(
        ActorConfig {
            paths: paths.clone(),
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            manifest_mode: mode,
        },
        systeme_horloge,
        systeme_inactivite,
        IDLE_CHECK_PERIOD,
    );

    // Fenêtre de déverrouillage native (`docs/design.md` §7.1). Construite
    // **après** l'acteur, dont elle a besoin pour lui soumettre le
    // déverrouillage, et avant le serveur de pipe, qui la remet à chaque
    // connexion.
    //
    // Windows Hello partage la fenêtre (déverrouillage) et le chemin des
    // connexions (activation) : un seul accès, construit ici.
    let coffre_hello: Arc<dyn crate::hello::CoffreHello> =
        Arc::new(win32::hello::HelloWindows::new(sid.clone()));
    let prompt = UnlockPrompt::new(
        Arc::new(Win32UnlockWindow),
        Arc::new(
            ActorUnlockAttempt::new(handle.clone(), tokio::runtime::Handle::current())
                .avec_hello(Arc::clone(&coffre_hello), paths.clone()),
        ),
        PromptSettings {
            keyfile_default: keyfile_par_defaut,
            inactivity_timeout: unlock_prompt::INACTIVITY_TIMEOUT,
            hello: Some(crate::hello::ServiceHello::new(coffre_hello, paths.clone())),
        },
    );

    // Icône de barre système (`docs/design.md` §7.1). Construite **après**
    // l'acteur, dont elle relaie les changements d'état, et après la fenêtre de
    // déverrouillage, qu'elle fait apparaître.
    //
    // La racine passée à l'icône est celle du **manifeste d'empreintes**, pas
    // un chemin recalculé : la fenêtre de bureau doit être lancée depuis
    // exactement le répertoire d'où l'agent accepte ses clients, canonisé de la
    // même façon (`crate::tray::desktop_window_path`).
    demarrer_la_barre_systeme(
        &handle,
        &prompt,
        manifest.root().to_path_buf(),
        handle.current_state_via_status().await,
    );

    let nom_pipe = pipe::pipe_name(&sid, &options.instance_tag);
    journal::info(&format!("écoute sur {nom_pipe}"));

    match pipe::serve(&nom_pipe, Arc::new(manifest), handle, prompt).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            journal::warn(&format!("le serveur de pipe s'est arrêté : {e}"));
            std::process::ExitCode::FAILURE
        }
    }
}

/// Démarre l'icône de barre système sur un thread système dédié.
///
/// **Un thread système, jamais une tâche tokio** : la boucle de messages Win32
/// bloque son thread par construction (`GetMessageW`), et l'installer sur un
/// thread du runtime en volerait un au serveur de pipe. Inversement, rien de ce
/// que fait l'icône n'attend le runtime (`crate::tray`).
///
/// **Aucun échec n'est fatal.** Sans station de fenêtre utilisable — service,
/// session détachée, intégration continue — l'icône ne peut pas exister ; c'est
/// dit dans le journal et l'agent continue de servir son pipe, ce qui reste sa
/// fonction.
fn demarrer_la_barre_systeme(
    handle: &crate::actor::ActorHandle,
    prompt: &std::sync::Arc<unlock_prompt::UnlockPrompt>,
    racine_de_confiance: PathBuf,
    etat_initial: sidvault_proto::VaultState,
) {
    let lien = Arc::new(tray::TrayLink::default());
    tray::spawn_state_forwarder(handle.clone(), Arc::clone(&lien));

    let spec = win32::tray::TraySpec {
        actions: Arc::new(tray::AgentTray::new(
            handle.clone(),
            tokio::runtime::Handle::current(),
            Arc::clone(prompt),
            racine_de_confiance,
        )),
        link: lien,
        initial_state: etat_initial,
    };

    let lancement = std::thread::Builder::new()
        .name("sidvault-barre-systeme".to_owned())
        .spawn(move || match win32::tray::run(spec) {
            win32::tray::TrayExit::Quit => {
                // L'utilisateur a choisi « Quitter » : l'icône est déjà
                // retirée, c'est la seule chose qui devait précéder l'arrêt.
                // `exit` plutôt qu'un signal remontant jusqu'à `pipe::serve`,
                // qui ne rend jamais la main : le processus n'a pas de chemin
                // d'arrêt ordinaire à emprunter.
                journal::info("arrêt de l'agent SidVault");
                std::process::exit(0);
            }
            win32::tray::TrayExit::Closed => {
                journal::info("icône de barre système retirée : l'agent continue de servir");
            }
            win32::tray::TrayExit::Unavailable => {
                journal::warn(
                    "aucune icône de barre système sur cette session : l'agent tourne sans surface \
                     visible",
                );
            }
        });

    if lancement.is_err() {
        journal::warn("impossible de démarrer le thread de l'icône de barre système");
    }
}

fn agent_directory() -> std::io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let canon = std::fs::canonicalize(&exe)?;
    Ok(canon.parent().map(|p| p.to_path_buf()).unwrap_or(canon))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l_etiquette_d_instance_est_extraite() {
        let options = StartupOptions::parse(&["--instance-tag".to_owned(), "abc123".to_owned()]);
        assert_eq!(options.instance_tag, "abc123");
    }

    #[test]
    fn aucune_etiquette_par_defaut() {
        let options = StartupOptions::parse(&[]);
        assert_eq!(options.instance_tag, "");
    }

    #[test]
    fn un_argument_inconnu_est_ignore() {
        let options = StartupOptions::parse(&["--inconnu".to_owned(), "x".to_owned()]);
        assert_eq!(options.instance_tag, "");
    }
}
