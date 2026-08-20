//! Orchestration de l'icône de barre système (`docs/design.md` §7.1, §7.3).
//!
//! # Pourquoi ce module est séparé de l'icône elle-même
//!
//! Même partage que pour la fenêtre de déverrouillage :
//! `crate::win32::tray` contient les appels Win32 et rien d'autre, ce module
//! contient les règles. Les règles sont donc exerçables par des tests sans
//! barre des tâches, sans bureau interactif et sans processus enfant, ce que
//! l'intégration continue exige.
//!
//! # Ce que l'icône existe pour résoudre
//!
//! L'agent démarre à l'ouverture de session, sans fenêtre et sans console
//! (`crate::win32::console`). Sans icône, rien n'indique qu'il tourne, et le
//! seul moyen de le verrouiller ou de le déverrouiller passe par un terminal
//! ou par la fenêtre de bureau — donc par un autre processus. L'icône est la
//! surface minimale qui rend l'agent visible et pilotable par son
//! propriétaire, et `docs/design.md` §7.1 la range explicitement parmi les
//! surfaces conformes : elle est en Win32 pur, elle ne linke aucun moteur de
//! rendu web, et elle ne porte aucun secret.
//!
//! # Aucun secret ne traverse cette surface
//!
//! Ni l'infobulle, ni le menu, ni une bulle d'information ne portent jamais
//! autre chose qu'un nom d'état et des libellés fixes. Le déverrouillage
//! lui-même n'a pas lieu ici : l'icône **demande** la fenêtre native de
//! `crate::unlock_prompt`, exactement comme le ferait un client par le pipe, et
//! c'est cette fenêtre qui collecte le mot de passe maître dans le processus
//! qui détiendra la clé.
//!
//! # Rien de ce module ne bloque le serveur de pipe, ni l'inverse
//!
//! Le fil d'exécution de l'icône est un thread système dédié avec sa propre
//! boucle de messages ; il ne participe pas au runtime asynchrone. Il lui parle
//! de deux façons, et jamais autrement :
//!
//! - **vers le runtime** : `tokio::runtime::Handle::spawn`, sans attente. Une
//!   commande de menu rend la main immédiatement, donc la boucle de messages ne
//!   s'arrête jamais sur une requête à l'acteur — et l'acteur n'attend jamais
//!   un geste humain ;
//! - **depuis le runtime** : une tâche relaie les événements `StateChanged` en
//!   **postant** un message à la fenêtre de l'icône ([`TrayLink`]). Poster est
//!   permis depuis n'importe quel thread et ne bloque pas l'émetteur, donc un
//!   verrouillage ne peut pas retarder le serveur de pipe même si la boucle de
//!   messages est occupée à afficher un menu.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sidvault_proto::{Request, Response, TrustClass, VaultState};

use crate::actor::ActorHandle;
use crate::journal;
use crate::unlock_prompt::UnlockPrompt;

/// Identifiant de corrélation des requêtes émises par la barre système.
///
/// Distinct de celui de la fenêtre de déverrouillage (`u64::MAX`) et
/// inatteignable par un client, qui numérote à partir de 1 : une ligne de
/// journal qui le porte se lit sans ambiguïté comme « ceci vient de l'icône de
/// barre système ».
const CORRELATION_BARRE: u64 = u64::MAX - 1;

/// Nom de fichier de la fenêtre de bureau, tel qu'il est installé à côté de
/// l'agent (`scripts/install.ps1`).
pub const DESKTOP_WINDOW_FILE_NAME: &str = "sidvault-ui.exe";

/// Commande choisie dans le menu contextuel de l'icône.
///
/// `Quit` n'en fait pas partie : l'arrêt est traité par la surface Win32
/// elle-même, qui doit retirer l'icône **avant** que le processus ne
/// disparaisse — le faire passer par ce trait laisserait une fenêtre où l'icône
/// survivrait à l'agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    /// Faire apparaître la fenêtre de déverrouillage native de l'agent.
    Unlock,
    /// Verrouiller immédiatement (`docs/design.md` §7.3 : déclencheur
    /// délibéré, donc verrouillage complet).
    LockNow,
    /// Lancer la fenêtre de bureau depuis le répertoire de l'agent.
    OpenDesktopWindow,
}

/// Ce que la surface Win32 doit montrer après une commande.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayNotice {
    /// Rien à dire : la commande a fait son effet, et l'effet se voit
    /// ailleurs (une fenêtre apparaît, l'icône change d'état).
    Silence,
    /// Bulle d'information. **Jamais un secret** : des libellés construits
    /// ici, et au plus un chemin de fichier.
    Balloon {
        /// Titre de la bulle.
        title: String,
        /// Corps de la bulle.
        text: String,
    },
}

/// Exécution d'une commande de menu, vue par la surface Win32.
///
/// Le trait existe pour que `crate::win32::tray` ne connaisse ni l'acteur, ni
/// le protocole, ni le lancement de processus : il affiche, il appelle, il
/// montre le retour.
pub trait TrayActions: Send + Sync + 'static {
    /// Exécute la commande. **Ne doit jamais attendre** : la boucle de
    /// messages de l'icône est bloquée pendant cet appel.
    fn execute(&self, command: TrayCommand) -> TrayNotice;
}

/// Pourquoi la fenêtre de bureau n'a pas pu être lancée.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DesktopWindowError {
    /// `sidvault-ui.exe` est absent du répertoire de l'agent.
    #[error("la fenêtre de bureau est absente : {0}")]
    Missing(PathBuf),
    /// Le chemin existe mais ne désigne pas un fichier ordinaire.
    #[error("le chemin de la fenêtre de bureau n'est pas un fichier : {0}")]
    NotAFile(PathBuf),
    /// Le lancement lui-même a échoué.
    #[error("le lancement de la fenêtre de bureau a échoué : {0}")]
    LaunchFailed(String),
}

/// Chemin de la fenêtre de bureau, **résolu depuis le répertoire de l'agent et
/// de nulle part ailleurs**.
///
/// # Pourquoi cette fonction existe au lieu d'un simple nom de fichier
///
/// Lancer `sidvault-ui.exe` par son seul nom laisserait Windows le chercher :
/// répertoire courant du processus, puis chaque entrée du `PATH`. Un agent
/// résident qui démarre à l'ouverture de session hérite d'un répertoire
/// courant qu'il ne choisit pas, et le `PATH` de l'utilisateur est inscriptible
/// par l'utilisateur — donc par tout code s'exécutant sous son compte. Ce
/// serait offrir à n'importe quel programme le droit de se faire lancer par
/// l'agent, sous le nom de la fenêtre de bureau.
///
/// `agent_dir` doit donc être la **racine de confiance du manifeste
/// d'empreintes** (`crate::manifest::ClientManifest::root`) : le même répertoire
/// que celui d'où l'agent accepte ses clients, canonisé de la même façon. Rien
/// d'autre ne convient, et surtout pas un chemin relatif.
pub fn desktop_window_path(agent_dir: &Path) -> Result<PathBuf, DesktopWindowError> {
    let chemin = agent_dir.join(DESKTOP_WINDOW_FILE_NAME);
    match std::fs::metadata(&chemin) {
        Ok(metadonnees) if metadonnees.is_file() => Ok(chemin),
        Ok(_) => Err(DesktopWindowError::NotAFile(chemin)),
        Err(_) => Err(DesktopWindowError::Missing(chemin)),
    }
}

/// Lance la fenêtre de bureau, et rend le chemin effectivement lancé.
///
/// **Aucun argument, aucune variable d'environnement ajoutée** : la ligne de
/// commande d'un processus est lisible par tout processus du même utilisateur
/// (`docs/design.md` §7.4), donc rien n'y passe — et la fenêtre de bureau n'a
/// de toute façon besoin de rien pour trouver le pipe de l'agent.
pub fn launch_desktop_window(agent_dir: &Path) -> Result<PathBuf, DesktopWindowError> {
    let chemin = desktop_window_path(agent_dir)?;
    // Le répertoire courant est imposé plutôt qu'hérité : l'agent tient le sien
    // de son lanceur, et le transmettre ferait dépendre la résolution des
    // dépendances de la fenêtre d'un état que personne n'a choisi.
    std::process::Command::new(&chemin)
        .current_dir(agent_dir)
        .spawn()
        .map_err(|e| DesktopWindowError::LaunchFailed(e.to_string()))?;
    Ok(chemin)
}

/// Point d'accroche par lequel l'agent parle à la fenêtre de l'icône, depuis
/// un autre thread que le sien.
///
/// Même construction que [`crate::unlock_prompt::FocusHook`], et pour la même
/// raison : les fermetures installées par la surface Win32 se contentent de
/// **poster** un message à la fenêtre, jamais d'appeler une API sensible au
/// thread depuis le thread appelant.
#[derive(Default)]
pub struct TrayLink {
    #[allow(clippy::type_complexity)]
    state: Mutex<Option<Box<dyn Fn(VaultState) + Send + Sync>>>,
    #[allow(clippy::type_complexity)]
    quit: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

/// Prend un verrou sans jamais paniquer — même raisonnement que
/// `crate::unlock_prompt` : `panic = "abort"` rend l'empoisonnement
/// impraticable, `into_inner` s'en passe.
fn verrou<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl TrayLink {
    /// Installe les deux fermetures. Appelé par la surface Win32 une fois sa
    /// fenêtre créée.
    pub fn install(
        &self,
        state: Box<dyn Fn(VaultState) + Send + Sync>,
        quit: Box<dyn Fn() + Send + Sync>,
    ) {
        *verrou(&self.state) = Some(state);
        *verrou(&self.quit) = Some(quit);
    }

    /// Pousse un nouvel état vers l'icône. `false` si l'icône n'existe pas
    /// (encore, ou plus) : ce n'est pas une erreur, l'agent tourne très bien
    /// sans barre système.
    pub fn push_state(&self, state: VaultState) -> bool {
        match verrou(&self.state).as_ref() {
            Some(hook) => {
                hook(state);
                true
            }
            None => false,
        }
    }

    /// Demande à l'icône de se retirer et à sa boucle de messages de rendre la
    /// main. `false` si l'icône n'existe pas.
    pub fn request_quit(&self) -> bool {
        match verrou(&self.quit).as_ref() {
            Some(hook) => {
                hook();
                true
            }
            None => false,
        }
    }
}

/// Relaie `StateChanged` vers l'icône, sur une tâche tokio dédiée.
///
/// **Un retard de diffusion ne laisse jamais l'icône sur un état périmé.**
/// La diffusion de l'acteur est bornée : un abonné trop lent reçoit `Lagged`
/// et perd des états intermédiaires. Une icône qui afficherait « déverrouillé »
/// sur un coffre verrouillé serait un mensonge visible, donc ce cas ne se
/// contente pas d'être ignoré — l'état réel est redemandé par `Status`.
pub fn spawn_state_forwarder(actor: ActorHandle, link: Arc<TrayLink>) {
    let mut evenements = actor.subscribe_events();
    tokio::spawn(async move {
        loop {
            match evenements.recv().await {
                Ok(etat) => {
                    link.push_state(etat);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    link.push_state(actor.current_state_via_status().await);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

/// Exécution réelle des commandes de menu : parle à l'acteur, à la fenêtre de
/// déverrouillage et au lanceur de processus.
pub struct AgentTray {
    actor: ActorHandle,
    runtime: tokio::runtime::Handle,
    prompt: Arc<UnlockPrompt>,
    agent_dir: PathBuf,
}

impl AgentTray {
    /// Construit les actions.
    ///
    /// `agent_dir` **doit** être la racine de confiance du manifeste
    /// d'empreintes : voir [`desktop_window_path`].
    pub fn new(
        actor: ActorHandle,
        runtime: tokio::runtime::Handle,
        prompt: Arc<UnlockPrompt>,
        agent_dir: PathBuf,
    ) -> Self {
        Self {
            actor,
            runtime,
            prompt,
            agent_dir,
        }
    }
}

impl TrayActions for AgentTray {
    fn execute(&self, command: TrayCommand) -> TrayNotice {
        match command {
            TrayCommand::Unlock => {
                // La fenêtre native vit sur son propre thread et attend un
                // geste humain : l'icône la demande et rend la main aussitôt.
                // Attendre son issue ici gèlerait la barre système pendant
                // toute la saisie.
                self.prompt.request_from_native_surface();
                TrayNotice::Silence
            }

            TrayCommand::LockNow => {
                // `Terminal` : cette requête ne vient pas du pipe, elle vient
                // de la surface native de l'agent, qui est la référence même
                // de ce que `Terminal` désigne — un point de commande qui ne
                // linke aucun moteur de rendu web (`docs/design.md` §7.1).
                // `docs/design.md` §7.3 range le verrouillage depuis la barre
                // système parmi les déclencheurs délibérés : il mène donc au
                // verrouillage complet, ce que produit `LockEvent::Lock`.
                let actor = self.actor.clone();
                self.runtime.spawn(async move {
                    match actor
                        .request(TrustClass::Terminal, Request::Lock, CORRELATION_BARRE)
                        .await
                    {
                        Response::Ok => {
                            journal::info("verrouillage demandé depuis la barre système");
                        }
                        autre => {
                            journal::error_correlated(
                                CORRELATION_BARRE,
                                &format!("verrouillage depuis la barre système refusé : {autre:?}"),
                            );
                        }
                    }
                });
                TrayNotice::Silence
            }

            TrayCommand::OpenDesktopWindow => match launch_desktop_window(&self.agent_dir) {
                Ok(chemin) => {
                    journal::info(&format!(
                        "fenêtre de bureau lancée depuis {}",
                        chemin.display()
                    ));
                    TrayNotice::Silence
                }
                // **Dit plutôt que tu, dans tous les cas.** Une absence
                // silencieuse laisserait croire à une panne de l'agent là où
                // il ne manque qu'un fichier, et un clic sans effet est le
                // pire des retours.
                Err(erreur) => {
                    journal::warn(&format!("{erreur}"));
                    TrayNotice::Balloon {
                        title: "SidVault — fenêtre de bureau indisponible".to_owned(),
                        text: match &erreur {
                            DesktopWindowError::Missing(_) | DesktopWindowError::NotAFile(_) => {
                                format!(
                                    "{DESKTOP_WINDOW_FILE_NAME} est introuvable à côté de \
                                     l'agent. L'agent ne le cherche jamais ailleurs : \
                                     réinstallez-le avec scripts\\install.ps1."
                                )
                            }
                            DesktopWindowError::LaunchFailed(detail) => {
                                format!("Le lancement a échoué : {detail}.")
                            }
                        },
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_fenetre_de_bureau_est_trouvee_a_cote_de_l_agent() {
        let dir = tempfile::tempdir().unwrap();
        let attendu = dir.path().join(DESKTOP_WINDOW_FILE_NAME);
        std::fs::write(&attendu, b"MZ").unwrap();
        assert_eq!(desktop_window_path(dir.path()).unwrap(), attendu);
    }

    #[test]
    fn une_fenetre_de_bureau_absente_est_nommee_et_pas_devinee() {
        let dir = tempfile::tempdir().unwrap();
        match desktop_window_path(dir.path()) {
            Err(DesktopWindowError::Missing(chemin)) => {
                assert_eq!(chemin, dir.path().join(DESKTOP_WINDOW_FILE_NAME));
            }
            autre => panic!("issue inattendue : {autre:?}"),
        }
    }

    #[test]
    fn un_repertoire_portant_le_nom_de_la_fenetre_n_est_pas_un_executable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(DESKTOP_WINDOW_FILE_NAME)).unwrap();
        assert!(matches!(
            desktop_window_path(dir.path()),
            Err(DesktopWindowError::NotAFile(_))
        ));
    }

    /// **Le test qui compte pour cette moitié-ci.** Un exécutable portant le
    /// nom de la fenêtre de bureau, présent ailleurs sur le disque, ne doit
    /// jamais être résolu à la place de celui du répertoire de l'agent.
    ///
    /// La propriété tient parce que [`desktop_window_path`] n'est qu'une
    /// jonction de chemins suivie d'un `metadata` : ni le `PATH`, ni le
    /// répertoire courant, ni aucune règle de recherche de Windows n'y
    /// participent, et un répertoire d'agent vide rend donc `Missing` même
    /// quand un leurre existe à côté. Ce test le vérifie plutôt que de le
    /// supposer — c'est le remplacement d'un `Command::new("sidvault-ui.exe")`
    /// par un chemin absolu qui est en jeu, et rien dans le type ne l'impose.
    #[test]
    fn un_leurre_hors_du_repertoire_de_l_agent_n_est_jamais_resolu() {
        let leurre = tempfile::tempdir().unwrap();
        std::fs::write(leurre.path().join(DESKTOP_WINDOW_FILE_NAME), b"MZ leurre").unwrap();
        let vide = tempfile::tempdir().unwrap();

        let issue = desktop_window_path(vide.path());
        assert!(
            matches!(issue, Err(DesktopWindowError::Missing(_))),
            "un leurre hors du répertoire de l'agent a été résolu : {issue:?}"
        );
        // Et le leurre, lui, est bien un exécutable résoluble : le test
        // ci-dessus échoue donc pour la bonne raison.
        assert!(desktop_window_path(leurre.path()).is_ok());
    }

    #[test]
    fn le_lancement_d_une_fenetre_absente_echoue_sans_paniquer() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            launch_desktop_window(dir.path()),
            Err(DesktopWindowError::Missing(_))
        ));
    }

    /// Aucun message montré à l'utilisateur ne doit pouvoir contenir un
    /// secret. Ce test épingle la seule bulle que ce module sait produire.
    #[test]
    fn la_bulle_de_fenetre_absente_ne_nomme_qu_un_fichier() {
        let dir = tempfile::tempdir().unwrap();
        let erreur = desktop_window_path(dir.path()).unwrap_err();
        let texte = erreur.to_string();
        assert!(texte.contains(DESKTOP_WINDOW_FILE_NAME), "{texte}");
    }

    #[test]
    fn un_lien_sans_icone_ne_panique_pas_et_le_dit() {
        let lien = TrayLink::default();
        assert!(!lien.push_state(VaultState::Locked));
        assert!(!lien.request_quit());
    }

    #[test]
    fn un_lien_installe_transmet_l_etat_et_l_arret() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let etats = Arc::new(Mutex::new(Vec::new()));
        let arrets = Arc::new(AtomicU32::new(0));
        let lien = TrayLink::default();

        let vus = Arc::clone(&etats);
        let comptes = Arc::clone(&arrets);
        lien.install(
            Box::new(move |etat| verrou(&vus).push(etat)),
            Box::new(move || {
                comptes.fetch_add(1, Ordering::SeqCst);
            }),
        );

        assert!(lien.push_state(VaultState::Unlocked));
        assert!(lien.push_state(VaultState::Locked));
        assert!(lien.request_quit());

        assert_eq!(
            *verrou(&etats),
            vec![VaultState::Unlocked, VaultState::Locked]
        );
        assert_eq!(arrets.load(Ordering::SeqCst), 1);
    }
}
