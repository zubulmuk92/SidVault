//! Orchestration de la fenêtre de déverrouillage native : une seule à la
//! fois, jamais bloquante pour le serveur de pipe, toujours une réponse au
//! demandeur.
//!
//! # Pourquoi ce module est séparé de la fenêtre elle-même
//!
//! `crate::win32::unlock_window` contient les appels Win32 et rien d'autre ;
//! ce module contient les règles, et il est exercé par des tests avec une
//! fenêtre feinte ([`UnlockWindow`] est un trait), sans bureau interactif.
//! Les trois règles que la mission demande sont ici, chacune vérifiable :
//! une seule fenêtre à la fois, chaque demandeur reçoit une réponse, et
//! l'attente n'a lieu ni dans l'acteur ni dans la boucle d'acceptation du
//! pipe.
//!
//! # Où passe le mot de passe, et où il ne passe pas
//!
//! Le mot de passe maître saisi dans la fenêtre ne quitte **jamais** le
//! processus de l'agent : la fenêtre le remet à [`UnlockAttempt`], qui le
//! transmet à l'acteur par un canal en mémoire. Il n'entre dans aucune trame
//! du protocole, dans aucune ligne de journal, et le demandeur n'apprend que
//! l'issue — au même titre que tout autre client abonné à `StateChanged`.
//!
//! # Ce que le demandeur apprend exactement
//!
//! Trois issues sur quatre sont délibérément rendues indistinguables du
//! dehors : une annulation, une expiration et un abandon après plusieurs
//! échecs répondent toutes `VaultLocked`, c'est-à-dire « le coffre est
//! toujours verrouillé ». Ce qui s'est passé sur la surface native de
//! l'agent — l'utilisateur a-t-il renoncé, s'est-il trompé, est-il parti ? —
//! ne regarde pas un client de classe `Renderer` ou `Browser`, et le
//! journal local le distingue de toute façon pour qui peut déjà le lire.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sidvault_proto::message::UnlockArgs;
use sidvault_proto::{
    policy, ErrorKind, Request, RequestKind, Response, SecretBlob, SecretText, TrustClass,
};
use tokio::sync::oneshot;

use crate::actor::{ActorHandle, IssueHello};
pub use crate::hello::PropositionHello;
use crate::hello::{self, CoffreHello, ErreurHello, ServiceHello};
use crate::journal;
use crate::store::VaultPaths;

/// Identifiant de corrélation des lignes de journal issues de la fenêtre
/// native.
///
/// Aucune requête client ne peut porter cette valeur en pratique — les
/// clients numérotent à partir de 1 — donc une ligne de journal qui la porte
/// se lit sans ambiguïté comme « ceci vient de la surface native de l'agent,
/// pas d'un client ».
const CORRELATION_FENETRE: u64 = u64::MAX;

/// Délai d'inactivité de la fenêtre de déverrouillage : deux minutes sans
/// frappe ni clic.
///
/// **Pourquoi deux minutes, et pourquoi de l'inactivité plutôt qu'un délai
/// absolu.** La borne haute est celle de la nuisance : n'importe quel client,
/// y compris de la classe la moins privilégiée, peut faire apparaître cette
/// fenêtre (`sidvault_proto::policy`), et une fenêtre de saisie de mot de
/// passe qui resterait indéfiniment ouverte sur un poste laissé sans
/// surveillance est exactement ce qu'on ne veut pas — ni pour le regard d'un
/// tiers, ni pour la frappe distraite de l'utilisateur qui croit taper
/// ailleurs. La borne basse est celle de l'usage réel : sur une machine non
/// enrôlée, le déverrouillage exige le fichier-clé, et l'utilisateur va
/// parfois chercher une clé USB avant de pouvoir valider. Un délai **absolu**
/// couperait cette personne au milieu de sa saisie ; un délai d'inactivité,
/// remis à zéro à chaque frappe, ne coupe que celui qui a réellement
/// abandonné la fenêtre.
pub const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(120);

/// Issue d'une session de fenêtre de déverrouillage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptOutcome {
    /// Le coffre a été déverrouillé depuis la fenêtre.
    Unlocked,
    /// L'utilisateur a fermé ou annulé la fenêtre.
    Cancelled,
    /// Le délai d'inactivité a expiré, la fenêtre s'est refermée seule.
    TimedOut,
    /// La fenêtre n'a pas pu être créée du tout (pas de station de fenêtre
    /// utilisable, ressources refusées). **Jamais un repli sur une saisie
    /// ailleurs** : sans fenêtre native, il n'y a pas de déverrouillage pour
    /// cette classe de clients, et c'est dit plutôt que contourné.
    Unavailable,
}

/// Issue d'une tentative de déverrouillage, telle que la fenêtre l'apprend.
///
/// # Pourquoi trois issues et pas un booléen
///
/// Parce que la fenêtre est la surface du **propriétaire du coffre**, pas d'un
/// demandeur distant. Sur le fil, une tentative refusée par la temporisation est
/// indistinguable d'un mot de passe faux, et doit l'être
/// (`crate::actor::Actor::handle_unlock`). Devant l'écran, la confondre avec un
/// mot de passe faux serait cruel et trompeur : quelqu'un qui vient de saisir le
/// **bon** mot de passe pendant sa temporisation lirait « identifiants refusés »
/// et en conclurait qu'il a oublié son mot de passe. La fenêtre lui dit donc
/// combien de temps patienter — et c'est aussi ce qui garantit qu'il n'est pas
/// enfermé dehors : il voit l'attente décroître, puis le bouton revenir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// Le coffre est ouvert.
    Unlocked,
    /// Identifiants refusés, la tentative ayant bien été évaluée.
    Refused {
        /// Millisecondes à attendre avant la prochaine tentative, `0` si cet
        /// échec n'a armé aucune temporisation.
        retry_after_ms: i64,
    },
    /// La tentative n'a **pas été évaluée** : une temporisation était déjà en
    /// cours.
    Throttled {
        /// Millisecondes restant à attendre. Toujours strictement positif.
        retry_after_ms: i64,
    },
}

/// Tentative de déverrouillage, telle que la fenêtre l'invoque.
///
/// Le trait existe pour que la fenêtre ne connaisse ni l'acteur, ni le
/// protocole, ni la cryptographie : elle collecte, elle appelle, elle
/// affiche le verdict.
pub trait UnlockAttempt: Send + Sync + 'static {
    /// Tente le déverrouillage dans le processus de l'agent.
    ///
    /// L'implémentation ne doit **jamais** journaliser ni recopier ailleurs
    /// les deux valeurs reçues.
    fn try_unlock(&self, master_password: &str, keyfile: &[u8]) -> AttemptOutcome;

    /// Ce que la fenêtre doit proposer côté Windows Hello. Par défaut rien :
    /// une tentative sans Hello configuré ne propose que le mot de passe.
    fn hello_propose(&self) -> PropositionHello {
        PropositionHello::Aucune
    }

    /// Tente le déverrouillage par Windows Hello ; l'invite du système est
    /// rattachée à `fenetre`. Bloque jusqu'au geste ou à son abandon.
    fn try_hello(&self, _fenetre: isize) -> IssueTentativeHello {
        IssueTentativeHello::Indisponible
    }
}

/// Issue d'une tentative Windows Hello, telle que la fenêtre l'affiche.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueTentativeHello {
    /// Le coffre est ouvert.
    Deverrouille,
    /// L'invite a été fermée sans geste : la fenêtre reste sur le mot de
    /// passe, sans message d'erreur.
    Annule,
    /// Délai écoulé : mot de passe requis.
    Expire,
    /// Windows Hello ne peut plus ouvrir ce coffre (clé disparue, option
    /// désactivée ailleurs, système indisponible) : mot de passe, puis
    /// réactivation dans les paramètres.
    Indisponible,
}

/// Point d'accroche permettant de ramener au premier plan une fenêtre déjà
/// ouverte, depuis un autre thread que le sien.
///
/// La fermeture installée par la fenêtre se contente de **poster** un message
/// à celle-ci : aucun appel Win32 sensible au thread n'est fait depuis le
/// thread appelant, c'est la fenêtre elle-même qui exécute la reprise de
/// premier plan sur son propre thread, seul endroit où Windows l'autorise.
#[derive(Default)]
pub struct FocusHook {
    #[allow(clippy::type_complexity)]
    hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl FocusHook {
    /// Installe la fermeture de reprise de premier plan.
    pub fn install(&self, hook: Box<dyn Fn() + Send + Sync>) {
        *verrou(&self.hook) = Some(hook);
    }

    /// Demande la reprise de premier plan. `false` si la fenêtre n'en est pas
    /// encore là — elle vient tout juste d'être demandée, elle apparaîtra au
    /// premier plan d'elle-même.
    pub fn focus(&self) -> bool {
        match verrou(&self.hook).as_ref() {
            Some(hook) => {
                hook();
                true
            }
            None => false,
        }
    }
}

/// Tout ce dont la fenêtre a besoin pour une session.
pub struct PromptRequest {
    /// Chemin de fichier-clé proposé par défaut, à côté du coffre. Non
    /// secret : c'est un chemin, jamais un contenu.
    pub keyfile_default: PathBuf,
    /// Délai d'inactivité avant fermeture automatique.
    pub inactivity_timeout: Duration,
    /// Où publier la reprise de premier plan.
    pub focus: Arc<FocusHook>,
    /// Comment tenter le déverrouillage.
    pub attempt: Arc<dyn UnlockAttempt>,
}

/// Fenêtre de déverrouillage, vue par l'orchestration.
pub trait UnlockWindow: Send + Sync + 'static {
    /// Ouvre la fenêtre et ne rend la main qu'à sa fermeture. Appelée sur un
    /// thread dédié, jamais sur un thread du runtime asynchrone.
    fn show_modal(&self, request: PromptRequest) -> PromptOutcome;
}

/// Réglages figés de l'orchestration.
pub struct PromptSettings {
    /// Chemin de fichier-clé proposé par défaut.
    pub keyfile_default: PathBuf,
    /// Délai d'inactivité de la fenêtre.
    pub inactivity_timeout: Duration,
    /// Service d'activation de Windows Hello, remis aux connexions avec la
    /// fenêtre parce qu'il suit la même règle : attendre un geste humain
    /// hors de l'acteur. `None` dans les tests qui n'en ont pas besoin.
    pub hello: Option<Arc<ServiceHello>>,
}

struct Session {
    focus: Arc<FocusHook>,
    /// Tous les demandeurs en attente de cette **même** fenêtre. Une seconde
    /// demande ne crée pas de fenêtre : elle rejoint cette liste et recevra
    /// la même issue.
    waiters: Vec<oneshot::Sender<PromptOutcome>>,
}

/// Orchestration de la fenêtre de déverrouillage native.
pub struct UnlockPrompt {
    window: Arc<dyn UnlockWindow>,
    attempt: Arc<dyn UnlockAttempt>,
    settings: PromptSettings,
    session: Mutex<Option<Session>>,
}

/// Prend un verrou sans jamais paniquer.
///
/// `panic = "abort"` (`docs/design.md` §8) rend l'empoisonnement d'un mutex
/// impossible en pratique — un `panic` avorte le processus au lieu de
/// déverrouiller un mutex empoisonné. `unwrap` serait donc correct, mais
/// `into_inner` l'est sans dépendre de ce raisonnement.
fn verrou<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl UnlockPrompt {
    /// Construit l'orchestration.
    pub fn new(
        window: Arc<dyn UnlockWindow>,
        attempt: Arc<dyn UnlockAttempt>,
        settings: PromptSettings,
    ) -> Arc<Self> {
        Arc::new(Self {
            window,
            attempt,
            settings,
            session: Mutex::new(None),
        })
    }

    /// Sert un `RequestUnlockWindow`.
    ///
    /// N'atteint jamais l'acteur autrement que par un `Status` immédiat :
    /// l'attente de la saisie a lieu ici, sur la tâche de cette connexion,
    /// donc ni l'acteur ni la boucle d'acceptation du pipe n'attendent quoi
    /// que ce soit. Les autres clients continuent d'être servis pendant que
    /// la fenêtre est ouverte.
    pub async fn serve_request(
        self: &Arc<Self>,
        actor: &ActorHandle,
        class: TrustClass,
        correlation_id: u64,
    ) -> Response {
        let etat = match actor.request(class, Request::Status, correlation_id).await {
            Response::Status(info) => info.state,
            // `Status` est servi dans tout état ; toute autre réponse est un
            // échec interne, jamais une décision métier.
            _ => return Response::Error(ErrorKind::Internal),
        };

        // La décision d'état vient de la table du protocole, jamais d'un
        // second jugement écrit ici : un coffre déjà déverrouillé rend la
        // demande idempotente, un coffre absent la refuse.
        match policy::state_verdict(RequestKind::RequestUnlockWindow, etat) {
            policy::StateVerdict::AlreadySatisfied => return Response::Unlocked,
            policy::StateVerdict::Refuse(erreur) => return Response::Error(erreur),
            policy::StateVerdict::Proceed => {}
        }

        let attente = self.open_or_focus();
        match attente.await {
            Ok(issue) => {
                journal::info(&format!(
                    "fenêtre de déverrouillage native : {}",
                    nom_issue(issue)
                ));
                reponse_pour(issue)
            }
            // Le thread de la fenêtre a disparu sans répondre : impossible
            // sans arrêt du processus, mais le demandeur reçoit une réponse
            // plutôt qu'une attente sans fin.
            Err(_) => Response::Error(ErrorKind::Internal),
        }
    }

    /// Demande la fenêtre depuis une **surface native de l'agent** — l'icône
    /// de barre système (`crate::tray`), aujourd'hui la seule.
    ///
    /// Diffère de [`UnlockPrompt::serve_request`] sur deux points, et les deux
    /// découlent de l'absence de demandeur distant :
    ///
    /// - **aucune attente** : le récepteur est abandonné aussitôt. L'appelant
    ///   est une boucle de messages Win32 qu'il ne faut jamais bloquer, et il
    ///   n'a personne à qui répondre — c'est l'utilisateur lui-même qui vient
    ///   de cliquer, il verra l'issue à l'écran ;
    /// - **aucun examen d'état ici** : le menu de l'icône n'offre la commande
    ///   que dans la famille verrouillée, et un appel malgré tout dans un autre
    ///   état ne fait qu'ouvrir une fenêtre dont la tentative échouera — jamais
    ///   révéler quoi que ce soit.
    ///
    /// Une fenêtre déjà ouverte n'est pas dupliquée : elle revient au premier
    /// plan, exactement comme pour une seconde demande venue du pipe.
    pub fn request_from_native_surface(self: &Arc<Self>) {
        // Le récepteur est délibérément abandonné : `finish_session` traite
        // déjà l'envoi vers un demandeur disparu comme un cas normal.
        // `drop` explicite plutôt qu'un `let _` : sur un `Receiver`, qui est
        // aussi un `Future`, `let _` se lit comme un oubli d'`await`.
        std::mem::drop(self.open_or_focus());
        journal::info("fenêtre de déverrouillage demandée depuis la barre système");
    }

    /// Ouvre une fenêtre, ou rejoint celle qui est déjà ouverte en la
    /// ramenant au premier plan.
    fn open_or_focus(self: &Arc<Self>) -> oneshot::Receiver<PromptOutcome> {
        let (tx, rx) = oneshot::channel();

        // Le verrou n'est jamais tenu pendant un `await` ni pendant un appel
        // Win32 : il protège la seule question « une session est-elle en
        // cours ? », le temps d'y répondre.
        let deja_ouverte = {
            let mut garde = verrou(&self.session);
            match garde.as_mut() {
                Some(session) => {
                    session.waiters.push(tx);
                    Some(Arc::clone(&session.focus))
                }
                None => {
                    *garde = Some(Session {
                        focus: Arc::new(FocusHook::default()),
                        waiters: vec![tx],
                    });
                    None
                }
            }
        };

        if let Some(focus) = deja_ouverte {
            // Deuxième demande alors qu'une fenêtre est ouverte : elle est
            // ramenée au premier plan, aucune seconde fenêtre n'est créée, et
            // ce demandeur-ci recevra la même issue que le premier.
            focus.focus();
            return rx;
        }

        self.spawn_window();
        rx
    }

    fn spawn_window(self: &Arc<Self>) {
        let focus = match verrou(&self.session).as_ref() {
            Some(session) => Arc::clone(&session.focus),
            // La session vient d'être installée par l'appelant ; ce cas est
            // inatteignable, et se traite en ne faisant rien plutôt qu'en
            // paniquant dans un processus `panic = "abort"`.
            None => return,
        };

        let requete = PromptRequest {
            keyfile_default: self.settings.keyfile_default.clone(),
            inactivity_timeout: self.settings.inactivity_timeout,
            focus,
            attempt: Arc::clone(&self.attempt),
        };

        let moi = Arc::clone(self);
        let lancement = std::thread::Builder::new()
            .name("sidvault-fenetre-deverrouillage".to_owned())
            .spawn(move || {
                let issue = moi.window.show_modal(requete);
                moi.finish_session(issue);
            });

        if lancement.is_err() {
            journal::warn(
                "impossible de démarrer le thread de la fenêtre de déverrouillage native",
            );
            self.finish_session(PromptOutcome::Unavailable);
        }
    }

    /// Clôt la session courante et répond à **tous** ses demandeurs.
    fn finish_session(&self, issue: PromptOutcome) {
        let waiters = verrou(&self.session)
            .take()
            .map(|s| s.waiters)
            .unwrap_or_default();
        for waiter in waiters {
            // Un demandeur déconnecté entre-temps a abandonné son
            // récepteur : l'échec d'envoi est normal, jamais une erreur.
            let _ = waiter.send(issue);
        }
    }

    /// Service Windows Hello, s'il est configuré.
    pub fn hello(&self) -> Option<&Arc<ServiceHello>> {
        self.settings.hello.as_ref()
    }

    /// Une fenêtre est-elle ouverte ? Pour les tests, et pour eux seuls :
    /// aucune décision du protocole ne consulte cet état autrement que par
    /// [`UnlockPrompt::open_or_focus`], qui le lit et le modifie sous le même
    /// verrou.
    pub fn is_open(&self) -> bool {
        verrou(&self.session).is_some()
    }
}

fn nom_issue(issue: PromptOutcome) -> &'static str {
    match issue {
        PromptOutcome::Unlocked => "coffre déverrouillé",
        PromptOutcome::Cancelled => "annulée par l'utilisateur",
        PromptOutcome::TimedOut => "refermée après expiration du délai d'inactivité",
        PromptOutcome::Unavailable => "impossible à afficher",
    }
}

/// Traduit l'issue en réponse du protocole.
///
/// **Aucune variante de réponse ni d'erreur n'est ajoutée au protocole pour
/// cela**, et ce n'est pas une économie de façade : `Unlocked` dit exactement
/// ce qui s'est passé quand la saisie a réussi, et `VaultLocked` dit
/// exactement ce que le demandeur peut légitimement savoir sinon — le coffre
/// est resté verrouillé. Distinguer l'annulation de l'expiration lui
/// apprendrait quelque chose sur le comportement de l'utilisateur devant une
/// surface qui ne lui appartient pas.
fn reponse_pour(issue: PromptOutcome) -> Response {
    match issue {
        PromptOutcome::Unlocked => Response::Unlocked,
        PromptOutcome::Cancelled | PromptOutcome::TimedOut => {
            Response::Error(ErrorKind::VaultLocked)
        }
        PromptOutcome::Unavailable => Response::Error(ErrorKind::Internal),
    }
}

/// Tentative de déverrouillage passant par l'acteur, seul détenteur de
/// l'état du coffre.
pub struct ActorUnlockAttempt {
    actor: ActorHandle,
    runtime: tokio::runtime::Handle,
    hello: Option<(Arc<dyn CoffreHello>, VaultPaths)>,
}

impl ActorUnlockAttempt {
    /// Construit la tentative. `runtime` est la poignée du runtime dans
    /// lequel vit l'acteur : le thread de la fenêtre n'en fait pas partie,
    /// c'est ce qui rend `block_on` licite ci-dessous.
    pub fn new(actor: ActorHandle, runtime: tokio::runtime::Handle) -> Self {
        Self {
            actor,
            runtime,
            hello: None,
        }
    }

    /// Ajoute le déverrouillage par Windows Hello.
    pub fn avec_hello(mut self, coffre: Arc<dyn CoffreHello>, paths: VaultPaths) -> Self {
        self.hello = Some((coffre, paths));
        self
    }
}

impl UnlockAttempt for ActorUnlockAttempt {
    fn try_unlock(&self, master_password: &str, keyfile: &[u8]) -> AttemptOutcome {
        // La classe annoncée est `Terminal` : cette requête ne vient pas du
        // pipe, elle vient de la surface native de l'agent, qui est la
        // référence même de ce que `Terminal` désigne — un point de saisie
        // qui ne linke aucun moteur de rendu web (`docs/design.md` §7.1).
        // Elle ne sert d'ailleurs qu'à `Lock` dans l'acteur ; la table
        // d'autorisation, elle, a déjà été appliquée au message
        // `RequestUnlockWindow` reçu du client.
        // Temps restant **avant** la tentative : c'est ce qui distingue « pas
        // évaluée, il fallait attendre » de « évaluée et refusée ». La réponse du
        // protocole, elle, ne les distingue pas et ne doit pas les distinguer —
        // c'est la même erreur pour les deux (`crate::actor`). Ce canal-ci est
        // interne à l'agent et ne sort jamais du processus.
        let attente_avant = self.runtime.block_on(self.actor.unlock_delay_ms());
        if attente_avant > 0 {
            return AttemptOutcome::Throttled {
                retry_after_ms: attente_avant,
            };
        }

        let requete = Request::Unlock(UnlockArgs {
            master_password: SecretText::new(master_password.to_owned()),
            keyfile: SecretBlob::new(keyfile.to_vec()),
        });
        let reponse = self.runtime.block_on(self.actor.request(
            TrustClass::Terminal,
            requete,
            CORRELATION_FENETRE,
        ));
        if matches!(reponse, Response::Unlocked) {
            return AttemptOutcome::Unlocked;
        }

        AttemptOutcome::Refused {
            retry_after_ms: self.runtime.block_on(self.actor.unlock_delay_ms()),
        }
    }

    fn hello_propose(&self) -> PropositionHello {
        match &self.hello {
            Some((_, paths)) => {
                hello::proposition(paths, self.runtime.block_on(self.actor.now_ms()))
            }
            None => PropositionHello::Aucune,
        }
    }

    fn try_hello(&self, fenetre: isize) -> IssueTentativeHello {
        let Some((coffre, paths)) = &self.hello else {
            return IssueTentativeHello::Indisponible;
        };
        let Some(fichier) = hello::lire(paths) else {
            return IssueTentativeHello::Indisponible;
        };
        let clair = match coffre.dechiffrer(fichier.label_id, fenetre, &fichier.chiffre) {
            Ok(clair) => clair,
            Err(ErreurHello::Annule) => return IssueTentativeHello::Annule,
            Err(erreur) => {
                journal::info(&format!("Windows Hello n'a pas pu desceller : {erreur:?}"));
                return IssueTentativeHello::Indisponible;
            }
        };
        let Some((secret, expire_ms)) = hello::decouper(&clair) else {
            return IssueTentativeHello::Indisponible;
        };
        match self
            .runtime
            .block_on(self.actor.deverrouiller_hello(secret, expire_ms))
        {
            IssueHello::Deverrouille => IssueTentativeHello::Deverrouille,
            IssueHello::Expire => IssueTentativeHello::Expire,
            IssueHello::Refuse => IssueTentativeHello::Indisponible,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Fenêtre feinte : ne dessine rien, se contente de rendre l'issue
    /// programmée après avoir signalé qu'elle est « ouverte ».
    struct FenetreFeinte {
        issue: PromptOutcome,
        ouvertures: Arc<AtomicU32>,
        reprises: Arc<AtomicU32>,
        /// Bloque la fenêtre jusqu'à réception, pour observer l'état
        /// « une fenêtre est ouverte ».
        depart: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl UnlockWindow for FenetreFeinte {
        fn show_modal(&self, request: PromptRequest) -> PromptOutcome {
            self.ouvertures.fetch_add(1, Ordering::SeqCst);
            let reprises = Arc::clone(&self.reprises);
            request.focus.install(Box::new(move || {
                reprises.fetch_add(1, Ordering::SeqCst);
            }));
            if let Some(rx) = verrou(&self.depart).take() {
                let _ = rx.recv();
            }
            self.issue
        }
    }

    struct AucuneTentative;
    impl UnlockAttempt for AucuneTentative {
        fn try_unlock(&self, _master_password: &str, _keyfile: &[u8]) -> AttemptOutcome {
            AttemptOutcome::Refused { retry_after_ms: 0 }
        }
    }

    fn reglages() -> PromptSettings {
        PromptSettings {
            keyfile_default: PathBuf::from(r"C:\rien\vault.keyfile"),
            inactivity_timeout: Duration::from_secs(1),
            hello: None,
        }
    }

    fn prompt(
        issue: PromptOutcome,
        depart: Option<std::sync::mpsc::Receiver<()>>,
    ) -> (Arc<UnlockPrompt>, Arc<AtomicU32>, Arc<AtomicU32>) {
        let ouvertures = Arc::new(AtomicU32::new(0));
        let reprises = Arc::new(AtomicU32::new(0));
        let fenetre = Arc::new(FenetreFeinte {
            issue,
            ouvertures: Arc::clone(&ouvertures),
            reprises: Arc::clone(&reprises),
            depart: Mutex::new(depart),
        });
        let prompt = UnlockPrompt::new(fenetre, Arc::new(AucuneTentative), reglages());
        (prompt, ouvertures, reprises)
    }

    #[tokio::test]
    async fn une_demande_ouvre_une_fenetre_et_recoit_son_issue() {
        let (prompt, ouvertures, _) = prompt(PromptOutcome::Cancelled, None);
        let issue = prompt.open_or_focus().await.unwrap();
        assert_eq!(issue, PromptOutcome::Cancelled);
        assert_eq!(ouvertures.load(Ordering::SeqCst), 1);
        assert!(!prompt.is_open(), "la session aurait dû être close");
    }

    #[tokio::test]
    async fn une_seconde_demande_ramene_la_fenetre_existante_au_premier_plan() {
        let (tx, rx) = std::sync::mpsc::channel();
        let (prompt, ouvertures, reprises) = prompt(PromptOutcome::Unlocked, Some(rx));

        let premiere = prompt.open_or_focus();
        // Attend que la fenêtre feinte soit effectivement entrée dans
        // `show_modal` : sans cela, la seconde demande pourrait passer avant
        // l'installation du point d'accroche.
        for _ in 0..200 {
            if ouvertures.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let seconde = prompt.open_or_focus();

        // Laisse la fenêtre se refermer, puis vérifie que les **deux**
        // demandeurs reçoivent la même issue.
        let _ = tx.send(());
        assert_eq!(premiere.await.unwrap(), PromptOutcome::Unlocked);
        assert_eq!(seconde.await.unwrap(), PromptOutcome::Unlocked);

        assert_eq!(
            ouvertures.load(Ordering::SeqCst),
            1,
            "une seconde fenêtre a été ouverte"
        );
        assert_eq!(
            reprises.load(Ordering::SeqCst),
            1,
            "la fenêtre existante n'a pas été ramenée au premier plan"
        );
    }

    #[tokio::test]
    async fn chaque_issue_a_une_reponse_du_protocole() {
        assert_eq!(reponse_pour(PromptOutcome::Unlocked), Response::Unlocked);
        assert_eq!(
            reponse_pour(PromptOutcome::Cancelled),
            Response::Error(ErrorKind::VaultLocked)
        );
        assert_eq!(
            reponse_pour(PromptOutcome::TimedOut),
            Response::Error(ErrorKind::VaultLocked)
        );
        assert_eq!(
            reponse_pour(PromptOutcome::Unavailable),
            Response::Error(ErrorKind::Internal)
        );
        // L'annulation et l'expiration sont indistinguables du dehors : c'est
        // la propriété, pas un effet de bord de l'implémentation.
        assert_eq!(
            reponse_pour(PromptOutcome::Cancelled),
            reponse_pour(PromptOutcome::TimedOut)
        );
    }

    /// Fenêtre feinte qui **tente réellement** un déverrouillage : chaque
    /// session consomme un scénario de mots de passe, les soumet un par un et
    /// consigne les issues. Elle remplace la surface Win32 sans changer un seul
    /// des chemins qui comptent ici — la tentative, l'acteur, la temporisation.
    struct FenetreQuiTente {
        scenarios: Mutex<std::collections::VecDeque<Vec<String>>>,
        issues: Arc<Mutex<Vec<AttemptOutcome>>>,
    }

    impl UnlockWindow for FenetreQuiTente {
        fn show_modal(&self, request: PromptRequest) -> PromptOutcome {
            let scenario = verrou(&self.scenarios).pop_front().unwrap_or_default();
            let mut issue_finale = PromptOutcome::Cancelled;
            for mot_de_passe in scenario {
                let issue = request.attempt.try_unlock(&mot_de_passe, CLE_DE_TEST);
                verrou(&self.issues).push(issue);
                if issue == AttemptOutcome::Unlocked {
                    issue_finale = PromptOutcome::Unlocked;
                    break;
                }
            }
            issue_finale
        }
    }

    const MDP_DE_TEST: &str = "mot de passe de test pour la temporisation, assez long";
    const CLE_DE_TEST: &[u8] = &[0x33; 32];

    fn ecrire_un_coffre(paths: &crate::store::VaultPaths) {
        use sidvault_core::crypto::kdf::Argon2Params;
        use sidvault_core::rng::TestRng;
        use sidvault_core::UnlockedVault;

        let mut rng = TestRng::new(7);
        let params = Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        };
        let (mut coffre, _) =
            UnlockedVault::create(MDP_DE_TEST.as_bytes(), CLE_DE_TEST, params, 0, &mut rng)
                .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        crate::store::write_vault_atomically(paths, &octets, 1_700_000_000_000).unwrap();
    }

    /// **La propriété que la mission exige, et la seule qui fasse de cette
    /// limitation une limitation** : refermer la fenêtre et la redemander ne
    /// remet pas le compteur à zéro. Le compteur vit dans l'acteur, qui survit à
    /// toutes les fenêtres.
    ///
    /// Quatre sessions de fenêtre, une horloge injectée, aucune attente réelle :
    ///
    /// 1. deux mauvais mots de passe, puis la fenêtre est fermée ;
    /// 2. deux mauvais de plus dans une **nouvelle** fenêtre : le quatrième
    ///    échec — le deuxième de cette fenêtre-ci — arme la temporisation, ce
    ///    qui ne pourrait pas arriver si la fermeture avait effacé le compteur ;
    /// 3. le **bon** mot de passe, encore dans l'attente : non évalué ;
    /// 4. l'horloge avance de l'attente, le bon mot de passe ouvre le coffre.
    #[tokio::test(flavor = "multi_thread")]
    async fn refermer_la_fenetre_ne_remet_pas_le_compteur_a_zero() {
        use crate::actor::{self, ActorConfig};
        use crate::clock::TestClock;
        use crate::idle::TestIdleSource;
        use crate::store::VaultPaths;
        use crate::throttle::{ATTENTE_INITIALE_MS, TENTATIVES_LIBRES};

        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());
        ecrire_un_coffre(&paths);

        let horloge = TestClock::new(1_700_000_000_000);
        let acteur = actor::spawn(
            ActorConfig {
                paths,
                idle_timeout_ms: 600_000,
                manifest_mode: sidvault_proto::ManifestMode::Development,
            },
            Arc::new(horloge.clone()),
            Arc::new(TestIdleSource::new(0)),
            Duration::from_secs(3_600),
        );

        let issues = Arc::new(Mutex::new(Vec::new()));
        // Il faut un échec de plus que les essais libres pour armer l'attente.
        // Les deux premiers ont lieu dans la session 1, les suivants dans la
        // session 2 : c'est la traversée de la fermeture qui est mesurée ici, et
        // le compte se déduit de la politique plutôt que d'être écrit en dur.
        let echecs_necessaires = usize::try_from(TENTATIVES_LIBRES).unwrap() + 1;
        let faux: Vec<String> = (1..=echecs_necessaires)
            .map(|n| format!("faux-{n}"))
            .collect();
        let mut scenarios = std::collections::VecDeque::new();
        scenarios.push_back(faux[..2].to_vec());
        scenarios.push_back(faux[2..].to_vec());
        scenarios.push_back(vec![MDP_DE_TEST.to_owned()]);
        scenarios.push_back(vec![MDP_DE_TEST.to_owned()]);

        let prompt = UnlockPrompt::new(
            Arc::new(FenetreQuiTente {
                scenarios: Mutex::new(scenarios),
                issues: Arc::clone(&issues),
            }),
            Arc::new(ActorUnlockAttempt::new(
                acteur.clone(),
                tokio::runtime::Handle::current(),
            )),
            reglages(),
        );

        // Sessions 1 à 3 : la fenêtre s'ouvre, tente, se referme à chaque fois.
        for attendu in [
            PromptOutcome::Cancelled,
            PromptOutcome::Cancelled,
            PromptOutcome::Cancelled,
        ] {
            assert_eq!(prompt.open_or_focus().await.unwrap(), attendu);
        }

        // Session 4, après que l'horloge a consommé l'attente.
        horloge.advance_ms(ATTENTE_INITIALE_MS);
        assert_eq!(
            prompt.open_or_focus().await.unwrap(),
            PromptOutcome::Unlocked
        );

        let issues = verrou(&issues).clone();

        // Sessions 1 et 2 : tous les échecs libres sans attente, puis celui qui
        // arme l'attente — le compteur a bien traversé les fermetures.
        let mut attendues: Vec<AttemptOutcome> = vec![
            AttemptOutcome::Refused { retry_after_ms: 0 };
            usize::try_from(TENTATIVES_LIBRES).unwrap()
        ];
        attendues.push(AttemptOutcome::Refused {
            retry_after_ms: ATTENTE_INITIALE_MS,
        });
        // Session 3 : le bon mot de passe, non évalué.
        attendues.push(AttemptOutcome::Throttled {
            retry_after_ms: ATTENTE_INITIALE_MS,
        });
        // Session 4 : l'attente est écoulée, le coffre s'ouvre.
        attendues.push(AttemptOutcome::Unlocked);

        assert_eq!(issues, attendues, "issues observées : {issues:?}");
    }

    #[tokio::test]
    async fn une_session_close_permet_d_en_ouvrir_une_nouvelle() {
        let (prompt, ouvertures, _) = prompt(PromptOutcome::Cancelled, None);
        assert_eq!(
            prompt.open_or_focus().await.unwrap(),
            PromptOutcome::Cancelled
        );
        assert_eq!(
            prompt.open_or_focus().await.unwrap(),
            PromptOutcome::Cancelled
        );
        assert_eq!(ouvertures.load(Ordering::SeqCst), 2);
    }
}
