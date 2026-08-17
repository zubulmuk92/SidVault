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

use crate::actor::ActorHandle;
use crate::journal;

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

/// Tentative de déverrouillage, telle que la fenêtre l'invoque.
///
/// Le trait existe pour que la fenêtre ne connaisse ni l'acteur, ni le
/// protocole, ni la cryptographie : elle collecte, elle appelle, elle
/// affiche le verdict.
pub trait UnlockAttempt: Send + Sync + 'static {
    /// Tente le déverrouillage dans le processus de l'agent. `true` en cas de
    /// succès.
    ///
    /// L'implémentation ne doit **jamais** journaliser ni recopier ailleurs
    /// les deux valeurs reçues.
    fn try_unlock(&self, master_password: &str, keyfile: &[u8]) -> bool;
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
}

impl ActorUnlockAttempt {
    /// Construit la tentative. `runtime` est la poignée du runtime dans
    /// lequel vit l'acteur : le thread de la fenêtre n'en fait pas partie,
    /// c'est ce qui rend `block_on` licite ci-dessous.
    pub fn new(actor: ActorHandle, runtime: tokio::runtime::Handle) -> Self {
        Self { actor, runtime }
    }
}

impl UnlockAttempt for ActorUnlockAttempt {
    fn try_unlock(&self, master_password: &str, keyfile: &[u8]) -> bool {
        // La classe annoncée est `Terminal` : cette requête ne vient pas du
        // pipe, elle vient de la surface native de l'agent, qui est la
        // référence même de ce que `Terminal` désigne — un point de saisie
        // qui ne linke aucun moteur de rendu web (`docs/design.md` §7.1).
        // Elle ne sert d'ailleurs qu'à `Lock` dans l'acteur ; la table
        // d'autorisation, elle, a déjà été appliquée au message
        // `RequestUnlockWindow` reçu du client.
        let requete = Request::Unlock(UnlockArgs {
            master_password: SecretText::new(master_password.to_owned()),
            keyfile: SecretBlob::new(keyfile.to_vec()),
        });
        let reponse = self.runtime.block_on(self.actor.request(
            TrustClass::Terminal,
            requete,
            CORRELATION_FENETRE,
        ));
        matches!(reponse, Response::Unlocked)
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
        fn try_unlock(&self, _master_password: &str, _keyfile: &[u8]) -> bool {
            false
        }
    }

    fn reglages() -> PromptSettings {
        PromptSettings {
            keyfile_default: PathBuf::from(r"C:\rien\vault.keyfile"),
            inactivity_timeout: Duration::from_secs(1),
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
