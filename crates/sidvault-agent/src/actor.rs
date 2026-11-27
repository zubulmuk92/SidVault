//! L'acteur : seul détenteur de l'état mutable de l'agent.
//!
//! `docs/j2a-spec.md` §4.4 : un seul acteur possède l'état mutable (état de
//! verrouillage + coffre éventuel). Toute mutation transite par lui, en
//! FIFO, ce qui exclut par construction toute écriture déchirée. Les
//! connexions (`crate::dispatch`) ne détiennent jamais l'état elles-mêmes :
//! elles envoient une requête à l'acteur par [`ActorHandle::request`] et
//! attendent sa réponse.
//!
//! **Ce que l'acteur ne fait pas dans cette ossature.** Argon2id n'a besoin
//! d'être invoqué que par les messages différés (`CreateVault`, `AddKeyslot`,
//! `ChangeMasterPassword`) — `Unlock` relit les paramètres déjà présents
//! dans le keyslot du fichier, il n'en reçoit aucun. Cette ossature n'a donc
//! pas de profil Argon2 injecté (`docs/j2a-implementation-plan.md`, décision
//! 7) : rien ici n'appelle la dérivation calibrée, donc rien n'a besoin de
//! s'exécuter hors de la section critique de l'acteur pour cette raison —
//! voir le rapport de ce jalon.

use std::sync::Arc;
use std::time::Duration;

use sidvault_core::crypto::kdf::{self, Argon2Params};
use sidvault_core::keyslot::{Credentials, KeyslotKind};
use sidvault_core::model::{EntryId, EntryMeta, EntrySecret, TotpAlgorithm, TotpConfig};
use sidvault_core::rng::OsRng;
use sidvault_core::totp;
use sidvault_core::{LockedVault, UnlockedVault};
use sidvault_proto::message::{EntryDraft, EntrySecretDraft, RevealReason};
use sidvault_proto::response::{OriginMatch, RevealedSecret, SecretField, StatusInfo, TotpAnswer};
use sidvault_proto::{
    ErrorKind, ManifestMode, Request, Response, SecretText, TrustClass, VaultState,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::convert;
use crate::hello;
use crate::idle::{should_lock_for_idle, IdleSource};
use crate::journal;
use crate::lock::{transition, Effect, LockEvent};
use crate::origin;
use crate::store::{self, VaultPaths};
use crate::throttle::{ThrottleVerdict, UnlockThrottle};
use crate::totp_uri;

// Le champ `RevealArgs::reason` (`docs/j2a-spec.md` §10 point 7) est désormais
// exploité : toute révélation entre au journal avec son motif, son entrée et
// son issue — jamais sa valeur (`crate::journal::reveal_decision`).

/// Configuration figée de l'acteur.
pub struct ActorConfig {
    /// Chemins de fichier résolus.
    pub paths: VaultPaths,
    /// Seuil d'inactivité en état déverrouillé, en millisecondes.
    /// `docs/j2a-spec.md` §2.6 : 600 000 ms (10 min) par défaut. Aucune
    /// configuration externe dans cette ossature — `config.toml` est
    /// explicitement hors périmètre — la valeur est un paramètre du binaire
    /// (voir `crate::run`), jamais lue d'un fichier.
    pub idle_timeout_ms: u64,
    /// Origine du manifeste d'empreintes, relayée par `Status`.
    pub manifest_mode: ManifestMode,
}

/// Message envoyé à l'acteur.
///
/// **Variantes de tailles très inégales, et c'est assumé.** `Client` porte une
/// `Request` entière (quelques centaines d'octets), `UnlockDelay` un canal de
/// réponse (huit). Mettre la requête dans une `Box` pour égaliser ajouterait une
/// allocation par requête cliente — sur le chemin le plus chaud de l'agent —
/// afin d'économiser un espace que rien ne réclame : cette énumération n'est
/// jamais rangée dans une collection, elle transite par un canal borné à
/// soixante-quatre messages, soit une vingtaine de kilo-octets au pire.
#[allow(clippy::large_enum_variant)]
enum ActorMessage {
    Client {
        class: TrustClass,
        request: Request,
        correlation_id: u64,
        reply: oneshot::Sender<Response>,
    },
    /// Combien de temps reste-t-il avant qu'une tentative de déverrouillage
    /// soit acceptée ?
    ///
    /// **Interne à l'agent, jamais un message du protocole**, et la distinction
    /// est le fond du sujet. Sur le fil, une tentative refusée par la
    /// temporisation est indistinguable d'un mot de passe faux
    /// (`ErrorKind::InvalidCredentials`) : dire au demandeur combien de temps il
    /// doit attendre lui apprendrait qu'il a atteint la limite, donc l'aiderait
    /// à la contourner. La fenêtre native de l'agent, elle, n'est pas un
    /// demandeur distant : c'est le propriétaire du coffre devant son écran, et
    /// lui doit savoir combien de temps patienter, sans quoi la limite se
    /// présente à lui comme une panne.
    UnlockDelay { reply: oneshot::Sender<i64> },
    /// Heure de l'agent, pour que l'expiration Hello se juge à la même
    /// horloge que tout le reste (et à l'horloge de test dans les tests).
    Horloge { reply: oneshot::Sender<i64> },
    /// Les trois messages Hello sont **internes**, comme `UnlockDelay` : le
    /// secret qu'ils portent ne vient jamais d'un client et n'en rejoint
    /// jamais un (`crate::hello`).
    ActiverHello {
        label_id: u64,
        secret: Zeroizing<[u8; 32]>,
        remplace: Option<u64>,
        reply: oneshot::Sender<Result<(), ErrorKind>>,
    },
    DesactiverHello {
        label_id: Option<u64>,
        reply: oneshot::Sender<Result<(), ErrorKind>>,
    },
    DeverrouillerHello {
        secret: Zeroizing<[u8; 32]>,
        expire_ms: i64,
        reply: oneshot::Sender<IssueHello>,
    },
}

/// Issue d'un déverrouillage par un secret Hello déjà descellé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueHello {
    /// Le coffre est ouvert.
    Deverrouille,
    /// Le délai est écoulé : le mot de passe est requis.
    Expire,
    /// Le secret n'ouvre aucun keyslot (option désactivée entre-temps, ou
    /// fichier falsifié).
    Refuse,
}

/// Poignée légère vers l'acteur, `Clone`-able, utilisée par chaque tâche de
/// connexion.
#[derive(Clone)]
pub struct ActorHandle {
    tx: mpsc::Sender<ActorMessage>,
    state_tx: broadcast::Sender<VaultState>,
}

impl ActorHandle {
    /// Envoie une requête déjà autorisée par la classe de connexion, et
    /// attend la réponse de l'acteur.
    ///
    /// `correlation_id` ne sert qu'au journal local en cas d'erreur interne
    /// — jamais renvoyé au client par ce chemin, jamais utilisé pour une
    /// décision métier.
    pub async fn request(
        &self,
        class: TrustClass,
        request: Request,
        correlation_id: u64,
    ) -> Response {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ActorMessage::Client {
                class,
                request,
                correlation_id,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Response::Error(ErrorKind::Internal);
        }
        reply_rx
            .await
            .unwrap_or(Response::Error(ErrorKind::Internal))
    }

    /// Millisecondes restant avant qu'une tentative de déverrouillage soit
    /// acceptée, `0` si elle l'est déjà.
    ///
    /// Réservé aux **surfaces natives de l'agent** — la fenêtre de
    /// déverrouillage, qui doit pouvoir dire au propriétaire du coffre combien
    /// de temps patienter. Ne correspond à aucun message du protocole : voir
    /// [`ActorMessage::UnlockDelay`].
    ///
    /// `0` en cas d'acteur disparu : sans acteur, il n'y a plus de
    /// déverrouillage possible du tout, et annoncer une attente serait plus
    /// trompeur que de n'en annoncer aucune.
    pub async fn unlock_delay_ms(&self) -> i64 {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ActorMessage::UnlockDelay { reply: reply_tx })
            .await
            .is_err()
        {
            return 0;
        }
        reply_rx.await.unwrap_or(0)
    }

    async fn demander<T>(
        &self,
        construire: impl FnOnce(oneshot::Sender<T>) -> ActorMessage,
        si_absent: T,
    ) -> T {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(construire(reply_tx)).await.is_err() {
            return si_absent;
        }
        reply_rx.await.unwrap_or(si_absent)
    }

    /// Heure courante de l'agent, en millisecondes.
    pub async fn now_ms(&self) -> i64 {
        self.demander(|reply| ActorMessage::Horloge { reply }, 0)
            .await
    }

    /// Inscrit un keyslot Hello pour `label_id` et réécrit le coffre, en
    /// retirant d'abord ceux de `remplace`. Coffre déverrouillé requis.
    pub async fn activer_hello(
        &self,
        label_id: u64,
        secret: Zeroizing<[u8; 32]>,
        remplace: Option<u64>,
    ) -> Result<(), ErrorKind> {
        self.demander(
            |reply| ActorMessage::ActiverHello {
                label_id,
                secret,
                remplace,
                reply,
            },
            Err(ErrorKind::Internal),
        )
        .await
    }

    /// Retire les keyslots Hello de `label_id`, ou tous si `None`, et réécrit
    /// le coffre. Coffre déverrouillé requis.
    pub async fn desactiver_hello(&self, label_id: Option<u64>) -> Result<(), ErrorKind> {
        self.demander(
            |reply| ActorMessage::DesactiverHello { label_id, reply },
            Err(ErrorKind::Internal),
        )
        .await
    }

    /// Ouvre le coffre par un secret Hello descellé, si son échéance scellée
    /// n'est pas passée.
    pub async fn deverrouiller_hello(
        &self,
        secret: Zeroizing<[u8; 32]>,
        expire_ms: i64,
    ) -> IssueHello {
        self.demander(
            |reply| ActorMessage::DeverrouillerHello {
                secret,
                expire_ms,
                reply,
            },
            IssueHello::Refuse,
        )
        .await
    }

    /// S'abonne à la diffusion `StateChanged` (`docs/j2a-spec.md` §5.2.1).
    /// Être connecté suffit : aucun message d'abonnement séparé.
    pub fn subscribe_events(&self) -> broadcast::Receiver<VaultState> {
        self.state_tx.subscribe()
    }

    /// État courant, pour les tests qui veulent observer sans passer par une
    /// requête `Status` complète.
    pub async fn current_state_via_status(&self) -> VaultState {
        match self.request(TrustClass::Terminal, Request::Status, 0).await {
            Response::Status(info) => info.state,
            _ => unreachable!("Status est toujours servi, dans tout état"),
        }
    }
}

/// Nom journalisable du motif déclaré par une révélation.
///
/// Traduit l'ensemble clos de `RevealReason` en constantes du code plutôt que de
/// confier au journal la sortie `Debug` d'un type du protocole : ce que le
/// journal écrit reste ainsi une valeur choisie ici, indépendante de la façon
/// dont `sidvault-proto` se formate.
fn nom_motif(motif: RevealReason) -> &'static str {
    match motif {
        RevealReason::ManualFallback => "repli manuel",
        RevealReason::Autofill => "remplissage",
        RevealReason::Copy => "copie",
        RevealReason::Display => "affichage",
    }
}

/// Nom journalisable d'une classe de confiance.
///
/// Même raison que [`nom_motif`] : le journal écrit une valeur choisie ici, pas
/// la sortie `Debug` d'un type du protocole ni une chaîne destinée au manifeste
/// d'empreintes — deux choses qui peuvent changer pour leurs propres raisons.
fn nom_classe(classe: TrustClass) -> &'static str {
    match classe {
        TrustClass::Terminal => "Terminal",
        TrustClass::Renderer => "Renderer",
        TrustClass::Browser => "Browser",
    }
}

/// Classe une entrée contre une origine déclarée déjà analysée, pour
/// `handle_list_entries` : `Exact` si l'une de ses URLs a exactement cette
/// origine, `Neighbor` si aucune n'est exacte mais qu'au moins une est
/// apparentée (`origin::est_voisine`), `None` si aucune des deux.
///
/// **Une entrée exacte n'est jamais aussi rapportée comme voisine** — le même
/// choix que `classerEntrees` (`extension/src/commun/origine.js`), qui écarte
/// `correspondExactement` avant de tenter `estVoisine`. Une URL illisible
/// parmi plusieurs est ignorée plutôt que fatale, comme dans `origin::verdict`.
fn classer_par_origine(declaree: &origin::Origin, urls: &[String]) -> Option<OriginMatch> {
    let mut voisine = false;
    for url in urls {
        let Some(stockee) = origin::parse_stored_url_origin(url) else {
            continue;
        };
        if stockee == *declaree {
            return Some(OriginMatch::Exact);
        }
        if !voisine && origin::est_voisine(declaree, &stockee) {
            voisine = true;
        }
    }
    if voisine {
        Some(OriginMatch::Neighbor)
    } else {
        None
    }
}

struct Actor {
    paths: VaultPaths,
    manifest_mode: ManifestMode,
    idle_timeout_ms: u64,
    clock: Arc<dyn Clock>,
    idle_source: Arc<dyn IdleSource>,
    lock_state: VaultState,
    vault_bytes: Option<Vec<u8>>,
    unlocked: Option<UnlockedVault>,
    /// Limitation de débit des tentatives de déverrouillage
    /// (`crate::throttle`).
    ///
    /// **Ici, et nulle part ailleurs.** L'acteur survit à toutes les fenêtres
    /// de déverrouillage, à toutes les connexions et à tous les verrouillages :
    /// c'est la seule place d'où un compteur ne peut pas être remis à zéro en
    /// refermant quelque chose. Il est partagé par les trois voies de
    /// déverrouillage — fenêtre native, icône de barre système, message
    /// `Unlock` du pipe — parce que ce sont trois portes sur la même serrure, et
    /// qu'en limiter une seule ne limiterait rien.
    unlock_throttle: UnlockThrottle,
}

impl Actor {
    fn new(config: ActorConfig, clock: Arc<dyn Clock>, idle_source: Arc<dyn IdleSource>) -> Self {
        let vault_bytes = if store::vault_exists(&config.paths) {
            store::read_vault_bytes(&config.paths).ok()
        } else {
            None
        };
        // T11 (`docs/j2a-spec.md` §3.3) : aucun chemin de démarrage ne
        // restaure un état déverrouillé. Un fichier présent mais illisible
        // (droits, disque défaillant) est traité comme absent plutôt que de
        // faire échouer tout le démarrage de l'agent pour une raison que
        // l'utilisateur ne peut pas corriger depuis le protocole.
        let lock_state = if vault_bytes.is_some() {
            VaultState::Locked
        } else {
            VaultState::NoVault
        };
        Self {
            paths: config.paths,
            manifest_mode: config.manifest_mode,
            idle_timeout_ms: config.idle_timeout_ms,
            clock,
            idle_source,
            lock_state,
            vault_bytes,
            unlocked: None,
            unlock_throttle: UnlockThrottle::new(),
        }
    }

    fn apply_event(&mut self, event: LockEvent, state_tx: &broadcast::Sender<VaultState>) {
        let (nouvel_etat, effets) = transition(self.lock_state, event);
        self.lock_state = nouvel_etat;
        for effet in effets {
            match effet {
                Effect::DestroyVault => {
                    // Remplace par `None` au bon instant plutôt qu'une
                    // sortie de portée différée (`docs/j2a-spec.md` §3.6) :
                    // le `Drop` de `UnlockedVault` (`sidvault-core`) efface
                    // ce qu'il peut au moment précis de cette affectation.
                    self.unlocked = None;
                }
                Effect::EmitStateChanged(etat) => {
                    // Aucun abonné n'est jamais une erreur : les clients ne
                    // se désabonnent jamais autrement qu'en se déconnectant.
                    let _ = state_tx.send(etat);
                }
            }
        }
    }

    fn check_idle(&mut self, state_tx: &broadcast::Sender<VaultState>) {
        if self.lock_state != VaultState::Unlocked {
            return;
        }
        let idle_ms = self.idle_source.idle_duration_ms();
        if should_lock_for_idle(idle_ms, self.idle_timeout_ms) {
            self.apply_event(LockEvent::IdleTimeout, state_tx);
        }
    }

    fn status(&self) -> StatusInfo {
        StatusInfo {
            state: self.lock_state,
            protocol_version: sidvault_proto::PROTOCOL_VERSION,
            manifest_mode: self.manifest_mode,
            // Vérifié en direct, pas déduit de `self.vault_bytes` : ce champ
            // ne reflète plus fidèlement l'état du disque une fois `Unlock`
            // capable de le rafraîchir en cours de vie du processus, et
            // `Status` doit dire vrai même sans qu'un déverrouillage n'ait
            // eu lieu depuis qu'un coffre a été créé après le démarrage de
            // l'agent.
            vault_present: store::vault_exists(&self.paths),
        }
    }

    /// Sert un `Unlock`, temporisation comprise.
    ///
    /// # Ordre des contrôles, et pourquoi celui-là
    ///
    /// 1. **un coffre existe-t-il ?** Sinon il n'y a rien à ouvrir, et refuser
    ///    ici n'apprend rien : `Status` dit déjà `vault_present` à tout le
    ///    monde ;
    /// 2. **la temporisation est-elle écoulée ?** Ce contrôle vient **avant**
    ///    toute dérivation de clé, et c'est le cœur de la limitation : un refus
    ///    ne coûte alors aucun Argon2id, donc l'attaquant ne fait même plus
    ///    travailler la machine. Une tentative refusée à ce stade **n'est pas
    ///    comptée comme un échec** — marteler la fenêtre ne repousse pas
    ///    l'échéance, sans quoi la temporisation deviendrait un verrou ;
    /// 3. **les identifiants ouvrent-ils le coffre ?**
    ///
    /// # Ce que le demandeur apprend
    ///
    /// Rien de plus qu'avant : `InvalidCredentials` dans les deux cas de refus.
    /// Distinguer « mot de passe faux » de « trop de tentatives » indiquerait à
    /// un attaquant qu'il a atteint la limite — donc quand cesser d'essayer, et
    /// quand reprendre. Seul le journal local les distingue, à l'intention de qui
    /// peut déjà le lire, et la fenêtre native de l'agent l'apprend par un canal
    /// interne qui ne passe pas par le protocole
    /// (`ActorHandle::unlock_delay_ms`).
    fn handle_unlock(
        &mut self,
        args: sidvault_proto::message::UnlockArgs,
        correlation_id: u64,
        state_tx: &broadcast::Sender<VaultState>,
    ) -> Response {
        // 1. Le coffre existe-t-il ? Un simple test de présence, pas une
        //    lecture — l'ordre documenté ci-dessous reste inchangé.
        if !store::vault_exists(&self.paths) {
            return Response::Error(ErrorKind::NoVault);
        }

        // 2. La temporisation est-elle écoulée ? Toujours avant la lecture
        //    complète du fichier : un refus ici ne doit coûter ni dérivation
        //    Argon2id, ni le coût — minime, mais réel — de lire le fichier
        //    entier.
        let maintenant_ms = self.clock.now_ms();
        if let ThrottleVerdict::Temporisee { reste_ms } =
            self.unlock_throttle.verdict(maintenant_ms)
        {
            journal::unlock_attempt(
                correlation_id,
                "refusée sans dérivation : temporisation en cours",
                self.unlock_throttle.failures(),
                reste_ms,
            );
            return Response::Error(ErrorKind::InvalidCredentials);
        }

        // 3. Lecture **à jour** du fichier, pas la copie mise en cache au
        //    démarrage de l'agent : une écriture externe (fenêtre native de
        //    portefeuille, `change-mot-de-passe`, restauration d'une
        //    sauvegarde) doit devenir visible ici, sans redémarrer l'agent
        //    (`docs/conception/specs/2026-08-24-agent-relit-le-coffre-design.md`).
        //    Un échec de lecture au-delà de l'absence déjà écartée ci-dessus
        //    — permission refusée, disque défaillant — est traité comme un
        //    refus d'identifiants ordinaire : le demandeur n'apprend jamais
        //    la cause exacte d'un refus de déverrouillage, seul le journal
        //    local la porte.
        let bytes = match store::read_vault_bytes(&self.paths) {
            Ok(bytes) => bytes,
            Err(erreur) => {
                journal::error_correlated(
                    correlation_id,
                    &format!("Unlock : relecture du coffre impossible : {erreur}"),
                );
                journal::unlock_attempt(
                    correlation_id,
                    "refusée : relecture du coffre impossible",
                    self.unlock_throttle.failures(),
                    0,
                );
                return Response::Error(ErrorKind::InvalidCredentials);
            }
        };
        self.vault_bytes = Some(bytes.clone());

        let credentials = Credentials::PasswordKeyfile {
            password: args.master_password.expose().as_bytes(),
            keyfile: args.keyfile.expose(),
        };
        let resultat = LockedVault::parse(&bytes).and_then(|locked| locked.unlock(&credentials));
        match resultat {
            Ok(unlocked) => {
                self.unlocked = Some(unlocked);
                self.unlock_throttle.note_success();
                journal::unlock_attempt(correlation_id, "réussie", 0, 0);
                self.apply_event(LockEvent::UnlockSucceeded, state_tx);
                self.resceller_hello();
                Response::Unlocked
            }
            Err(erreur) => {
                self.unlock_throttle.note_failure(maintenant_ms);
                journal::unlock_attempt(
                    correlation_id,
                    "identifiants refusés",
                    self.unlock_throttle.failures(),
                    self.unlock_throttle.remaining_ms(maintenant_ms),
                );
                self.apply_event(LockEvent::AuthFailure, state_tx);
                // `docs/j2a-spec.md` §5.3 : le détail complet reste local,
                // indexé par l'identifiant de corrélation. Aucune variante
                // de `sidvault_core::Error` ne porte de secret.
                journal::error_correlated(correlation_id, &format!("échec Unlock : {erreur:?}"));
                Response::Error(ErrorKind::InvalidCredentials)
            }
        }
    }

    /// Sert un `ListEntries` : les métadonnées d'entrées, réduites par
    /// `folder`/`tag`/`search` comme toujours, et désormais aussi par
    /// `origin` pour un client `Browser`.
    ///
    /// # L'écart que cette fonction ferme
    ///
    /// Jusqu'ici ce message rendait toujours l'inventaire complet du coffre
    /// — après `folder`/`tag`/`search`, jamais par origine — à la classe
    /// `Browser`, qui triait elle-même côté extension
    /// (`extension/src/commun/origine.js::classerEntrees`,
    /// `docs/extension.md` §12). Rien de secret ne fuyait par ce chemin —
    /// `EntrySummary` n'en porte pas — mais titres, noms d'utilisateur et
    /// URLs de tout le coffre atteignaient le composant le moins fiable du
    /// système à chaque ouverture de la fenêtre. Le tri vit maintenant ici,
    /// exactement comme `docs/design.md` §7.1 l'exige déjà pour un
    /// remplissage.
    ///
    /// # Ce que la classe du demandeur décide
    ///
    /// Le même partage que `handle_totp` sur `TotpArgs::origin`, et pour la
    /// même raison : seul `Browser` a une page dont il peut honnêtement
    /// déclarer l'origine (`docs/j2a-spec.md` §5.2). Une origine déclarée par
    /// `Terminal` ou `Renderer` est donc **refusée**, jamais ignorée — voir la
    /// documentation de `handle_totp` pour pourquoi ignorer serait le choix
    /// plus permissif sans être plus utile.
    ///
    /// # Origine déclarée mais illisible
    ///
    /// Traitée comme « aucune entrée ne correspond », jamais comme « aucune
    /// restriction » : élargir le résultat au coffre entier sur une origine
    /// malformée ou hostile serait exactement le défaut que ce champ existe
    /// pour fermer.
    ///
    /// # Exact et voisin
    ///
    /// Une entrée dont au moins une URL a exactement l'origine déclarée
    /// reçoit `OriginMatch::Exact` ; à défaut, une entrée dont au moins une
    /// URL est apparentée (`origin::est_voisine`) reçoit `OriginMatch::Neighbor` ;
    /// toute autre entrée est simplement absente du résultat. Jamais les deux
    /// à la fois pour la même entrée — voir [`classer_par_origine`].
    fn handle_list_entries(
        &self,
        class: TrustClass,
        args: sidvault_proto::message::ListArgs,
        correlation_id: u64,
    ) -> Response {
        let Some(uv) = self.unlocked.as_ref() else {
            return Response::Error(ErrorKind::VaultLocked);
        };

        // Les classes sans page ne déclarent pas d'origine, et une origine
        // déclarée par elles est refusée plutôt qu'ignorée : voir la
        // documentation de cette fonction et celle de `handle_totp`.
        if class != TrustClass::Browser && !args.origin.is_empty() {
            journal::list_entries_decision(
                correlation_id,
                nom_classe(class),
                Some(&args.origin),
                0,
                0,
                "refusé : origine déclarée par une classe qui n'a pas de page",
            );
            return Response::Error(ErrorKind::ClientNotAllowed);
        }

        // `Some(None)` : origine déclarée mais illisible — aucune entrée
        // n'est exploitable, jamais « aucune restriction ». `Some(Some(_))` :
        // origine déclarée et lisible. `None` : non déclarée, comportement
        // inchangé.
        let origine: Option<Option<origin::Origin>> = if args.origin.is_empty() {
            None
        } else {
            Some(origin::parse_declared_origin(&args.origin))
        };

        let mut resultats = Vec::new();
        let mut total_apres_filtres = 0usize;
        for meta in uv.list() {
            if let Some(dossier) = &args.folder {
                if meta.folder.as_deref() != Some(dossier.as_str()) {
                    continue;
                }
            }
            if let Some(etiquette) = &args.tag {
                if !meta.tags.iter().any(|t| t == etiquette) {
                    continue;
                }
            }
            if let Some(recherche) = &args.search {
                let aiguille = recherche.to_lowercase();
                let correspond = meta.title.to_lowercase().contains(&aiguille)
                    || meta
                        .username
                        .as_deref()
                        .is_some_and(|u| u.to_lowercase().contains(&aiguille))
                    || meta
                        .urls
                        .iter()
                        .any(|u| u.to_lowercase().contains(&aiguille));
                if !correspond {
                    continue;
                }
            }
            total_apres_filtres += 1;

            let origin_match = match &origine {
                None => None,
                Some(None) => continue,
                Some(Some(declaree)) => match classer_par_origine(declaree, &meta.urls) {
                    Some(rapport) => Some(rapport),
                    None => continue,
                },
            };

            let has_totp = uv
                .reveal(&meta.id)
                .map(|s| s.totp.is_some())
                .unwrap_or(false);
            let mut sommaire = convert::entry_meta_to_summary(meta, has_totp);
            sommaire.origin_match = origin_match;
            resultats.push(sommaire);
        }

        if !args.origin.is_empty() {
            journal::list_entries_decision(
                correlation_id,
                nom_classe(class),
                Some(&args.origin),
                total_apres_filtres,
                resultats.len(),
                "servi",
            );
        }

        Response::Entries(resultats)
    }

    /// Remplace les keyslots Hello de `remplace` et de `label_id` par un
    /// keyslot neuf ouvert par `secret`, sans écrire le coffre.
    fn inscrire_hello(
        &mut self,
        label_id: u64,
        secret: &[u8; 32],
        remplace: Option<u64>,
    ) -> Result<(), ErrorKind> {
        let uv = self.unlocked.as_mut().ok_or(ErrorKind::VaultLocked)?;
        retirer_hello(uv, |label| label == label_id || Some(label) == remplace);
        // Les paramètres Argon2 sont exigés valides par la création d'un slot
        // mais ignorés pour `Hello`, qui dérive par HKDF : le minimum suffit.
        let argon2 = Argon2Params {
            m_kib: kdf::M_KIB_MIN,
            t: kdf::T_MIN,
            p: kdf::P_MIN,
        };
        uv.add_keyslot(&Credentials::Hello { secret }, argon2, label_id, &mut OsRng)
            .map_err(|erreur| {
                journal::warn(&format!("keyslot Hello refusé : {erreur:?}"));
                ErrorKind::Internal
            })
    }

    fn activer_hello(
        &mut self,
        label_id: u64,
        secret: &[u8; 32],
        remplace: Option<u64>,
    ) -> Result<(), ErrorKind> {
        self.inscrire_hello(label_id, secret, remplace)?;
        self.persist(0).map_err(|_| ErrorKind::Internal)
    }

    fn desactiver_hello(&mut self, label_id: Option<u64>) -> Result<(), ErrorKind> {
        let uv = self.unlocked.as_mut().ok_or(ErrorKind::VaultLocked)?;
        retirer_hello(uv, |label| label_id.is_none_or(|l| l == label));
        self.persist(0).map_err(|_| ErrorKind::Internal)
    }

    fn deverrouiller_hello(
        &mut self,
        secret: &[u8; 32],
        expire_ms: i64,
        state_tx: &broadcast::Sender<VaultState>,
    ) -> IssueHello {
        if self.unlocked.is_some() {
            return IssueHello::Deverrouille;
        }
        if expire_ms <= self.clock.now_ms() {
            journal::info("déverrouillage Hello refusé : délai écoulé, mot de passe requis");
            return IssueHello::Expire;
        }
        let ouvert = store::read_vault_bytes(&self.paths)
            .ok()
            .and_then(|bytes| {
                let locked = LockedVault::parse(&bytes).ok()?;
                let uv = locked.unlock(&Credentials::Hello { secret }).ok()?;
                Some((bytes, uv))
            });
        match ouvert {
            Some((bytes, uv)) => {
                self.vault_bytes = Some(bytes);
                self.unlocked = Some(uv);
                self.unlock_throttle.note_success();
                journal::unlock_attempt(CORRELATION_HELLO, "réussie par Windows Hello", 0, 0);
                self.apply_event(LockEvent::UnlockSucceeded, state_tx);
                IssueHello::Deverrouille
            }
            None => {
                journal::unlock_attempt(CORRELATION_HELLO, "secret Windows Hello refusé", 0, 0);
                IssueHello::Refuse
            }
        }
    }

    /// Après un déverrouillage **par mot de passe**, renouvelle le secret
    /// Hello et repousse son échéance. Sans invite (clé publique seule). Un
    /// échec n'empêche rien : Hello restera indisponible jusqu'au prochain
    /// mot de passe, qui retentera.
    fn resceller_hello(&mut self) {
        let Some(fichier) = hello::lire(&self.paths) else {
            return;
        };
        let label_id = fichier.label_id;
        let resultat = hello::nouveau_scellement(label_id, fichier.cle_publique, self.clock.now_ms())
            .map_err(|_| ErrorKind::Internal)
            .and_then(|(secret, neuf)| {
                self.activer_hello(label_id, &secret, None)?;
                hello::ecrire(&self.paths, &neuf).map_err(|_| ErrorKind::Internal)
            });
        if resultat.is_err() {
            journal::warn("rescellement Windows Hello impossible : Hello indisponible jusqu'au prochain mot de passe");
        }
    }

    fn handle_list_keyslots(&self) -> Response {
        let Some(uv) = self.unlocked.as_ref() else {
            return Response::Error(ErrorKind::VaultLocked);
        };
        Response::Keyslots(
            uv.keyslots()
                .iter()
                .map(convert::keyslot_info_to_summary)
                .collect(),
        )
    }

    /// Sert un `ExportVault` : copie le fichier coffre chiffré, octet pour
    /// octet, vers `args.destination` — jamais un déchiffrement, jamais une
    /// lecture du contenu.
    ///
    /// # État requis, et pourquoi ce n'est pas `Unlocked`
    ///
    /// `sidvault_proto::policy::required_state(RequestKind::ExportVault)`
    /// rend `RequiredState::Any`, donc `state_verdict` laisse toujours
    /// passer : c'est cette fonction, et elle seule, qui vérifie
    /// l'existence du fichier avant de copier quoi que ce soit.
    fn handle_export_vault(
        &self,
        args: sidvault_proto::message::ExportVaultArgs,
        correlation_id: u64,
    ) -> Response {
        if !store::vault_exists(&self.paths) {
            return Response::Error(ErrorKind::NoVault);
        }
        if crate::export::est_dans_la_racine_du_coffre(
            std::path::Path::new(&args.destination),
            &self.paths,
        ) {
            journal::error_correlated(
                correlation_id,
                "ExportVault : destination dans la racine du coffre, refusée",
            );
            return Response::Error(ErrorKind::Internal);
        }
        let bytes = match store::read_vault_bytes(&self.paths) {
            Ok(bytes) => bytes,
            Err(_) => {
                journal::error_correlated(correlation_id, "ExportVault : lecture du coffre");
                return Response::Error(ErrorKind::Internal);
            }
        };
        let destination = std::path::Path::new(&args.destination);
        match crate::export::export_bytes(destination, &bytes) {
            Ok(()) => Response::Ok,
            Err(_) => {
                journal::error_correlated(
                    correlation_id,
                    "ExportVault : écriture de la destination",
                );
                Response::Error(ErrorKind::Internal)
            }
        }
    }

    fn handle_reveal(
        &self,
        args: sidvault_proto::message::RevealArgs,
        correlation_id: u64,
    ) -> Response {
        let motif = nom_motif(args.reason);
        let Some(uv) = self.unlocked.as_ref() else {
            return Response::Error(ErrorKind::VaultLocked);
        };
        let Some(id) = convert::entry_id_from_hex(&args.id) else {
            journal::reveal_decision(
                correlation_id,
                "révélation",
                None,
                motif,
                "refusé : entrée inconnue",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let hex = convert::entry_id_to_hex(&id);
        let Ok(secret) = uv.reveal(&id) else {
            journal::reveal_decision(
                correlation_id,
                "révélation",
                Some(&hex),
                motif,
                "refusé : entrée illisible",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let valeur = match args.field {
            SecretField::Password => secret.password.clone(),
            SecretField::Note => secret.note.clone(),
            SecretField::TotpSeed => secret
                .totp
                .as_ref()
                .map(|t| data_encoding::BASE32_NOPAD.encode(&t.secret)),
            // **Refusé, et pas par omission.** `SecretField::TotpConfig` ne
            // nomme pas un champ stocké dans le corps de l'entrée : il nomme la
            // réponse de `RevealTotpConfig`, un autre message. Le servir ici
            // ouvrirait une seconde porte sur la graine, dont la classe de
            // confiance ne serait plus celle que `sidvault_proto::policy`
            // attache à `RevealTotpConfig` — donc un resserrement futur de
            // celle-ci serait contournable par ce chemin. Refusé comme un champ
            // que l'entrée ne porte pas, ce qui est exactement ce qu'il est.
            SecretField::TotpConfig => None,
        };
        match valeur {
            Some(v) => {
                journal::reveal_decision(correlation_id, "révélation", Some(&hex), motif, "servi");
                Response::Secret(RevealedSecret {
                    field: args.field,
                    value: SecretText::new(v),
                    // `RevealSecret` est nominatif, champ par champ : il ne rend
                    // que le champ demandé, jamais un second en prime.
                    username: None,
                })
            }
            None => {
                journal::reveal_decision(
                    correlation_id,
                    "révélation",
                    Some(&hex),
                    motif,
                    "refusé : champ absent de cette entrée",
                );
                Response::Error(ErrorKind::EntryNotFound)
            }
        }
    }

    /// Sert un `RevealTotpConfig` : la configuration complète d'un générateur
    /// TOTP existant, sous forme d'URI `otpauth://` (`crate::totp_uri`).
    ///
    /// # Pourquoi ce message existe
    ///
    /// Sans lui, les paramètres d'un générateur — nombre de chiffres, pas,
    /// fonction de condensation — ne sont lisibles par aucun message :
    /// `EntrySummary` n'expose qu'un booléen. Un client qui veut modifier le
    /// titre d'une entrée doit renvoyer tout son corps secret (`UpdateEntry`), et
    /// ne pouvant pas relire le générateur, il ne peut que l'effacer ou le
    /// réécrire aux valeurs par défaut de la RFC. Les deux clients livrés
    /// refusent donc l'édition plutôt que de la dégrader — ce message est ce qui
    /// leur manquait.
    ///
    /// # Ordre des contrôles
    ///
    /// L'autorisation de classe (`Terminal` et `Renderer` seulement) et l'état
    /// déverrouillé sont déjà tombés avant d'arriver ici, dans `crate::dispatch`
    /// et par la table du protocole. Restent : l'entrée existe-t-elle, porte-t-elle
    /// un générateur, et quelle étiquette lui donner. Chacune des trois issues
    /// est journalisée ; aucune ne fait entrer la graine dans le journal.
    fn handle_reveal_totp_config(
        &self,
        args: sidvault_proto::message::RevealTotpArgs,
        correlation_id: u64,
    ) -> Response {
        const MESSAGE: &str = "révélation de configuration TOTP";
        let motif = nom_motif(args.reason);
        let Some(uv) = self.unlocked.as_ref() else {
            return Response::Error(ErrorKind::VaultLocked);
        };
        let Some(id) = convert::entry_id_from_hex(&args.id) else {
            journal::reveal_decision(
                correlation_id,
                MESSAGE,
                None,
                motif,
                "refusé : entrée inconnue",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let hex = convert::entry_id_to_hex(&id);
        // Les métadonnées servent à l'étiquette de l'URI, et à rien d'autre :
        // elles sont lues avant le corps secret, donc un identifiant inconnu ne
        // déchiffre rien.
        let Some(meta) = uv.list().iter().find(|m| m.id == id) else {
            journal::reveal_decision(
                correlation_id,
                MESSAGE,
                Some(&hex),
                motif,
                "refusé : entrée inconnue",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let etiquette = totp_uri::etiquette(&meta.title, meta.username.as_deref());

        let Ok(secret) = uv.reveal(&id) else {
            journal::reveal_decision(
                correlation_id,
                MESSAGE,
                Some(&hex),
                motif,
                "refusé : entrée illisible",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let Some(config) = secret.totp.as_ref() else {
            // Même erreur qu'une entrée inconnue, comme pour `RevealSecret` sur
            // un champ absent : le demandeur sait déjà par `ListEntries` si
            // l'entrée porte un générateur (`has_totp`), donc rien ne se
            // divulgue ici.
            journal::reveal_decision(
                correlation_id,
                MESSAGE,
                Some(&hex),
                motif,
                "refusé : entrée sans générateur TOTP",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };

        journal::reveal_decision(correlation_id, MESSAGE, Some(&hex), motif, "servi");
        Response::Secret(RevealedSecret {
            field: SecretField::TotpConfig,
            value: SecretText::new(totp_uri::otpauth_uri(&etiquette, config)),
            // Ce message ne sert pas un remplissage : aucun nom d'utilisateur
            // n'accompagne la valeur, il est déjà dans `EntrySummary`.
            username: None,
        })
    }

    /// Sert un `FillCredential` : la moitié serveur du remplissage
    /// automatique.
    ///
    /// # Ordre des contrôles, et pourquoi celui-là
    ///
    /// L'autorisation de classe est déjà tombée avant d'arriver ici
    /// (`crate::dispatch` applique `sidvault_proto::policy` avant même de
    /// décoder les champs), et l'état déverrouillé est exigé par la même
    /// table. Restent trois contrôles, dans cet ordre :
    ///
    /// 1. l'identifiant désigne-t-il une entrée existante ?
    /// 2. l'origine déclarée autorise-t-elle cette entrée
    ///    (`crate::origin`) ?
    /// 3. l'entrée porte-t-elle un mot de passe ?
    ///
    /// La règle d'origine est évaluée **avant** toute lecture du corps secret
    /// de l'entrée : un refus d'origine n'a donc jamais déchiffré le moindre
    /// mot de passe, et ne peut pas en laisser une copie derrière lui.
    ///
    /// # Ce que le demandeur apprend d'un refus
    ///
    /// Un identifiant inconnu rend `EntryNotFound` ; un refus d'origine rend
    /// `ClientNotAllowed`, et les **quatre** raisons de refus d'origine y sont
    /// indistinguables entre elles — une page hostile ne cartographie donc pas
    /// la règle par essais successifs. Seul le journal local les distingue, à
    /// l'intention de qui peut déjà le lire.
    ///
    /// Distinguer en revanche « entrée inconnue » de « mauvaise origine » ne
    /// divulgue rien qu'un client de classe `Browser` ne sache déjà :
    /// `ListEntries` lui est ouvert et lui rend les titres, les noms
    /// d'utilisateur et les URLs — jamais un secret. Ce qui reste caché est le
    /// seul fait qui compte, et il l'est dans tous les cas.
    ///
    /// Le regroupement des refus d'origine sous `ClientNotAllowed` plutôt que
    /// sous une erreur propre est expliqué, avec son coût, à
    /// `sidvault_proto::ErrorKind::ClientNotAllowed`.
    fn handle_fill_credential(
        &self,
        args: sidvault_proto::message::FillArgs,
        correlation_id: u64,
    ) -> Response {
        let Some(uv) = self.unlocked.as_ref() else {
            return Response::Error(ErrorKind::VaultLocked);
        };
        let Some(id) = convert::entry_id_from_hex(&args.id) else {
            journal::fill_decision(correlation_id, &args.origin, "refusé : entrée inconnue");
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let Some(meta) = uv.list().iter().find(|m| m.id == id) else {
            journal::fill_decision(correlation_id, &args.origin, "refusé : entrée inconnue");
            return Response::Error(ErrorKind::EntryNotFound);
        };

        if let origin::FillVerdict::Refused(raison) =
            origin::verdict(&args.origin, &args.top_origin, &meta.urls)
        {
            journal::fill_decision(correlation_id, &args.origin, raison.as_str());
            return Response::Error(ErrorKind::ClientNotAllowed);
        }

        let nom_utilisateur = meta.username.clone();
        let Ok(secret) = uv.reveal(&id) else {
            journal::fill_decision(correlation_id, &args.origin, "refusé : entrée illisible");
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let Some(mot_de_passe) = secret.password.clone() else {
            journal::fill_decision(
                correlation_id,
                &args.origin,
                "refusé : entrée sans mot de passe",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };

        journal::fill_decision(correlation_id, &args.origin, "servi");
        Response::Secret(RevealedSecret {
            field: SecretField::Password,
            value: SecretText::new(mot_de_passe),
            username: nom_utilisateur,
        })
    }

    /// Sert un `TotpCode` : le second facteur, soumis aux **mêmes** règles
    /// d'origine que le mot de passe pour un client `Browser`
    /// (`docs/design.md` §6.2 point 6).
    ///
    /// # L'asymétrie que cette fonction ferme
    ///
    /// Ce message ne portait qu'un identifiant d'entrée, n'appliquait aucun
    /// contrôle d'origine, et reste ouvert aux trois classes. Or `ListEntries`
    /// est lui aussi ouvert à `Browser`, et c'est de là que viennent les
    /// identifiants : un client de cette classe — extension compromise, ou
    /// programme local empruntant le chemin du député embrouillé
    /// (`docs/design.md` §5.2) — pouvait énumérer le coffre puis réclamer le code
    /// **vivant** de chaque entrée, en continu. La graine était bien protégée
    /// (`RevealTotpConfig` est fermé à `Browser`), mais **c'est le code, et non
    /// la graine, qui sert à se connecter** : protéger l'une en distribuant
    /// l'autre revenait à verrouiller la porte en laissant les clés sur le
    /// palier.
    ///
    /// # Ce que la classe du demandeur décide, et ce qu'elle ne décide pas
    ///
    /// | Classe | Origines déclarées | Traitement |
    /// |---|---|---|
    /// | `Browser` | obligatoires | `crate::origin::verdict`, les sept mêmes règles que le remplissage |
    /// | `Terminal`, `Renderer` | **interdites** | servi si les deux champs sont vides, refusé sinon |
    ///
    /// `Terminal` et `Renderer` sont les surfaces qui montrent le coffre à son
    /// propriétaire : elles n'ont aucune page dont elles pourraient honnêtement
    /// déclarer l'origine, et `docs/j2a-spec.md` §5.2 tient une origine venue
    /// d'elles pour **interdite**, non pour facultative. Une origine qu'elles
    /// déclareraient est donc **refusée**, jamais ignorée. Ignorer serait plus
    /// permissif sans être plus utile : cela ferait d'un même champ une valeur
    /// tantôt lue tantôt jetée selon le demandeur, donc une valeur qu'un
    /// remaniement futur pourrait recommencer à honorer sans que rien ne le
    /// signale. Refuser, à l'inverse, ne peut jamais accorder quoi que ce soit,
    /// et fait apparaître au grand jour le client qui se trompe. Sur le chemin du
    /// remplissage, la même interdiction est appliquée par la table
    /// d'autorisation, qui ferme `FillCredential` à ces deux classes ; ici le
    /// message doit rester ouvert, donc l'interdiction se dit à la main.
    ///
    /// # Ordre des contrôles, et pourquoi celui-là
    ///
    /// Le même que `handle_fill_credential`, à la ligne de classe près :
    ///
    /// 1. l'origine déclarée est-elle admissible pour cette classe ?
    /// 2. l'identifiant désigne-t-il une entrée existante ?
    /// 3. pour `Browser`, l'origine autorise-t-elle cette entrée ?
    /// 4. l'entrée porte-t-elle un générateur, et calcule-t-il ?
    ///
    /// Le verdict d'origine précède donc toute lecture du corps secret : un refus
    /// n'a jamais déchiffré la moindre graine, et ne peut pas en laisser une
    /// copie derrière lui.
    ///
    /// # Ce que le demandeur apprend d'un refus
    ///
    /// Exactement ce qu'il apprend d'un remplissage refusé : `ClientNotAllowed`
    /// pour tous les refus d'origine confondus, `EntryNotFound` pour une entrée
    /// inconnue ou sans générateur. Seul le journal local les distingue, et il n'y
    /// entre ni code ni graine (`crate::journal::totp_decision`).
    fn handle_totp(
        &self,
        class: TrustClass,
        args: sidvault_proto::message::TotpArgs,
        correlation_id: u64,
    ) -> Response {
        let classe = nom_classe(class);
        // Une chaîne vide veut dire « non déclarée », jamais « la même que
        // l'autre » : c'est la leçon déjà tirée sur `FillArgs::top_origin`, et
        // combler ici ferait de l'omission le contournement que ces champs
        // existent pour fermer.
        let origines = if args.origin.is_empty() && args.top_origin.is_empty() {
            None
        } else {
            Some((args.origin.as_str(), args.top_origin.as_str()))
        };

        let Some(uv) = self.unlocked.as_ref() else {
            return Response::Error(ErrorKind::VaultLocked);
        };

        // Les classes sans page ne déclarent pas d'origine, et une origine
        // déclarée par elles est refusée plutôt qu'ignorée : voir la
        // documentation de cette fonction.
        if class != TrustClass::Browser && origines.is_some() {
            journal::totp_decision(
                correlation_id,
                classe,
                origines,
                None,
                "refusé : origine déclarée par une classe qui n'a pas de page",
            );
            return Response::Error(ErrorKind::ClientNotAllowed);
        }

        let Some(id) = convert::entry_id_from_hex(&args.id) else {
            journal::totp_decision(
                correlation_id,
                classe,
                origines,
                None,
                "refusé : entrée inconnue",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let hex = convert::entry_id_to_hex(&id);
        // Les métadonnées avant le corps secret : elles portent les URLs contre
        // lesquelles l'origine se compare, et un identifiant inconnu ne déchiffre
        // donc rien.
        let Some(meta) = uv.list().iter().find(|m| m.id == id) else {
            journal::totp_decision(
                correlation_id,
                classe,
                origines,
                Some(&hex),
                "refusé : entrée inconnue",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };

        // La symétrie avec `handle_fill_credential` : le **même** verdict, sur
        // les **mêmes** entrées. Un client `Browser` qui ne déclare aucune
        // origine tombe ici sur `UnreadableOrigin` — refusé, comme il doit
        // l'être, sans qu'aucun cas particulier n'ait à l'énoncer.
        if class == TrustClass::Browser {
            if let origin::FillVerdict::Refused(raison) =
                origin::verdict(&args.origin, &args.top_origin, &meta.urls)
            {
                journal::totp_decision(
                    correlation_id,
                    classe,
                    origines,
                    Some(&hex),
                    raison.as_str(),
                );
                return Response::Error(ErrorKind::ClientNotAllowed);
            }
        }

        let Ok(secret) = uv.reveal(&id) else {
            journal::totp_decision(
                correlation_id,
                classe,
                origines,
                Some(&hex),
                "refusé : entrée illisible",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let Some(config) = secret.totp.clone() else {
            journal::totp_decision(
                correlation_id,
                classe,
                origines,
                Some(&hex),
                "refusé : entrée sans générateur TOTP",
            );
            return Response::Error(ErrorKind::EntryNotFound);
        };
        let maintenant_s = self.clock.now_ms() / 1000;
        match (
            totp::totp_code(&config, maintenant_s),
            totp::seconds_remaining(&config, maintenant_s),
        ) {
            (Ok(code), Ok(seconds_remaining)) => {
                journal::totp_decision(correlation_id, classe, origines, Some(&hex), "servi");
                Response::Totp(TotpAnswer {
                    code,
                    seconds_remaining,
                })
            }
            _ => {
                journal::totp_decision(
                    correlation_id,
                    classe,
                    origines,
                    Some(&hex),
                    "refusé : paramètres de générateur invalides",
                );
                Response::Error(ErrorKind::InvalidGeneratorParams)
            }
        }
    }

    fn handle_generate_password(
        &self,
        args: sidvault_proto::message::GeneratePasswordArgs,
    ) -> Response {
        use sidvault_core::generator::{generate_password, PasswordPolicy};
        let policy = PasswordPolicy {
            length: args.length as usize,
            lowercase: args.lowercase,
            uppercase: args.uppercase,
            digits: args.digits,
            symbols: args.symbols,
            exclude_ambiguous: args.exclude_ambiguous,
        };
        match generate_password(&policy, &mut OsRng) {
            Ok(mot_de_passe) => Response::Generated(SecretText::new(mot_de_passe.to_string())),
            Err(_) => Response::Error(ErrorKind::InvalidGeneratorParams),
        }
    }

    fn handle_generate_passphrase(
        &self,
        args: sidvault_proto::message::GeneratePassphraseArgs,
    ) -> Response {
        use sidvault_core::generator::{generate_passphrase, PassphrasePolicy};
        let policy = PassphrasePolicy {
            word_count: args.word_count as usize,
            separator: args.separator,
            capitalize: args.capitalize,
            append_digit: args.append_digit,
        };
        match generate_passphrase(&policy, &mut OsRng) {
            Ok(phrase) => Response::Generated(SecretText::new(phrase.to_string())),
            Err(_) => Response::Error(ErrorKind::InvalidGeneratorParams),
        }
    }

    fn build_entry_secret(draft: &EntrySecretDraft) -> Result<EntrySecret, ErrorKind> {
        let totp = match &draft.totp {
            None => None,
            Some(brouillon) => {
                let algorithm = match brouillon.algorithm.to_lowercase().as_str() {
                    "sha1" => TotpAlgorithm::Sha1,
                    "sha256" => TotpAlgorithm::Sha256,
                    "sha512" => TotpAlgorithm::Sha512,
                    _ => return Err(ErrorKind::InvalidGeneratorParams),
                };
                let secret = totp::decode_base32_secret(brouillon.secret_base32.expose())
                    .map_err(|_| ErrorKind::InvalidGeneratorParams)?;
                Some(TotpConfig {
                    secret: secret.to_vec(),
                    digits: brouillon.digits,
                    period_secs: brouillon.period_secs,
                    algorithm,
                })
            }
        };
        Ok(EntrySecret {
            password: draft.password.as_ref().map(|s| s.expose().to_owned()),
            note: draft.note.as_ref().map(|s| s.expose().to_owned()),
            totp,
        })
    }

    fn persist(&mut self, correlation_id: u64) -> Result<(), Response> {
        let Some(uv) = self.unlocked.as_mut() else {
            return Err(Response::Error(ErrorKind::VaultLocked));
        };
        let bytes = uv.serialize(&mut OsRng).map_err(|erreur| {
            journal::error_correlated(
                correlation_id,
                &format!("échec de sérialisation : {erreur:?}"),
            );
            Response::Error(ErrorKind::Internal)
        })?;
        store::write_vault_atomically(&self.paths, &bytes, self.clock.now_ms()).map_err(
            |erreur| {
                journal::error_correlated(
                    correlation_id,
                    &format!("échec d'écriture disque : {erreur}"),
                );
                Response::Error(ErrorKind::Internal)
            },
        )?;
        self.vault_bytes = Some(bytes);
        Ok(())
    }

    fn handle_upsert(
        &mut self,
        draft: EntryDraft,
        is_update: bool,
        correlation_id: u64,
    ) -> Response {
        let secret = match Self::build_entry_secret(&draft.secret) {
            Ok(s) => s,
            Err(e) => return Response::Error(e),
        };

        let (id, created_at) = if is_update {
            let Some(hex) = &draft.id else {
                return Response::Error(ErrorKind::EntryNotFound);
            };
            let Some(id) = convert::entry_id_from_hex(hex) else {
                return Response::Error(ErrorKind::EntryNotFound);
            };
            let Some(uv) = self.unlocked.as_ref() else {
                return Response::Error(ErrorKind::VaultLocked);
            };
            let Some(existante) = uv.list().iter().find(|m| m.id == id) else {
                return Response::Error(ErrorKind::EntryNotFound);
            };
            (id, existante.created_at)
        } else {
            let maintenant = self.clock.now_ms();
            (EntryId::generate(&mut OsRng), maintenant)
        };

        let maintenant = self.clock.now_ms();
        let meta = EntryMeta {
            id,
            kind: convert::entry_kind_from_wire(draft.kind),
            title: draft.title,
            urls: draft.urls,
            username: draft.username,
            folder: draft.folder,
            tags: draft.tags,
            created_at,
            updated_at: maintenant,
        };

        let Some(uv) = self.unlocked.as_mut() else {
            return Response::Error(ErrorKind::VaultLocked);
        };
        if uv.upsert(meta, &secret, maintenant, &mut OsRng).is_err() {
            return Response::Error(ErrorKind::Internal);
        }

        match self.persist(correlation_id) {
            Ok(()) => Response::EntrySaved {
                id: convert::entry_id_to_hex(&id),
            },
            Err(reponse) => reponse,
        }
    }

    fn handle_delete(
        &mut self,
        args: sidvault_proto::message::DeleteArgs,
        correlation_id: u64,
    ) -> Response {
        let Some(id) = convert::entry_id_from_hex(&args.id) else {
            return Response::Error(ErrorKind::EntryNotFound);
        };
        {
            let Some(uv) = self.unlocked.as_mut() else {
                return Response::Error(ErrorKind::VaultLocked);
            };
            if uv.remove(&id).is_err() {
                return Response::Error(ErrorKind::EntryNotFound);
            }
        }
        match self.persist(correlation_id) {
            Ok(()) => Response::Ok,
            Err(reponse) => reponse,
        }
    }

    fn dispatch_request(
        &mut self,
        class: TrustClass,
        request: Request,
        correlation_id: u64,
        state_tx: &broadcast::Sender<VaultState>,
    ) -> Response {
        match request {
            Request::Hello(_) => {
                unreachable!("Hello est traité avant l'acteur, voir crate::dispatch")
            }
            Request::Status => Response::Status(self.status()),
            Request::Lock => {
                self.apply_event(LockEvent::Lock { class }, state_tx);
                Response::Ok
            }
            Request::Unlock(args) => self.handle_unlock(args, correlation_id, state_tx),
            Request::ListEntries(args) => self.handle_list_entries(class, args, correlation_id),
            Request::ListKeyslots => self.handle_list_keyslots(),
            Request::RevealSecret(args) => self.handle_reveal(args, correlation_id),
            Request::RevealTotpConfig(args) => self.handle_reveal_totp_config(args, correlation_id),
            Request::TotpCode(args) => self.handle_totp(class, args, correlation_id),
            Request::GeneratePassword(args) => self.handle_generate_password(args),
            Request::GeneratePassphrase(args) => self.handle_generate_passphrase(args),
            Request::CreateEntry(draft) => self.handle_upsert(draft, false, correlation_id),
            Request::UpdateEntry(draft) => self.handle_upsert(draft, true, correlation_id),
            Request::DeleteEntry(args) => self.handle_delete(args, correlation_id),
            Request::FillCredential(args) => self.handle_fill_credential(args, correlation_id),
            // Même montage pour Hello : l'activation attend l'invite du
            // système, et la désactivation supprime une clé de ce même
            // fournisseur (`crate::hello::ServiceHello`).
            Request::RequestUnlockWindow | Request::EnableHello | Request::DisableHello => {
                // Intercepté par `crate::dispatch` avant d'atteindre
                // l'acteur, et c'est la raison même du montage : la fenêtre
                // native attend un geste humain, l'acteur ne doit rien
                // attendre — il continue de servir les autres clients
                // pendant tout ce temps (`crate::unlock_prompt`).
                //
                // Atteindre cette branche serait un défaut de câblage
                // interne, jamais une requête client malformée. Répondu
                // `Internal` plutôt que par une panique : ce processus
                // abandonne au premier `panic` (`docs/design.md` §8).
                journal::error_correlated(
                    correlation_id,
                    "message à intercepter (fenêtre native ou Hello) parvenu à l'acteur",
                );
                Response::Error(ErrorKind::Internal)
            }
            Request::ExportVault(args) => self.handle_export_vault(args, correlation_id),
        }
    }

    async fn run(
        mut self,
        mut rx: mpsc::Receiver<ActorMessage>,
        state_tx: broadcast::Sender<VaultState>,
        idle_check_period: Duration,
    ) {
        let mut ticker = tokio::time::interval(idle_check_period);
        // Le premier tick d'un `interval` tokio est immédiat : le consommer
        // avant la boucle évite un contrôle d'inactivité sans objet à
        // l'instant zéro, alors que l'agent vient tout juste de démarrer.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    self.check_idle(&state_tx);
                }
                message = rx.recv() => {
                    match message {
                        Some(ActorMessage::Client { class, request, correlation_id, reply }) => {
                            if matches!(request, Request::Hello(_)) {
                                let _ = reply.send(Response::Error(ErrorKind::Internal));
                                continue;
                            }
                            let reponse = self.dispatch_request(class, request, correlation_id, &state_tx);
                            let _ = reply.send(reponse);
                        }
                        Some(ActorMessage::UnlockDelay { reply }) => {
                            let reste = self.unlock_throttle.remaining_ms(self.clock.now_ms());
                            let _ = reply.send(reste);
                        }
                        Some(ActorMessage::Horloge { reply }) => {
                            let _ = reply.send(self.clock.now_ms());
                        }
                        Some(ActorMessage::ActiverHello { label_id, secret, remplace, reply }) => {
                            let _ = reply.send(self.activer_hello(label_id, &secret, remplace));
                        }
                        Some(ActorMessage::DesactiverHello { label_id, reply }) => {
                            let _ = reply.send(self.desactiver_hello(label_id));
                        }
                        Some(ActorMessage::DeverrouillerHello { secret, expire_ms, reply }) => {
                            let issue = self.deverrouiller_hello(&secret, expire_ms, &state_tx);
                            let _ = reply.send(issue);
                        }
                        None => break,
                    }
                }
            }
        }
    }
}

/// Identifiant de corrélation des lignes de journal d'un déverrouillage
/// Hello : il ne vient d'aucun client, comme ceux de la fenêtre native.
const CORRELATION_HELLO: u64 = u64::MAX - 1;

/// Retire du coffre les keyslots Hello dont le label satisfait `a_retirer`.
/// Parcours à rebours : chaque retrait décale les positions suivantes.
fn retirer_hello(uv: &mut UnlockedVault, a_retirer: impl Fn(u64) -> bool) {
    for info in uv.keyslots().iter().rev() {
        if info.kind == KeyslotKind::Hello && a_retirer(info.label_id) {
            // Un slot Hello ne compte jamais comme porte de secours : son
            // retrait ne peut pas laisser le coffre sans mot de passe.
            let _ = uv.remove_keyslot(info.index);
        }
    }
}

/// Démarre l'acteur sur une tâche tokio dédiée et renvoie une poignée pour
/// lui parler.
pub fn spawn(
    config: ActorConfig,
    clock: Arc<dyn Clock>,
    idle_source: Arc<dyn IdleSource>,
    idle_check_period: Duration,
) -> ActorHandle {
    let (tx, rx) = mpsc::channel(64);
    let (state_tx, _) = broadcast::channel(64);
    let acteur = Actor::new(config, clock, idle_source);
    let state_tx_tache = state_tx.clone();
    tokio::spawn(acteur.run(rx, state_tx_tache, idle_check_period));
    ActorHandle { tx, state_tx }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::idle::TestIdleSource;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;
    use sidvault_proto::message::{HelloArgs, UnlockArgs};
    use sidvault_proto::SecretBlob;

    const MDP: &[u8] = b"mot de passe de test pour l'acteur, assez long";
    const KEYFILE: &[u8] = &[0x22; 32];

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn ecrire_un_coffre(paths: &VaultPaths) {
        let mut rng = TestRng::new(1);
        let (mut coffre, _) = UnlockedVault::create(MDP, KEYFILE, params(), 0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        store::write_vault_atomically(paths, &octets, 1_700_000_000_000).unwrap();
    }

    fn spawn_pour_test(
        dir: &std::path::Path,
        idle_timeout_ms: u64,
    ) -> (ActorHandle, TestClock, TestIdleSource) {
        let paths = VaultPaths::at_root(dir.to_path_buf());
        let clock = TestClock::new(1_700_000_000_000);
        let idle = TestIdleSource::new(0);
        let handle = spawn(
            ActorConfig {
                paths,
                idle_timeout_ms,
                manifest_mode: ManifestMode::Development,
            },
            Arc::new(clock.clone()),
            Arc::new(idle.clone()),
            Duration::from_millis(20),
        );
        (handle, clock, idle)
    }

    #[tokio::test]
    async fn statut_sans_coffre() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _clock, _idle) = spawn_pour_test(dir.path(), 60_000);
        let reponse = handle
            .request(TrustClass::Terminal, Request::Status, 1)
            .await;
        match reponse {
            Response::Status(info) => {
                assert_eq!(info.state, VaultState::NoVault);
                assert!(!info.vault_present);
            }
            autre => panic!("réponse inattendue : {autre:?}"),
        }
    }

    #[tokio::test]
    async fn cycle_deverrouillage_liste_verrouillage() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, _clock, _idle) = spawn_pour_test(dir.path(), 60_000);

        assert_eq!(handle.current_state_via_status().await, VaultState::Locked);

        let requete = Request::Unlock(UnlockArgs {
            master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
            keyfile: SecretBlob::new(KEYFILE.to_vec()),
        });
        let reponse = handle.request(TrustClass::Terminal, requete, 2).await;
        assert_eq!(reponse, Response::Unlocked);
        assert_eq!(
            handle.current_state_via_status().await,
            VaultState::Unlocked
        );

        let liste = handle
            .request(
                TrustClass::Terminal,
                Request::ListEntries(sidvault_proto::message::ListArgs {
                    folder: None,
                    tag: None,
                    search: None,
                    origin: String::new(),
                }),
                3,
            )
            .await;
        assert_eq!(liste, Response::Entries(Vec::new()));

        let verrouille = handle.request(TrustClass::Terminal, Request::Lock, 4).await;
        assert_eq!(verrouille, Response::Ok);
        assert_eq!(handle.current_state_via_status().await, VaultState::Locked);

        let apres = handle
            .request(
                TrustClass::Terminal,
                Request::ListEntries(sidvault_proto::message::ListArgs {
                    folder: None,
                    tag: None,
                    search: None,
                    origin: String::new(),
                }),
                5,
            )
            .await;
        assert_eq!(apres, Response::Error(ErrorKind::VaultLocked));
    }

    #[tokio::test]
    async fn un_mauvais_mot_de_passe_est_refuse_sans_deverrouiller() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, _clock, _idle) = spawn_pour_test(dir.path(), 60_000);

        let requete = Request::Unlock(UnlockArgs {
            master_password: SecretText::new("mauvais mot de passe".to_owned()),
            keyfile: SecretBlob::new(KEYFILE.to_vec()),
        });
        let reponse = handle.request(TrustClass::Terminal, requete, 1).await;
        assert_eq!(reponse, Response::Error(ErrorKind::InvalidCredentials));
        assert_eq!(handle.current_state_via_status().await, VaultState::Locked);
    }

    /// Séquence de déverrouillage réussie, pour les tests qui ont besoin d'un
    /// coffre ouvert.
    fn requete_unlock(mot_de_passe: &str) -> Request {
        Request::Unlock(UnlockArgs {
            master_password: SecretText::new(mot_de_passe.to_owned()),
            keyfile: SecretBlob::new(KEYFILE.to_vec()),
        })
    }

    fn mdp() -> String {
        String::from_utf8(MDP.to_vec()).unwrap()
    }

    /// Crée une entrée portant un générateur TOTP aux trois valeurs non
    /// standard de l'exemple qui motive `RevealTotpConfig`, et rend son
    /// identifiant.
    async fn creer_entree_a_generateur(handle: &ActorHandle) -> String {
        use sidvault_proto::message::{EntryDraft, EntrySecretDraft, TotpDraft};
        use sidvault_proto::response::EntryKindWire;

        let brouillon = EntryDraft {
            id: None,
            kind: EntryKindWire::Login,
            title: "Banque".to_owned(),
            username: Some("moi".to_owned()),
            urls: Vec::new(),
            folder: None,
            tags: Vec::new(),
            secret: EntrySecretDraft {
                password: Some(SecretText::new("p4ss".to_owned())),
                note: None,
                totp: Some(TotpDraft {
                    secret_base32: SecretText::new("GEZDGNBVGY3TQOJQ".to_owned()),
                    digits: 8,
                    period_secs: 60,
                    algorithm: "SHA256".to_owned(),
                }),
            },
        };
        match handle
            .request(TrustClass::Terminal, Request::CreateEntry(brouillon), 10)
            .await
        {
            Response::EntrySaved { id } => id,
            autre => panic!("création inattendue : {autre:?}"),
        }
    }

    /// Le cas qui motive tout ce message : un générateur à huit chiffres, en
    /// SHA-256, sur soixante secondes, doit revenir avec **ses** valeurs. Une
    /// réponse aux valeurs par défaut de la RFC serait exactement le défaut que
    /// `RevealTotpConfig` répare.
    #[tokio::test]
    async fn la_configuration_totp_revient_avec_ses_trois_parametres() {
        use sidvault_proto::message::{RevealReason, RevealTotpArgs};
        use sidvault_proto::response::SecretField;

        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, _clock, _idle) = spawn_pour_test(dir.path(), 60_000);
        assert_eq!(
            handle
                .request(TrustClass::Terminal, requete_unlock(&mdp()), 1)
                .await,
            Response::Unlocked
        );
        let id = creer_entree_a_generateur(&handle).await;

        let reponse = handle
            .request(
                TrustClass::Terminal,
                Request::RevealTotpConfig(RevealTotpArgs {
                    id: id.clone(),
                    reason: RevealReason::Display,
                }),
                11,
            )
            .await;
        match reponse {
            Response::Secret(secret) => {
                assert_eq!(secret.field, SecretField::TotpConfig);
                assert_eq!(secret.username, None);
                assert_eq!(
                    secret.value.expose(),
                    "otpauth://totp/Banque:moi?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA256"
                );
            }
            autre => panic!("réponse inattendue : {autre:?}"),
        }

        // Et la graine seule reste servie par l'ancien message, inchangé : les
        // deux réponses coexistent, la nouvelle ne redéfinit pas l'ancienne.
        let graine = handle
            .request(
                TrustClass::Terminal,
                Request::RevealSecret(sidvault_proto::message::RevealArgs {
                    id: id.clone(),
                    field: SecretField::TotpSeed,
                    reason: RevealReason::Display,
                }),
                12,
            )
            .await;
        match graine {
            Response::Secret(secret) => {
                assert_eq!(secret.field, SecretField::TotpSeed);
                assert_eq!(secret.value.expose(), "GEZDGNBVGY3TQOJQ");
            }
            autre => panic!("réponse inattendue : {autre:?}"),
        }
    }

    /// `RevealSecret` ne doit **pas** servir `SecretField::TotpConfig` : ce champ
    /// nomme la réponse d'un autre message, dont la classe de confiance pourra
    /// un jour être resserrée. Le servir ici en ferait une seconde porte, hors
    /// de portée de ce resserrement.
    #[tokio::test]
    async fn la_revelation_ordinaire_refuse_le_champ_de_configuration() {
        use sidvault_proto::message::{RevealArgs, RevealReason};
        use sidvault_proto::response::SecretField;

        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, _clock, _idle) = spawn_pour_test(dir.path(), 60_000);
        assert_eq!(
            handle
                .request(TrustClass::Terminal, requete_unlock(&mdp()), 1)
                .await,
            Response::Unlocked
        );
        let id = creer_entree_a_generateur(&handle).await;

        let reponse = handle
            .request(
                TrustClass::Terminal,
                Request::RevealSecret(RevealArgs {
                    id,
                    field: SecretField::TotpConfig,
                    reason: RevealReason::Display,
                }),
                13,
            )
            .await;
        assert_eq!(reponse, Response::Error(ErrorKind::EntryNotFound));
    }

    /// Une entrée sans générateur et une entrée inexistante rendent la **même**
    /// erreur : le demandeur n'apprend rien de plus que ce que `ListEntries` lui
    /// dit déjà par `has_totp`.
    #[tokio::test]
    async fn une_entree_sans_generateur_et_une_entree_absente_sont_indistinguables() {
        use sidvault_proto::message::{RevealReason, RevealTotpArgs};

        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, _clock, _idle) = spawn_pour_test(dir.path(), 60_000);
        assert_eq!(
            handle
                .request(TrustClass::Terminal, requete_unlock(&mdp()), 1)
                .await,
            Response::Unlocked
        );

        for identifiant in [
            // Entrée absente, identifiant bien formé.
            "0102030405060708090a0b0c0d0e0f10".to_owned(),
            // Identifiant qui n'est même pas de l'hexadécimal.
            "pas-un-identifiant".to_owned(),
        ] {
            let reponse = handle
                .request(
                    TrustClass::Terminal,
                    Request::RevealTotpConfig(RevealTotpArgs {
                        id: identifiant.clone(),
                        reason: RevealReason::ManualFallback,
                    }),
                    14,
                )
                .await;
            assert_eq!(
                reponse,
                Response::Error(ErrorKind::EntryNotFound),
                "pour {identifiant}"
            );
        }
    }

    /// La limitation de débit, de bout en bout et **entièrement pilotée par
    /// l'horloge injectée** : trois échecs libres, le quatrième temporise, le
    /// bon mot de passe est refusé pendant l'attente, et passe dès qu'elle est
    /// écoulée.
    ///
    /// Le refus du **bon** mot de passe pendant l'attente est ce qui prouve que
    /// la tentative n'a pas été évaluée du tout : aucune dérivation Argon2id n'a
    /// pu avoir lieu, sans quoi elle aurait réussi.
    #[tokio::test]
    async fn la_temporisation_s_arme_au_premier_echec_non_libre_et_s_efface_avec_l_horloge() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, clock, _idle) = spawn_pour_test(dir.path(), 60_000);

        for tour in 1..=u64::from(crate::throttle::TENTATIVES_LIBRES) {
            assert_eq!(
                handle
                    .request(TrustClass::Terminal, requete_unlock("mauvais"), tour)
                    .await,
                Response::Error(ErrorKind::InvalidCredentials)
            );
            assert_eq!(
                handle.unlock_delay_ms().await,
                0,
                "aucune attente avant d'avoir épuisé les essais libres (tour {tour})"
            );
        }

        let premier_non_libre = u64::from(crate::throttle::TENTATIVES_LIBRES) + 1;
        assert_eq!(
            handle
                .request(
                    TrustClass::Terminal,
                    requete_unlock("mauvais"),
                    premier_non_libre
                )
                .await,
            Response::Error(ErrorKind::InvalidCredentials)
        );
        assert_eq!(
            handle.unlock_delay_ms().await,
            crate::throttle::ATTENTE_INITIALE_MS
        );

        // Le **bon** mot de passe, pendant l'attente : refusé, et de la même
        // façon qu'un mauvais — le demandeur n'apprend pas qu'il a atteint la
        // limite.
        assert_eq!(
            handle
                .request(
                    TrustClass::Terminal,
                    requete_unlock(&mdp()),
                    premier_non_libre + 1
                )
                .await,
            Response::Error(ErrorKind::InvalidCredentials)
        );
        assert_eq!(handle.current_state_via_status().await, VaultState::Locked);
        // Et cette tentative refusée n'a pas prolongé l'attente.
        assert_eq!(
            handle.unlock_delay_ms().await,
            crate::throttle::ATTENTE_INITIALE_MS
        );

        // L'horloge avance : aucune seconde réelle ne s'écoule.
        clock.advance_ms(crate::throttle::ATTENTE_INITIALE_MS);
        assert_eq!(handle.unlock_delay_ms().await, 0);
        assert_eq!(
            handle
                .request(TrustClass::Terminal, requete_unlock(&mdp()), 6)
                .await,
            Response::Unlocked
        );
        // Un succès efface le compteur : le prochain échec repart des tentatives
        // libres.
        assert_eq!(handle.unlock_delay_ms().await, 0);
    }

    /// L'attente double à chaque échec supplémentaire, jusqu'au plafond, et
    /// **jamais au-delà** : c'est ce plafond qui distingue cette politique d'un
    /// verrou définitif.
    #[tokio::test]
    async fn l_attente_double_puis_se_plafonne() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, clock, _idle) = spawn_pour_test(dir.path(), 60_000);

        let mut attendues = Vec::new();
        for tour in 1..=12u64 {
            // L'horloge est avancée de l'attente en cours avant chaque tentative,
            // pour que celle-ci soit bien évaluée puis refusée sur ses
            // identifiants — et non écartée par la temporisation précédente.
            let reste = handle.unlock_delay_ms().await;
            clock.advance_ms(reste);
            assert_eq!(
                handle
                    .request(TrustClass::Terminal, requete_unlock("mauvais"), tour)
                    .await,
                Response::Error(ErrorKind::InvalidCredentials)
            );
            attendues.push(handle.unlock_delay_ms().await);
        }

        assert_eq!(
            attendues,
            vec![0, 0, 0, 0, 0, 5_000, 10_000, 20_000, 40_000, 60_000, 60_000, 60_000]
        );
    }

    #[tokio::test]
    async fn hello_n_est_jamais_traite_par_l_acteur() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _clock, _idle) = spawn_pour_test(dir.path(), 60_000);
        let reponse = handle
            .request(
                TrustClass::Terminal,
                Request::Hello(HelloArgs {
                    protocol_version: 1,
                }),
                1,
            )
            .await;
        assert_eq!(reponse, Response::Error(ErrorKind::Internal));
    }

    #[tokio::test(start_paused = true)]
    async fn l_inactivite_verrouille_en_session_avec_une_source_injectee() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
        let (handle, _clock, idle) = spawn_pour_test(dir.path(), 1_000);

        let requete = Request::Unlock(UnlockArgs {
            master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
            keyfile: SecretBlob::new(KEYFILE.to_vec()),
        });
        assert_eq!(
            handle.request(TrustClass::Terminal, requete, 1).await,
            Response::Unlocked
        );

        let mut evenements = handle.subscribe_events();

        // Sous le seuil : aucun verrouillage, même après plusieurs tours de
        // contrôle périodique.
        idle.set_idle_ms(500);
        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(
            handle.current_state_via_status().await,
            VaultState::Unlocked
        );

        // Au-dessus du seuil : verrouillage de session détecté au contrôle
        // périodique suivant, sans qu'aucune horloge réelle n'ait tourné.
        // Plusieurs petits pas plutôt qu'un seul grand saut : ce test ne
        // cherche pas à épingler la phase exacte d'un `Interval` tokio sous
        // horloge suspendue, seulement à observer qu'un contrôle
        // périodique suivant détecte bien le dépassement.
        idle.set_idle_ms(1_500);
        let mut verrouille = false;
        for _ in 0..10 {
            tokio::time::advance(Duration::from_millis(20)).await;
            if handle.current_state_via_status().await == VaultState::SessionLocked {
                verrouille = true;
                break;
            }
        }
        assert!(
            verrouille,
            "le verrouillage de session n'a jamais été détecté"
        );
        assert_eq!(evenements.recv().await.unwrap(), VaultState::SessionLocked);
    }
}
