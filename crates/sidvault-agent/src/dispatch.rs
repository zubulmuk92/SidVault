//! Boucle par connexion : trame, autorisation, dispatch vers l'acteur.
//!
//! `docs/j2a-spec.md` §8.1 : « Isole la logique du transport, permet de
//! fuzzer des séquences sans le coût d'un vrai pipe ». [`run_connection`]
//! est générique sur `AsyncRead + AsyncWrite`, donc exercée aussi bien sur
//! un flux en mémoire (`tests/`) que sur un vrai pipe nommé
//! (`crate::pipe`).
//!
//! **Simplification assumée pour cette ossature : aucun pipelining de
//! requêtes.** Une connexion traite une requête à la fois — la suivante
//! n'est lue qu'une fois la réponse à la précédente écrite. `docs/j2a-spec.md`
//! §5.1 point 3 (identifiant de corrélation déjà en vol réutilisé, plafond
//! de requêtes en vol dépassé) suppose plusieurs requêtes en vol
//! simultanément ; cette ossature n'atteint jamais cet état, donc ce
//! contrôle n'a rien à faire. Un futur jalon qui pipelinerait les requêtes
//! devrait l'ajouter à ce moment-là. Ce que la connexion fait bien rester
//! concurrent est la diffusion des événements `StateChanged`, qui peut
//! s'intercaler entre deux réponses.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};

use sidvault_proto::codec::{encode_frame, DecodedFrame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::HelloArgs;
use sidvault_proto::policy;
use sidvault_proto::response::HelloOk;
use sidvault_proto::{
    ErrorKind, Event, Request, RequestKind, Response, TrustClass, PROTOCOL_VERSION,
};

use crate::actor::ActorHandle;
use crate::unlock_prompt::UnlockPrompt;

enum Outcome {
    Continue,
    Close,
}

async fn send_response(
    tx_out: &mpsc::Sender<Vec<u8>>,
    correlation_id: u64,
    response: &Response,
) -> Result<(), ()> {
    let corps = response.encode().map_err(|_| ())?;
    let trame = encode_frame(correlation_id, &corps).map_err(|_| ())?;
    tx_out.send(trame).await.map_err(|_| ())
}

fn agent_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Traite le tout premier message d'une connexion : doit être `Hello`, avec
/// correspondance exacte de version, avant qu'aucun autre message ne soit
/// traité (`docs/j2a-spec.md` §5.4).
async fn handle_hello(frame: DecodedFrame, tx_out: &mpsc::Sender<Vec<u8>>) -> Outcome {
    let corr = frame.correlation_id;
    let envelope = match Request::decode_envelope(&frame.body) {
        Ok(e) => e,
        Err(_) => {
            let _ = send_response(tx_out, corr, &Response::Error(ErrorKind::MalformedFrame)).await;
            return Outcome::Close;
        }
    };
    if envelope.kind != RequestKind::Hello {
        // Le premier message n'est pas `Hello` : violation du protocole,
        // traitée comme une trame malformée plutôt que comme une décision
        // métier — aucun client légitime ne peut jamais atteindre ce
        // chemin.
        let _ = send_response(tx_out, corr, &Response::Error(ErrorKind::MalformedFrame)).await;
        return Outcome::Close;
    }
    let args: HelloArgs = match Request::decode_payload(RequestKind::Hello, &envelope.payload) {
        Ok(Request::Hello(a)) => a,
        _ => {
            let _ = send_response(tx_out, corr, &Response::Error(ErrorKind::MalformedFrame)).await;
            return Outcome::Close;
        }
    };
    if args.protocol_version != PROTOCOL_VERSION {
        let _ = send_response(
            tx_out,
            corr,
            &Response::Error(ErrorKind::ProtocolVersionMismatch),
        )
        .await;
        return Outcome::Close;
    }
    let ok = HelloOk {
        protocol_version: PROTOCOL_VERSION,
        agent_version: agent_version(),
    };
    if send_response(tx_out, corr, &Response::Hello(ok))
        .await
        .is_err()
    {
        return Outcome::Close;
    }
    Outcome::Continue
}

/// Traite un message reçu après la poignée de main.
async fn handle_request(
    frame: DecodedFrame,
    class: TrustClass,
    actor: &ActorHandle,
    prompt: &Arc<UnlockPrompt>,
    tx_out: &mpsc::Sender<Vec<u8>>,
) -> Outcome {
    let corr = frame.correlation_id;
    if corr == EVENT_CORRELATION_ID {
        // Réservé à l'événement non sollicité (`docs/j2a-spec.md` §5.1) :
        // un client ne doit jamais s'en servir pour une requête.
        let _ = send_response(tx_out, corr, &Response::Error(ErrorKind::MalformedFrame)).await;
        return Outcome::Close;
    }

    let envelope = match Request::decode_envelope(&frame.body) {
        Ok(e) => e,
        Err(_) => {
            let _ = send_response(tx_out, corr, &Response::Error(ErrorKind::MalformedFrame)).await;
            return Outcome::Close;
        }
    };

    // Un second `Hello` est un cas dégénéré mais légitime (état requis
    // « tout », ouvert à toutes les classes) : ré-accusé directement, sans
    // jamais atteindre l'acteur, qui ne sait traiter que les messages
    // suivant la poignée de main.
    if envelope.kind == RequestKind::Hello {
        let ok = HelloOk {
            protocol_version: PROTOCOL_VERSION,
            agent_version: agent_version(),
        };
        if send_response(tx_out, corr, &Response::Hello(ok))
            .await
            .is_err()
        {
            return Outcome::Close;
        }
        return Outcome::Continue;
    }

    // §4.3 : le refus est prononcé **avant même le décodage des champs
    // propres au message** — `envelope.payload` n'est encore, à ce stade,
    // qu'une chaîne d'octets opaque jamais interprétée.
    if !policy::is_allowed(envelope.kind, class) {
        let _ = send_response(tx_out, corr, &Response::Error(ErrorKind::ClientNotAllowed)).await;
        return Outcome::Continue;
    }

    let request = match Request::decode_payload(envelope.kind, &envelope.payload) {
        Ok(r) => r,
        Err(_) => {
            let _ = send_response(tx_out, corr, &Response::Error(ErrorKind::MalformedFrame)).await;
            return Outcome::Close;
        }
    };

    // `RequestUnlockWindow` ne passe pas par l'acteur : il ouvre la fenêtre
    // native de l'agent et **attend ici**, sur la tâche de cette connexion.
    // L'acteur reste libre pendant tout ce temps, donc les autres clients
    // continuent d'être servis — c'est la seule requête du catalogue dont le
    // temps de réponse dépend d'un geste humain (`crate::unlock_prompt`).
    let reponse = match request {
        Request::RequestUnlockWindow => prompt.serve_request(actor, class, corr).await,
        // L'activation attend l'invite Windows Hello : même raison, même
        // place. L'invite est rattachée à la fenêtre au premier plan, celle
        // où l'utilisateur vient de cliquer.
        Request::EnableHello => match prompt.hello() {
            Some(service) => {
                let fenetre = crate::win32::hello::fenetre_au_premier_plan();
                service.activer(actor, class, corr, fenetre).await
            }
            None => Response::Error(ErrorKind::Internal),
        },
        Request::DisableHello => match prompt.hello() {
            Some(service) => service.desactiver(actor, class, corr).await,
            None => Response::Error(ErrorKind::Internal),
        },
        autre => actor.request(class, autre, corr).await,
    };
    if send_response(tx_out, corr, &reponse).await.is_err() {
        return Outcome::Close;
    }
    Outcome::Continue
}

async fn read_loop<R>(
    mut lecture: R,
    class: TrustClass,
    actor: &ActorHandle,
    prompt: &Arc<UnlockPrompt>,
    tx_out: &mpsc::Sender<Vec<u8>>,
) where
    R: AsyncRead + Unpin,
{
    let mut decodeur = FrameDecoder::new();
    let mut tampon = [0u8; 8192];
    let mut poignee_de_main_faite = false;

    loop {
        loop {
            match decodeur.try_decode() {
                Ok(Some(trame)) => {
                    let issue = if poignee_de_main_faite {
                        handle_request(trame, class, actor, prompt, tx_out).await
                    } else {
                        let issue = handle_hello(trame, tx_out).await;
                        if matches!(issue, Outcome::Continue) {
                            poignee_de_main_faite = true;
                        }
                        issue
                    };
                    if matches!(issue, Outcome::Close) {
                        return;
                    }
                }
                Ok(None) => break,
                // Longueur hors bornes : fermeture immédiate, sans réponse
                // (`docs/j2a-spec.md` §5.1 point 1). On ne se fie jamais à
                // une longueur contrôlée par l'attaquant.
                Err(_) => return,
            }
        }

        match lecture.read(&mut tampon).await {
            Ok(0) => return, // Le client a fermé la connexion.
            Ok(n) => decodeur.feed(&tampon[..n]),
            Err(_) => return,
        }
    }
}

/// Sert une connexion déjà vérifiée jusqu'à sa fermeture.
///
/// `class` a été établie **avant** cet appel, à l'acceptation de la
/// connexion, par le manifeste et l'empreinte du binaire (`crate::verify`) —
/// jamais auto-déclarée par le flux lui-même.
pub async fn run_connection<S>(
    stream: S,
    class: TrustClass,
    actor: ActorHandle,
    prompt: Arc<UnlockPrompt>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (lecture, mut ecriture) = tokio::io::split(stream);
    let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(32);

    let tache_ecriture = tokio::spawn(async move {
        while let Some(trame) = rx_out.recv().await {
            if ecriture.write_all(&trame).await.is_err() {
                break;
            }
        }
        let _ = ecriture.shutdown().await;
    });

    let mut evenements = actor.subscribe_events();
    let tx_evenements = tx_out.clone();
    let tache_evenements = tokio::spawn(async move {
        loop {
            match evenements.recv().await {
                Ok(etat) => {
                    let Ok(corps) = (Event::StateChanged { state: etat }).encode() else {
                        continue;
                    };
                    let Ok(trame) = encode_frame(EVENT_CORRELATION_ID, &corps) else {
                        continue;
                    };
                    if tx_evenements.send(trame).await.is_err() {
                        break;
                    }
                }
                // Un retard de diffusion n'est jamais fatal : le client
                // manque un événement intermédiaire, mais `Status` reste
                // disponible pour rattraper l'état réel à tout instant.
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    read_loop(lecture, class, &actor, &prompt, &tx_out).await;

    drop(tx_out);
    tache_evenements.abort();
    let _ = tache_ecriture.await;
}
