//! Transport : une connexion au pipe nommé de l'agent, et la poignée de main.
//!
//! Le pipe s'ouvre comme un fichier ordinaire — c'est ce que Windows en fait
//! du côté client — et les trames sont celles de `sidvault_proto::codec` :
//! longueur, identifiant de corrélation, corps CBOR. Rien ici n'interprète le
//! contenu d'une réponse.
//!
//! **Deux connexions, pas une.** Cette fenêtre en ouvre deux au même agent :
//! une pour les requêtes qu'elle émet, une réservée à l'écoute des événements
//! (`crate::moniteur`). La raison est que `StateChanged` arrive quand l'agent
//! le décide, pas quand la fenêtre demande quelque chose : sur une connexion
//! unique, un verrouillage survenu pendant que personne ne lit resterait dans
//! le tampon du pipe jusqu'à la requête suivante, et l'écran continuerait
//! d'afficher une entrée alors que le coffre est fermé. Un fil dédié bloqué en
//! lecture sur sa propre connexion l'apprend dans l'instant, sans scrutation
//! périodique et donc sans coût quand rien ne se passe. L'agent sert ses
//! clients de façon concurrente (`docs/design.md` §5.3), deux connexions du
//! même client ne se gênent donc pas.
//!
//! **Une requête à la fois, sans pipelining**, comme le client en ligne de
//! commande : l'agent ne pipeline pas non plus dans cette ossature. Les trames
//! d'événement rencontrées sur la connexion de requêtes sont reconnues à leur
//! identifiant de corrélation nul et ignorées — c'est le fil moniteur qui les
//! traite — jamais confondues avec une réponse.
//!
//! **Aucun délai de garde sur les lectures.** Une lecture bloquante attend
//! l'agent indéfiniment. C'est assumé : l'agent est un processus local du même
//! utilisateur, et chaque appel part d'un fil de commande Tauri, jamais du fil
//! qui dessine la fenêtre — une réponse lente ne gèle donc pas l'interface.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

use sidvault_proto::codec::{encode_frame, DecodedFrame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::HelloArgs;
use sidvault_proto::response::HelloOk;
use sidvault_proto::{ErrorKind, Event, Request, Response, PROTOCOL_VERSION};

/// Pourquoi la poignée de main n'a pas abouti.
///
/// Chaque variante est une raison **différente**, et l'interface les distingue
/// parce qu'elles ne se racontent pas de la même façon : « aucun agent ne
/// tourne » est une information neutre, « un agent tourne et nous refuse » en
/// est une autre, qu'il serait malhonnête de taire (`docs/design.md` §4.3,
/// §7.1 : jamais de dégradation silencieuse).
#[derive(Debug)]
pub enum HandshakeFailure {
    /// Personne n'écoute sur ce pipe : aucun agent ne tourne pour cet
    /// utilisateur, ou pas avec cette étiquette d'instance.
    NoAgent,
    /// Le pipe s'est ouvert mais la connexion a été coupée sans réponse. Côté
    /// agent, c'est ce que produit un rejet à la vérification du binaire
    /// client : empreinte inconnue du manifeste, ou exécutable hors de la
    /// racine de confiance (`docs/j2a-spec.md` §4.2).
    Rejected(String),
    /// L'agent parle une autre version du protocole. Il a répondu, puis
    /// fermé.
    VersionMismatch,
    /// L'agent a répondu autre chose qu'une poignée de main valide, ou le
    /// transport a échoué en cours de route.
    Unexpected(String),
}

/// Connexion établie et poignée de main faite.
pub struct AgentClient {
    tube: File,
    decodeur: FrameDecoder,
    prochain_id: u64,
    agent_version: String,
}

impl AgentClient {
    /// Ouvre le pipe et effectue la poignée de main `Hello`.
    ///
    /// N'est un succès que si l'agent a répondu `Hello` avec la **même**
    /// version de protocole : `docs/j2a-spec.md` §5.4 exige une
    /// correspondance exacte, jamais un service partiel.
    pub fn connect(pipe_name: &str) -> Result<Self, HandshakeFailure> {
        let tube = OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe_name)
            .map_err(|e| match e.kind() {
                // Le pipe n'existe pas : aucun agent n'écoute. C'est le cas
                // ordinaire quand la fenêtre est lancée avant l'agent, pas une
                // anomalie.
                io::ErrorKind::NotFound => HandshakeFailure::NoAgent,
                _ => HandshakeFailure::Rejected(raison_systeme(&e)),
            })?;

        let mut client = Self {
            tube,
            decodeur: FrameDecoder::new(),
            prochain_id: 1,
            agent_version: String::new(),
        };
        let ok = client.hello()?;
        client.agent_version = ok.agent_version;
        Ok(client)
    }

    /// Version du binaire de l'agent, telle qu'il l'a annoncée. Non secrète,
    /// utile au diagnostic.
    pub fn agent_version(&self) -> &str {
        &self.agent_version
    }

    fn hello(&mut self) -> Result<HelloOk, HandshakeFailure> {
        let reponse = self
            .call(&Request::Hello(HelloArgs {
                protocol_version: PROTOCOL_VERSION,
            }))
            .map_err(|e| match e.kind() {
                // Fin de flux juste après `Hello` : l'agent a accepté la
                // connexion au niveau du système puis l'a fermée sans nous
                // répondre, ce que produit exactement un rejet à la
                // vérification d'empreinte.
                io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe => {
                    HandshakeFailure::Rejected(
                        "l'agent a fermé la connexion sans répondre".to_owned(),
                    )
                }
                _ => HandshakeFailure::Unexpected(raison_systeme(&e)),
            })?;
        match reponse {
            Response::Hello(ok) if ok.protocol_version == PROTOCOL_VERSION => Ok(ok),
            Response::Hello(_) => Err(HandshakeFailure::VersionMismatch),
            Response::Error(ErrorKind::ProtocolVersionMismatch) => {
                Err(HandshakeFailure::VersionMismatch)
            }
            Response::Error(erreur) => Err(HandshakeFailure::Rejected(erreur.to_string())),
            // Aucun secret ici : `Debug` n'est pas utilisé, seule la nature de
            // la réponse est nommée.
            _ => Err(HandshakeFailure::Unexpected(
                "réponse inattendue à la poignée de main".to_owned(),
            )),
        }
    }

    /// Envoie une requête et attend la réponse portant son identifiant de
    /// corrélation, en ignorant les trames d'événement rencontrées en chemin.
    pub fn call(&mut self, requete: &Request) -> io::Result<Response> {
        let id = self.prochain_id;
        self.prochain_id += 1;

        // `CodecError` ne porte jamais de champ de la requête : le formater
        // ici ne peut donc pas divulguer de secret.
        let corps = requete
            .encode()
            .map_err(|e| io::Error::other(format!("encodage de la requête impossible : {e}")))?;
        let trame = encode_frame(id, &corps)
            .map_err(|e| io::Error::other(format!("trame trop grande pour le protocole : {e}")))?;
        self.tube.write_all(&trame)?;
        self.tube.flush()?;

        loop {
            let recue = self.lire_une_trame()?;
            if recue.correlation_id == EVENT_CORRELATION_ID {
                // Diffusion d'état non sollicitée : c'est le fil moniteur, sur
                // sa propre connexion, qui la traite. L'ignorer ici est sans
                // conséquence — l'agent diffuse à *tous* les clients connectés,
                // les deux connexions de cette fenêtre reçoivent donc chacune
                // l'événement.
                continue;
            }
            if recue.correlation_id != id {
                // Ne peut pas arriver sans pipelining ; ignoré par prudence
                // plutôt que traité comme la réponse attendue.
                continue;
            }
            return Response::decode(&recue.body)
                .map_err(|e| io::Error::other(format!("réponse illisible de l'agent : {e}")));
        }
    }

    /// Bloque jusqu'au prochain **événement** poussé par l'agent.
    ///
    /// Réservé à la connexion du fil moniteur, qui n'émet aucune requête après
    /// sa poignée de main : toute trame corrélée reçue ici serait donc une
    /// réponse sans question et est ignorée plutôt que rendue à l'appelant.
    pub fn next_event(&mut self) -> io::Result<Event> {
        loop {
            let recue = self.lire_une_trame()?;
            if recue.correlation_id != EVENT_CORRELATION_ID {
                continue;
            }
            return Event::decode(&recue.body)
                .map_err(|e| io::Error::other(format!("événement illisible de l'agent : {e}")));
        }
    }

    fn lire_une_trame(&mut self) -> io::Result<DecodedFrame> {
        loop {
            if let Some(trame) = self
                .decodeur
                .try_decode()
                .map_err(|e| io::Error::other(format!("trame invalide reçue de l'agent : {e}")))?
            {
                return Ok(trame);
            }
            let mut tampon = [0u8; 8192];
            let lus = self.tube.read(&mut tampon)?;
            if lus == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "l'agent a fermé la connexion",
                ));
            }
            self.decodeur.feed(&tampon[..lus]);
        }
    }
}

/// Message système d'une erreur d'entrée-sortie, sans le `Debug` de l'erreur.
///
/// Une erreur de transport ne porte jamais de secret — elle décrit l'état du
/// tube, pas son contenu — mais son `Debug` porte un code et une structure
/// internes qui n'apprennent rien à un utilisateur.
fn raison_systeme(e: &io::Error) -> String {
    e.to_string()
}
