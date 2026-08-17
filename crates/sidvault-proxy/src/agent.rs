//! Client du pipe nommé de l'agent.
//!
//! Le pipe s'ouvre comme un fichier ordinaire — c'est ce que Windows en fait
//! du côté client — et les trames sont celles de `sidvault_proto::codec` :
//! longueur, identifiant de corrélation, corps CBOR.
//!
//! # Deux connexions, et pourquoi ce n'est pas un choix
//!
//! Le relais a deux besoins simultanés : répondre aux requêtes du navigateur,
//! et transmettre les événements que l'agent pousse sans qu'on les ait demandés
//! (`Event::StateChanged`). Un relais qui ne lirait le pipe que pendant qu'il
//! attend une réponse ne verrait un verrouillage qu'à la requête suivante, et la
//! fenêtre de l'extension resterait sur un état faux.
//!
//! La première rédaction de ce module servait les deux avec **une seule
//! connexion**, dédoublée par `try_clone` : un fil écrivait, un autre lisait.
//! Elle se bloquait, et cela ne s'est vu qu'en la pilotant pour de vrai. Un pipe
//! ouvert sans `FILE_FLAG_OVERLAPPED` porte un objet fichier **synchrone**, et
//! Windows sérialise les opérations d'un même objet fichier — `try_clone`
//! duplique la poignée, pas l'objet. Une écriture émise pendant qu'une lecture
//! bloquante est en cours attend donc la fin de cette lecture, qui attend
//! elle-même la réponse à l'écriture qui n'est jamais partie. Le symptôme
//! observé : une requête sans réponse, puis un relais qui ne remarque même plus
//! la fermeture de son entrée standard.
//!
//! Deux connexions distinctes, donc — deux objets fichier, aucune sérialisation
//! croisée :
//!
//! - la connexion de **requêtes**, strictement une requête puis sa réponse, sur
//!   le fil principal ;
//! - la connexion de **surveillance**, qui n'écrit que son `Hello` puis ne fait
//!   plus que lire, sur un fil dédié.
//!
//! C'est exactement ce que fait déjà `sidvault-ui` (`src/moniteur.rs`), et pour
//! la même raison. Le coût est réel et se dit : l'agent vérifie l'empreinte du
//! binaire deux fois, et compte deux clients au lieu d'un.
//!
//! Un événement étant diffusé à **toutes** les connexions, celui qui arrive sur
//! la connexion de requêtes est un doublon de celui que la surveillance
//! transmettra : il est ignoré là, et transmis ici seulement.
//!
//! # Les trames de l'agent sont lues ici plutôt que par `FrameDecoder`
//!
//! `sidvault_proto::codec::FrameDecoder` fait le même travail, et mieux : il
//! est fuzzé. Il conserve en revanche ses octets dans un tampon interne qu'il
//! **vide sans l'effacer**, et le corps d'une réponse à `FillCredential` est un
//! mot de passe. Ce module lit donc les trames lui-même, dans des tampons qui
//! s'effacent à leur destruction, en appliquant les mêmes bornes
//! (`MIN_FRAME_LEN`, `MAX_FRAME_LEN`) et la même règle : **une longueur
//! annoncée est confrontée à ces bornes avant toute allocation.**

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

use zeroize::{Zeroize, Zeroizing};

use sidvault_proto::codec::{encode_frame, MAX_FRAME_LEN, MIN_FRAME_LEN};
use sidvault_proto::message::HelloArgs;
use sidvault_proto::{ErrorKind, Event, Request, Response, PROTOCOL_VERSION};

use crate::trame::{lire_exactement, ErreurTrame, Lecture};

/// Identifiant de corrélation de la première requête, la poignée de main. Les
/// suivantes incrémentent ; `0` reste réservé aux événements non sollicités et
/// n'est donc jamais atteint.
const CORRELATION_HELLO: u64 = 1;

/// Pourquoi la connexion à l'agent n'a pas abouti.
///
/// Les variantes sont distinguées parce qu'elles ne se racontent pas de la même
/// façon : « aucun agent ne tourne » est une information neutre, « un agent
/// tourne et nous refuse » en est une autre, qu'il serait malhonnête de taire
/// (`docs/design.md` §7.1 : jamais de dégradation silencieuse). C'est la même
/// distinction que fait `sidvault_cli::agent::client::HandshakeFailure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchecConnexion {
    /// Personne n'écoute sur ce pipe.
    AucunAgent,
    /// Le pipe s'est ouvert mais la connexion a été coupée sans réponse. Côté
    /// agent, c'est ce que produit un rejet à la vérification du binaire
    /// client : empreinte inconnue du manifeste, ou exécutable hors de la
    /// racine de confiance (`docs/j2a-spec.md` §4.2). Pour ce relais, c'est le
    /// symptôme d'une installation faite ailleurs qu'à côté de l'agent.
    Refuse,
    /// L'agent parle une autre version du protocole du pipe.
    VersionDifferente,
    /// Le transport a échoué en cours de poignée de main.
    Transport,
}

/// Pourquoi une lecture de trame s'est arrêtée. Toutes ces issues mettent fin
/// à la connexion : il n'y a aucun moyen de se resynchroniser sur un flux dont
/// on ne sait plus où commence la prochaine trame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinDeFlux {
    /// L'agent a fermé proprement.
    Fermee,
    /// Une trame s'est arrêtée en cours de route.
    Tronquee,
    /// Longueur annoncée hors des bornes du protocole.
    LongueurHorsBornes,
    /// Erreur d'entrée-sortie.
    Transport,
}

/// Trame lue sur le pipe. Le corps s'efface à la destruction : il peut porter
/// un mot de passe.
pub struct TrameAgent {
    /// Identifiant de corrélation, `0` pour un événement non sollicité.
    pub correlation_id: u64,
    /// Corps CBOR, ni décodé ni interprété ici.
    pub corps: Zeroizing<Vec<u8>>,
}

/// Connexion à l'agent : une poignée de pipe, un compteur de corrélation.
///
/// **Une requête à la fois.** Aucune mise en attente, aucun pipelining : l'agent
/// n'en fait pas davantage dans cette ossature
/// (`crates/sidvault-agent/src/dispatch.rs`), et c'est ce qui permet de n'avoir
/// aucun état à retenir entre deux requêtes — pas de table de corrélations en
/// vol, donc rien à laisser fuir.
pub struct Connexion {
    tube: File,
    prochaine_correlation: u64,
}

/// Ouvre le pipe et effectue la poignée de main `Hello`.
///
/// C'est **le relais** qui envoie ce `Hello`, jamais l'extension : le pont JSON
/// ne le connaît pas (`docs/extension.md` §3). N'est un succès que si l'agent a
/// répondu avec la **même** version de protocole ; `docs/j2a-spec.md` §5.4 exige
/// une correspondance exacte, jamais un service partiel.
///
/// Un événement qui arriverait pendant cette poignée de main est perdu, et c'est
/// assumé : la fenêtre de l'extension demande l'état à son ouverture, donc la
/// seule conséquence serait un état affiché vieux de quelques millisecondes.
pub fn connecter(nom_pipe: &str) -> Result<Connexion, EchecConnexion> {
    let tube = OpenOptions::new()
        .read(true)
        .write(true)
        .open(nom_pipe)
        .map_err(|e| match e.kind() {
            // Le pipe n'existe pas : aucun agent n'écoute. C'est le cas
            // ordinaire — l'agent peut ne pas être lancé — pas une anomalie.
            io::ErrorKind::NotFound => EchecConnexion::AucunAgent,
            _ => EchecConnexion::Refuse,
        })?;

    let mut connexion = Connexion {
        tube,
        prochaine_correlation: CORRELATION_HELLO,
    };
    let reponse = connexion
        .demander(
            &Request::Hello(HelloArgs {
                protocol_version: PROTOCOL_VERSION,
            }),
            |_| {},
        )
        .map_err(|fin| match fin {
            // Fin de flux juste après `Hello` : l'agent a accepté la connexion au
            // niveau du système puis l'a fermée sans nous répondre, ce que
            // produit exactement un rejet à la vérification d'empreinte.
            FinDeFlux::Fermee | FinDeFlux::Tronquee => EchecConnexion::Refuse,
            _ => EchecConnexion::Transport,
        })?;

    match reponse {
        Response::Hello(ok) if ok.protocol_version == PROTOCOL_VERSION => Ok(connexion),
        Response::Hello(_) => Err(EchecConnexion::VersionDifferente),
        Response::Error(ErrorKind::ProtocolVersionMismatch) => {
            Err(EchecConnexion::VersionDifferente)
        }
        // Aucun `Debug` de la réponse nulle part : seule la nature de l'échec
        // sort d'ici, jamais son contenu.
        _ => Err(EchecConnexion::Refuse),
    }
}

impl Connexion {
    /// Envoie une requête et attend la réponse portant son identifiant de
    /// corrélation.
    ///
    /// Les événements croisés en chemin sont passés à `sur_evenement`. Sur la
    /// connexion de requêtes, ce rappel les **ignore** : la connexion de
    /// surveillance transmettra les mêmes, et les transmettre deux fois ferait
    /// sauter la fenêtre de l'extension sur des états qu'elle a déjà vus.
    pub fn demander(
        &mut self,
        requete: &Request,
        mut sur_evenement: impl FnMut(Event),
    ) -> Result<Response, FinDeFlux> {
        let correlation = self.prochaine_correlation;
        // Saturation plutôt que débordement : à un identifiant par requête, il
        // faudrait des milliards d'années pour y arriver, mais un débordement en
        // `release` reviendrait à réutiliser `0`, l'identifiant réservé aux
        // événements.
        self.prochaine_correlation = self.prochaine_correlation.saturating_add(1);
        self.ecrire(correlation, requete)?;

        loop {
            let trame = lire_trame(&mut self.tube)?;
            if trame.correlation_id == sidvault_proto::EVENT_CORRELATION_ID {
                if let Ok(evenement) = Event::decode(&trame.corps) {
                    sur_evenement(evenement);
                }
                continue;
            }
            if trame.correlation_id != correlation {
                // Ne peut pas arriver sans pipelining ; ignoré par prudence
                // plutôt que pris pour la réponse attendue.
                continue;
            }
            // `Response::decode` n'emprunte rien au corps : le décodage fait, la
            // trame peut disparaître et son tampon s'effacer. Le secret qu'elle
            // portait vit alors dans un `SecretText`, qui s'effacera à son tour.
            return Response::decode(&trame.corps).map_err(|_| FinDeFlux::Tronquee);
        }
    }

    /// Attend le prochain événement poussé par l'agent.
    ///
    /// Bloque tant que l'agent vit et se tait. Réservé à la connexion de
    /// surveillance, qui n'envoie jamais de requête après son `Hello` : c'est
    /// cette absence d'écriture concurrente qui rend la lecture bloquante sûre
    /// (voir l'en-tête du module).
    pub fn lire_evenement(&mut self) -> Result<Event, FinDeFlux> {
        loop {
            let trame = lire_trame(&mut self.tube)?;
            if trame.correlation_id != sidvault_proto::EVENT_CORRELATION_ID {
                // Réponse à une requête que cette connexion n'a pas envoyée :
                // ignorée.
                continue;
            }
            if let Ok(evenement) = Event::decode(&trame.corps) {
                return Ok(evenement);
            }
            // Événement indécodable : rien à transmettre, personne à prévenir.
        }
    }

    fn ecrire(&mut self, correlation: u64, requete: &Request) -> Result<(), FinDeFlux> {
        // Le corps encodé d'un `CreateEntry` porte le mot de passe que
        // l'utilisateur vient de saisir sur une page : les deux tampons qui le
        // recopient sont effacés avant d'être rendus à l'allocateur.
        let mut corps = Zeroizing::new(requete.encode().map_err(|_| FinDeFlux::Transport)?);
        let mut trame =
            Zeroizing::new(encode_frame(correlation, &corps).map_err(|_| FinDeFlux::Transport)?);
        let resultat = self
            .tube
            .write_all(&trame)
            .and_then(|()| self.tube.flush())
            .map_err(|_| FinDeFlux::Transport);
        trame.zeroize();
        corps.zeroize();
        resultat
    }
}

/// Lit une trame du protocole du pipe depuis un flux quelconque.
///
/// Séparé de [`Lecteur`] pour être exerçable sur un flux en mémoire : ce code
/// lit une longueur écrite par un autre processus, et cela se teste sans pipe.
fn lire_trame<R: Read>(source: &mut R) -> Result<TrameAgent, FinDeFlux> {
    let mut prefixe = [0u8; 4];
    match lire_exactement(source, &mut prefixe).map_err(traduire)? {
        Lecture::Fin => return Err(FinDeFlux::Fermee),
        Lecture::Partielle => return Err(FinDeFlux::Tronquee),
        Lecture::Complete => {}
    }

    let annoncee = u32::from_le_bytes(prefixe);
    // Les mêmes bornes que `sidvault_proto::codec`, appliquées ici plutôt que
    // supposées : l'agent est authentifié par l'agent, pas par nous — ce qui
    // écrit à l'autre bout de ce pipe reste, de notre point de vue, une
    // prétention.
    if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&annoncee) {
        return Err(FinDeFlux::LongueurHorsBornes);
    }

    let mut reste = Zeroizing::new(vec![0u8; annoncee as usize]);
    match lire_exactement(source, &mut reste[..]).map_err(traduire)? {
        Lecture::Complete => {}
        Lecture::Fin | Lecture::Partielle => return Err(FinDeFlux::Tronquee),
    }

    // `MIN_FRAME_LEN` vaut 8 : les huit premiers octets existent.
    let correlation_id = u64::from_le_bytes([
        reste[0], reste[1], reste[2], reste[3], reste[4], reste[5], reste[6], reste[7],
    ]);
    let corps = Zeroizing::new(reste[8..].to_vec());
    Ok(TrameAgent {
        correlation_id,
        corps,
    })
}

fn traduire(erreur: ErreurTrame) -> FinDeFlux {
    match erreur {
        ErreurTrame::Transport => FinDeFlux::Transport,
        _ => FinDeFlux::Tronquee,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use sidvault_proto::response::{RevealedSecret, SecretField};
    use sidvault_proto::{Event, SecretText, VaultState};

    #[test]
    fn une_trame_du_pipe_se_lit() {
        let corps = Response::Ok.encode().unwrap();
        let trame = encode_frame(7, &corps).unwrap();
        let mut source = &trame[..];
        let lue = lire_trame(&mut source).unwrap();
        assert_eq!(lue.correlation_id, 7);
        assert_eq!(Response::decode(&lue.corps).unwrap(), Response::Ok);
    }

    #[test]
    fn un_evenement_porte_l_identifiant_zero() {
        let corps = Event::StateChanged {
            state: VaultState::Locked,
        }
        .encode()
        .unwrap();
        let trame = encode_frame(sidvault_proto::EVENT_CORRELATION_ID, &corps).unwrap();
        let mut source = &trame[..];
        let lue = lire_trame(&mut source).unwrap();
        assert_eq!(lue.correlation_id, 0);
    }

    #[test]
    fn une_fin_propre_se_distingue_d_une_troncature() {
        let mut vide: &[u8] = &[];
        assert_eq!(lire_trame(&mut vide).err(), Some(FinDeFlux::Fermee));

        let trame = encode_frame(1, &Response::Ok.encode().unwrap()).unwrap();
        for coupe in 1..trame.len() {
            let mut source = &trame[..coupe];
            assert_eq!(
                lire_trame(&mut source).err(),
                Some(FinDeFlux::Tronquee),
                "coupe = {coupe}"
            );
        }
    }

    #[test]
    fn une_longueur_hors_bornes_est_refusee_sans_rien_allouer() {
        for annoncee in [0u32, 1, MIN_FRAME_LEN - 1, MAX_FRAME_LEN + 1, u32::MAX] {
            let octets = annoncee.to_le_bytes();
            let mut source = &octets[..];
            assert_eq!(
                lire_trame(&mut source).err(),
                Some(FinDeFlux::LongueurHorsBornes),
                "annoncée = {annoncee}"
            );
        }
    }

    #[test]
    fn deux_trames_dos_a_dos_se_lisent_dans_l_ordre() {
        let mut flux = encode_frame(1, &Response::Ok.encode().unwrap()).unwrap();
        flux.extend_from_slice(&encode_frame(2, &Response::Unlocked.encode().unwrap()).unwrap());
        let mut source = &flux[..];
        assert_eq!(lire_trame(&mut source).unwrap().correlation_id, 1);
        assert_eq!(lire_trame(&mut source).unwrap().correlation_id, 2);
        assert_eq!(lire_trame(&mut source).err(), Some(FinDeFlux::Fermee));
    }

    /// Le corps d'une réponse portant un mot de passe vit dans un tampon qui
    /// s'efface. Ce test ne peut pas observer la mémoire libérée ; il épingle
    /// ce qui est observable : le type rendu est bien un tampon effaçable, et
    /// le mot de passe décodé vit dans l'enveloppe qui s'efface elle aussi.
    #[test]
    fn le_corps_d_une_reponse_secrete_vit_dans_un_tampon_effacable() {
        let reponse = Response::Secret(RevealedSecret {
            field: SecretField::Password,
            value: SecretText::new("s3cr3t-de-test".to_owned()),
            username: None,
        });
        let trame = encode_frame(3, &reponse.encode().unwrap()).unwrap();
        let mut source = &trame[..];
        let lue = lire_trame(&mut source).unwrap();
        // Le type est `Zeroizing<Vec<u8>>` : l'effacement est une propriété du
        // type, pas une discipline d'appel.
        let _: &Zeroizing<Vec<u8>> = &lue.corps;
        let relue = Response::decode(&lue.corps).unwrap();
        assert_eq!(relue, reponse);
        // Et le `Debug` de la réponse ne montre pas la valeur.
        assert!(!format!("{relue:?}").contains("s3cr3t"));
    }

    #[test]
    fn aucun_agent_sur_un_pipe_inexistant() {
        // Un nom de pipe que personne n'ouvrira jamais : le refus doit être
        // « aucun agent », la distinction sur laquelle repose tout le message
        // rendu à l'utilisateur.
        // `unwrap_err` exigerait `Debug` sur le succès, donc sur `TrameAgent`,
        // donc un `Debug` capable d'afficher le corps d'une réponse à
        // `FillCredential`. Aucun de ces types n'implémente `Debug`, et ce test
        // s'écrit sans.
        match connecter(r"\\.\pipe\sidvault-inexistant-pour-les-tests-du-relais") {
            Err(echec) => assert_eq!(echec, EchecConnexion::AucunAgent),
            Ok(_) => panic!("un pipe que personne n'a créé ne peut pas s'ouvrir"),
        }
    }
}
