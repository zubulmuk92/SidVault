//! Protocole du pipe entre `sidvault-agent` et ses clients.
//!
//! Cette crate ne dépend **jamais** de `sidvault-core` — frontière imposée
//! par le compilateur, pas par convention (`docs/j2a-spec.md` §5) : les
//! futures interfaces graphique et navigateur pourront lier ce protocole
//! sans jamais approcher la cryptographie du coffre. Elle définit donc ses
//! propres enveloppes de secrets et son propre vocabulaire d'état, plus
//! sommaires que ceux du noyau puisqu'un client ne fait aucune cryptographie
//! dessus : il reçoit, affiche ou retransmet, jamais ne manipule bit à bit.
//!
//! # Ossature réduite (« spine »)
//!
//! Cette crate implémente un sous-ensemble délibéré du catalogue complet de
//! `docs/j2a-spec.md` §5.2 : quinze messages sur vingt et un, quatre états
//! sur cinq (l'état « Création en attente » est absent), et un ensemble
//! d'erreurs réduit en conséquence. Le rapport du jalon qui a produit cette
//! ossature (`agent-spine-report.md`) énumère chaque message différé et la
//! raison de son report.
//!
//! # Totalité du codec
//!
//! `panic = "abort"` interdit toute interception de panique par connexion
//! (`docs/j2a-spec.md` §5.5) : [`codec`] ne doit donc jamais paniquer, quelle
//! que soit la suite d'octets présentée. Prouvé par des tests unitaires, des
//! propriétés `proptest` et une cible de fuzzing dédiée.

#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(missing_docs)]

pub mod codec;
pub mod error;
pub mod message;
pub mod policy;
pub mod response;
pub mod secret;
pub mod vocabulary;

pub use codec::{DecodedFrame, FrameDecoder, EVENT_CORRELATION_ID, MAX_FRAME_LEN, MIN_FRAME_LEN};
pub use error::CodecError;
pub use message::{Request, RequestEnvelope, RequestKind};
pub use response::{ErrorKind, Event, Response};
pub use secret::{SecretBlob, SecretText};
pub use vocabulary::{ManifestMode, TrustClass, VaultState, PROTOCOL_VERSION};
