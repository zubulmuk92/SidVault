//! `sidvault-agent` — processus résident détenant seul le coffre déverrouillé
//! et toute l'entrée-sortie fichier (`docs/j2a-spec.md`).
//!
//! # Ossature réduite (« spine »)
//!
//! Ce crate implémente la **colonne vertébrale** du jalon J2a, pas les
//! trente-deux tâches de `docs/j2a-implementation-plan.md` : la machine à
//! états, le serveur de pipe sécurisé, l'acteur unique, et le sous-ensemble
//! de messages nécessaire à un cycle complet déverrouillage → liste →
//! révélation → verrouillage, prouvé de bout en bout par
//! `sidvault-testclient`.
//!
//! `panic = "abort"` en profil release (`docs/design.md` §8) : un fichier de
//! vidage mémoire contiendrait la clé de coffre en clair. Ce crate ne
//! contient donc aucun `catch_unwind`, et le codec de `sidvault-proto` est
//! prouvé total par fuzzing plutôt que protégé par une interception.

#![deny(clippy::all)]
#![warn(missing_docs)]

pub mod actor;
pub mod clock;
pub mod convert;
pub mod dispatch;
pub mod idle;
pub mod journal;
pub mod lock;
pub mod manifest;
pub mod pipe;
pub mod run;
pub mod store;
pub mod verify;
pub mod win32;

pub use actor::{ActorConfig, ActorHandle};
