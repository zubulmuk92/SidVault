//! Noyau de SidVault : cryptographie, format de coffre, modèle de données.
//!
//! Cette crate est **pure** : aucune I/O, aucun accès réseau, aucune lecture
//! de l'horloge système. Toute source de non-déterminisme est injectée par
//! l'appelant. C'est `sidvault-agent` qui lit et écrit les fichiers.
//!
//! Elle ne doit jamais être liée par `sidvault-ui` ni par `sidvault-proxy`.

#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(missing_docs)]

pub mod crypto;
pub mod error;
pub mod generator;
pub mod keyslot;
pub mod model;
pub mod recovery;
pub mod rng;
pub mod secret;
pub mod totp;
pub mod vault;
// Isolé derrière une fonctionnalité que `sidvault-agent` n'active jamais
// (`Cargo.toml`) : ce module entier — pas seulement ses fonctions — est
// absent du binaire de l'agent. Voir la documentation du module.
#[cfg(feature = "wallet-seed")]
pub mod wallet_seed;

pub use error::{Error, Result};
pub use keyslot::{Credentials, KeyslotKind};
pub use recovery::{encode_recovery_key, parse_recovery_key, RecoveryKey};
pub use secret::{Key, SecretBytes, SecretVec};
pub use vault::{KeyslotInfo, LockedVault, UnlockedVault};
