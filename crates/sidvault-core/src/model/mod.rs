//! Modèle de données du coffre.
//!
//! Ce module ne connaît ni cryptographie ni disposition binaire : il ne
//! décrit que des données.

pub mod entry;
pub mod ids;

pub use entry::{EntryKind, EntryMeta, EntrySecret, TotpAlgorithm, TotpConfig};
pub use ids::{EntryId, VaultId};
