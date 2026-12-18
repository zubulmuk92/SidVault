//! Logique de chaque commande, testable sans terminal.
//!
//! Chaque fonction ci-dessous prend déjà tout ce dont elle a besoin en
//! paramètre — mot de passe, réponses de l'utilisateur, horloge, aléa — et
//! ne lit jamais l'entrée standard elle-même. `src/bin/sidvault.rs` est la
//! seule couche qui lit un terminal et appelle ces fonctions.

pub mod add;
pub mod backup_restore;
pub mod conflicts;
pub mod edit;
pub mod export_totp;
pub mod extension;
pub mod generate;
pub mod import;
pub mod init;
pub mod list;
pub mod recovery_reset;
pub mod remove;
pub mod rotation;
pub mod show;
pub mod totp;
pub mod wallet;
