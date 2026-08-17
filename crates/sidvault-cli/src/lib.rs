//! `sidvault-cli` — client en ligne de commande direct de SidVault.
//!
//! **Mode direct** : ce crate lie `sidvault-core` et déchiffre le coffre
//! lui-même, dans le processus du binaire `sidvault`. C'est un choix
//! explicitement autorisé pour un client terminal (`docs/design.md` §5.2
//! point 3) — l'interdiction de lier `sidvault-core` ne vise que l'interface
//! graphique (WebView2) et le proxy navigateur, dont le moteur de rendu web
//! ne doit jamais pouvoir approcher un secret de coffre.
//!
//! La logique vit ici, en bibliothèque, pour rester testable sans terminal :
//! `src/bin/sidvault.rs` n'est qu'une fine couche d'entrées-sorties
//! (analyse des arguments, invites masquées, affichage) au-dessus des
//! fonctions de ce crate.

pub mod argon2_calib;
pub mod atomic_write;
pub mod clipboard;
pub mod commands;
pub mod entry_input;
pub mod errors;
pub mod keyfile;
pub mod master_password;
pub mod paths;
pub mod selector;
pub mod terminal;
pub mod time_fmt;
pub mod vault_ops;

pub use errors::CliError;
pub use paths::VaultPaths;
