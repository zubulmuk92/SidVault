//! `sidvault-cli` — client en ligne de commande de SidVault.
//!
//! # Deux modes, un seul rendu
//!
//! **Mode agent** ([`agent`]) : quand un `sidvault-agent` tourne et détient
//! déjà la clé de coffre, le CLI lui parle par le pipe nommé. Le mot de passe
//! maître n'est alors tapé qu'une fois par déverrouillage, plus une fois par
//! commande — c'est l'unique raison d'être de ce mode.
//!
//! **Mode direct** : à défaut d'agent joignable, ce crate lie `sidvault-core`
//! et déchiffre le coffre lui-même, dans le processus du binaire `sidvault`.
//! C'est un choix explicitement autorisé pour un client terminal
//! (`docs/design.md` §5.2 point 3) — l'interdiction de lier `sidvault-core` ne
//! vise que l'interface graphique (WebView2) et le proxy navigateur, dont le
//! moteur de rendu web ne doit jamais pouvoir approcher un secret de coffre.
//! Le mode retenu est toujours annoncé à l'utilisateur, jamais choisi en
//! silence.
//!
//! La logique vit ici, en bibliothèque, pour rester testable sans terminal :
//! `src/bin/sidvault.rs` n'est qu'une fine couche d'entrées-sorties
//! (analyse des arguments, invites masquées, affichage) au-dessus des
//! fonctions de ce crate.

pub mod agent;
pub mod argon2_calib;
pub mod atomic_write;
pub mod clipboard;
pub mod commands;
pub mod elevation;
pub mod entry_input;
pub mod errors;
pub mod keyfile;
pub mod master_password;
pub mod paths;
pub mod recovery_kit;
pub mod selector;
pub mod terminal;
pub mod time_fmt;
pub mod vault_ops;
pub mod wallet_window;

pub use errors::CliError;
pub use paths::VaultPaths;
