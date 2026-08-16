//! Générateurs de secrets.

pub mod passphrase;
pub mod password;

pub use passphrase::{generate_passphrase, passphrase_entropy_bits, PassphrasePolicy};
pub use password::{entropy_bits, generate_password, PasswordPolicy};
