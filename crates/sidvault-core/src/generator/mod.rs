//! Générateurs de secrets.

pub mod password;

pub use password::{entropy_bits, generate_password, PasswordPolicy};
