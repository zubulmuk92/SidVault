//! Primitives cryptographiques.
//!
//! Ce module ne connaît que des octets et des clés : il n'importe jamais
//! `crate::model` ni `crate::vault`.

pub mod aead;
pub mod kdf;
pub mod kx;
