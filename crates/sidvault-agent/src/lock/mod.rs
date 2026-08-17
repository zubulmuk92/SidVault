//! Machine à états de verrouillage.

pub mod machine;

pub use machine::{transition, Effect, LockEvent};
