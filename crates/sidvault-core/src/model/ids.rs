//! Identifiants opaques du modèle.

use serde::{Deserialize, Serialize};

use crate::rng::{random_array, Rng};

/// Identifiant d'une entrée : 128 bits aléatoires.
///
/// Opaque et sans structure : il ne révèle ni l'ordre de création, ni la
/// date, ni le nombre d'entrées du coffre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntryId([u8; 16]);

impl EntryId {
    /// Tire un identifiant aléatoire.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self(random_array::<16>(rng))
    }

    /// Reconstruit un identifiant à partir de ses octets.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Emprunte les octets de l'identifiant.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Identifiant d'un coffre : 256 bits aléatoires, immuables pour sa durée de vie.
///
/// Il entre dans les données associées de toutes les opérations AEAD du
/// fichier, ce qui lie chaque texte chiffré à ce coffre précis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VaultId([u8; 32]);

impl VaultId {
    /// Tire un identifiant de coffre aléatoire.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self(random_array::<32>(rng))
    }

    /// Reconstruit un identifiant à partir de ses octets.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Emprunte les octets de l'identifiant.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
