//! Conteneurs de secrets : effacement à la destruction, `Debug` masqué,
//! comparaison en temps constant.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Tableau d'octets secret de taille fixe.
///
/// Efface son contenu à la destruction et refuse de le révéler via `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Prend possession des octets fournis.
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Construit un secret entièrement nul.
    pub fn zeroed() -> Self {
        Self([0u8; N])
    }

    /// Emprunte les octets. À n'appeler qu'au plus près de l'usage.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Emprunte les octets en écriture, pour un remplissage en place.
    pub fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> core::fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

/// Suite d'octets secrète de longueur variable.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    /// Prend possession des octets fournis.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Emprunte les octets.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Longueur en octets.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Indique si le secret est vide.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretVec({} octets, [REDACTED])", self.0.len())
    }
}

impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretVec {}

/// Clé symétrique de 256 bits.
pub type Key = SecretBytes<32>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_ne_revele_jamais_le_contenu() {
        let k = Key::new([0xAB; 32]);
        let rendu = format!("{k:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("ab"), "le contenu a fuité : {rendu}");
        assert!(!rendu.contains("171"), "le contenu a fuité : {rendu}");
    }

    #[test]
    fn expose_rend_les_octets_fournis() {
        let k = Key::new([7u8; 32]);
        assert_eq!(k.expose(), &[7u8; 32]);
    }

    #[test]
    fn zeroed_produit_des_octets_nuls() {
        assert_eq!(Key::zeroed().expose(), &[0u8; 32]);
    }

    #[test]
    fn secret_vec_masque_aussi_son_debug() {
        let v = SecretVec::new(vec![0xCD; 8]);
        let rendu = format!("{v:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("cd"), "le contenu a fuité : {rendu}");
        assert_eq!(v.expose(), &[0xCD; 8]);
    }

    #[test]
    fn egalite_en_temps_constant() {
        let a = Key::new([1u8; 32]);
        let b = Key::new([1u8; 32]);
        let c = Key::new([2u8; 32]);
        assert!(a == b);
        assert!(a != c);
    }
}
