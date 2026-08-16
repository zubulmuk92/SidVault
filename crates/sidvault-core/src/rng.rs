//! Source d'aléa, injectée partout où elle est nécessaire.
//!
//! `sidvault-core` ne lit jamais le CSPRNG système implicitement : toute
//! fonction ayant besoin d'aléa reçoit un `&mut impl Rng`. Les tests
//! peuvent donc être entièrement déterministes.

use crate::secret::Key;

/// Source d'octets aléatoires de qualité cryptographique.
pub trait Rng {
    /// Remplit `dest` d'octets aléatoires.
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

/// Générateur du système d'exploitation.
pub struct OsRng;

impl Rng for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // Un CSPRNG système indisponible est une condition dont on ne peut
        // pas se relever sans produire des clés faibles : on abandonne.
        getrandom::getrandom(dest).expect("le CSPRNG du système est indisponible");
    }
}

/// Générateur déterministe réservé aux tests et au fuzzing.
///
/// Il s'agit d'un ChaCha8 réduit à un compteur : suffisant pour produire
/// des suites reproductibles et bien réparties, sans prétention
/// cryptographique. Ne jamais l'utiliser en production.
pub struct TestRng {
    state: u64,
}

impl TestRng {
    /// Construit un générateur à partir d'une graine.
    pub fn new(seed: u8) -> Self {
        Self {
            state: 0x9E37_79B9_7F4A_7C15 ^ (seed as u64).wrapping_mul(0x1234_5678_9ABC_DEF1),
        }
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64.
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for morceau in dest.chunks_mut(8) {
            let bloc = self.next_u64().to_le_bytes();
            morceau.copy_from_slice(&bloc[..morceau.len()]);
        }
    }
}

/// Tire un tableau d'octets aléatoire de taille fixe.
pub fn random_array<const N: usize>(rng: &mut impl Rng) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}

/// Tire une clé symétrique de 256 bits.
pub fn random_key(rng: &mut impl Rng) -> Key {
    Key::new(random_array::<32>(rng))
}

/// Tire un entier uniformément réparti dans `0..bound`, sans biais modulo.
///
/// # Panics
///
/// Panique si `bound` vaut zéro.
pub fn random_below(rng: &mut impl Rng, bound: u32) -> u32 {
    assert!(bound > 0, "borne nulle");
    // Rejet des valeurs qui rendraient le modulo non uniforme.
    let zone = u32::MAX - (u32::MAX % bound) - (bound - 1);
    loop {
        let v = u32::from_le_bytes(random_array::<4>(rng));
        if v <= zone {
            return v % bound;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_rng_produit_des_octets_differents() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut a);
        OsRng.fill_bytes(&mut b);
        assert_ne!(a, b, "deux tirages identiques : CSPRNG suspect");
        assert_ne!(a, [0u8; 32], "tirage entièrement nul");
    }

    #[test]
    fn test_rng_est_reproductible() {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        TestRng::new(42).fill_bytes(&mut a);
        TestRng::new(42).fill_bytes(&mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn test_rng_change_avec_la_graine() {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        TestRng::new(1).fill_bytes(&mut a);
        TestRng::new(2).fill_bytes(&mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn random_below_reste_dans_les_bornes() {
        let mut rng = TestRng::new(3);
        for _ in 0..10_000 {
            assert!(random_below(&mut rng, 7) < 7);
        }
    }

    #[test]
    fn random_below_couvre_toutes_les_valeurs() {
        let mut rng = OsRng;
        let mut vus = [false; 6];
        for _ in 0..10_000 {
            vus[random_below(&mut rng, 6) as usize] = true;
        }
        assert!(vus.iter().all(|v| *v), "distribution incomplète : {vus:?}");
    }

    #[test]
    fn random_key_n_est_pas_nulle() {
        let k = random_key(&mut OsRng);
        assert_ne!(k.expose(), &[0u8; 32]);
    }
}
