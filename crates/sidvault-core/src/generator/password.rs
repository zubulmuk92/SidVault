//! Générateur de mots de passe aléatoires.

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::rng::{random_below, Rng};

/// Minuscules disponibles.
pub const MINUSCULES: &str = "abcdefghijklmnopqrstuvwxyz";
/// Majuscules disponibles.
pub const MAJUSCULES: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Chiffres disponibles.
pub const CHIFFRES: &str = "0123456789";
/// Symboles disponibles.
pub const SYMBOLES: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Caractères visuellement confondables, exclus sur demande.
pub const AMBIGUS: &str = "0O1lI|";

/// Longueur maximale acceptée.
pub const LONGUEUR_MAX: usize = 1024;

/// Règles de génération.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// Nombre de caractères.
    pub length: usize,
    /// Inclure des minuscules.
    pub lowercase: bool,
    /// Inclure des majuscules.
    pub uppercase: bool,
    /// Inclure des chiffres.
    pub digits: bool,
    /// Inclure des symboles.
    pub symbols: bool,
    /// Écarter les caractères visuellement confondables.
    pub exclude_ambiguous: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

impl PasswordPolicy {
    /// Alphabets des classes activées, après exclusion éventuelle.
    fn classes(&self) -> Vec<Vec<char>> {
        [
            (self.lowercase, MINUSCULES),
            (self.uppercase, MAJUSCULES),
            (self.digits, CHIFFRES),
            (self.symbols, SYMBOLES),
        ]
        .into_iter()
        .filter(|(actif, _)| *actif)
        .map(|(_, alphabet)| {
            alphabet
                .chars()
                .filter(|c| !self.exclude_ambiguous || !AMBIGUS.contains(*c))
                .collect::<Vec<char>>()
        })
        .filter(|classe: &Vec<char>| !classe.is_empty())
        .collect()
    }
}

/// Entropie du mot de passe produit, en bits.
pub fn entropy_bits(policy: &PasswordPolicy) -> f64 {
    let taille: usize = policy.classes().iter().map(|c| c.len()).sum();
    if taille == 0 || policy.length == 0 {
        return 0.0;
    }
    policy.length as f64 * (taille as f64).log2()
}

/// Tire un mot de passe respectant la politique.
///
/// Garantit au moins un caractère de chaque classe activée, puis mélange
/// l'ensemble pour qu'aucune position ne soit prévisible.
pub fn generate_password(policy: &PasswordPolicy, rng: &mut impl Rng) -> Result<Zeroizing<String>> {
    let classes = policy.classes();
    if classes.is_empty()
        || policy.length == 0
        || policy.length < classes.len()
        || policy.length > LONGUEUR_MAX
    {
        return Err(Error::InvalidGeneratorParams);
    }

    let complet: Vec<char> = classes.iter().flatten().copied().collect();

    // Un caractère imposé par classe, pour satisfaire les règles des sites.
    let mut sortie: Vec<char> = classes
        .iter()
        .map(|classe| classe[random_below(rng, classe.len() as u32) as usize])
        .collect();

    while sortie.len() < policy.length {
        sortie.push(complet[random_below(rng, complet.len() as u32) as usize]);
    }

    // Mélange de Fisher-Yates : sans lui, les premières positions
    // trahiraient l'ordre des classes.
    for i in (1..sortie.len()).rev() {
        let j = random_below(rng, (i + 1) as u32) as usize;
        sortie.swap(i, j);
    }

    let mot_de_passe = Zeroizing::new(sortie.iter().collect::<String>());
    // Ce tampon intermédiaire porte le mot de passe en clair au même titre
    // que la sortie : `Vec<char>` n'offre aucune garantie d'effacement.
    sortie.zeroize();
    Ok(mot_de_passe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{OsRng, TestRng};

    #[test]
    fn longueur_respectee() {
        let mut rng = TestRng::new(1);
        for longueur in [8usize, 16, 20, 64, 128] {
            let p = PasswordPolicy {
                length: longueur,
                ..Default::default()
            };
            assert_eq!(
                generate_password(&p, &mut rng).unwrap().chars().count(),
                longueur
            );
        }
    }

    #[test]
    fn toutes_les_classes_activees_sont_presentes() {
        let mut rng = OsRng;
        let p = PasswordPolicy {
            length: 8,
            ..Default::default()
        };
        for _ in 0..500 {
            let m = generate_password(&p, &mut rng).unwrap();
            assert!(
                m.chars().any(|c| c.is_ascii_lowercase()),
                "pas de minuscule : {}",
                *m
            );
            assert!(
                m.chars().any(|c| c.is_ascii_uppercase()),
                "pas de majuscule : {}",
                *m
            );
            assert!(
                m.chars().any(|c| c.is_ascii_digit()),
                "pas de chiffre : {}",
                *m
            );
            assert!(
                m.chars().any(|c| SYMBOLES.contains(c)),
                "pas de symbole : {}",
                *m
            );
        }
    }

    #[test]
    fn seules_les_classes_activees_apparaissent() {
        let mut rng = OsRng;
        let p = PasswordPolicy {
            length: 32,
            lowercase: true,
            uppercase: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        };
        for _ in 0..200 {
            let m = generate_password(&p, &mut rng).unwrap();
            assert!(
                m.chars().all(|c| c.is_ascii_lowercase()),
                "classe interdite : {}",
                *m
            );
        }
    }

    #[test]
    fn exclusion_des_caracteres_ambigus() {
        let mut rng = OsRng;
        let p = PasswordPolicy {
            length: 64,
            exclude_ambiguous: true,
            ..Default::default()
        };
        for _ in 0..200 {
            let m = generate_password(&p, &mut rng).unwrap();
            for c in AMBIGUS.chars() {
                assert!(!m.contains(c), "caractère ambigu {c} dans {}", *m);
            }
        }
    }

    /// Sans mélange, les premiers caractères seraient prévisibles par classe.
    #[test]
    fn la_premiere_position_n_est_pas_toujours_de_la_meme_classe() {
        let mut rng = OsRng;
        let p = PasswordPolicy {
            length: 8,
            ..Default::default()
        };
        let mut classes = std::collections::HashSet::new();
        for _ in 0..500 {
            let m = generate_password(&p, &mut rng).unwrap();
            let c = m.chars().next().unwrap();
            classes.insert(match c {
                c if c.is_ascii_lowercase() => 0,
                c if c.is_ascii_uppercase() => 1,
                c if c.is_ascii_digit() => 2,
                _ => 3,
            });
        }
        assert_eq!(
            classes.len(),
            4,
            "le mélange final est absent ou insuffisant"
        );
    }

    #[test]
    fn deux_generations_different() {
        let mut rng = OsRng;
        let p = PasswordPolicy::default();
        let a = generate_password(&p, &mut rng).unwrap();
        let b = generate_password(&p, &mut rng).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn politiques_invalides_rejetees() {
        let mut rng = TestRng::new(2);
        // Aucune classe activée.
        let aucune = PasswordPolicy {
            length: 16,
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        };
        assert_eq!(
            generate_password(&aucune, &mut rng),
            Err(Error::InvalidGeneratorParams)
        );

        // Longueur nulle.
        let vide = PasswordPolicy {
            length: 0,
            ..Default::default()
        };
        assert_eq!(
            generate_password(&vide, &mut rng),
            Err(Error::InvalidGeneratorParams)
        );

        // Longueur inférieure au nombre de classes exigées.
        let trop_court = PasswordPolicy {
            length: 3,
            ..Default::default()
        };
        assert_eq!(
            generate_password(&trop_court, &mut rng),
            Err(Error::InvalidGeneratorParams)
        );

        // Longueur démesurée.
        let enorme = PasswordPolicy {
            length: 100_000,
            ..Default::default()
        };
        assert_eq!(
            generate_password(&enorme, &mut rng),
            Err(Error::InvalidGeneratorParams)
        );
    }

    #[test]
    fn entropie_coherente() {
        let p = PasswordPolicy {
            length: 20,
            ..Default::default()
        };
        let bits = entropy_bits(&p);
        // 26 + 26 + 10 + 28 symboles = 90 caractères, soit ~6,49 bits chacun ;
        // 20 × log2(90) ≈ 129,8 bits.
        assert!(bits > 125.0 && bits < 135.0, "entropie obtenue : {bits}");
        assert_eq!(
            entropy_bits(&PasswordPolicy {
                length: 0,
                ..Default::default()
            }),
            0.0
        );
    }
}
