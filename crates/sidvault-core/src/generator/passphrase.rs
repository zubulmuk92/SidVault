//! Générateur de phrases de passe, sur la liste large de l'EFF.
//!
//! 7776 mots correspondent à cinq lancers de dé, soit environ 12,9 bits
//! par mot. Six mots donnent ~77 bits, dix mots ~129.
//!
//! La liste comporte quatre mots composés à trait d'union (`drop-down`,
//! `felt-tip`, `t-shirt`, `yo-yo`) : ce n'est pas une erreur d'extraction,
//! c'est ainsi que l'EFF la publie. C'est pourquoi le séparateur par défaut
//! n'est pas `-` (voir [`PassphrasePolicy::separator`]).

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::rng::{random_below, Rng};

/// Nombre de mots de la liste.
pub const WORDS: usize = 7776;

/// Nombre maximal de mots par phrase.
pub const MOTS_MAX: usize = 128;

/// Liste embarquée, vérifiée par les tests à chaque exécution.
static WORDLIST_BRUTE: &str = include_str!("wordlist.txt");

/// Liste de mots, une entrée par ligne.
pub fn wordlist() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static LISTE: OnceLock<Vec<&'static str>> = OnceLock::new();
    LISTE.get_or_init(|| {
        WORDLIST_BRUTE
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    })
}

/// Règles de génération d'une phrase de passe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphrasePolicy {
    /// Nombre de mots.
    pub word_count: usize,
    /// Caractère de séparation.
    ///
    /// La liste EFF contient quatre mots à trait d'union
    /// (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`) : `-` est donc un
    /// mauvais séparateur, car il rendrait le résultat ambigu à découper.
    /// Le champ reste un `char` libre — un appelant peut toujours choisir
    /// `-` — mais ce n'est pas la valeur par défaut.
    pub separator: char,
    /// Mettre chaque mot en capitale initiale.
    pub capitalize: bool,
    /// Ajouter un chiffre à la fin.
    pub append_digit: bool,
}

impl Default for PassphrasePolicy {
    fn default() -> Self {
        Self {
            word_count: 6,
            separator: '.',
            capitalize: false,
            append_digit: false,
        }
    }
}

/// Entropie de la phrase produite, en bits.
///
/// Ne compte que les mots : la capitalisation et le chiffre final sont
/// déterministes ou quasi, et les faire entrer dans le calcul donnerait à
/// l'utilisateur une confiance injustifiée.
pub fn passphrase_entropy_bits(policy: &PassphrasePolicy) -> f64 {
    policy.word_count as f64 * (WORDS as f64).log2()
}

/// Tire une phrase de passe respectant la politique.
pub fn generate_passphrase(
    policy: &PassphrasePolicy,
    rng: &mut impl Rng,
) -> Result<Zeroizing<String>> {
    if policy.word_count == 0 || policy.word_count > MOTS_MAX {
        return Err(Error::InvalidGeneratorParams);
    }
    let mots = wordlist();
    if mots.len() != WORDS {
        return Err(Error::InvalidGeneratorParams);
    }

    let mut sortie = Zeroizing::new(String::new());
    for i in 0..policy.word_count {
        if i > 0 {
            sortie.push(policy.separator);
        }
        let mot = mots[random_below(rng, WORDS as u32) as usize];
        if policy.capitalize {
            let mut caracteres = mot.chars();
            if let Some(premier) = caracteres.next() {
                sortie.extend(premier.to_uppercase());
                sortie.push_str(caracteres.as_str());
            }
        } else {
            sortie.push_str(mot);
        }
    }

    if policy.append_digit {
        sortie.push(char::from(b'0' + random_below(rng, 10) as u8));
    }
    Ok(sortie)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{OsRng, TestRng};

    #[test]
    fn la_liste_est_conforme() {
        let mots = wordlist();
        assert_eq!(mots.len(), WORDS, "la liste ne compte pas 7776 mots");

        let uniques: std::collections::HashSet<&str> = mots.iter().copied().collect();
        assert_eq!(uniques.len(), WORDS, "la liste contient des doublons");

        for m in mots {
            assert!(!m.is_empty(), "mot vide");
            assert!((3..=9).contains(&m.len()), "longueur inattendue : {m}");
            assert!(
                m.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
                "caractère inattendu : {m}"
            );
        }
    }

    #[test]
    fn nombre_de_mots_respecte() {
        let mut rng = TestRng::new(1);
        for nombre in [4usize, 6, 8, 12] {
            let p = PassphrasePolicy {
                word_count: nombre,
                ..Default::default()
            };
            let phrase = generate_passphrase(&p, &mut rng).unwrap();
            assert_eq!(phrase.split('.').count(), nombre, "obtenu : {}", *phrase);
        }
    }

    #[test]
    fn separateur_respecte() {
        // Séparateur volontairement distinct du défaut (`.`) : sans cela, ce
        // test passerait même si le champ `separator` était ignoré.
        let mut rng = TestRng::new(2);
        let p = PassphrasePolicy {
            separator: ':',
            word_count: 5,
            ..Default::default()
        };
        let phrase = generate_passphrase(&p, &mut rng).unwrap();
        assert_eq!(phrase.split(':').count(), 5, "obtenu : {}", *phrase);
        assert!(
            !phrase.contains('.'),
            "le séparateur par défaut '.' apparaît alors que ':' était demandé : {}",
            *phrase
        );
    }

    #[test]
    fn capitalisation_et_chiffre() {
        let mut rng = OsRng;
        let p = PassphrasePolicy {
            word_count: 5,
            separator: '.',
            capitalize: true,
            append_digit: true,
        };
        for _ in 0..100 {
            let phrase = generate_passphrase(&p, &mut rng).unwrap();
            for mot in phrase.split('.') {
                let nu = mot.trim_end_matches(|c: char| c.is_ascii_digit());
                let premier = nu.chars().next().unwrap();
                assert!(premier.is_ascii_uppercase(), "non capitalisé : {}", *phrase);
            }
            assert!(
                phrase.ends_with(|c: char| c.is_ascii_digit()),
                "sans chiffre : {}",
                *phrase
            );
        }
    }

    #[test]
    fn deux_generations_different() {
        let mut rng = OsRng;
        let p = PassphrasePolicy::default();
        assert_ne!(
            generate_passphrase(&p, &mut rng).unwrap(),
            generate_passphrase(&p, &mut rng).unwrap()
        );
    }

    #[test]
    fn tous_les_mots_sont_atteignables() {
        // Vérifie l'absence de biais grossier sur les bornes de la liste.
        let mut rng = OsRng;
        let p = PassphrasePolicy {
            word_count: 12,
            ..Default::default()
        };
        let mut vus = std::collections::HashSet::new();
        for _ in 0..5_000 {
            for mot in generate_passphrase(&p, &mut rng).unwrap().split('.') {
                vus.insert(mot.to_owned());
            }
        }
        assert!(
            vus.len() > 6_000,
            "seulement {} mots distincts tirés",
            vus.len()
        );
    }

    #[test]
    fn politiques_invalides_rejetees() {
        let mut rng = TestRng::new(3);
        for mauvaise in [
            PassphrasePolicy {
                word_count: 0,
                ..Default::default()
            },
            PassphrasePolicy {
                word_count: 129,
                ..Default::default()
            },
        ] {
            assert_eq!(
                generate_passphrase(&mauvaise, &mut rng),
                Err(Error::InvalidGeneratorParams),
                "{mauvaise:?}"
            );
        }
    }

    #[test]
    fn entropie_de_129_bits_pour_dix_mots() {
        // log2(7776) ≈ 12,925 bits par mot.
        let p = PassphrasePolicy {
            word_count: 10,
            ..Default::default()
        };
        let bits = passphrase_entropy_bits(&p);
        assert!(bits > 129.0 && bits < 129.5, "entropie obtenue : {bits}");
    }

    #[test]
    fn le_separateur_par_defaut_n_apparait_dans_aucun_mot() {
        // La liste EFF contient des mots à trait d'union (drop-down, felt-tip,
        // t-shirt, yo-yo). Le séparateur par défaut doit donc être un caractère
        // qu'aucun mot ne peut contenir, sans quoi la phrase produite serait
        // ambiguë à découper.
        let separateur = PassphrasePolicy::default().separator;
        for mot in wordlist() {
            assert!(
                !mot.contains(separateur),
                "le mot {mot} contient le séparateur par défaut {separateur}"
            );
        }
    }
}
