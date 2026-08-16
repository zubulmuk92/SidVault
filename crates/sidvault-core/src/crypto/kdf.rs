//! Dérivation de la clé maîtresse par Argon2id.
//!
//! Le fichier-clé est passé en paramètre `secret` d'Argon2 — l'usage prévu
//! par la spécification pour un poivre (spec §4.4).

use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::{Error, Result};
use crate::secret::Key;

/// Mémoire minimale acceptée, en kibioctets (8 Mio).
pub const M_KIB_MIN: u32 = 8_192;
/// Mémoire maximale acceptée, en kibioctets (4 Gio).
pub const M_KIB_MAX: u32 = 4_194_304;
/// Nombre de passes minimal.
pub const T_MIN: u32 = 1;
/// Nombre de passes maximal.
pub const T_MAX: u32 = 16;
/// Parallélisme minimal.
pub const P_MIN: u32 = 1;
/// Parallélisme maximal.
pub const P_MAX: u32 = 16;

/// Plafond de mémoire retenu par la calibration : 1 Gio.
const M_KIB_PLAFOND_CALIBRATION: u32 = 1_048_576;

/// Paramètres de coût d'Argon2id, tels qu'inscrits dans l'en-tête du coffre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Mémoire en kibioctets.
    pub m_kib: u32,
    /// Nombre de passes.
    pub t: u32,
    /// Parallélisme.
    pub p: u32,
}

impl Argon2Params {
    /// Vérifie que les paramètres sont dans les bornes admises.
    ///
    /// Cette validation est appliquée à l'ouverture de tout fichier : elle
    /// plafonne l'allocation qu'un en-tête trafiqué peut réclamer, sans
    /// garantir qu'elle reste petite — la borne haute (4 Gio) est une marge
    /// d'interopérabilité délibérée, bien au-delà du 1 Gio que nous émettons
    /// nous-mêmes.
    pub fn validate(&self) -> Result<()> {
        let ok = (M_KIB_MIN..=M_KIB_MAX).contains(&self.m_kib)
            && (T_MIN..=T_MAX).contains(&self.t)
            && (P_MIN..=P_MAX).contains(&self.p);
        if ok {
            Ok(())
        } else {
            Err(Error::InvalidKdfParams)
        }
    }

    /// Point de départ raisonnable avant calibration, pour un budget mémoire donné.
    pub fn recommended(ram_budget_mib: u32) -> Self {
        let m_kib = (ram_budget_mib / 2)
            .saturating_mul(1024)
            .clamp(M_KIB_MIN, M_KIB_PLAFOND_CALIBRATION);
        Self { m_kib, t: 3, p: 4 }
    }
}

/// Dérive la clé maîtresse à partir du mot de passe et, le cas échéant, du poivre.
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; 32],
    pepper: Option<&[u8]>,
    params: &Argon2Params,
) -> Result<Key> {
    params.validate()?;

    // Un poivre vide est indistinguable de l'absence de poivre : accepter
    // un fichier-clé de zéro octet laisserait croire à une protection à
    // deux facteurs qui n'existe pas.
    if matches!(pepper, Some(secret) if secret.is_empty()) {
        return Err(Error::InvalidKdfParams);
    }

    let cost = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| Error::InvalidKdfParams)?;

    let argon = match pepper {
        Some(secret) => Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, cost)
            .map_err(|_| Error::InvalidKdfParams)?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, cost),
    };

    let mut sortie = Key::zeroed();
    argon
        .hash_password_into(password, salt, sortie.expose_mut())
        .map_err(|_| Error::InvalidKdfParams)?;
    Ok(sortie)
}

/// Choisit des paramètres atteignant `target_ms` sans le dépasser.
///
/// `measure` renvoie la durée observée, en millisecondes, pour un jeu de
/// paramètres donné. La mesure est fournie par l'appelant : cette crate
/// n'a pas accès à l'horloge.
///
/// La mémoire est augmentée en priorité — c'est elle qui pénalise une
/// attaque parallélisée — et le nombre de passes n'intervient que lorsque
/// le budget mémoire est épuisé (spec §4.4).
pub fn calibrate(
    target_ms: u64,
    ram_budget_mib: u32,
    mut measure: impl FnMut(&Argon2Params) -> u64,
) -> Argon2Params {
    let plafond = (ram_budget_mib / 2)
        .saturating_mul(1024)
        .clamp(M_KIB_MIN, M_KIB_PLAFOND_CALIBRATION);

    let mut retenu = Argon2Params {
        m_kib: M_KIB_MIN,
        t: T_MIN,
        p: 4,
    };

    // Phase 1 — doubler la mémoire tant que l'on reste sous la cible.
    while retenu.m_kib < plafond {
        let suivant = Argon2Params {
            m_kib: retenu.m_kib.saturating_mul(2).min(plafond),
            ..retenu
        };
        if measure(&suivant) > target_ms {
            break;
        }
        retenu = suivant;
    }

    // Phase 2 — le budget mémoire est épuisé : ajouter des passes.
    while retenu.t < T_MAX {
        let suivant = Argon2Params {
            t: retenu.t + 1,
            ..retenu
        };
        if measure(&suivant) > target_ms {
            break;
        }
        retenu = suivant;
    }

    debug_assert_eq!(retenu.validate(), Ok(()));
    retenu
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, Params, Version};

    /// Paramètres volontairement minuscules : ces tests vérifient un
    /// paramétrage, pas une résistance.
    fn rapides() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    #[test]
    fn derivation_deterministe_et_de_32_octets() {
        let p = rapides();
        let a = derive_master_key(b"motdepasse", &[1u8; 32], None, &p).unwrap();
        let b = derive_master_key(b"motdepasse", &[1u8; 32], None, &p).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.expose().len(), 32);
        assert_ne!(a.expose(), &[0u8; 32]);
    }

    #[test]
    fn le_poivre_est_reellement_pris_en_compte() {
        let p = rapides();
        let sans = derive_master_key(b"motdepasse", &[1u8; 32], None, &p).unwrap();
        let avec = derive_master_key(b"motdepasse", &[1u8; 32], Some(&[9u8; 32]), &p).unwrap();
        assert_ne!(sans, avec, "le fichier-clé n'est pas transmis à Argon2");

        let autre = derive_master_key(b"motdepasse", &[1u8; 32], Some(&[8u8; 32]), &p).unwrap();
        assert_ne!(avec, autre, "deux poivres différents donnent la même clé");

        // Vérifie non seulement que le poivre change la sortie, mais qu'il
        // est bien passé en paramètre `secret` d'Argon2 — et non concaténé
        // au mot de passe ou mélangé au sel, ce que les assertions
        // négatives ci-dessus ne distingueraient pas.
        let cost = Params::new(p.m_kib, p.t, p.p, Some(32)).unwrap();
        let mut attendu = [0u8; 32];
        Argon2::new_with_secret(&[9u8; 32], Algorithm::Argon2id, Version::V0x13, cost)
            .unwrap()
            .hash_password_into(b"motdepasse", &[1u8; 32], &mut attendu)
            .unwrap();
        assert_eq!(
            avec.expose(),
            &attendu,
            "le poivre n'est pas passé en paramètre `secret` d'Argon2"
        );
    }

    #[test]
    fn un_poivre_vide_est_refuse() {
        assert_eq!(
            derive_master_key(b"mdp", &[1u8; 32], Some(&[]), &rapides()),
            Err(Error::InvalidKdfParams),
            "un fichier-clé vide passe pour une absence de fichier-clé"
        );
    }

    #[test]
    fn le_sel_et_le_mot_de_passe_sont_pris_en_compte() {
        let p = rapides();
        let base = derive_master_key(b"mdp", &[1u8; 32], None, &p).unwrap();
        assert_ne!(
            base,
            derive_master_key(b"mdp", &[2u8; 32], None, &p).unwrap()
        );
        assert_ne!(
            base,
            derive_master_key(b"autre", &[1u8; 32], None, &p).unwrap()
        );
    }

    #[test]
    fn les_parametres_sont_honores() {
        let base = derive_master_key(b"mdp", &[1u8; 32], None, &rapides()).unwrap();
        let m = Argon2Params {
            m_kib: 16384,
            t: 1,
            p: 1,
        };
        let t = Argon2Params {
            m_kib: 8192,
            t: 2,
            p: 1,
        };
        let par = Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 2,
        };
        assert_ne!(
            base,
            derive_master_key(b"mdp", &[1u8; 32], None, &m).unwrap()
        );
        assert_ne!(
            base,
            derive_master_key(b"mdp", &[1u8; 32], None, &t).unwrap()
        );
        assert_ne!(
            base,
            derive_master_key(b"mdp", &[1u8; 32], None, &par).unwrap()
        );
    }

    /// Vérifie que l'on utilise bien Argon2**id** en version 0x13, et pas
    /// une variante voisine. Les concurrents sont construits ici même.
    #[test]
    fn c_est_bien_argon2id_version_0x13() {
        let p = rapides();
        let notre = derive_master_key(b"mdp", &[1u8; 32], None, &p).unwrap();

        let cost = Params::new(p.m_kib, p.t, p.p, Some(32)).unwrap();
        let mut concurrent = [0u8; 32];

        for (algo, version, nom) in [
            (Algorithm::Argon2i, Version::V0x13, "Argon2i"),
            (Algorithm::Argon2d, Version::V0x13, "Argon2d"),
            (Algorithm::Argon2id, Version::V0x10, "Argon2id v0x10"),
        ] {
            Argon2::new(algo, version, cost.clone())
                .hash_password_into(b"mdp", &[1u8; 32], &mut concurrent)
                .unwrap();
            assert_ne!(
                notre.expose(),
                &concurrent,
                "la dérivation coïncide avec {nom} : mauvaise variante ou mauvaise version"
            );
        }
    }

    #[test]
    fn parametres_hors_bornes_rejetes() {
        for mauvais in [
            Argon2Params {
                m_kib: 1024,
                t: 1,
                p: 1,
            },
            Argon2Params {
                m_kib: 8_388_608,
                t: 1,
                p: 1,
            },
            Argon2Params {
                m_kib: 8192,
                t: 0,
                p: 1,
            },
            Argon2Params {
                m_kib: 8192,
                t: 17,
                p: 1,
            },
            Argon2Params {
                m_kib: 8192,
                t: 1,
                p: 0,
            },
            Argon2Params {
                m_kib: 8192,
                t: 1,
                p: 17,
            },
        ] {
            assert_eq!(
                mauvais.validate(),
                Err(Error::InvalidKdfParams),
                "{mauvais:?}"
            );
            assert_eq!(
                derive_master_key(b"mdp", &[1u8; 32], None, &mauvais),
                Err(Error::InvalidKdfParams),
                "{mauvais:?} accepté par derive_master_key"
            );
        }
    }

    #[test]
    fn recommended_reste_dans_les_bornes() {
        for ram in [512u32, 2048, 8192, 65536] {
            let p = Argon2Params::recommended(ram);
            assert_eq!(p.validate(), Ok(()), "ram = {ram} Mio → {p:?}");
        }
    }

    /// Modèle de coût synthétique : une passe sur 1 Mio coûte 2 ms.
    fn cout_synthetique(p: &Argon2Params) -> u64 {
        (p.m_kib as u64 / 1024) * p.t as u64 * 2
    }

    #[test]
    fn calibrate_atteint_la_cible_sans_la_depasser() {
        let p = calibrate(1500, 1024, cout_synthetique);
        let cout = cout_synthetique(&p);
        assert_eq!(p.validate(), Ok(()));
        assert!(cout <= 1500, "cible dépassée : {cout} ms pour {p:?}");
        assert!(cout >= 750, "cible manquée de trop : {cout} ms pour {p:?}");
    }

    #[test]
    fn calibrate_privilegie_la_memoire_sur_les_passes() {
        // Avec un budget mémoire large, la mémoire doit être consommée
        // avant que le nombre de passes n'augmente (spec §4.4).
        let p = calibrate(4000, 4096, cout_synthetique);
        assert!(p.m_kib >= 524_288, "mémoire sous-utilisée : {p:?}");
    }

    #[test]
    fn calibrate_reste_valide_sur_machine_tres_lente() {
        // Une machine si lente que même le minimum dépasse la cible : on
        // renvoie tout de même des paramètres valides, jamais dégradés
        // sous le plancher.
        let p = calibrate(1, 4096, |_| 100_000);
        assert_eq!(p.validate(), Ok(()));
        assert!(p.m_kib >= M_KIB_MIN);
    }
}
