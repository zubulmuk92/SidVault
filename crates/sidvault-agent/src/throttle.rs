//! Limitation de débit des tentatives de déverrouillage.
//!
//! # Ce qu'on défend, et contre qui
//!
//! La fenêtre de déverrouillage native accepte des tentatives sans compter, et
//! le message `Unlock` du pipe aussi. Cela fait du mot de passe maître la cible
//! d'un **oracle de devinage en ligne** : quelqu'un qui a la fenêtre devant lui
//! — un passant devant un poste laissé déverrouillé, une personne à votre
//! bureau pendant votre pause — n'est freiné que par le coût d'Argon2id, soit
//! environ une seconde et demie par essai. C'est beaucoup pour une phrase de
//! passe, très peu pour un mot de passe court ou réutilisé.
//!
//! # La politique retenue : un délai croissant **plafonné**, jamais un verrou
//!
//! Trois tentatives libres, puis une attente qui double à chaque échec — 5 s,
//! 10 s, 20 s… — plafonnée à cinq minutes. Le compteur repart à zéro au premier
//! déverrouillage réussi, et **rien ne refuse jamais définitivement une
//! tentative de plus**.
//!
//! Le compromis, énoncé plutôt que sous-entendu :
//!
//! - **un plafond de tentatives qui verrouille la fenêtre** défendrait mieux
//!   contre le devinage, au prix inacceptable de transformer une série de fautes
//!   de frappe en perte de données : le propriétaire d'un coffre qui hésite sur
//!   son mot de passe n'a pas de recours administratif, il n'y a personne à
//!   appeler. Un délai, lui, ne ferme rien ;
//! - **trois tentatives libres** parce que se tromper deux fois de suite est le
//!   cas courant — mauvaise disposition de clavier, verrouillage majuscule,
//!   phrase de passe voisine — et qu'imposer une attente dès le premier échec
//!   punirait tout le monde pour un scénario rare ;
//! - **un plafond sur l'attente** parce qu'un doublement sans borne *devient* un
//!   verrou : à la vingtième tentative, l'attente dépasserait la journée. Cinq
//!   minutes laissent douze essais par heure à qui cherche vraiment son mot de
//!   passe, ce qui suffit à retrouver une phrase oubliée sur plusieurs jours,
//!   pendant que douze essais par heure ne mènent nulle part pour un attaquant.
//!
//! # Ce que cette limite ne fait pas
//!
//! Le compteur vit **en mémoire**, dans l'acteur, et ne survit pas à un
//! redémarrage de l'agent. Ce choix est expliqué à [`UnlockThrottle`] : le
//! résumer d'un mot, persister ne défendrait pas contre l'attaquant qui peut
//! redémarrer l'agent, puisque le même attaquant peut supprimer le fichier qui
//! porterait l'état.
//!
//! # Aucune attente n'est jamais *dormie*
//!
//! Ce module ne dort pas et ne fait rien dormir : il **refuse** pendant la
//! temporisation, il ne diffère pas. L'acteur est le détenteur unique de l'état
//! de l'agent et sert ses messages en file (`docs/j2a-spec.md` §4.4) ;
//! l'endormir cinq minutes suspendrait tous les autres clients, c'est-à-dire
//! transformerait la limitation de débit elle-même en déni de service. Un refus
//! immédiat coûte de surcroît **zéro dérivation Argon2id**, ce qui retire à
//! l'attaquant jusqu'au travail qu'il faisait faire à la machine.

/// Nombre de tentatives consécutives infructueuses tolérées sans aucune
/// attente.
///
/// **Cinq, et non trois comme au premier jet.** Trois a été mesuré sur un vrai
/// propriétaire : quelques refus authentiques — un champ de fichier-clé resté
/// vide — puis la temporisation prend le relais, et à partir de là tout essai
/// est refusé, mot de passe correct compris. Le diagnostic a coûté une heure à
/// quelqu'un dont le mot de passe n'avait jamais été en cause.
///
/// Ce que cet assouplissement concède, chiffré plutôt qu'estimé : Argon2id est
/// calibré à environ une seconde et demie par tentative, ce qui borne déjà un
/// devineur au clavier à une quarantaine d'essais par minute. Passer de trois à
/// cinq essais libres lui offre deux tentatives de plus **une seule fois**,
/// après quoi les attentes s'enchaînent comme avant. Le rôle de cette limite
/// n'est pas de fixer le coût d'une tentative — la fonction de dérivation s'en
/// charge — mais d'empêcher qu'on martèle la fenêtre indéfiniment.
pub const TENTATIVES_LIBRES: u32 = 5;

/// Première attente imposée, en millisecondes.
pub const ATTENTE_INITIALE_MS: i64 = 5_000;

/// Plafond de l'attente, en millisecondes : une minute.
///
/// **Une minute, et non cinq.** Un plafond de cinq minutes punit le
/// propriétaire bien plus qu'il ne ralentit un attaquant : celui-ci est déjà
/// borné par le coût d'Argon2id, tandis que l'utilisateur légitime qui vient de
/// se tromper cinq fois sur une phrase de passe longue se retrouvait enfermé
/// dehors pour un quart d'heure cumulé. Une minute suffit à rendre le
/// martèlement inutile, et reste supportable pour qui a simplement mal tapé.
pub const ATTENTE_MAXIMALE_MS: i64 = 60_000;

/// Verdict rendu avant toute dérivation de clé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleVerdict {
    /// La tentative peut être évaluée.
    Autorisee,
    /// La tentative est refusée sans être évaluée ; voici le temps restant.
    Temporisee {
        /// Millisecondes restant avant qu'une tentative soit acceptée.
        /// Toujours strictement positif.
        reste_ms: i64,
    },
}

/// Attente à imposer après `echecs` échecs consécutifs.
///
/// Croissance géométrique de raison 2 à partir de [`ATTENTE_INITIALE_MS`], une
/// fois les [`TENTATIVES_LIBRES`] épuisées, plafonnée à
/// [`ATTENTE_MAXIMALE_MS`]. Fonction totale : aucun nombre d'échecs, pas même
/// `u32::MAX`, ne produit de débordement ni d'attente infinie.
pub fn attente_pour(echecs: u32) -> i64 {
    let Some(rang) = echecs.checked_sub(TENTATIVES_LIBRES) else {
        return 0;
    };
    if rang == 0 {
        return 0;
    }
    // `rang == 1` est la première attente ; chaque échec suivant double.
    // Au-delà de 32 doublements le décalage serait indéfini : le plafond est de
    // toute façon atteint bien avant.
    let doublements = rang - 1;
    if doublements >= 32 {
        return ATTENTE_MAXIMALE_MS;
    }
    ATTENTE_INITIALE_MS
        .saturating_mul(1i64 << doublements)
        .min(ATTENTE_MAXIMALE_MS)
}

/// Compteur d'échecs consécutifs et temporisation qui en découle.
///
/// # Où cet état vit, et pourquoi là
///
/// Dans l'acteur (`crate::actor`), jamais dans la fenêtre. Une temporisation
/// portée par la fenêtre disparaîtrait avec elle : annuler puis redemander la
/// fenêtre remettrait le compteur à zéro, ce qui n'est pas une limite mais une
/// formalité. Dans l'acteur, le compteur est partagé par **toutes** les voies de
/// déverrouillage — la fenêtre native, l'icône de barre système, et le message
/// `Unlock` du pipe — parce que ce sont trois portes sur la même serrure.
///
/// # Pourquoi rien n'est écrit sur disque
///
/// Le compteur ne survit pas à un redémarrage de l'agent, et c'est un choix.
/// Persister l'état supposerait un fichier à côté du coffre ; or l'attaquant
/// capable de redémarrer l'agent exécute déjà du code sous le compte de
/// l'utilisateur, donc peut supprimer ce fichier tout aussi facilement. La
/// persistance n'apporterait aucune garantie contre lui — seulement une écriture
/// disque à chaque mauvais mot de passe, et un fichier de plus dont l'absence,
/// la corruption et la remise à zéro seraient à traiter.
///
/// **Ce que cela concède, dit franchement** : un attaquant qui sait redémarrer
/// l'agent revient à un devinage borné par le seul coût d'Argon2id. Cette limite
/// défend contre le devinage **au clavier**, devant une fenêtre ouverte ; elle
/// ne défend pas contre du code hostile exécuté sous le compte de
/// l'utilisateur — ce que le `README` énonce déjà comme hors de portée de ce
/// logiciel.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnlockThrottle {
    /// Échecs consécutifs depuis le dernier succès.
    echecs: u32,
    /// Attente imposée par le dernier échec, en millisecondes. Sert aussi de
    /// borne haute au temps restant, ce qui rend un recul de l'horloge
    /// inoffensif.
    attente_ms: i64,
    /// Instant à partir duquel une tentative est acceptée.
    ouvert_a_ms: i64,
}

impl UnlockThrottle {
    /// Compteur neuf : aucune attente, aucun échec.
    pub fn new() -> Self {
        Self::default()
    }

    /// Échecs consécutifs depuis le dernier succès. Pour le journal, jamais
    /// pour une décision.
    pub fn failures(&self) -> u32 {
        self.echecs
    }

    /// Millisecondes restant avant qu'une tentative soit acceptée, `0` si elle
    /// l'est déjà.
    ///
    /// **Le résultat est borné par la dernière attente imposée**, et pas
    /// seulement par l'instant d'ouverture. Sans cette borne, une horloge
    /// système reculée — changement de fuseau, correction manuelle, pile de
    /// carte mère à plat — enfermerait le propriétaire du coffre dehors pour la
    /// durée du recul, ce qui serait exactement le verrou que cette politique
    /// refuse d'être.
    pub fn remaining_ms(&self, maintenant_ms: i64) -> i64 {
        self.ouvert_a_ms
            .saturating_sub(maintenant_ms)
            .clamp(0, self.attente_ms)
    }

    /// Une tentative peut-elle être évaluée maintenant ?
    pub fn verdict(&self, maintenant_ms: i64) -> ThrottleVerdict {
        match self.remaining_ms(maintenant_ms) {
            0 => ThrottleVerdict::Autorisee,
            reste_ms => ThrottleVerdict::Temporisee { reste_ms },
        }
    }

    /// Enregistre un échec et arme la temporisation suivante.
    pub fn note_failure(&mut self, maintenant_ms: i64) {
        // Saturation plutôt que débordement : `attente_pour` rend de toute
        // façon le plafond bien avant `u32::MAX`.
        self.echecs = self.echecs.saturating_add(1);
        self.attente_ms = attente_pour(self.echecs);
        self.ouvert_a_ms = maintenant_ms.saturating_add(self.attente_ms);
    }

    /// Enregistre un succès : tout repart de zéro.
    pub fn note_success(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le barème, valeur par valeur. NE PAS ajuster ces constantes pour faire
    /// passer un test : elles *sont* la politique, et la changer est une
    /// décision à prendre, pas un ajustement.
    ///
    /// Cette table a été révisée une fois, et délibérément : cinq essais libres
    /// au lieu de trois, plafond d'une minute au lieu de cinq. La raison est
    /// documentée sur les constantes — un propriétaire réel s'est retrouvé
    /// enfermé dehors avec le bon mot de passe. Ce n'était pas un ajustement de
    /// confort mais une décision, et c'est pourquoi elle est écrite.
    #[test]
    fn le_bareme_des_attentes() {
        for (echecs, attendu_ms) in [
            (0u32, 0i64),
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 0),
            (5, 0),
            (6, 5_000),
            (7, 10_000),
            (8, 20_000),
            (9, 40_000),
            // Plafonné : 80 000 ms serait la suite géométrique.
            (10, 60_000),
            (11, 60_000),
            (100, 60_000),
            (u32::MAX, 60_000),
        ] {
            assert_eq!(attente_pour(echecs), attendu_ms, "après {echecs} échecs");
        }
    }

    /// La propriété qui protège le propriétaire du coffre : l'attente est
    /// toujours finie, donc une nouvelle tentative est toujours possible. Un
    /// verrou définitif aurait ici une attente qui grandit sans borne.
    #[test]
    fn aucune_attente_n_est_jamais_definitive() {
        for echecs in [TENTATIVES_LIBRES + 1, 12, 64, 1_000, u32::MAX] {
            let attente = attente_pour(echecs);
            assert!(attente > 0, "{echecs}");
            assert!(
                attente <= ATTENTE_MAXIMALE_MS,
                "{echecs} échecs donnent {attente} ms"
            );
        }
    }

    #[test]
    fn les_premiers_echecs_libres_ne_font_pas_attendre() {
        let mut limite = UnlockThrottle::new();
        for tour in 1..=TENTATIVES_LIBRES {
            // Chaque tour à un instant distinct : une temporisation qui
            // s'armerait par accident se verrait quand même.
            let maintenant = 1_000i64 + i64::from(tour);
            limite.note_failure(maintenant);
            assert_eq!(limite.failures(), tour);
            assert_eq!(
                limite.verdict(maintenant),
                ThrottleVerdict::Autorisee,
                "échec {tour}"
            );
        }
    }

    /// Le premier échec au-delà des essais libres arme l'attente, l'horloge la
    /// consume, et rien ne dort.
    #[test]
    fn le_premier_echec_non_libre_temporise_jusqu_a_l_expiration() {
        let mut limite = UnlockThrottle::new();
        for _ in 0..=TENTATIVES_LIBRES {
            limite.note_failure(10_000);
        }
        assert_eq!(
            limite.verdict(10_000),
            ThrottleVerdict::Temporisee { reste_ms: 5_000 }
        );
        assert_eq!(
            limite.verdict(12_500),
            ThrottleVerdict::Temporisee { reste_ms: 2_500 }
        );
        // À l'instant exact de l'ouverture, la tentative passe.
        assert_eq!(limite.verdict(15_000), ThrottleVerdict::Autorisee);
        assert_eq!(limite.verdict(999_999), ThrottleVerdict::Autorisee);
    }

    /// Une tentative refusée pendant la temporisation ne la prolonge pas
    /// d'elle-même : elle est refusée *avant* d'être évaluée, donc n'est pas un
    /// échec. Sans cela, marteler la fenêtre repousserait indéfiniment
    /// l'échéance et fabriquerait le verrou qu'on refuse.
    #[test]
    fn marteler_pendant_l_attente_ne_la_prolonge_pas() {
        let mut limite = UnlockThrottle::new();
        for _ in 0..=TENTATIVES_LIBRES {
            limite.note_failure(0);
        }
        let reste_initial = limite.remaining_ms(0);
        for instant in [0i64, 100, 200, 4_900] {
            assert!(matches!(
                limite.verdict(instant),
                ThrottleVerdict::Temporisee { .. }
            ));
        }
        assert_eq!(limite.remaining_ms(0), reste_initial);
        assert_eq!(limite.failures(), TENTATIVES_LIBRES + 1);
    }

    #[test]
    fn un_succes_efface_tout() {
        let mut limite = UnlockThrottle::new();
        for _ in 0..8 {
            limite.note_failure(0);
        }
        assert!(limite.remaining_ms(0) > 0);
        limite.note_success();
        assert_eq!(limite.failures(), 0);
        assert_eq!(limite.verdict(0), ThrottleVerdict::Autorisee);
        // Et le barème repart du début, pas du dernier palier atteint.
        limite.note_failure(0);
        assert_eq!(limite.verdict(0), ThrottleVerdict::Autorisee);
    }

    /// Une horloge système reculée ne doit pas enfermer le propriétaire dehors
    /// plus longtemps que l'attente qu'il a réellement méritée.
    #[test]
    fn une_horloge_reculee_ne_prolonge_pas_l_attente() {
        let mut limite = UnlockThrottle::new();
        for _ in 0..=TENTATIVES_LIBRES {
            limite.note_failure(1_000_000);
        }
        // L'horloge recule d'un an : le reste est borné par les 5 s imposées.
        assert_eq!(limite.remaining_ms(1_000_000 - 31_536_000_000), 5_000);
    }

    /// Un saut avant de l'horloge — sortie de veille — ouvre simplement la
    /// tentative suivante, sans effet de bord.
    #[test]
    fn un_saut_avant_de_l_horloge_ouvre_la_tentative() {
        let mut limite = UnlockThrottle::new();
        for _ in 0..6 {
            limite.note_failure(0);
        }
        assert!(limite.remaining_ms(0) > 0);
        assert_eq!(limite.verdict(i64::MAX), ThrottleVerdict::Autorisee);
    }

    /// Aucun instant, aussi absurde soit-il, ne fait paniquer ce module :
    /// `panic = "abort"` ferait de la moindre panique la mort de l'agent.
    #[test]
    fn aucun_instant_extreme_ne_panique() {
        let mut limite = UnlockThrottle::new();
        for instant in [i64::MIN, -1, 0, i64::MAX] {
            limite.note_failure(instant);
            let _ = limite.verdict(i64::MIN);
            let _ = limite.verdict(i64::MAX);
            let _ = limite.remaining_ms(instant);
        }
    }
}
