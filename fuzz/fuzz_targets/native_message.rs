#![no_main]
//! Cible de fuzzing du codec de trame de native messaging
//! (`sidvault_proxy::trame`).
//!
//! Les octets décodés ici viennent du navigateur, donc d'une extension, donc en
//! dernière analyse d'une page web. Les quatre octets de préfixe sont une
//! **prétention**, pas une instruction d'allocation, et le module le dit : cette
//! cible le prouve.
//!
//! # Ce qui est affirmé, au-delà de « ne panique pas »
//!
//! 1. **Aucune allocation au-delà du plafond documenté.** Un allocateur global
//!    compteur enregistre la plus grosse allocation unitaire demandée pendant
//!    l'appel — et pendant lui seul, la comptabilité de la cible restant hors de
//!    la fenêtre de mesure. Un préfixe annonçant 4 Gio doit être refusé sans
//!    qu'un octet soit réservé, donc sans que ce compteur dépasse
//!    `MAX_MESSAGE_LEN`.
//! 2. **Jamais une trame partielle prise pour complète.** Chaque message rendu
//!    est reconfronté aux octets d'entrée : son préfixe de longueur et son corps
//!    doivent s'y retrouver, à la position exacte, octet pour octet. Un
//!    décodeur qui « compléterait » un corps tronqué échouerait ici.
//! 3. **Une fin propre est une fin de flux.** `Ok(None)` n'arrive qu'une fois
//!    tous les octets consommés, jamais au milieu.
//! 4. **La fragmentation ne change pas l'issue.** Le même flux est décodé en un
//!    bloc, octet par octet, puis par morceaux irréguliers entrecoupés
//!    d'`Interrupted`. Les trois suites de résultats doivent être identiques :
//!    c'est la propriété qu'un tube réel met en défaut de façon intermittente,
//!    donc celle qu'un test à une seule lecture ne verrait jamais.
//! 5. **L'écriture est l'inverse de la lecture.** Chaque corps lu, réécrit par
//!    `ecrire_message`, reproduit exactement les octets d'où il vient.
//!
//! L'entrée est un flux d'octets brut : c'est déjà exactement ce que le
//! navigateur écrit, donc les graines du corpus sont de vraies trames.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Plus grosse allocation unitaire demandée pendant que la fenêtre de mesure
/// est ouverte.
static PLUS_GROSSE_ALLOCATION: AtomicUsize = AtomicUsize::new(0);

/// La fenêtre de mesure est-elle ouverte ? Hors de cette fenêtre, la
/// comptabilité de la cible elle-même ne doit pas être imputée au module
/// mesuré.
static MESURE_OUVERTE: AtomicBool = AtomicBool::new(false);

/// Allocateur global qui ne fait qu'observer : il délègue tout au système et se
/// contente d'enregistrer la taille demandée. Aucune allocation dans le
/// crochet lui-même, sans quoi il s'appellerait indéfiniment.
struct Compteur;

// SAFETY: chaque méthode délègue à `System` avec la même `Layout` reçue, sans
// rien changer au pointeur rendu ni aux invariants de l'allocateur.
unsafe impl GlobalAlloc for Compteur {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        noter(layout.size());
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        noter(layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, taille: usize) -> *mut u8 {
        noter(taille);
        System.realloc(ptr, layout, taille)
    }
}

/// Enregistre une taille demandée, si la fenêtre de mesure est ouverte.
fn noter(taille: usize) {
    if MESURE_OUVERTE.load(Ordering::Relaxed) {
        PLUS_GROSSE_ALLOCATION.fetch_max(taille, Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATEUR: Compteur = Compteur;

/// Outils de la cible. Regroupés dans un module pour ne porter qu'un seul
/// `cfg` : `sidvault-proxy` lie Win32 sans conditionnel et ne se compile donc
/// que sous Windows.
#[cfg(windows)]
mod outils {
    use std::io::{self, Read};
    use std::sync::atomic::Ordering;

    use sidvault_proxy::trame::{
        ecrire_message, lire_message, texte_du_message, ErreurTrame, MAX_MESSAGE_LEN,
    };

    use super::{MESURE_OUVERTE, PLUS_GROSSE_ALLOCATION};

    /// Nombre de messages lus au plus par flux : au-delà, la cible ne teste que
    /// sa propre boucle.
    const MAX_MESSAGES: usize = 64;

    /// Issue d'une lecture, sous une forme comparable d'un découpage à l'autre.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Issue {
        /// Un message complet.
        Message(Vec<u8>),
        /// Fin de flux propre.
        Fin,
        /// Violation de trame.
        Erreur(ErreurTrame),
        /// Le plafond de messages de la cible a été atteint.
        Assez,
    }

    /// Source qui ne rend qu'un octet par lecture : le comportement d'un tube
    /// dont l'écrivain est plus lent que le lecteur.
    pub struct UnOctet<'a> {
        pub reste: &'a [u8],
    }

    impl Read for UnOctet<'_> {
        fn read(&mut self, cible: &mut [u8]) -> io::Result<usize> {
            if self.reste.is_empty() || cible.is_empty() {
                return Ok(0);
            }
            cible[0] = self.reste[0];
            self.reste = &self.reste[1..];
            Ok(1)
        }
    }

    /// Source qui rend des morceaux de tailles irrégulières et s'interrompt de
    /// temps en temps. Le découpage est tiré d'un générateur congruentiel
    /// alimenté par le flux lui-même : il varie donc avec l'entrée sans que la
    /// cible ait besoin d'octets de contrôle qui rendraient les graines du
    /// corpus illisibles.
    pub struct Hachee<'a> {
        pub reste: &'a [u8],
        pub etat: u32,
    }

    impl Read for Hachee<'_> {
        fn read(&mut self, cible: &mut [u8]) -> io::Result<usize> {
            self.etat = self
                .etat
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            if self.etat % 8 == 0 {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            if self.reste.is_empty() || cible.is_empty() {
                return Ok(0);
            }
            let voulu = 1 + (self.etat >> 8) as usize % 7;
            let n = voulu.min(cible.len()).min(self.reste.len());
            cible[..n].copy_from_slice(&self.reste[..n]);
            self.reste = &self.reste[n..];
            Ok(n)
        }
    }

    /// Lit tout ce que la source veut bien rendre, en mesurant l'allocation de
    /// chaque appel.
    pub fn suite<R: Read>(source: &mut R) -> Vec<Issue> {
        let mut issues = Vec::new();
        loop {
            if issues.len() >= MAX_MESSAGES {
                issues.push(Issue::Assez);
                return issues;
            }

            // La fenêtre de mesure n'entoure que l'appel : ni la construction
            // du vecteur d'issues, ni les `assert!` ci-dessous ne doivent être
            // imputés au module mesuré (invariant 1).
            PLUS_GROSSE_ALLOCATION.store(0, Ordering::Relaxed);
            MESURE_OUVERTE.store(true, Ordering::Relaxed);
            let lue = lire_message(source);
            MESURE_OUVERTE.store(false, Ordering::Relaxed);

            let pic = PLUS_GROSSE_ALLOCATION.load(Ordering::Relaxed);
            assert!(
                pic <= MAX_MESSAGE_LEN,
                "une longueur annoncée a été prise pour une instruction \
                 d'allocation : {pic} octets demandés d'un coup, plafond \
                 {MAX_MESSAGE_LEN}"
            );

            match lue {
                Ok(Some(corps)) => {
                    assert!(
                        !corps.is_empty() && corps.len() <= MAX_MESSAGE_LEN,
                        "corps de longueur {} rendu, hors 1..={MAX_MESSAGE_LEN}",
                        corps.len()
                    );
                    // Ne juge que l'encodage, et ne doit pas paniquer : un
                    // corps non UTF-8 est une erreur, jamais un arrêt.
                    assert_eq!(
                        texte_du_message(&corps).is_ok(),
                        core::str::from_utf8(&corps).is_ok()
                    );
                    issues.push(Issue::Message(corps.to_vec()));
                }
                Ok(None) => {
                    issues.push(Issue::Fin);
                    return issues;
                }
                Err(erreur) => {
                    issues.push(Issue::Erreur(erreur));
                    return issues;
                }
            }
        }
    }

    /// Reconfronte les messages lus aux octets d'entrée : invariants 2, 3 et 5.
    pub fn verifier_contre_l_entree(donnees: &[u8], issues: &[Issue]) {
        let mut position = 0usize;
        for issue in issues {
            match issue {
                Issue::Message(corps) => {
                    let attendu = (corps.len() as u32).to_le_bytes();
                    let fin_prefixe = position + 4;
                    let fin_corps = fin_prefixe + corps.len();
                    assert!(
                        fin_corps <= donnees.len(),
                        "message de {} octets rendu alors que le flux n'en \
                         contient plus assez à la position {position}",
                        corps.len()
                    );
                    assert_eq!(
                        &donnees[position..fin_prefixe],
                        &attendu[..],
                        "préfixe reconstruit différent de celui du flux à \
                         {position}"
                    );
                    assert_eq!(
                        &donnees[fin_prefixe..fin_corps],
                        &corps[..],
                        "corps rendu différent de celui du flux à {fin_prefixe}"
                    );

                    // Invariant 5 : l'écriture reproduit la trame d'origine.
                    let mut reecrite = Vec::new();
                    ecrire_message(&mut reecrite, corps)
                        .expect("un corps déjà lu doit être réécrivable");
                    assert_eq!(
                        &reecrite[..],
                        &donnees[position..fin_corps],
                        "réécriture non identique à la trame lue"
                    );

                    position = fin_corps;
                }
                // Invariant 3 : une fin propre n'arrive qu'au bout du flux.
                Issue::Fin => assert_eq!(
                    position,
                    donnees.len(),
                    "fin propre annoncée alors qu'il reste des octets"
                ),
                Issue::Erreur(_) | Issue::Assez => {}
            }
        }
    }
}

#[cfg(windows)]
libfuzzer_sys::fuzz_target!(|donnees: &[u8]| {
    use outils::{suite, Hachee, UnOctet};

    // `&[u8]` rend tout ce qu'on lui demande d'un coup : le cas du message déjà
    // entièrement arrivé.
    let mut bloc = donnees;
    let en_bloc = suite(&mut bloc);

    let mut un_octet = UnOctet { reste: donnees };
    let octet_par_octet = suite(&mut un_octet);

    let mut hachee = Hachee {
        reste: donnees,
        etat: donnees.len() as u32,
    };
    let par_morceaux = suite(&mut hachee);

    // Invariant 4.
    assert_eq!(
        en_bloc, octet_par_octet,
        "le découpage des lectures change l'issue"
    );
    assert_eq!(
        en_bloc, par_morceaux,
        "des lectures hachées et interrompues changent l'issue"
    );

    outils::verifier_contre_l_entree(donnees, &en_bloc);
});

// Hors Windows, `sidvault-proxy` n'est pas dans le graphe de dépendances (voir
// `fuzz/Cargo.toml`) : la cible se construit, ne teste rien, et le dit.
#[cfg(not(windows))]
libfuzzer_sys::fuzz_target!(|_donnees: &[u8]| {});
