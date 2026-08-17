//! Résolution du sélecteur d'entrée.
//!
//! Un sélecteur désigne une entrée par préfixe exact (insensible à la casse)
//! de son identifiant hexadécimal, ou par sous-chaîne insensible à la casse
//! de son titre. Les deux voies sont combinées : une entrée qui correspond
//! par l'une ou l'autre entre dans le résultat. Une seule correspondance
//! résout le sélecteur ; zéro ou plusieurs sont chacun un échec explicite —
//! jamais un choix silencieux du premier résultat sur un objet aussi
//! sensible qu'un mot de passe.
//!
//! **Une seule implémentation pour les deux modes du CLI.** La correspondance
//! vit dans [`resolve_position`], qui ne connaît que des couples
//! (identifiant hexadécimal, titre) : le mode direct la nourrit depuis les
//! métadonnées de `sidvault-core`, le mode agent depuis celles que l'agent
//! renvoie sur le pipe. Deux résolutions parallèles finiraient par diverger
//! sur un cas d'ambiguïté, c'est-à-dire précisément là où un choix implicite
//! serait le plus dommageable.

use std::collections::HashSet;

use data_encoding::HEXLOWER;
use sidvault_core::model::{EntryId, EntryMeta};

/// Échec de résolution d'un sélecteur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    /// Aucune entrée ne correspond.
    NotFound(String),
    /// Plusieurs entrées correspondent : liste des candidats
    /// (identifiant hexadécimal complet, titre).
    Ambiguous(String, Vec<(String, String)>),
}

/// Identifiant hexadécimal minuscule complet d'une entrée.
pub fn id_hex(id: &EntryId) -> String {
    HEXLOWER.encode(id.as_bytes())
}

/// Résout un sélecteur parmi des couples (identifiant hexadécimal minuscule
/// complet, titre), et renvoie la **position** de l'unique correspondance.
///
/// `candidates` est parcouru dans l'ordre fourni ; l'ordre du résultat n'a pas
/// d'importance, seule compte sa cardinalité.
pub fn resolve_position(
    candidates: &[(String, String)],
    selector: &str,
) -> Result<usize, SelectorError> {
    let selector_lower = selector.to_lowercase();
    let looks_like_hex_prefix =
        !selector.is_empty() && selector.chars().all(|c| c.is_ascii_hexdigit());

    let mut vus: HashSet<usize> = HashSet::new();
    let mut matches: Vec<usize> = Vec::new();

    if looks_like_hex_prefix {
        for (position, (id, _)) in candidates.iter().enumerate() {
            if id.starts_with(&selector_lower) && vus.insert(position) {
                matches.push(position);
            }
        }
    }

    for (position, (_, title)) in candidates.iter().enumerate() {
        if title.to_lowercase().contains(&selector_lower) && vus.insert(position) {
            matches.push(position);
        }
    }

    match matches.len() {
        0 => Err(SelectorError::NotFound(selector.to_owned())),
        1 => Ok(matches[0]),
        _ => Err(SelectorError::Ambiguous(
            selector.to_owned(),
            matches
                .iter()
                .map(|&position| candidates[position].clone())
                .collect(),
        )),
    }
}

/// Résout un sélecteur parmi les métadonnées du noyau (mode direct).
pub fn resolve<'a>(
    entries: &'a [EntryMeta],
    selector: &str,
) -> Result<&'a EntryMeta, SelectorError> {
    let candidates: Vec<(String, String)> = entries
        .iter()
        .map(|e| (id_hex(&e.id), e.title.clone()))
        .collect();
    let position = resolve_position(&candidates, selector)?;
    Ok(&entries[position])
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::model::EntryKind;
    use sidvault_core::rng::TestRng;

    fn entry(rng: &mut TestRng, titre: &str) -> EntryMeta {
        EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: titre.to_owned(),
            urls: vec![],
            username: None,
            folder: None,
            tags: vec![],
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn correspondance_exacte_de_titre() {
        let mut rng = TestRng::new(1);
        let entries = vec![entry(&mut rng, "Banque"), entry(&mut rng, "Courriel")];
        let trouve = resolve(&entries, "Banque").unwrap();
        assert_eq!(trouve.title, "Banque");
    }

    #[test]
    fn correspondance_insensible_a_la_casse() {
        let mut rng = TestRng::new(2);
        let entries = vec![entry(&mut rng, "Banque")];
        assert_eq!(resolve(&entries, "banque").unwrap().title, "Banque");
        assert_eq!(resolve(&entries, "BANQUE").unwrap().title, "Banque");
    }

    #[test]
    fn correspondance_par_sous_chaine() {
        let mut rng = TestRng::new(3);
        let entries = vec![entry(&mut rng, "Banque en ligne")];
        assert_eq!(resolve(&entries, "ligne").unwrap().title, "Banque en ligne");
    }

    #[test]
    fn correspondance_par_prefixe_d_identifiant() {
        let mut rng = TestRng::new(4);
        let entries = vec![entry(&mut rng, "Banque"), entry(&mut rng, "Courriel")];
        let prefixe = &id_hex(&entries[0].id)[..8];
        assert_eq!(resolve(&entries, prefixe).unwrap().id, entries[0].id);
    }

    #[test]
    fn prefixe_d_identifiant_insensible_a_la_casse() {
        let mut rng = TestRng::new(5);
        let entries = vec![entry(&mut rng, "Banque")];
        let prefixe = id_hex(&entries[0].id)[..8].to_uppercase();
        assert_eq!(resolve(&entries, &prefixe).unwrap().id, entries[0].id);
    }

    #[test]
    fn aucune_correspondance_est_signalee() {
        let mut rng = TestRng::new(6);
        let entries = vec![entry(&mut rng, "Banque")];
        assert_eq!(
            resolve(&entries, "inexistant"),
            Err(SelectorError::NotFound("inexistant".to_owned()))
        );
    }

    #[test]
    fn ambiguite_de_titre_liste_les_candidats_sans_choix_silencieux() {
        let mut rng = TestRng::new(7);
        let entries = vec![
            entry(&mut rng, "Banque Alpha"),
            entry(&mut rng, "Banque Beta"),
        ];
        let erreur = resolve(&entries, "banque").unwrap_err();
        match erreur {
            SelectorError::Ambiguous(selecteur, candidats) => {
                assert_eq!(selecteur, "banque");
                assert_eq!(candidats.len(), 2);
                let titres: Vec<&str> = candidats.iter().map(|(_, t)| t.as_str()).collect();
                assert!(titres.contains(&"Banque Alpha"));
                assert!(titres.contains(&"Banque Beta"));
            }
            other => panic!("attendu Ambiguous, obtenu {other:?}"),
        }
    }

    #[test]
    fn ambiguite_de_prefixe_d_identifiant_est_signalee() {
        // Deux identifiants générés successivement par le même flux
        // pourraient partager un préfixe très court ; on force le cas en
        // testant avec un préfixe d'un seul caractère hexadécimal, qui a une
        // chance élevée de correspondre à plusieurs identifiants sur un
        // grand échantillon.
        let mut rng = TestRng::new(8);
        let entries: Vec<EntryMeta> = (0..50).map(|i| entry(&mut rng, &format!("E{i}"))).collect();
        // Cherche un caractère hexadécimal qui préfixe au moins deux ids.
        let prefixes: Vec<String> = entries
            .iter()
            .map(|e| id_hex(&e.id)[..1].to_owned())
            .collect();
        let dup = prefixes
            .iter()
            .find(|p| prefixes.iter().filter(|q| q == p).count() >= 2)
            .expect("au moins une collision sur 50 tirages et 16 préfixes possibles");
        let erreur = resolve(&entries, dup).unwrap_err();
        assert!(matches!(erreur, SelectorError::Ambiguous(_, candidats) if candidats.len() >= 2));
    }

    #[test]
    fn union_entre_prefixe_d_id_et_titre_ne_duplique_pas_une_entree_qui_correspond_aux_deux() {
        let mut rng = TestRng::new(9);
        let mut e = entry(&mut rng, "Banque");
        // Force le titre à coïncider avec le préfixe de l'identifiant, pour
        // vérifier que l'entrée n'apparaît qu'une fois dans le résultat.
        let prefixe = id_hex(&e.id)[..4].to_owned();
        e.title = prefixe.clone();
        let entries = vec![e];
        assert_eq!(resolve(&entries, &prefixe).unwrap().title, prefixe);
    }

    #[test]
    fn selecteur_vide_ne_panique_pas() {
        let mut rng = TestRng::new(10);
        let entries = vec![entry(&mut rng, "Banque")];
        // Chaîne vide : sous-chaîne de tout titre, donc trouvée — mais ne
        // doit jamais paniquer, quel que soit le nombre d'entrées.
        let _ = resolve(&entries, "");
        let _ = resolve(&[], "");
    }

    #[test]
    fn liste_vide_est_introuvable() {
        assert_eq!(
            resolve(&[], "quoi que ce soit"),
            Err(SelectorError::NotFound("quoi que ce soit".to_owned()))
        );
    }

    // --- Le cœur de la résolution, sans dépendre du type d'entrée : c'est ce
    // que le mode agent appelle avec les métadonnées venues du pipe. ---

    fn couples() -> Vec<(String, String)> {
        vec![
            (
                "0102030405060708090a0b0c0d0e0f10".to_owned(),
                "Banque".to_owned(),
            ),
            (
                "aabbccddeeff00112233445566778899".to_owned(),
                "Courriel".to_owned(),
            ),
        ]
    }

    #[test]
    fn les_positions_se_resolvent_par_titre_et_par_prefixe() {
        let c = couples();
        assert_eq!(resolve_position(&c, "banque").unwrap(), 0);
        assert_eq!(resolve_position(&c, "COURRIEL").unwrap(), 1);
        assert_eq!(resolve_position(&c, "01020304").unwrap(), 0);
        assert_eq!(resolve_position(&c, "AABBCCDD").unwrap(), 1);
    }

    #[test]
    fn une_position_ambigue_liste_les_candidats_avec_leur_identifiant_complet() {
        let mut c = couples();
        c[1].1 = "Banque secondaire".to_owned();
        match resolve_position(&c, "banque").unwrap_err() {
            SelectorError::Ambiguous(_, candidats) => {
                assert_eq!(candidats.len(), 2);
                assert!(candidats.iter().all(|(id, _)| id.len() == 32));
            }
            autre => panic!("attendu Ambiguous, obtenu {autre:?}"),
        }
    }

    #[test]
    fn une_entree_correspondant_par_les_deux_voies_n_apparait_qu_une_fois() {
        // Titre égal au préfixe de son propre identifiant : la voie « préfixe
        // d'identifiant » et la voie « sous-chaîne de titre » désignent la
        // même position, qui ne doit pas compter deux fois et faire croire à
        // une ambiguïté.
        let c = vec![(
            "0102030405060708090a0b0c0d0e0f10".to_owned(),
            "0102".to_owned(),
        )];
        assert_eq!(resolve_position(&c, "0102").unwrap(), 0);
    }
}
