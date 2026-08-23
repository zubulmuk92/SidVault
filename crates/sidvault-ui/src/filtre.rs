//! Recherche et tri de la liste des entrées.
//!
//! # Pourquoi le filtrage a lieu ici, et pas dans la page
//!
//! Le filtre porte exclusivement sur des **métadonnées** — titre, identifiant,
//! dossier, étiquettes, URLs — que `ListEntries` rend sans jamais y joindre un
//! secret (`docs/design.md` §5.1). Il n'y a donc rien à protéger dans cette
//! opération ; ce qui se joue est ailleurs : une logique écrite en Rust se
//! teste, et celle-ci a des cas tordus (accents, casse, plusieurs mots) où une
//! régression se traduirait par « mon entrée n'apparaît plus ».
//!
//! # Pourquoi pas le champ `search` de `ListArgs`
//!
//! L'agent sait filtrer, mais sur le titre, l'identifiant et les URLs
//! seulement. Un propriétaire qui range ses entrées en dossiers et les étiquette
//! s'attend à ce que « finance » trouve le dossier `Finance` ; le filtre local
//! couvre donc aussi le dossier et les étiquettes. La liste complète des
//! métadonnées est de toute façon déjà là : la restreindre côté agent
//! n'économiserait rien de significatif sur un pipe local, et rendrait chaque
//! frappe dépendante d'un aller-retour.

use sidvault_proto::response::EntrySummary;

/// Normalise un texte pour la comparaison : minuscules, accents retirés,
/// espaces des bords supprimés.
///
/// **Table explicite plutôt qu'une dépendance de normalisation Unicode.** Une
/// décomposition NFD complète tirerait un crate de tables Unicode dans un
/// processus dont on cherche justement à limiter l'empreinte, pour un gain nul
/// sur les alphabets réellement en jeu ici. Les lettres couvertes sont celles du
/// français et des langues voisines ; un caractère non couvert n'est pas
/// escamoté, il est simplement comparé tel quel — la recherche reste correcte,
/// elle exige seulement le bon accent.
fn normaliser(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len());
    for c in texte.trim().chars().flat_map(char::to_lowercase) {
        match c {
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => sortie.push('a'),
            'é' | 'è' | 'ê' | 'ë' => sortie.push('e'),
            'í' | 'ì' | 'î' | 'ï' => sortie.push('i'),
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' => sortie.push('o'),
            'ú' | 'ù' | 'û' | 'ü' => sortie.push('u'),
            'ý' | 'ÿ' => sortie.push('y'),
            'ñ' => sortie.push('n'),
            'ç' => sortie.push('c'),
            'œ' => sortie.push_str("oe"),
            'æ' => sortie.push_str("ae"),
            'ß' => sortie.push_str("ss"),
            autre => sortie.push(autre),
        }
    }
    sortie
}

/// Champs sur lesquels la recherche porte, concaténés une fois par entrée.
fn champs_cherchables(entree: &EntrySummary) -> String {
    let mut morceaux = vec![normaliser(&entree.title)];
    if let Some(nom) = &entree.username {
        morceaux.push(normaliser(nom));
    }
    if let Some(dossier) = &entree.folder {
        morceaux.push(normaliser(dossier));
    }
    for etiquette in &entree.tags {
        morceaux.push(normaliser(etiquette));
    }
    for url in &entree.urls {
        morceaux.push(normaliser(url));
    }
    morceaux.join("\u{1f}")
}

/// Une entrée correspond-elle à la recherche ?
///
/// La requête est découpée en mots et **tous** doivent se retrouver quelque
/// part : « banque chris » trouve l'entrée « Banque » dont l'identifiant est
/// `chris`, ce qu'une comparaison de la requête entière échouerait à faire. Un
/// mot peut correspondre partiellement — on cherche en tapant, pas en récitant.
pub fn matches(entree: &EntrySummary, requete: &str) -> bool {
    let requete = normaliser(requete);
    if requete.is_empty() {
        return true;
    }
    let botte = champs_cherchables(entree);
    requete.split_whitespace().all(|mot| botte.contains(mot))
}

/// Filtre puis trie les entrées pour l'affichage.
///
/// Tri par dossier, puis par titre, puis par identifiant — comparaison sur la
/// forme normalisée, pour que « Édition » se range avec « Edition » et non
/// après « Zèbre ». Les entrées sans dossier passent en premier : elles n'ont
/// pas de rangement, autant les avoir sous les yeux. Le dernier critère est
/// l'identifiant de l'entrée, pour que deux entrées de même titre gardent un
/// ordre stable d'un appel au suivant.
pub fn filter(entrees: Vec<EntrySummary>, requete: &str) -> Vec<EntrySummary> {
    let mut retenues: Vec<EntrySummary> = entrees
        .into_iter()
        .filter(|e| matches(e, requete))
        .collect();
    retenues.sort_by(|a, b| {
        let dossier_a = a.folder.as_deref().map(normaliser);
        let dossier_b = b.folder.as_deref().map(normaliser);
        dossier_a
            .cmp(&dossier_b)
            .then_with(|| normaliser(&a.title).cmp(&normaliser(&b.title)))
            .then_with(|| a.id.cmp(&b.id))
    });
    retenues
}

/// Dossiers présents dans une liste d'entrées, triés et sans répétition.
///
/// Sert à proposer les dossiers existants dans le formulaire, pour qu'un
/// propriétaire n'ait pas à retaper « Finance » à l'identique — et à ne pas
/// créer trois dossiers pour un.
pub fn folders(entrees: &[EntrySummary]) -> Vec<String> {
    let mut noms: Vec<String> = entrees.iter().filter_map(|e| e.folder.clone()).collect();
    noms.sort_by_key(|n| normaliser(n));
    // Déduplication sur la forme normalisée : « Finance » et « finance » sont
    // le même rangement pour un humain, et en proposer deux inviterait à en
    // créer un troisième.
    noms.dedup_by(|a, b| normaliser(a) == normaliser(b));
    noms
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_proto::response::EntryKindWire;

    fn entree(
        id: &str,
        titre: &str,
        nom: Option<&str>,
        dossier: Option<&str>,
        etiquettes: &[&str],
        urls: &[&str],
    ) -> EntrySummary {
        EntrySummary {
            id: id.to_owned(),
            kind: EntryKindWire::Login,
            title: titre.to_owned(),
            username: nom.map(str::to_owned),
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            folder: dossier.map(str::to_owned),
            tags: etiquettes.iter().map(|t| (*t).to_owned()).collect(),
            created_at: 0,
            updated_at: 0,
            has_totp: false,
            // `sidvault-ui` est `Renderer` : jamais d'origine déclarée, donc
            // jamais de rapport d'origine calculé par l'agent.
            origin_match: None,
        }
    }

    fn corpus() -> Vec<EntrySummary> {
        vec![
            entree(
                "01",
                "Banque Populaire",
                Some("chris"),
                Some("Finance"),
                &["important"],
                &["https://banque.example"],
            ),
            entree(
                "02",
                "GitHub",
                Some("moi"),
                Some("Développement"),
                &[],
                &["https://github.com"],
            ),
            entree("03", "Élysée", None, None, &["public"], &[]),
            entree(
                "04",
                "banque en ligne",
                Some("chris2"),
                Some("finance"),
                &[],
                &[],
            ),
        ]
    }

    #[test]
    fn une_recherche_vide_garde_tout() {
        assert_eq!(filter(corpus(), "").len(), 4);
        assert_eq!(filter(corpus(), "   ").len(), 4);
    }

    #[test]
    fn la_recherche_ignore_la_casse_et_les_accents() {
        let trouvees = filter(corpus(), "elysee");
        assert_eq!(trouvees.len(), 1);
        assert_eq!(trouvees[0].title, "Élysée");

        // Et dans l'autre sens : une requête accentuée trouve une cible non
        // accentuée.
        assert_eq!(filter(corpus(), "développement").len(), 1);
        assert_eq!(filter(corpus(), "developpement").len(), 1);
    }

    #[test]
    fn la_recherche_porte_aussi_sur_le_dossier_l_etiquette_et_l_url() {
        assert_eq!(filter(corpus(), "finance").len(), 2, "dossier");
        assert_eq!(filter(corpus(), "important").len(), 1, "étiquette");
        assert_eq!(filter(corpus(), "github.com").len(), 1, "url");
        assert_eq!(filter(corpus(), "chris").len(), 2, "identifiant");
    }

    #[test]
    fn tous_les_mots_de_la_requete_doivent_correspondre() {
        // « banque » et « chris2 » ne coexistent que dans la quatrième entrée.
        let trouvees = filter(corpus(), "banque chris2");
        assert_eq!(trouvees.len(), 1);
        assert_eq!(trouvees[0].id, "04");
        // Un mot absent élimine l'entrée, même si l'autre correspond.
        assert!(filter(corpus(), "banque introuvable").is_empty());
    }

    #[test]
    fn un_mot_de_la_requete_ne_traverse_pas_deux_champs() {
        // « chrisfinance » est la concaténation de deux champs voisins : la
        // recherche ne doit pas la trouver, sans quoi n'importe quelle suite de
        // fins et de débuts de champs ferait des correspondances fantômes.
        assert!(filter(corpus(), "chrisfinance").is_empty());
    }

    #[test]
    fn le_tri_range_les_sans_dossier_d_abord_puis_par_dossier_et_titre() {
        let triees = filter(corpus(), "");
        let ordre: Vec<&str> = triees.iter().map(|e| e.id.as_str()).collect();
        // 03 (sans dossier), puis Développement (02), puis Finance/finance —
        // dont les deux entrées se départagent par leur titre normalisé :
        // « banque en ligne » (04) avant « Banque Populaire » (01).
        assert_eq!(ordre, vec!["03", "02", "04", "01"]);
    }

    #[test]
    fn le_tri_est_stable_a_titre_et_dossier_egaux() {
        let doublons = vec![
            entree("ff", "Même titre", None, Some("D"), &[], &[]),
            entree("aa", "même TITRE", None, Some("d"), &[], &[]),
        ];
        let ordre: Vec<String> = filter(doublons, "").into_iter().map(|e| e.id).collect();
        assert_eq!(ordre, vec!["aa".to_owned(), "ff".to_owned()]);
    }

    #[test]
    fn les_dossiers_sont_listes_une_fois_chacun() {
        let dossiers = folders(&corpus());
        // « Finance » et « finance » sont le même rangement pour un humain :
        // la déduplication opère sur la forme normalisée, et la première
        // orthographe rencontrée dans l'ordre normalisé est celle retenue.
        assert_eq!(dossiers.len(), 2, "dossiers obtenus : {dossiers:?}");
        assert!(dossiers.iter().any(|d| d == "Développement"));
    }

    #[test]
    fn aucun_champ_secret_n_existe_dans_ce_qui_est_filtre() {
        // Garde-fou de type : `EntrySummary` ne porte que des métadonnées
        // (`docs/design.md` §5.1). Ce test échouerait à la compilation si un
        // champ secret y apparaissait un jour et devait être recopié ici.
        let e = &corpus()[0];
        let _: (
            &String,
            &Option<String>,
            &Option<String>,
            &Vec<String>,
            bool,
        ) = (&e.title, &e.username, &e.folder, &e.tags, e.has_totp);
    }
}
