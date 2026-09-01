//! L'installeur et cette fenêtre doivent nommer les mêmes clés.
//!
//! Deux chemins d'installation coexistent : `packaging/sidvault.iss` pour qui
//! télécharge un `.exe`, et `scripts/install.ps1` pour qui construit depuis
//! les sources. Une sous-clé de registre changée d'un seul côté produirait un
//! installeur qui déclare le relais là où le navigateur ne regarde pas — une
//! panne muette, que rien dans les tests existants n'attraperait.
//!
//! **Ce que ce test ne vérifie pas, et ne doit pas vérifier.** Le PATH et le
//! dossier Démarrage diffèrent **délibérément** entre les deux chemins :
//! machine et « Tous les utilisateurs » pour l'installeur, utilisateur pour
//! `install.ps1` (voir la spec §4.3 — écrire HKCU sous élévation configure le
//! mauvais compte). Les faire converger par un test transformerait un choix
//! raisonné en anomalie. Seul ce qui doit s'accorder est vérifié : les clés
//! que le navigateur lit, et le nom du fichier qu'elles désignent.

use std::path::PathBuf;

fn source_de_l_installeur() -> String {
    let racine = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("la racine du dépôt est deux niveaux au-dessus du crate")
        .to_path_buf();
    let chemin = racine.join("packaging").join("sidvault.iss");
    std::fs::read_to_string(&chemin)
        .unwrap_or_else(|e| panic!("{} illisible : {e}", chemin.display()))
}

#[test]
fn l_installeur_nomme_les_memes_sous_cles_que_la_fenetre() {
    let source = source_de_l_installeur();
    for (navigateur, sous_cle, _) in sidvault_ui::registre::SOUS_CLES {
        assert!(
            source.contains(sous_cle),
            "packaging/sidvault.iss ne nomme pas la sous-clé de {navigateur} : {sous_cle}"
        );
    }
}

#[test]
fn l_installeur_pose_le_manifeste_sous_le_meme_nom() {
    let source = source_de_l_installeur();
    assert!(
        source.contains(sidvault_ui::registre::NOM_MANIFESTE),
        "packaging/sidvault.iss ne nomme pas {}",
        sidvault_ui::registre::NOM_MANIFESTE
    );
}

#[test]
fn l_installeur_n_ecrit_pas_sous_hkcu() {
    // Un installeur élevé qui écrit HKCU configure le compte de
    // l'administrateur qui a validé l'invite UAC, pas celui de l'utilisateur
    // qui installe. C'est le défaut que la spec §4.3 refuse de reproduire, et
    // il se glisserait en une ligne.
    let source = source_de_l_installeur();
    assert!(
        !source.contains("HKCU"),
        "packaging/sidvault.iss écrit sous HKCU : voir la spec §4.3"
    );
}

#[test]
fn l_installeur_ne_touche_pas_au_coffre() {
    // Le coffre vit dans %LOCALAPPDATA%\SidVault. Aucune section de
    // l'installeur ne doit le nommer : le supprimer détruirait les mots de
    // passe de l'utilisateur.
    let source = source_de_l_installeur();
    assert!(
        !source.contains("localappdata"),
        "packaging/sidvault.iss nomme %LOCALAPPDATA% : il ne doit jamais toucher au coffre"
    );
    assert!(
        !source.contains("{userappdata}") && !source.contains("{localappdata}"),
        "packaging/sidvault.iss nomme un répertoire de données utilisateur"
    );
}

#[test]
fn le_nom_du_manifeste_est_epingle_a_son_litteral() {
    // Ce nom vit à trois endroits qui doivent s'accorder :
    // `sidvault_cli::commands::extension::NOM_MANIFESTE`,
    // `sidvault_ui::registre::NOM_MANIFESTE` (épinglé ici même), et
    // `packaging/sidvault.iss`. Chacun est épinglé à ce même littéral par un
    // test dans son propre crate — c'est ainsi qu'ils restent d'accord sans
    // que `sidvault-ui` dépende de `sidvault-cli`, une dépendance que
    // `docs/design.md` §3 interdit. Les deux autres tests de ce fichier ne
    // comparent que `sidvault.iss` à cette constante : sans celui-ci, les
    // trois pourraient dériver ensemble vers une même valeur erronée et tout
    // resterait vert.
    assert_eq!(
        sidvault_ui::registre::NOM_MANIFESTE,
        "ch.sidvault.proxy.json"
    );
}
