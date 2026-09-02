//! Un `RUSTFLAGS` de workflow ne doit pas effacer `/Brepro`.
//!
//! # Le défaut que ce fichier existe pour rendre impossible
//!
//! `.cargo/config.toml` passe `-C link-arg=/Brepro` au lieur pour toute la
//! cible `x86_64-pc-windows-msvc` : c'est ce qui rend les binaires publiés
//! reproductibles, et c'est la promesse que `docs/reproducible-builds.md`
//! documente et que les notes de release répètent.
//!
//! Mais les sources de drapeaux de cargo sont **mutuellement exclusives**,
//! consultées dans l'ordre `CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`,
//! `target.<triple>.rustflags`, `build.rustflags` : la première trouvée gagne
//! et les suivantes sont **ignorées**, sans le moindre avertissement. Un
//! workflow qui pose `RUSTFLAGS: "-D warnings"` — un réglage sans rapport, et
//! parfaitement légitime en soi — supprime donc `/Brepro` de toutes ses
//! invocations de cargo, `cargo build --release` compris. Les binaires
//! publiés repartent alors avec un horodatage PE et un GUID de PDB tirés au
//! hasard, tandis que la release invite le lecteur à recompiler depuis le tag
//! et à comparer les empreintes : le premier qui essaie obtient une
//! divergence et en conclut que l'artefact ne correspond pas à ses sources
//! (spec §4.8, la seule issue à ne pas produire).
//!
//! Rien dans le compilateur, dans cargo ni dans la revue de code ne signale
//! cette interaction — elle a traversé cinq revues. D'où ce test, qui lit les
//! workflows comme du texte, à la manière d'`accord_installeur.rs`.
//!
//! # Ce que ce test ne vérifie pas
//!
//! Il ne dit pas que la sortie **est** reproductible : cela se mesure en
//! recompilant, et c'est ce que fait `docs/reproducible-builds.md`. Il vérifie
//! seulement que le réglage dont cette mesure dépend n'a pas été effacé par un
//! autre.

use std::path::PathBuf;

/// Le drapeau du lieur qui rend la sortie déterministe. Épinglé à son
/// littéral, et vérifié présent dans `.cargo/config.toml` par le premier test
/// ci-dessous : sans cette vérification, une faute de frappe ici rendrait tous
/// les autres tests du fichier vides de sens.
const DRAPEAU_REPRO: &str = "link-arg=/Brepro";

/// Le second réglage que `RUSTFLAGS` porte dans les workflows, et qui ne doit
/// pas disparaître en corrigeant le premier.
const DRAPEAU_AVERTISSEMENTS: &str = "-D warnings";

fn lire_fichier_du_depot(chemin_relatif: &[&str]) -> String {
    let mut chemin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("la racine du dépôt est deux niveaux au-dessus du crate")
        .to_path_buf();
    for segment in chemin_relatif {
        chemin.push(segment);
    }
    std::fs::read_to_string(&chemin)
        .unwrap_or_else(|e| panic!("{} illisible : {e}", chemin.display()))
}

/// Valeur de chaque affectation `RUSTFLAGS:` du texte, quel que soit son
/// niveau (`env:` de workflow, `env:` de job, `env:` d'étape) — c'est
/// justement parce qu'une seule d'entre elles suffit à masquer
/// `.cargo/config.toml` qu'elles sont toutes examinées.
fn valeurs_rustflags(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|ligne| ligne.trim_start().strip_prefix("RUSTFLAGS:"))
        .map(|valeur| valeur.trim().trim_matches('"').to_owned())
        .collect()
}

#[test]
fn le_drapeau_epingle_ici_est_bien_celui_du_config_cargo() {
    let config = lire_fichier_du_depot(&[".cargo", "config.toml"]);
    assert!(
        config.contains(DRAPEAU_REPRO),
        ".cargo/config.toml ne passe plus « {DRAPEAU_REPRO} » : si ce drapeau a changé de nom, \
         ce fichier de test doit changer avec lui — sinon les tests ci-dessous gardent une \
         propriété qui n'existe plus"
    );
}

#[test]
fn release_yml_ne_peut_pas_poser_rustflags_sans_brepro() {
    // Le workflow qui **publie**. C'est ici que le défaut coûtait quelque
    // chose : un artefact téléchargeable dont l'empreinte ne se reproduit pas.
    let source = lire_fichier_du_depot(&[".github", "workflows", "release.yml"]);
    let valeurs = valeurs_rustflags(&source);
    assert!(
        !valeurs.is_empty(),
        "release.yml ne pose plus aucun RUSTFLAGS : si c'est voulu, ce test doit être réécrit \
         pour dire ce qui garantit désormais « {DRAPEAU_AVERTISSEMENTS} »"
    );
    for valeur in &valeurs {
        assert!(
            valeur.contains(DRAPEAU_REPRO),
            "release.yml pose RUSTFLAGS = « {valeur} », sans « {DRAPEAU_REPRO} » : cette \
             affectation masque target.x86_64-pc-windows-msvc.rustflags de .cargo/config.toml, \
             et les binaires publiés ne sont alors plus reproductibles"
        );
        assert!(
            valeur.contains(DRAPEAU_AVERTISSEMENTS),
            "release.yml pose RUSTFLAGS = « {valeur} », sans « {DRAPEAU_AVERTISSEMENTS} » : la \
             release doit réagir aux mêmes avertissements du compilateur que ci.yml"
        );
    }
}

/// `CARGO_ENCODED_RUSTFLAGS` n'apparaît dans aucun des deux workflows sous
/// forme d'une affectation `env:` réelle.
///
/// Elle passe **avant** `RUSTFLAGS` dans l'ordre de préséance des sources de
/// drapeaux de cargo (voir le commentaire de tête de ce fichier) : un
/// workflow qui la poserait — même sans toucher à `RUSTFLAGS` — masquerait
/// silencieusement `/Brepro` de la même façon, sans qu'aucun des tests
/// ci-dessus ou ci-dessous ne le remarque, puisqu'ils ne lisent que
/// `RUSTFLAGS:`. Le défaut que ce fichier existe pour rendre impossible se
/// rouvrirait alors par une porte que ces tests ne surveillent pas.
///
/// Une simple recherche de sous-chaîne se serait trompée de cible : le
/// commentaire de tête de `release.yml` **nomme** `CARGO_ENCODED_RUSTFLAGS`
/// entre apostrophes inverses, précisément pour expliquer cet ordre de
/// préséance — le nommer en prose est ce qui permet à un futur lecteur de
/// comprendre pourquoi la variable ne doit pas apparaître ailleurs. Ce qui
/// est interdit est donc la clé YAML d'une affectation `env:`, en début de
/// ligne (au recul près), et non le mot lui-même.
fn aucun_workflow_ne_pose(nom_variable: &str, chemin_relatif: &[&str]) {
    let source = lire_fichier_du_depot(chemin_relatif);
    let prefixe = format!("{nom_variable}:");
    assert!(
        !source
            .lines()
            .any(|ligne| ligne.trim_start().starts_with(&prefixe)),
        "{} pose {nom_variable} : cette variable est consultée avant RUSTFLAGS par cargo et \
         masquerait /Brepro même si RUSTFLAGS reste correct",
        chemin_relatif.join("/")
    );
}

#[test]
fn release_yml_ne_pose_pas_cargo_encoded_rustflags() {
    aucun_workflow_ne_pose(
        "CARGO_ENCODED_RUSTFLAGS",
        &[".github", "workflows", "release.yml"],
    );
}

#[test]
fn ci_yml_ne_pose_pas_cargo_encoded_rustflags() {
    aucun_workflow_ne_pose(
        "CARGO_ENCODED_RUSTFLAGS",
        &[".github", "workflows", "ci.yml"],
    );
}

#[test]
fn ci_yml_construit_le_workspace_avec_brepro() {
    // `ci.yml` ne publie rien, donc aucun artefact n'y était faux — mais le
    // workspace n'y avait jamais été construit avec `/Brepro` pour la même
    // raison, et le réglage dont dépend `docs/reproducible-builds.md` n'était
    // donc éprouvé nulle part avant qu'un tag n'en dépende.
    //
    // Exigence plus faible que celle de `release.yml` ci-dessus, et c'est
    // délibéré : `RUSTFLAGS` du niveau workflow s'applique aussi aux jobs
    // Linux, où `/Brepro` — drapeau du lieur MSVC — ferait échouer l'édition
    // de liens de `fuzz-smoke`. Ce qui est exigé est donc qu'**au moins une**
    // affectation le porte, celle du job Windows qui construit tout le
    // workspace.
    let source = lire_fichier_du_depot(&[".github", "workflows", "ci.yml"]);
    let valeurs = valeurs_rustflags(&source);
    assert!(
        valeurs.iter().any(|v| v.contains(DRAPEAU_REPRO)),
        "aucun RUSTFLAGS de ci.yml ne porte « {DRAPEAU_REPRO} » : le job qui construit le \
         workspace sous Windows masque alors .cargo/config.toml, et /Brepro n'est éprouvé nulle \
         part avant la release. Valeurs trouvées : {valeurs:?}"
    );
}
