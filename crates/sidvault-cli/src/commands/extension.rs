//! Déclaration d'une extension navigateur dans le manifeste d'hôte natif.
//!
//! # Pourquoi cette commande existe, et pourquoi elle exige l'élévation
//!
//! Le manifeste vit à côté des binaires, sous `%ProgramFiles%`, et c'est là
//! que repose la garantie : si un programme quelconque du même compte pouvait
//! réécrire `allowed_origins`, il y déclarerait sa propre extension, et
//! celle-ci demanderait ensuite au relais de remplir des identifiants. Le
//! fichier doit donc rester inscriptible aux seuls administrateurs, ce qui
//! interdit à `sidvault-ui` — qui tourne sans élévation — d'y toucher
//! (`docs/conception/specs/2026-09-01-installeur-exe-design.md` §4.5).
//!
//! L'identifiant d'une extension chargée non empaquetée est dérivé de son
//! chemin et change à chaque rechargement (`docs/extension.md` §2) : il ne
//! peut donc pas être connu à l'installation, d'où une commande séparée.

use std::path::{Path, PathBuf};

/// Nom du manifeste d'hôte natif, tel que l'installeur le pose et que
/// `sidvault-ui` le relit (`crates/sidvault-ui/src/registre.rs`). Les trois
/// endroits doivent s'accorder, et un test le vérifie pour l'installeur.
pub const NOM_MANIFESTE: &str = "ch.sidvault.proxy.json";

/// Préfixe d'une origine d'extension Chromium.
const PREFIXE_ORIGINE: &str = "chrome-extension://";

/// Rend l'origine complète d'une extension, ou `None` si l'entrée n'est pas
/// un identifiant Chromium.
///
/// La règle est celle qu'`scripts/install.ps1` applique déjà (`^[a-p]{32}$`
/// après retrait d'un éventuel préfixe) : trente-deux lettres de « a » à
/// « p », sensibles à la casse. Les deux formes sont acceptées parce que
/// `chrome://extensions` donne l'identifiant nu, tandis qu'un manifeste
/// existant contient l'origine complète — et qu'on copie-colle des deux.
pub fn normaliser_identifiant(brut: &str) -> Option<String> {
    let net = brut.trim();
    let net = net.strip_prefix(PREFIXE_ORIGINE).unwrap_or(net);
    let net = net.strip_suffix('/').unwrap_or(net);
    if net.len() != 32 || !net.bytes().all(|b| matches!(b, b'a'..=b'p')) {
        return None;
    }
    Some(format!("{PREFIXE_ORIGINE}{net}/"))
}

/// Ce qui peut clocher dans le manifeste lu, du point de vue de cette
/// commande. Distinct de `CliError` pour rester testable sans passer par le
/// CLI ; `sidvault.rs` traduit ces variantes en phrases françaises.
#[derive(Debug)]
pub enum ErreurManifeste {
    /// Le fichier n'est pas du JSON.
    Illisible,
    /// C'est du JSON, mais pas un objet — un manifeste d'hôte natif en est un.
    PasUnObjet,
    /// `allowed_origins` existe mais n'est pas un tableau de chaînes.
    OriginesInvalides,
}

/// Rend le texte d'un manifeste dont `allowed_origins` contient `origine`.
///
/// **Lu comme une valeur JSON générique, pas comme une structure typée.** Le
/// manifeste est écrit par l'installeur, parfois par `scripts/install.ps1`, et
/// peut-être demain par autre chose : le désérialiser dans un type fermé
/// perdrait silencieusement tout champ que ce type ignore. Seul
/// `allowed_origins` est réécrit ; le reste ressort tel qu'il est entré.
///
/// `remplacer` repart d'une liste vide au lieu de fusionner — le seul chemin
/// de révocation d'un identifiant périmé ou compromis. Il ne dispense pas de
/// savoir lire le fichier : un manifeste illisible est refusé dans les deux
/// modes, parce qu'écrire par-dessus ce qu'on n'a pas compris est le mauvais
/// sens de l'erreur.
pub fn fusionner_origines(
    texte: &str,
    origine: &str,
    remplacer: bool,
) -> Result<String, ErreurManifeste> {
    let mut valeur: serde_json::Value =
        serde_json::from_str(texte).map_err(|_| ErreurManifeste::Illisible)?;
    let objet = valeur.as_object_mut().ok_or(ErreurManifeste::PasUnObjet)?;

    let mut origines: Vec<String> = if remplacer {
        Vec::new()
    } else {
        match objet.get("allowed_origins") {
            None => Vec::new(),
            Some(serde_json::Value::Array(items)) => {
                let mut deja = Vec::with_capacity(items.len());
                for item in items {
                    let texte = item.as_str().ok_or(ErreurManifeste::OriginesInvalides)?;
                    deja.push(texte.to_owned());
                }
                deja
            }
            Some(_) => return Err(ErreurManifeste::OriginesInvalides),
        }
    };

    if !origines.iter().any(|deja| deja == origine) {
        origines.push(origine.to_owned());
    }

    objet.insert(
        "allowed_origins".to_owned(),
        serde_json::Value::from(origines),
    );

    // Indenté, et terminé par un saut de ligne : ce fichier se relit à la main
    // en dépannage, et `docs/extension.md` §13 invite à le faire.
    let mut rendu =
        serde_json::to_string_pretty(&valeur).map_err(|_| ErreurManifeste::Illisible)?;
    rendu.push('\n');
    Ok(rendu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_identifiant_nu_est_accepte_et_rendu_en_origine_complete() {
        assert_eq!(
            normaliser_identifiant("abcdefghijklmnopabcdefghijklmnop").as_deref(),
            Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
        );
    }

    #[test]
    fn une_origine_complete_est_acceptee_telle_quelle() {
        assert_eq!(
            normaliser_identifiant("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
                .as_deref(),
            Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
        );
    }

    #[test]
    fn les_espaces_autour_sont_tolerés() {
        // Un identifiant est copié-collé depuis chrome://extensions : les
        // espaces qui l'entourent sont un accident de copie, pas une faute.
        assert!(normaliser_identifiant("  abcdefghijklmnopabcdefghijklmnop  ").is_some());
    }

    #[test]
    fn une_longueur_autre_que_32_est_refusée() {
        assert_eq!(normaliser_identifiant("abcdefghijklmnopabcdefghijklmno"), None);
        assert_eq!(
            normaliser_identifiant("abcdefghijklmnopabcdefghijklmnopq"),
            None
        );
    }

    #[test]
    fn une_lettre_hors_de_a_p_est_refusée() {
        // Les identifiants Chromium n'emploient que les seize premières
        // lettres : « q » et « z » n'y apparaissent jamais.
        assert_eq!(normaliser_identifiant("qbcdefghijklmnopabcdefghijklmnop"), None);
        assert_eq!(normaliser_identifiant("zbcdefghijklmnopabcdefghijklmnop"), None);
    }

    #[test]
    fn les_majuscules_sont_refusées() {
        assert_eq!(normaliser_identifiant("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"), None);
    }

    #[test]
    fn une_chaine_vide_est_refusée() {
        assert_eq!(normaliser_identifiant(""), None);
        assert_eq!(normaliser_identifiant(PREFIXE_ORIGINE), None);
    }

    /// Un manifeste réaliste : les champs que Chromium exige, plus
    /// `allowed_origins`. La fusion ne doit toucher que ce dernier.
    fn manifeste(origines: &str) -> String {
        format!(
            r#"{{
  "name": "ch.sidvault.proxy",
  "description": "Relais SidVault",
  "path": "C:\\Program Files\\SidVault\\sidvault-proxy.exe",
  "type": "stdio",
  "allowed_origins": [{origines}]
}}"#
        )
    }

    fn origines_de(texte: &str) -> Vec<String> {
        let v: serde_json::Value = serde_json::from_str(texte).expect("JSON rendu valide");
        v["allowed_origins"]
            .as_array()
            .expect("un tableau")
            .iter()
            .map(|o| o.as_str().expect("des chaînes").to_owned())
            .collect()
    }

    const ORIGINE_A: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";
    const ORIGINE_B: &str = "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/";

    #[test]
    fn une_origine_s_ajoute_a_une_liste_vide() {
        let rendu = fusionner_origines(&manifeste(""), ORIGINE_A, false).expect("fusion");
        assert_eq!(origines_de(&rendu), vec![ORIGINE_A.to_owned()]);
    }

    #[test]
    fn une_seconde_origine_s_ajoute_sans_perdre_la_premiere() {
        // C'est la sémantique dont dépend « déclarer une seconde extension ne
        // casse pas la première » (`scripts/install.ps1`, -ExtensionId).
        let base = manifeste(&format!("\"{ORIGINE_A}\""));
        let rendu = fusionner_origines(&base, ORIGINE_B, false).expect("fusion");
        assert_eq!(
            origines_de(&rendu),
            vec![ORIGINE_A.to_owned(), ORIGINE_B.to_owned()]
        );
    }

    #[test]
    fn une_origine_deja_presente_n_est_pas_dupliquee() {
        let base = manifeste(&format!("\"{ORIGINE_A}\""));
        let rendu = fusionner_origines(&base, ORIGINE_A, false).expect("fusion");
        assert_eq!(origines_de(&rendu), vec![ORIGINE_A.to_owned()]);
    }

    #[test]
    fn remplacer_repart_d_une_liste_vide() {
        // Le seul chemin de révocation : un identifiant périmé ou compromis
        // disparaît en repartant de zéro.
        let base = manifeste(&format!("\"{ORIGINE_A}\", \"{ORIGINE_B}\""));
        let rendu = fusionner_origines(&base, ORIGINE_B, true).expect("fusion");
        assert_eq!(origines_de(&rendu), vec![ORIGINE_B.to_owned()]);
    }

    #[test]
    fn les_autres_champs_du_manifeste_survivent_intacts() {
        // La fusion lit le JSON comme une valeur générique et ne réécrit que
        // `allowed_origins` : un champ qu'un autre outil aurait ajouté ne doit
        // pas disparaître au passage.
        let base = manifeste("");
        let rendu = fusionner_origines(&base, ORIGINE_A, false).expect("fusion");
        let v: serde_json::Value = serde_json::from_str(&rendu).expect("JSON valide");
        assert_eq!(v["name"], "ch.sidvault.proxy");
        assert_eq!(v["type"], "stdio");
        assert_eq!(
            v["path"], "C:\\Program Files\\SidVault\\sidvault-proxy.exe",
            "le chemin du relais ne doit pas être réécrit"
        );
    }

    #[test]
    fn un_manifeste_qui_n_est_pas_du_json_est_refusé() {
        assert!(matches!(
            fusionner_origines("pas du json", ORIGINE_A, false),
            Err(ErreurManifeste::Illisible)
        ));
    }

    #[test]
    fn un_manifeste_qui_n_est_pas_un_objet_est_refusé() {
        assert!(matches!(
            fusionner_origines("[1, 2, 3]", ORIGINE_A, false),
            Err(ErreurManifeste::PasUnObjet)
        ));
    }

    #[test]
    fn une_liste_d_origines_d_un_autre_type_est_refusée_plutot_qu_ecrasée() {
        // Écraser une liste d'autorisation qu'on n'a pas comprise est le
        // mauvais sens de l'erreur : on refuse, l'utilisateur regarde.
        assert!(matches!(
            fusionner_origines(&manifeste("42"), ORIGINE_A, false),
            Err(ErreurManifeste::OriginesInvalides)
        ));
        let objet = r#"{"allowed_origins": "chrome-extension://x/"}"#;
        assert!(matches!(
            fusionner_origines(objet, ORIGINE_A, false),
            Err(ErreurManifeste::OriginesInvalides)
        ));
    }

    #[test]
    fn un_manifeste_sans_champ_d_origines_en_gagne_un() {
        let objet = r#"{"name": "ch.sidvault.proxy"}"#;
        let rendu = fusionner_origines(objet, ORIGINE_A, false).expect("fusion");
        assert_eq!(origines_de(&rendu), vec![ORIGINE_A.to_owned()]);
    }
}
