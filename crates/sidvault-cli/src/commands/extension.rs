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
}
