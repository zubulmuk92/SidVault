//! Lister et restaurer les sauvegardes du coffre depuis la fenêtre.
//!
//! # Pourquoi ce module délègue à `sidvault.exe`
//!
//! Cette fenêtre est de classe `Renderer` et ne dépend pas de
//! `sidvault-core` (voir `Cargo.toml`) : elle ne sait ni analyser un nom de
//! sauvegarde ni valider un fichier coffre. `sidvault lister-sauvegardes` et
//! `sidvault restaurer-sauvegarde` le savent déjà, testés
//! (`crates/sidvault-cli/src/commands/backup_restore.rs`) : ce module les
//! lance en sous-processus plutôt que d'en écrire une seconde version. Aucune
//! des deux ne porte de secret, dans aucun sens.
//!
//! # Ce qui protège une restauration
//!
//! - **La confirmation est native**, posée par ce processus et non par la
//!   page : un script hostile dans le moteur de rendu peut appeler la
//!   commande, il ne peut pas cliquer dans une boîte de dialogue Windows.
//!   Sans elle, une page compromise pourrait enchaîner des restaurations
//!   jusqu'à faire sortir de la rotation les sauvegardes utiles.
//! - **L'agent est verrouillé avant l'écriture.** Ouvert, il garde en mémoire
//!   l'ancien coffre et le réécrirait par-dessus la restauration à la
//!   prochaine modification. Verrouillé, il relit le fichier au prochain
//!   déverrouillage (`docs/design.md`, relecture à chaque `Unlock`).
//! - **Le coffre remplacé est d'abord sauvegardé** par la commande elle-même :
//!   une restauration se défait par une autre.
//! - `sidvault.exe` est pris **à côté de cet exécutable**, jamais dans le
//!   `PATH`, comme `declarer_extension` : écrire le coffre avec ce que le
//!   `PATH` désigne serait le confier à qui sait y placer un fichier.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;

use crate::errors::UiError;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Une sauvegarde, telle que `sidvault lister-sauvegardes --json` la décrit.
/// Aucun secret : un nom de fichier et ce que ce nom encode en clair.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Sauvegarde {
    /// Nom exact du fichier dans `backups\`, à repasser à [`restaurer`].
    pub nom_fichier: String,
    /// `AAAAMMJJThhmmssZ`, en temps universel.
    pub horodatage: String,
    /// Génération du coffre au moment de la sauvegarde.
    pub generation: u32,
    /// Taille du fichier, pour repérer une copie manifestement tronquée.
    pub taille_octets: u64,
}

/// `sidvault.exe` voisin de cet exécutable.
fn sidvault_exe() -> Result<PathBuf, UiError> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("sidvault.exe")))
        .ok_or_else(|| UiError::Sauvegarde("chemin d'installation introuvable".to_owned()))
}

/// Un nom de sauvegarde plausible : `vault-…​.svault`, sans séparateur de
/// chemin. Le CLI revalide le motif exact ; ceci évite seulement de lui
/// passer, et de faire confirmer à l'utilisateur, n'importe quelle chaîne.
pub fn nom_plausible(nom: &str) -> bool {
    nom.starts_with("vault-")
        && nom.ends_with(".svault")
        && nom.len() <= 96
        && !nom.contains("..")
        && nom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Interprète la sortie de `lister-sauvegardes --json`.
pub fn interpreter(sortie: &[u8]) -> Result<Vec<Sauvegarde>, UiError> {
    serde_json::from_slice(sortie).map_err(|_| {
        UiError::Sauvegarde("la liste rendue par sidvault.exe est illisible".to_owned())
    })
}

/// Les sauvegardes, de la plus récente à la plus ancienne.
pub fn lister() -> Result<Vec<Sauvegarde>, UiError> {
    let sortie = std::process::Command::new(sidvault_exe()?)
        .args(["lister-sauvegardes", "--json"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| UiError::Sauvegarde(format!("sidvault.exe n'a pas pu être lancé : {e}")))?;
    if !sortie.status.success() {
        return Err(UiError::Sauvegarde(
            "sidvault.exe n'a pas pu lister les sauvegardes".to_owned(),
        ));
    }
    interpreter(&sortie.stdout)
}

/// Remplace le coffre par `nom`. L'appelant a déjà obtenu la confirmation et
/// verrouillé l'agent.
pub fn restaurer(nom: &str) -> Result<(), UiError> {
    if !nom_plausible(nom) {
        return Err(UiError::Sauvegarde("nom de sauvegarde invalide".to_owned()));
    }
    let statut = std::process::Command::new(sidvault_exe()?)
        .args(["restaurer-sauvegarde", nom, "--oui"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| UiError::Sauvegarde(format!("sidvault.exe n'a pas pu être lancé : {e}")))?;
    if statut.success() {
        Ok(())
    } else {
        Err(UiError::Sauvegarde(
            "la restauration a échoué : le coffre courant n'a pas été remplacé".to_owned(),
        ))
    }
}

/// Un fichier de conflit, tel que `sidvault lister-conflits --json` le
/// décrit : des changements que l'agent n'a pas pu écrire parce qu'un autre
/// programme avait modifié le coffre entre-temps
/// (`crates/sidvault-cli/src/commands/conflicts.rs`). Aucun secret.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Conflit {
    /// Nom exact du fichier, à côté du coffre.
    pub nom_fichier: String,
    /// `AAAAMMJJThhmmssZ`, moment où l'agent a refusé d'écraser.
    pub horodatage: String,
    /// Génération inscrite dans le fichier, `None` s'il ne se lit pas.
    pub generation: Option<u32>,
    /// Taille du fichier en octets.
    pub taille_octets: u64,
}

/// Un nom de fichier de conflit plausible. Le CLI revalide le motif exact.
pub fn nom_de_conflit_plausible(nom: &str) -> bool {
    nom.starts_with("vault.svault.conflict-")
        && nom.len() == "vault.svault.conflict-".len() + 16
        && nom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Les fichiers de conflit, du plus récent au plus ancien.
pub fn lister_conflits() -> Result<Vec<Conflit>, UiError> {
    let sortie = std::process::Command::new(sidvault_exe()?)
        .args(["lister-conflits", "--json"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| UiError::Sauvegarde(format!("sidvault.exe n'a pas pu être lancé : {e}")))?;
    if !sortie.status.success() {
        return Err(UiError::Sauvegarde(
            "sidvault.exe n'a pas pu lister les conflits".to_owned(),
        ));
    }
    serde_json::from_slice(&sortie.stdout).map_err(|_| {
        UiError::Sauvegarde(
            "la liste des conflits rendue par sidvault.exe est illisible".to_owned(),
        )
    })
}

/// Applique (`appliquer = true`) ou écarte un fichier de conflit. L'appelant
/// a déjà obtenu la confirmation et, pour une application, verrouillé l'agent.
pub fn resoudre_conflit(nom: &str, appliquer: bool) -> Result<(), UiError> {
    if !nom_de_conflit_plausible(nom) {
        return Err(UiError::Sauvegarde(
            "nom de fichier de conflit invalide".to_owned(),
        ));
    }
    let commande = if appliquer {
        "appliquer-conflit"
    } else {
        "ecarter-conflit"
    };
    let statut = std::process::Command::new(sidvault_exe()?)
        .args([commande, nom, "--oui"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| UiError::Sauvegarde(format!("sidvault.exe n'a pas pu être lancé : {e}")))?;
    if statut.success() {
        Ok(())
    } else {
        Err(UiError::Sauvegarde(if appliquer {
            "le conflit n'a pas pu être appliqué : le coffre courant n'a pas été remplacé"
                .to_owned()
        } else {
            "le fichier de conflit n'a pas pu être rangé".to_owned()
        }))
    }
}

/// « 20261201T101500Z » → « 01/12/2026 à 10:15 UTC », pour la boîte de
/// confirmation. Rend le texte brut s'il n'a pas la forme attendue.
pub fn date_lisible(horodatage: &str) -> String {
    let c: Vec<char> = horodatage.chars().collect();
    if c.len() == 16 && c[8] == 'T' && c[15] == 'Z' {
        let s = |a: usize, b: usize| c[a..b].iter().collect::<String>();
        format!(
            "{}/{}/{} à {}:{} UTC",
            s(6, 8),
            s(4, 6),
            s(0, 4),
            s(9, 11),
            s(11, 13)
        )
    } else {
        horodatage.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relit_la_forme_que_le_cli_imprime() {
        // Même document que le test `la_forme_json_est_celle_que_la_fenetre_relit`
        // de `crates/sidvault-cli/src/commands/backup_restore.rs`.
        let sortie = br#"[{"nom_fichier":"vault-20261201T101500Z-g3.svault","horodatage":"20261201T101500Z","generation":3,"taille_octets":2048}]"#;
        let liste = interpreter(sortie).unwrap();
        assert_eq!(liste.len(), 1);
        assert_eq!(liste[0].nom_fichier, "vault-20261201T101500Z-g3.svault");
        assert_eq!(liste[0].generation, 3);
        assert_eq!(liste[0].taille_octets, 2048);
    }

    #[test]
    fn une_liste_vide_est_une_liste_vide() {
        assert!(interpreter(b"[]\n").unwrap().is_empty());
    }

    #[test]
    fn une_sortie_illisible_est_une_erreur_pas_une_liste_vide() {
        assert!(interpreter(b"Aucune sauvegarde.").is_err());
    }

    #[test]
    fn refuse_ce_qui_n_est_pas_un_nom_de_sauvegarde() {
        assert!(nom_plausible("vault-20261201T101500Z-g3.svault"));
        assert!(nom_plausible("vault-20261201T101500Z-g3-2.svault"));
        for mauvais in [
            "",
            "vault.svault",
            "..\\vault-1.svault",
            "vault-../../x.svault",
            "C:\\vault-1.svault",
            "vault-1.svault --oui",
            "vault-1.keyfile",
        ] {
            assert!(!nom_plausible(mauvais), "{mauvais}");
        }
    }

    #[test]
    fn reconnait_un_nom_de_conflit_et_refuse_le_reste() {
        assert!(nom_de_conflit_plausible(
            "vault.svault.conflict-20261201T080000Z"
        ));
        for mauvais in [
            "vault.svault.conflict-",
            "vault.svault.conflict-20261201T080000Z.bak",
            "..\\vault.svault.conflict-20261201T08000Z",
            "vault.svault.conflict-2026120/T080000Z",
            "vault-20261201T080000Z-g3.svault",
        ] {
            assert!(!nom_de_conflit_plausible(mauvais), "{mauvais}");
        }
    }

    #[test]
    fn rend_une_date_lisible() {
        assert_eq!(date_lisible("20261201T101500Z"), "01/12/2026 à 10:15 UTC");
        assert_eq!(date_lisible("pas une date"), "pas une date");
    }
}
