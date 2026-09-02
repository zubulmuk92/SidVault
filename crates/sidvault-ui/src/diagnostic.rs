//! Diagnostic de la connexion navigateur : les mêmes vérifications qu'un
//! dépannage manuel du registre et du manifeste d'hôte natif — celles qui,
//! faute d'un tel diagnostic, ont pris une session entière à faire à la main
//! — mais dans l'ordre, et sans qu'il faille ouvrir le registre.
//!
//! # Chaque constat est indépendant des autres
//!
//! Un manifeste absent n'empêche pas de vérifier le registre : le
//! propriétaire voit tout ce qui ne va pas en un seul passage, plutôt que de
//! corriger un point pour découvrir le suivant au tour d'après. C'est la même
//! raison qui a fait perdre du temps en dépannage manuel — chaque piste
//! écartée une par une, jamais toutes vues ensemble.
//!
//! # Ce que ce module ne vérifie pas
//!
//! Le parent effectif que `sidvault-proxy` exige (`chrome.exe`, `msedge.exe`
//! ou `opera.exe`, au besoin par-dessus l'interposition `cmd.exe` de
//! Chromium) ne se prête pas à un diagnostic depuis cette fenêtre : il faudrait un vrai lancement par un
//! vrai navigateur pour l'observer, ce qu'un bouton dans Paramètres ne peut
//! pas provoquer. Ce point-là reste couvert par
//! `crates/sidvault-proxy/src/parent.rs` et ses tests, pas ici.

use std::path::Path;

use serde::Serialize;
use windows_sys::Win32::Foundation::ERROR_UNSUPPORTED_TYPE;

use crate::registre;

/// Un constat individuel, tel que la page l'affiche.
#[derive(Debug, Clone, Serialize)]
pub struct Constat {
    /// Court et stable, pour que la page distingue les constats sans
    /// comparer de texte français.
    pub id: &'static str,
    /// Ce qui est vérifié, en français.
    pub libelle: String,
    /// Faux si ce point pose un problème.
    pub ok: bool,
    /// Explication du résultat — quoi, et le cas échéant, quoi faire.
    pub detail: String,
}

fn constat(id: &'static str, libelle: &str, ok: bool, detail: impl Into<String>) -> Constat {
    Constat {
        id,
        libelle: libelle.to_owned(),
        ok,
        detail: detail.into(),
    }
}

/// Constats qui ne dépendent que du disque et du registre — aucun agent à
/// joindre pour ceux-ci. L'appelant (`crate::commands::diagnostiquer`) y
/// ajoute le constat de joignabilité de l'agent, qui lui exige la liaison.
pub fn verifier_installation() -> Vec<Constat> {
    let mut constats = Vec::with_capacity(3 + registre::SOUS_CLES.len());

    // Le chemin attendu peut manquer, et les clés de registre restent
    // vérifiables sans lui : seule la comparaison « la clé pointe-t-elle au
    // bon endroit ? » se dégrade. Rendre la main ici priverait le
    // propriétaire de tout le reste du passage, ce que l'en-tête de ce module
    // s'engage précisément à ne pas faire.
    let manifeste = match registre::chemin_manifeste() {
        Ok(chemin) => Some(chemin),
        Err(erreur) => {
            constats.push(constat(
                "manifeste-present",
                "Manifeste d'hôte natif",
                false,
                erreur.message(),
            ));
            None
        }
    };

    let origines = manifeste.as_deref().and_then(lire_origines_manifeste);
    if let Some(manifeste) = &manifeste {
        constats.push(constat(
            "manifeste-present",
            "Manifeste d'hôte natif",
            origines.is_some(),
            match &origines {
                Some(_) => format!("Présent : {}", manifeste.display()),
                None => format!(
                    "Introuvable à {} — réinstallez avec scripts/install.ps1",
                    manifeste.display()
                ),
            },
        ));
    }

    if let Some(origines) = &origines {
        constats.push(constat(
            "manifeste-origines",
            "Extension autorisée",
            !origines.is_empty(),
            if origines.is_empty() {
                "Le manifeste ne liste aucune extension : le relais refusera tout appel. \
                 Relancez scripts/install.ps1 avec -ExtensionId."
                    .to_owned()
            } else {
                format!(
                    "{} origine(s) autorisée(s) : {}",
                    origines.len(),
                    origines.join(", ")
                )
            },
        ));
    }

    for (navigateur, sous_cle, id) in registre::SOUS_CLES {
        constats.push(verifier_cle_navigateur(
            id,
            navigateur,
            sous_cle,
            manifeste.as_deref(),
        ));
    }

    constats
}

/// Lit `allowed_origins` du manifeste, ou `None` si le fichier est absent ou
/// illisible — un manifeste absent est déjà signalé par le constat qui
/// précède celui-ci, inutile de le répéter avec un texte différent.
fn lire_origines_manifeste(chemin: &Path) -> Option<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct ManifesteHote {
        #[serde(default)]
        allowed_origins: Vec<String>,
    }
    let texte = std::fs::read_to_string(chemin).ok()?;
    let manifeste: ManifesteHote = serde_json::from_str(&texte).ok()?;
    Some(manifeste.allowed_origins)
}

/// Un constat par navigateur : la clé existe-t-elle, et pointe-t-elle vers
/// le manifeste réellement installé ici ?
///
/// **Les deux ruches sont consultées, dans l'ordre où Chromium les lit** :
/// `HKEY_CURRENT_USER` d'abord, puis `HKEY_LOCAL_MACHINE`. Ne regarder que la
/// première faisait rapporter « Clé absente » pour les deux navigateurs après
/// une installation `.exe` parfaitement saine — l'installeur élevé n'écrit
/// que la ruche machine, et c'est le bon choix (`crate::registre::Ruche`
/// explique pourquoi). Le constat était donc faux, et il poussait à écrire la
/// clé utilisateur que `docs/installation.md` range parmi les résidus
/// assumés. Il compte d'autant plus que la spec §4.6 fait relancer ce
/// diagnostic juste après une déclaration réussie, pour qu'il n'existe qu'une
/// seule source de vérité sur l'état de l'installation.
///
/// Chaque constat **dit dans quelle ruche** la clé a été trouvée : sans cela,
/// deux postes au comportement différent rendraient le même texte.
///
/// `manifeste` vaut `None` quand le chemin attendu n'a pas pu être établi.
/// Le constat reste utile — clé absente, illisible, ou cible inexistante se
/// disent toujours — seule la comparaison au manifeste est alors omise plutôt
/// que rendue au hasard.
fn verifier_cle_navigateur(
    id: &'static str,
    navigateur: &str,
    sous_cle: &str,
    manifeste: Option<&Path>,
) -> Constat {
    let libelle = format!("Registre {navigateur}");

    // La ruche utilisateur d'abord, parce que c'est celle que Chromium
    // consulte en premier : une clé qui y figure est celle qui décidera, même
    // si la ruche machine en porte une autre. On ne bascule donc sur la ruche
    // machine que si la première n'a pas de clé du tout — pas si elle en a une
    // qui pose problème, cas où c'est bien ce problème-là qu'il faut dire.
    let lecture = match registre::lire_valeur_par_defaut(registre::Ruche::Utilisateur, sous_cle) {
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => {
            registre::lire_valeur_par_defaut(registre::Ruche::Machine, sous_cle)
                .map(|valeur| (valeur, registre::Ruche::Machine))
        }
        autre => autre.map(|valeur| (valeur, registre::Ruche::Utilisateur)),
    };

    let (valeur, ruche) = match lecture {
        Ok(trouve) => trouve,
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => {
            return constat(
                id,
                &libelle,
                false,
                "Clé absente des deux ruches, utilisateur (HKCU) comme machine (HKLM) : ce \
                 navigateur ne trouvera pas le relais. Corrigez avec le bouton « Réparer la \
                 connexion navigateur » ci-dessous.",
            );
        }
        Err(erreur) if erreur.raw_os_error() == Some(ERROR_UNSUPPORTED_TYPE as i32) => {
            return constat(
                id,
                &libelle,
                false,
                "La clé existe mais n'est pas une chaîne : un autre outil l'a réécrite \
                 dans un type que le navigateur ne lira pas. Corrigez avec « Réparer la \
                 connexion navigateur ».",
            );
        }
        Err(erreur) => {
            return constat(id, &libelle, false, format!("Clé illisible : {erreur}"));
        }
    };

    let cible = Path::new(&valeur);
    let Some(manifeste) = manifeste else {
        // Sans chemin attendu, la présence de la clé est tout ce qui peut se
        // dire — et c'est déjà plus que rien.
        return constat(
            id,
            &libelle,
            false,
            format!(
                "La clé pointe vers {valeur} — {}, mais le manifeste attendu n'a pas pu être \
                 localisé (voir le constat ci-dessus) : impossible de dire si c'est le bon.",
                ruche.libelle()
            ),
        );
    };
    if !chemins_egaux(cible, manifeste) {
        return constat(
            id,
            &libelle,
            false,
            format!(
                "La clé pointe vers {valeur} — {}, pas vers le manifeste installé ici \
                 ({}). Corrigez avec « Réparer la connexion navigateur ».",
                ruche.libelle(),
                manifeste.display()
            ),
        );
    }
    if !cible.is_file() {
        return constat(
            id,
            &libelle,
            false,
            format!(
                "La clé pointe vers {valeur} — {}, mais ce fichier n'existe pas.",
                ruche.libelle()
            ),
        );
    }

    constat(
        id,
        &libelle,
        true,
        format!("Pointe vers {valeur} — {}", ruche.libelle()),
    )
}

/// Deux chemins désignent-ils le même fichier, sans dépendre d'une casse ou
/// d'un séparateur final qui varierait entre l'écriture du registre et celle
/// de ce diagnostic ? Comparaison textuelle, pas `canonicalize` : ce dernier
/// exigerait que les deux fichiers existent déjà, alors qu'un chemin qui
/// n'existe plus est précisément un des cas que ce module doit signaler.
fn chemins_egaux(a: &Path, b: &Path) -> bool {
    let normalise = |p: &Path| p.to_string_lossy().trim_end_matches('\\').to_lowercase();
    normalise(a) == normalise(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deux_chemins_identiques_a_la_casse_pres_sont_egaux() {
        assert!(chemins_egaux(
            Path::new(r"C:\Program Files\SidVault\ch.sidvault.proxy.json"),
            Path::new(r"c:\program files\sidvault\CH.SIDVAULT.PROXY.JSON"),
        ));
    }

    #[test]
    fn deux_chemins_differents_ne_sont_pas_egaux() {
        assert!(!chemins_egaux(
            Path::new(r"C:\Program Files\SidVault\ch.sidvault.proxy.json"),
            Path::new(r"C:\Temp\sv-preserve\ch.sidvault.proxy.json"),
        ));
    }

    #[test]
    fn un_manifeste_bien_forme_rend_ses_origines() {
        let dossier = tempfile::tempdir().unwrap();
        let chemin = dossier.path().join("ch.sidvault.proxy.json");
        std::fs::write(
            &chemin,
            r#"{"name":"ch.sidvault.proxy","allowed_origins":["chrome-extension://abc/"]}"#,
        )
        .unwrap();
        assert_eq!(
            lire_origines_manifeste(&chemin),
            Some(vec!["chrome-extension://abc/".to_owned()])
        );
    }

    #[test]
    fn un_manifeste_absent_rend_none_pas_une_erreur() {
        assert_eq!(
            lire_origines_manifeste(Path::new(r"C:\chemin\qui\n\existe\pas.json")),
            None
        );
    }

    /// `verifier_installation` ne doit jamais paniquer, quel que soit l'état
    /// réel du poste qui fait tourner ce test — CI compris, où ni le
    /// manifeste ni les clés n'existent.
    #[test]
    fn verifier_installation_ne_panique_jamais() {
        let constats = verifier_installation();
        assert!(!constats.is_empty());
    }
}
