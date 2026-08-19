//! Qui a le droit de faire relayer, et où cette décision est écrite.
//!
//! # Le navigateur vérifie déjà. Pourquoi vérifier une seconde fois
//!
//! Le manifeste d'hôte natif porte `allowed_origins` : Chrome et Edge
//! refusent de lancer cet exécutable pour une extension qui n'y figure pas.
//! C'est une vraie garantie, et elle ne couvre qu'un cas — celui où c'est bien
//! un navigateur qui a lancé le processus.
//!
//! Or **n'importe quel processus du même utilisateur peut lancer
//! `sidvault-proxy.exe`** et lui parler sur son entrée standard. Et ce
//! binaire-là n'est pas un binaire quelconque : l'agent lui accorde la classe
//! `Browser` sur son empreinte (`crates/sidvault-agent/src/manifest.rs`,
//! `KNOWN_CLIENTS`), c'est-à-dire la seule classe à qui `FillCredential` soit
//! ouvert (`sidvault_proto::policy`). Un relais qui servirait quiconque l'a
//! lancé serait donc un **député embrouillé** : le moyen, pour un programme
//! local sans aucun droit particulier, de blanchir des demandes de
//! remplissage à travers un binaire de confiance.
//!
//! D'où la seconde vérification, faite ici, sur la même liste. Et d'où la
//! règle qui la rend utile : **la liste ne peut pas venir de la ligne de
//! commande, ni d'une variable d'environnement.** Les deux sont sous le
//! contrôle de qui lance le processus, donc les deux annuleraient exactement
//! ce que ce module existe pour faire. Elle est lue dans un fichier voisin du
//! binaire — le manifeste d'hôte lui-même, celui que l'installeur écrit —
//! c'est-à-dire dans la racine de confiance de l'agent, dont
//! `docs/design.md` §5.2 point 2 exige qu'elle ne soit inscriptible que par un
//! administrateur.
//!
//! **Ce que cette vérification ne donne pas, à énoncer sans détour.**
//! L'identifiant d'extension comparé ici n'est pas un secret : il est lisible
//! dans ce même manifeste, dans le registre, et dans `chrome://extensions`.
//! `docs/design.md` §5.2 exige que le manifeste ne soit *inscriptible* que
//! par un administrateur — mais tant que l'installeur livré écrit dans
//! `%LOCALAPPDATA%` (§5.2, limite déjà documentée), rien n'empêche sa
//! *lecture* par un autre processus du même utilisateur. Un tel processus
//! peut donc lire l'origine attendue ici et la fournir en argument à
//! `sidvault-proxy.exe` : cette vérification est alors satisfaite
//! trivialement. **Elle protège contre une extension mal configurée ou un
//! manifeste périmé, pas contre un attaquant qui a déjà les droits de
//! l'utilisateur** — ce cas-là reste celui, hors périmètre v1, du député
//! embrouillé énoncé plus haut. Elle vaudrait une frontière réelle le jour où
//! la racine de confiance serait elle-même protégée en lecture (ce que
//! `%ProgramFiles%` sans ACL supplémentaire ne donne pas non plus par
//! défaut : il ne protège que l'écriture).
//!
//! # L'identifiant de l'extension n'est pas une constante
//!
//! L'extension est chargée non empaquetée : le navigateur lui attribue un
//! identifiant qui dépend du chemin d'installation, et qui change si on la
//! supprime puis la recharge (`docs/extension.md` §2). Il n'y a donc rien à
//! coder en dur, et cette liste est une **configuration que le propriétaire
//! renseigne**. Une liste absente, vide, ou qui ne contient pas l'origine
//! appelante est un refus — jamais un laissez-passer par défaut.

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Nom d'hôte de native messaging du relais, tel que l'extension le nomme
/// (`extension/src/commun/protocole.js`, `HOTE_NATIF`).
pub const NOM_HOTE: &str = "ch.sidvault.proxy";

/// Schémas d'origine acceptés dans la liste comme en argument.
///
/// `chrome-extension://` couvre Chrome et Edge, `moz-extension://` la cible
/// secondaire Firefox (`docs/design.md` §10). Rien d'autre : une origine
/// `https://` dans cette liste signifierait qu'une page web quelconque a le
/// droit de faire relayer, ce qui n'a aucun sens ici.
const SCHEMAS: [&str; 2] = ["chrome-extension://", "moz-extension://"];

/// Chemin du manifeste d'hôte, à côté du binaire.
///
/// Le répertoire vient de [`std::env::current_exe`], jamais d'un argument :
/// un chemin fourni par l'appelant permettrait de désigner un manifeste
/// complaisant.
pub fn chemin_manifeste(repertoire_du_binaire: &Path) -> PathBuf {
    repertoire_du_binaire.join(format!("{NOM_HOTE}.json"))
}

/// Ce que le manifeste d'hôte porte et que ce relais lit.
///
/// Les autres champs (`name`, `description`, `path`, `type`) concernent le
/// navigateur ; `serde` les ignore. Ils ne sont volontairement pas vérifiés
/// ici : ce module ne cherche pas à valider la configuration du navigateur,
/// seulement à connaître la liste que son propriétaire a écrite.
#[derive(Debug, Deserialize)]
struct ManifesteHote {
    #[serde(default)]
    allowed_origins: Vec<String>,
}

/// Pourquoi la liste d'autorisation n'a pas pu être établie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErreurManifeste {
    /// Fichier absent : l'installation n'a pas déclaré d'hôte natif.
    Absent,
    /// Fichier présent mais illisible, ou pas du JSON.
    Illisible,
    /// Aucune origine listée : le propriétaire n'a pas encore renseigné
    /// l'identifiant que son navigateur a attribué à l'extension.
    AucuneOrigine,
    /// Une entrée de la liste n'est pas une origine d'extension exploitable :
    /// un joker, une origine web, une chaîne vide. **Toute la liste est
    /// rejetée**, plutôt que l'entrée fautive seule — une liste
    /// d'autorisation à demi comprise n'est pas une liste d'autorisation.
    OrigineInvalide,
}

/// Liste d'origines autorisées, non vide et intégralement validée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginesAutorisees {
    origines: Vec<String>,
}

impl OriginesAutorisees {
    /// Lit la liste depuis le texte d'un manifeste d'hôte.
    pub fn depuis_json(texte: &str) -> Result<Self, ErreurManifeste> {
        let manifeste: ManifesteHote =
            serde_json::from_str(texte).map_err(|_| ErreurManifeste::Illisible)?;
        if manifeste.allowed_origins.is_empty() {
            return Err(ErreurManifeste::AucuneOrigine);
        }
        let mut origines = Vec::with_capacity(manifeste.allowed_origins.len());
        for brute in &manifeste.allowed_origins {
            let normalisee = normaliser(brute).ok_or(ErreurManifeste::OrigineInvalide)?;
            origines.push(normalisee);
        }
        Ok(Self { origines })
    }

    /// Lit la liste depuis le manifeste voisin du binaire.
    pub fn depuis_fichier(chemin: &Path) -> Result<Self, ErreurManifeste> {
        let texte = std::fs::read_to_string(chemin).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => ErreurManifeste::Absent,
            _ => ErreurManifeste::Illisible,
        })?;
        Self::depuis_json(&texte)
    }

    /// Cette origine est-elle autorisée ?
    ///
    /// Comparaison **exacte** après normalisation, jamais par préfixe ni par
    /// suffixe : `chrome-extension://abc` et `chrome-extension://abcdef` sont
    /// deux extensions différentes, et une comparaison par préfixe les
    /// confondrait.
    pub fn autorise(&self, origine: &str) -> bool {
        match normaliser(origine) {
            Some(candidate) => self.origines.contains(&candidate),
            None => false,
        }
    }

    /// Nombre d'origines listées. Ne sert qu'au diagnostic, et n'est jamais
    /// journalisé avec leur valeur.
    pub fn len(&self) -> usize {
        self.origines.len()
    }

    /// Toujours faux : une liste vide n'est jamais construite.
    pub fn is_empty(&self) -> bool {
        self.origines.is_empty()
    }
}

/// Forme comparable d'une origine d'extension, ou `None` si ce n'en est pas
/// une.
///
/// Une seule tolérance : la barre oblique finale. Chrome passe
/// `chrome-extension://<id>/` en argument et le manifeste porte la même forme,
/// mais les deux sont écrits par deux mains différentes et l'une des deux
/// oubliera. Toute autre différence — casse, chemin, joker — est un refus :
/// l'identifiant d'une extension est en minuscules, et un identifiant
/// d'extension n'a pas de chemin.
fn normaliser(brute: &str) -> Option<String> {
    let sans_barre = brute.strip_suffix('/').unwrap_or(brute);
    if sans_barre.contains('*') {
        return None;
    }
    let schema = SCHEMAS.iter().find(|s| sans_barre.starts_with(**s))?;
    let identifiant = &sans_barre[schema.len()..];
    if identifiant.is_empty() || identifiant.contains('/') {
        return None;
    }
    if !identifiant
        .bytes()
        .all(|o| o.is_ascii_lowercase() || o.is_ascii_digit() || o == b'-' || o == b'_')
    {
        return None;
    }
    Some(format!("{schema}{identifiant}"))
}

/// Pourquoi l'origine appelante n'est pas exploitable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusOrigine {
    /// Le navigateur n'en a passé aucune — ou ce n'est pas un navigateur qui a
    /// lancé ce processus.
    Absente,
    /// Plusieurs arguments ressemblent à une origine. On refuse plutôt que
    /// d'en choisir une : choisir serait une décision, et rien ici n'a de quoi
    /// la fonder.
    Plusieurs,
}

/// Arguments de la ligne de commande, tels que ce relais les comprend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arguments {
    /// Origine appelante.
    pub origine: Result<String, RefusOrigine>,
    /// Étiquette d'instance de l'agent à joindre.
    ///
    /// Sert à viser un agent lancé avec `--instance-tag`, ce que font les
    /// tests de bout en bout et les vérifications manuelles. Ce n'est pas un
    /// secret et ce n'est pas une autorisation : elle ne change que le nom du
    /// pipe, et un agent joint par ce nom applique exactement les mêmes règles.
    pub etiquette_instance: String,
}

/// Lit les arguments passés au relais.
///
/// Chrome passe l'origine de l'extension en premier argument et, sous Windows,
/// un `--parent-window=<handle>` en second. Tout argument commençant par
/// `--` et que ce relais ne connaît pas est donc **ignoré** : le navigateur
/// reste libre d'en ajouter, et s'arrêter là-dessus casserait le relais à la
/// prochaine version du navigateur.
pub fn lire_arguments(brut: &[String]) -> Arguments {
    let mut candidates: Vec<String> = Vec::new();
    let mut etiquette_instance = String::new();
    let mut attend_etiquette = false;

    for argument in brut {
        if attend_etiquette {
            etiquette_instance = argument.clone();
            attend_etiquette = false;
            continue;
        }
        if argument == "--instance-tag" {
            attend_etiquette = true;
            continue;
        }
        if let Some(valeur) = argument.strip_prefix("--instance-tag=") {
            etiquette_instance = valeur.to_owned();
            continue;
        }
        if argument.starts_with("--") {
            continue;
        }
        candidates.push(argument.clone());
    }

    let origine = match candidates.len() {
        0 => Err(RefusOrigine::Absente),
        1 => Ok(candidates.remove(0)),
        _ => Err(RefusOrigine::Plusieurs),
    };
    Arguments {
        origine,
        etiquette_instance,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(liste: &[&str]) -> Vec<String> {
        liste.iter().map(|s| (*s).to_owned()).collect()
    }

    fn liste(origines: &[&str]) -> String {
        let json: Vec<String> = origines.iter().map(|o| format!("\"{o}\"")).collect();
        format!(
            r#"{{"name":"ch.sidvault.proxy","path":"C:\\x\\sidvault-proxy.exe",
                 "type":"stdio","allowed_origins":[{}]}}"#,
            json.join(",")
        )
    }

    #[test]
    fn le_manifeste_est_cherche_a_cote_du_binaire() {
        let chemin = chemin_manifeste(Path::new(r"C:\Programs\SidVault"));
        assert_eq!(
            chemin,
            PathBuf::from(r"C:\Programs\SidVault\ch.sidvault.proxy.json")
        );
    }

    #[test]
    fn une_liste_renseignee_autorise_exactement_son_contenu() {
        let permises = OriginesAutorisees::depuis_json(&liste(&[
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
        ]))
        .unwrap();
        assert_eq!(permises.len(), 1);
        assert!(permises.autorise("chrome-extension://abcdefghijklmnopabcdefghijklmnop/"));
        // La barre finale est la seule tolérance.
        assert!(permises.autorise("chrome-extension://abcdefghijklmnopabcdefghijklmnop"));
    }

    #[test]
    fn une_origine_qui_n_est_pas_dans_la_liste_est_refusee() {
        let permises = OriginesAutorisees::depuis_json(&liste(&[
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
        ]))
        .unwrap();
        for refusee in [
            // Un caractère de différence.
            "chrome-extension://abcdefghijklmnopabcdefghijklmnoq/",
            // Préfixe de l'autorisée : refusé, sans quoi une comparaison par
            // préfixe confondrait deux extensions.
            "chrome-extension://abcdefghijklmnop",
            // L'autorisée est un préfixe de celle-ci.
            "chrome-extension://abcdefghijklmnopabcdefghijklmnopetplus",
            // Autre schéma.
            "moz-extension://abcdefghijklmnopabcdefghijklmnop/",
            "https://abcdefghijklmnopabcdefghijklmnop/",
            // Chemin ajouté.
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/fenetre.html",
            // Casse : un identifiant d'extension est en minuscules.
            "chrome-extension://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP/",
            // Jokers, en tout genre.
            "*",
            "chrome-extension://*/",
            "chrome-extension://*",
            "",
            "   ",
        ] {
            assert!(!permises.autorise(refusee), "{refusee}");
        }
    }

    #[test]
    fn un_manifeste_absent_est_un_refus_et_non_un_laissez_passer() {
        let dossier = tempfile::tempdir().unwrap();
        let chemin = chemin_manifeste(dossier.path());
        assert_eq!(
            OriginesAutorisees::depuis_fichier(&chemin),
            Err(ErreurManifeste::Absent)
        );
    }

    #[test]
    fn un_manifeste_sans_origine_est_un_refus() {
        // C'est l'état d'une installation faite avant que le propriétaire ait
        // relevé l'identifiant attribué par son navigateur : la liste existe,
        // vide. Rien ne doit passer.
        assert_eq!(
            OriginesAutorisees::depuis_json(&liste(&[])),
            Err(ErreurManifeste::AucuneOrigine)
        );
        assert_eq!(
            OriginesAutorisees::depuis_json(r#"{"name":"ch.sidvault.proxy"}"#),
            Err(ErreurManifeste::AucuneOrigine)
        );
    }

    #[test]
    fn un_joker_dans_la_liste_rejette_toute_la_liste() {
        // Le cas du propriétaire pressé qui écrit « * » pour « tout le
        // monde ». Il n'obtient pas tout le monde : il n'obtient personne.
        for fautive in [
            "*",
            "chrome-extension://*",
            "chrome-extension://*/",
            "https://exemple.fr",
            "chrome-extension://",
            "",
        ] {
            assert_eq!(
                OriginesAutorisees::depuis_json(&liste(&[
                    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
                    fautive,
                ])),
                Err(ErreurManifeste::OrigineInvalide),
                "{fautive}"
            );
        }
    }

    #[test]
    fn un_manifeste_illisible_est_un_refus() {
        for texte in ["", "pas du json", "{", "42", "null", "\"\""] {
            assert_eq!(
                OriginesAutorisees::depuis_json(texte),
                Err(ErreurManifeste::Illisible),
                "{texte}"
            );
        }
        // Curiosité de `serde` qui mérite d'être épinglée plutôt que découverte :
        // une structure se désérialise aussi depuis un **tableau**, ses champs
        // étant pris dans l'ordre. Un manifeste `[]` donne donc une structure
        // dont tous les champs sont par défaut, soit aucune origine. Les deux
        // issues sont des refus, mais ce n'est pas le même refus, et le
        // diagnostic affiché en dépend.
        assert_eq!(
            OriginesAutorisees::depuis_json("[]"),
            Err(ErreurManifeste::AucuneOrigine)
        );
    }

    #[test]
    fn un_manifeste_lu_sur_disque_donne_la_meme_liste() {
        let dossier = tempfile::tempdir().unwrap();
        let chemin = chemin_manifeste(dossier.path());
        std::fs::write(
            &chemin,
            liste(&["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]),
        )
        .unwrap();
        let permises = OriginesAutorisees::depuis_fichier(&chemin).unwrap();
        assert!(permises.autorise("chrome-extension://abcdefghijklmnopabcdefghijklmnop/"));
        assert!(!permises.autorise("chrome-extension://autreautreautreautreautreautre/"));
    }

    #[test]
    fn les_arguments_de_chrome_se_lisent() {
        // Forme réelle : l'origine en premier, puis le handle de fenêtre.
        let lus = lire_arguments(&args(&[
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
            "--parent-window=12345",
        ]));
        assert_eq!(
            lus.origine.as_deref(),
            Ok("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
        );
        assert_eq!(lus.etiquette_instance, "");
    }

    #[test]
    fn une_origine_absente_est_un_refus() {
        for liste_args in [vec![], args(&["--parent-window=1"]), args(&["--inconnu"])] {
            assert_eq!(
                lire_arguments(&liste_args).origine,
                Err(RefusOrigine::Absente)
            );
        }
    }

    #[test]
    fn plusieurs_origines_sont_un_refus_plutot_qu_un_choix() {
        let lus = lire_arguments(&args(&[
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
            "chrome-extension://autreautreautreautreautreautrez/",
        ]));
        assert_eq!(lus.origine, Err(RefusOrigine::Plusieurs));
    }

    #[test]
    fn l_etiquette_d_instance_se_lit_dans_les_deux_formes() {
        for liste_args in [
            args(&["chrome-extension://a/", "--instance-tag", "verif"]),
            args(&["--instance-tag=verif", "chrome-extension://a/"]),
        ] {
            let lus = lire_arguments(&liste_args);
            assert_eq!(lus.etiquette_instance, "verif");
            assert_eq!(lus.origine.as_deref(), Ok("chrome-extension://a/"));
        }
    }

    #[test]
    fn une_etiquette_qui_ressemble_a_une_origine_n_en_devient_pas_une() {
        // La valeur qui suit `--instance-tag` est consommée comme étiquette et
        // ne peut pas être prise pour l'origine appelante.
        let lus = lire_arguments(&args(&["--instance-tag", "chrome-extension://a/"]));
        assert_eq!(lus.origine, Err(RefusOrigine::Absente));
        assert_eq!(lus.etiquette_instance, "chrome-extension://a/");
    }
}
