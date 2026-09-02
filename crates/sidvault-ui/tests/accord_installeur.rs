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
    // l'installeur ne doit le **désigner comme un répertoire à traiter** : le
    // supprimer détruirait les mots de passe de l'utilisateur.
    //
    // Ce qui est interdit est donc la constante de répertoire d'Inno Setup,
    // sous chacune de ses formes — `{localappdata}`, `{userappdata}` et la
    // forme « variable d'environnement » `{%LOCALAPPDATA}`. La comparaison se
    // fait en minuscules des deux côtés : la version précédente de ce test
    // cherchait `"localappdata"` en minuscules dans une source qui l'écrit en
    // capitales, et ne passait donc que par coïncidence.
    //
    // Ce qui reste **autorisé**, et volontairement : le littéral
    // `%LOCALAPPDATA%` dans le texte du message de désinstallation. Il y est
    // écrit en toutes lettres précisément pour que l'utilisateur puisse le
    // coller dans l'Explorateur, et l'installeur ne développe pas ce chemin —
    // c'est l'absence de la constante, pas l'absence du mot, qui atteste
    // qu'il ne sait pas où vit le coffre.
    let source = source_de_l_installeur().to_lowercase();
    for constante in [
        "{localappdata}",
        "{userappdata}",
        "{%localappdata",
        "{%appdata",
    ] {
        assert!(
            !source.contains(constante),
            "packaging/sidvault.iss nomme la constante de répertoire {constante} : il ne doit \
             jamais désigner un répertoire de données utilisateur, où vit le coffre"
        );
    }
}

#[test]
fn l_installeur_ecrit_le_manifeste_d_hote_natif_sans_bom() {
    // `SaveStringsToUTF8File` écrit un BOM — c'est la raison même pour
    // laquelle Inno Setup offre `SaveStringsToUTF8FileWithoutBOM` comme
    // fonction distincte. Or `serde_json` ne saute pas de BOM, et les trois
    // lecteurs de ce fichier dans le projet analysent son texte tel quel :
    // `crates/sidvault-proxy/src/origine.rs`, `crate::diagnostic` et
    // `sidvault_cli::commands::extension`. Un BOM faisait donc refuser tout
    // appel par le relais, empêchait le diagnostic de confirmer une origine,
    // et faisait répondre à « sidvault declarer-extension » que le manifeste
    // n'est pas du JSON — en invitant à réinstaller, ce qui reproduisait le
    // BOM. `scripts/install.ps1` documente ce point depuis toujours
    // (`New-FichierTexteUtf8SansBom`) ; c'est le chemin `.exe` qui l'avait
    // perdu, et rien ne l'attrapait.
    let source = source_de_l_installeur();
    assert!(
        !source.contains("SaveStringsToUTF8File("),
        "packaging/sidvault.iss appelle SaveStringsToUTF8File, qui écrit un BOM : aucun des \
         lecteurs JSON ni TOML du projet ne le saute. Employez \
         SaveStringsToUTF8FileWithoutBOM."
    );
}

/// Les trois clients qu'un manifeste d'empreintes **installé** décrit, avec
/// la classe attendue pour chacun.
///
/// Épinglés à leurs littéraux plutôt que lus depuis `sidvault-agent` : ce
/// crate ne dépend pas de l'agent, et n'a pas à commencer pour un test. La
/// même correspondance est épinglée côté agent par
/// `manifest::tests::les_noms_et_classes_du_mode_installe_sont_epingles`, et
/// c'est ce double épinglage — non un partage de code — qui tient les deux
/// d'accord, comme pour le nom du manifeste d'hôte natif ci-dessous.
const CLIENTS_INSTALLES: [(&str, &str); 3] = [
    ("sidvault.exe", "terminal"),
    ("sidvault-ui.exe", "renderer"),
    ("sidvault-proxy.exe", "browser"),
];

/// Repère chaque paire nom/classe telle qu'`EcrireManifesteEmpreintes` les
/// déclare dans `packaging/sidvault.iss` — une ligne par client, de la forme
/// `Noms[i] := 'nom';  Classes[i] := 'classe';` — et les renvoie **dans
/// l'ordre du fichier**.
///
/// L'ordre est ce qui fait la différence avec un simple `contains` sur
/// chaque nom et chaque classe pris séparément : un script qui associerait
/// `sidvault.exe` à `browser` et `sidvault-proxy.exe` à `terminal` verrait
/// chaque nom et chaque classe présents *quelque part* dans le fichier, sans
/// qu'aucun ne le soit au bon endroit. `ClientManifest::load_installed`
/// (crates/sidvault-agent/src/manifest.rs) rejette pourtant le manifeste en
/// bloc sur une seule classe qui ne correspond pas au nom qu'elle accompagne
/// — c'est cette correspondance-là qu'il faut vérifier, pas la simple
/// présence des littéraux.
fn paires_nom_classe_de_l_installeur(source: &str) -> Vec<(String, String)> {
    source
        .lines()
        .filter(|ligne| ligne.contains("Noms[") && ligne.contains("Classes["))
        .filter_map(|ligne| {
            // "Noms[i] := 'nom';       Classes[i] := 'classe';" se découpe en
            // cinq morceaux par l'apostrophe : texte, nom, texte, classe,
            // texte. Les indices 1 et 3 sont donc le nom puis la classe,
            // dans l'ordre où le script les écrit.
            let parties: Vec<&str> = ligne.split('\'').collect();
            if parties.len() >= 4 {
                Some((parties[1].to_owned(), parties[3].to_owned()))
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn l_installeur_ecrit_le_manifeste_d_empreintes_des_clients() {
    // Sans ce fichier, `sidvault_agent::manifest::resolve` retombe en mode
    // développement : le manifeste est rebalayé du disque à chaque démarrage,
    // l'épinglage SHA-256 que la spec §1 dit non négociable ne défend plus
    // rien, et la fenêtre affiche l'avertissement de manifeste de
    // développement sur son écran d'accueil — après une installation depuis
    // la release officielle.
    let source = source_de_l_installeur();
    assert!(
        source.contains("clients.manifest.toml"),
        "packaging/sidvault.iss n'écrit pas clients.manifest.toml : l'agent installé tournerait \
         en mode développement, sans épinglage d'empreintes"
    );
    for (champ, role) in [
        ("filename = \"", "le nom de fichier"),
        ("fingerprint = \"", "l'empreinte"),
        ("class = \"", "la classe de confiance"),
    ] {
        assert!(
            source.contains(champ),
            "packaging/sidvault.iss n'écrit pas {role} au format que \
             ClientManifest::load_installed valide : « {champ}… » attendu"
        );
    }
    // La *pairing* compte, pas seulement la présence de chaque nom et de
    // chaque classe : voir la documentation de `paires_nom_classe_de_l_installeur`.
    let paires = paires_nom_classe_de_l_installeur(&source);
    let attendu: Vec<(String, String)> = CLIENTS_INSTALLES
        .iter()
        .map(|(nom, classe)| (nom.to_string(), classe.to_string()))
        .collect();
    assert_eq!(
        paires, attendu,
        "packaging/sidvault.iss n'associe pas nom et classe dans l'ordre attendu {attendu:?} : \
         une classe échangée entre deux clients passerait ce test si seule la présence des \
         littéraux était vérifiée, alors que ClientManifest::load_installed rejette le \
         manifeste entier dès qu'une classe ne correspond pas au nom qu'elle accompagne"
    );
    // La casse n'est pas un détail : `load_installed` refuse une empreinte
    // portant une seule majuscule, et la casse rendue par `GetSHA256OfFile`
    // n'est pas une propriété que ce projet contrôle.
    assert!(
        source.contains("Lowercase(GetSHA256OfFile("),
        "packaging/sidvault.iss ne met pas l'empreinte en minuscules : ClientManifest::\
         load_installed exige 64 caractères hexadécimaux minuscules et rejette tout le fichier \
         sinon"
    );
}

#[test]
fn l_installeur_ne_declare_jamais_le_client_de_test() {
    // `sidvault-testclient.exe` n'existe qu'en mode développement
    // (`docs/j2a-spec.md` §4.2.1). L'installeur ne le copie pas, et son
    // manifeste d'empreintes ne doit surtout pas le nommer : une entrée à ce
    // nom élargirait la racine de confiance à un binaire de test — et serait
    // de toute façon rejetée par `load_installed`, ce qui empêcherait l'agent
    // de démarrer.
    //
    // Ce sont les formes **entre guillemets** qui sont interdites, non le mot
    // lui-même : toute section d'Inno Setup qui copierait ou nommerait ce
    // fichier devrait le citer entre apostrophes (Pascal) ou entre guillemets
    // droits (paramètre de section). Le nommer en prose dans un commentaire
    // est au contraire souhaitable — c'est là qu'on explique pourquoi il est
    // exclu, et un test qui l'interdirait pousserait à retirer l'explication.
    let source = source_de_l_installeur();
    for forme in ["'sidvault-testclient", "\"sidvault-testclient"] {
        assert!(
            !source.contains(forme),
            "packaging/sidvault.iss cite sidvault-testclient.exe ({forme}…) : le mode installé \
             n'a pas de quatrième client à connaître"
        );
    }
}

#[test]
fn la_desinstallation_efface_le_manifeste_d_empreintes() {
    // Écrit par [Code], donc inconnu d'Inno Setup, qui ne l'effacerait pas de
    // lui-même. Un manifeste survivant à sa propre installation ferait passer
    // en mode installé un agent réinstallé plus tard au même endroit, en
    // décrivant des binaires qui n'existent plus : refus de tous les clients,
    // sans rien qui désigne la cause.
    let source = source_de_l_installeur();
    assert!(
        source.contains("DeleteFile(ExpandConstant('{app}\\{#NomManifesteEmpreintes}'))"),
        "packaging/sidvault.iss ne supprime pas clients.manifest.toml à la désinstallation"
    );
}

#[test]
fn l_installeur_borne_ce_qu_il_embarque_de_l_extension() {
    // `recursesubdirs` sans `Excludes` embarque tout ce qui traîne dans
    // `extension\`. Depuis une machine où un `npm ci` est passé, c'est
    // `node_modules\` — un arbre de dépendances arbitraire — qui partirait
    // dans l'extension que le navigateur charge.
    let source = source_de_l_installeur();
    let ligne = source
        .lines()
        .find(|l| l.contains(r"..\extension\*"))
        .expect("packaging/sidvault.iss n'embarque plus le dossier de l'extension");
    assert!(
        ligne.contains("Excludes:") && ligne.contains("node_modules"),
        "l'entrée [Files] de l'extension n'exclut pas node_modules : {ligne}"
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
