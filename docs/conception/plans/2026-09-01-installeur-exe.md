# Installeur `.exe` publiable — plan d'implémentation


**Goal:** Publier dans les releases GitHub un `.exe` qui installe SidVault sur une machine Windows propre, sans dépôt cloné ni chaîne Rust.

**Architecture:** Un script Inno Setup (`packaging/sidvault.iss`) embarque les quatre binaires, la licence et le dossier de l'extension, installe sous `%ProgramFiles%\SidVault`, pose le PATH machine, le raccourci de démarrage commun, les clés HKLM de native messaging et un manifeste d'hôte natif à liste d'origines vide. La déclaration d'une extension, qui exige d'écrire sous `%ProgramFiles%`, passe par une sous-commande CLI élevée que la fenêtre lance avec une invite UAC. Un workflow `release.yml` déclenché par un tag rejoue toute la vérification, construit, empaquette et publie.

**Tech Stack:** Rust 1.97 (workspace existant), `clap`, `serde_json`, `windows-sys` 0.59, Tauri 2, Inno Setup 6 (préinstallé sur les runners GitHub `windows-2022` et `windows-2025`), GitHub Actions.

**Spec:** `docs/conception/specs/2026-09-01-installeur-exe-design.md`

## Global Constraints

- **Tout est en français** : code, commentaires, messages d'erreur, noms de sous-commandes (kebab-case), documentation, messages de commit. Les commentaires expliquent le *pourquoi*, pas le *quoi*.
- **Aucun trailer `Co-Authored-By` dans les commits.** L'historique du dépôt n'en compte aucun, délibérément.
- **Vérification avant de clore une tâche** : `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`. Pour les tâches qui touchent l'extension : `npm test` dans `extension/` et `node --check` sur les fichiers modifiés.
- **Répertoire d'installation** : `%ProgramFiles%\SidVault`, jamais un répertoire inscriptible par l'utilisateur (spec §1, `docs/design.md` §5.2).
- **Nom du manifeste d'hôte natif** : `ch.sidvault.proxy.json`, exactement.
- **Sous-clés de registre de native messaging**, exactement :
  - `Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy`
  - `Software\Microsoft\Edge\NativeMessagingHosts\ch.sidvault.proxy`
- **Racines de registre** : l'installeur écrit sous **HKLM** (installation pour la machine, et l'installeur est élevé — voir spec §4.3 : écrire HKCU sous élévation configure le mauvais compte). `sidvault-ui` continue d'écrire **HKCU** comme réparation par utilisateur. Les deux sont lues par Chrome.
- **Le coffre n'est jamais touché** : `%LOCALAPPDATA%\SidVault\` n'est ni créé, ni lu, ni déplacé, ni supprimé, par aucune pièce de ce jalon.
- **Version du workspace** : `0.1.0`. Le premier tag sera `v0.1.0`.
- **Aucune dépendance nouvelle de crate.** Les features `windows-sys` à ajouter sont nommées dans les tâches concernées.

---

### Task 1 : normalisation d'identifiant et fusion des origines

Le cœur logique, sans CLI ni fichier : deux fonctions pures et une écriture atomique. Entièrement testable, et la tâche la plus facile à réviser.

**Files:**
- Create: `crates/sidvault-cli/src/commands/extension.rs`
- Modify: `crates/sidvault-cli/src/commands/mod.rs` (déclarer le module)
- Modify: `crates/sidvault-cli/src/atomic_write.rs` (ajouter `write_text_atomically`)
- Test: dans `crates/sidvault-cli/src/commands/extension.rs`, `mod tests` en fin de fichier (convention du dépôt : voir `commands/generate.rs`)

**Interfaces:**
- Consumes: `crate::atomic_write::{unique_temp_path, write_temp_file, replace_existing, move_new}` (déjà présents, privés au module — la nouvelle fonction publique vit dans le même fichier et peut donc les appeler).
- Produces:
  - `pub const NOM_MANIFESTE: &str = "ch.sidvault.proxy.json"`
  - `pub fn normaliser_identifiant(brut: &str) -> Option<String>`
  - `pub enum ErreurManifeste { Illisible, PasUnObjet, OriginesInvalides }`
  - `pub fn fusionner_origines(texte: &str, origine: &str, remplacer: bool) -> Result<String, ErreurManifeste>`
  - `pub fn chemin_manifeste_installe() -> std::io::Result<std::path::PathBuf>`
  - `pub fn declarer(chemin: &std::path::Path, origine: &str, remplacer: bool) -> Result<(), DeclarationEchec>`
  - `pub enum DeclarationEchec { Lecture(std::io::Error), Manifeste(ErreurManifeste), Ecriture(std::io::Error) }`
  - `crate::atomic_write::write_text_atomically(chemin: &Path, contenu: &str) -> std::io::Result<()>`

- [ ] **Step 1 : écrire les tests de `normaliser_identifiant`, qui échouent**

Créer `crates/sidvault-cli/src/commands/extension.rs` avec seulement l'en-tête de module et ce bloc de tests :

```rust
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
```

Déclarer le module dans `crates/sidvault-cli/src/commands/mod.rs`, en suivant l'ordre alphabétique de ses voisins :

```rust
pub mod extension;
```

- [ ] **Step 2 : lancer les tests pour vérifier qu'ils échouent**

Run: `cargo test -p sidvault-cli commands::extension`
Expected: FAIL à la compilation — `cannot find function normaliser_identifiant in this scope`

- [ ] **Step 3 : écrire `normaliser_identifiant`**

À insérer après la constante `PREFIXE_ORIGINE` :

```rust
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
```

- [ ] **Step 4 : lancer les tests pour vérifier qu'ils passent**

Run: `cargo test -p sidvault-cli commands::extension`
Expected: PASS, 7 tests

- [ ] **Step 5 : commit**

```bash
git add crates/sidvault-cli/src/commands/extension.rs crates/sidvault-cli/src/commands/mod.rs
git commit -m "feat(cli): valide un identifiant d'extension Chromium"
```

- [ ] **Step 6 : écrire les tests de `fusionner_origines`, qui échouent**

À ajouter dans le `mod tests` du même fichier :

```rust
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
```

- [ ] **Step 7 : lancer les tests pour vérifier qu'ils échouent**

Run: `cargo test -p sidvault-cli commands::extension`
Expected: FAIL à la compilation — `cannot find function fusionner_origines`

- [ ] **Step 8 : écrire `ErreurManifeste` et `fusionner_origines`**

```rust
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
```

- [ ] **Step 9 : lancer les tests pour vérifier qu'ils passent**

Run: `cargo test -p sidvault-cli commands::extension`
Expected: PASS, 16 tests

- [ ] **Step 10 : commit**

```bash
git add crates/sidvault-cli/src/commands/extension.rs
git commit -m "feat(cli): fusionne une origine d'extension dans le manifeste"
```

- [ ] **Step 11 : écrire le test de `write_text_atomically`, qui échoue**

À ajouter dans le `mod tests` de `crates/sidvault-cli/src/atomic_write.rs` :

```rust
    #[test]
    fn write_text_atomically_cree_puis_remplace() {
        let dir = tempfile::tempdir().expect("répertoire temporaire");
        let cible = dir.path().join("manifeste.json");

        write_text_atomically(&cible, "{\"a\":1}\n").expect("création");
        assert_eq!(
            std::fs::read_to_string(&cible).expect("relecture"),
            "{\"a\":1}\n"
        );

        write_text_atomically(&cible, "{\"a\":2}\n").expect("remplacement");
        assert_eq!(
            std::fs::read_to_string(&cible).expect("relecture"),
            "{\"a\":2}\n"
        );

        // Aucun temporaire laissé derrière : un `.tmp.` orphelin dans
        // %ProgramFiles% ne se nettoierait pas tout seul.
        let restes: Vec<_> = std::fs::read_dir(dir.path())
            .expect("lecture du répertoire")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|nom| nom.contains(".tmp."))
            .collect();
        assert!(restes.is_empty(), "temporaires restants : {restes:?}");
    }
```

- [ ] **Step 12 : lancer le test pour vérifier qu'il échoue**

Run: `cargo test -p sidvault-cli atomic_write::tests::write_text_atomically`
Expected: FAIL à la compilation — `cannot find function write_text_atomically`

- [ ] **Step 13 : écrire `write_text_atomically`**

À ajouter dans `crates/sidvault-cli/src/atomic_write.rs`, juste après `write_vault_atomically` :

```rust
/// Écrit un fichier de texte de façon atomique : temporaire dans le même
/// répertoire, `sync_all`, puis remplacement par `MoveFileExW`.
///
/// Sœur de [`write_vault_atomically`], **sans** sauvegarde ni purge : le
/// coffre a un historique, le manifeste d'hôte natif n'en a pas besoin. Ce
/// qu'elles partagent est ce qui compte ici — un lecteur ne voit jamais un
/// fichier à moitié écrit. Un manifeste tronqué par une écriture interrompue
/// couperait la connexion du navigateur, et le message que Chromium en donne
/// ne dit pas pourquoi.
pub fn write_text_atomically(chemin: &Path, contenu: &str) -> std::io::Result<()> {
    let parent = chemin.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, chemin);
    write_temp_file(&tmp_path, contenu.as_bytes())?;

    let resultat = if chemin.exists() {
        replace_existing(&tmp_path, chemin)
    } else {
        move_new(&tmp_path, chemin)
    };

    if let Err(e) = resultat {
        // Le remplacement a échoué : le fichier en place est intact. Le
        // temporaire est nettoyé en meilleur effort, son abandon ne
        // corromprait rien.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}
```

- [ ] **Step 14 : lancer le test pour vérifier qu'il passe**

Run: `cargo test -p sidvault-cli atomic_write::tests::write_text_atomically`
Expected: PASS

- [ ] **Step 15 : écrire `chemin_manifeste_installe` et `declarer`**

À ajouter dans `crates/sidvault-cli/src/commands/extension.rs` :

```rust
/// Ce qui peut faire échouer une déclaration, une fois l'identifiant validé.
#[derive(Debug)]
pub enum DeclarationEchec {
    /// Le manifeste n'a pas pu être lu — absent, ou droits insuffisants.
    Lecture(std::io::Error),
    /// Il a été lu mais n'est pas exploitable.
    Manifeste(ErreurManifeste),
    /// La réécriture a échoué. Le fichier en place est intact.
    Ecriture(std::io::Error),
}

/// Chemin du manifeste installé : le répertoire de l'exécutable courant, joint
/// au nom du manifeste.
///
/// Même règle que `sidvault_ui::registre::chemin_manifeste`, et pour la même
/// raison : l'installeur copie les binaires et le manifeste ensemble. Dérivé de
/// l'exécutable et **jamais** du `PATH` — c'est ce qui garantit qu'une
/// installation sous `%ProgramFiles%` écrit bien son propre manifeste.
pub fn chemin_manifeste_installe() -> std::io::Result<PathBuf> {
    let executable = std::env::current_exe()?;
    let dossier = executable.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "l'exécutable courant n'a pas de répertoire parent",
        )
    })?;
    Ok(dossier.join(NOM_MANIFESTE))
}

/// Lit le manifeste, y fusionne `origine`, et le réécrit atomiquement.
pub fn declarer(
    chemin: &Path,
    origine: &str,
    remplacer: bool,
) -> Result<(), DeclarationEchec> {
    let texte = std::fs::read_to_string(chemin).map_err(DeclarationEchec::Lecture)?;
    let rendu = fusionner_origines(&texte, origine, remplacer)
        .map_err(DeclarationEchec::Manifeste)?;
    crate::atomic_write::write_text_atomically(chemin, &rendu)
        .map_err(DeclarationEchec::Ecriture)
}
```

- [ ] **Step 16 : écrire le test de `declarer` sur un fichier réel**

À ajouter dans le `mod tests` de `extension.rs` :

```rust
    #[test]
    fn declarer_ecrit_le_fichier_et_refuse_un_manifeste_absent() {
        let dir = tempfile::tempdir().expect("répertoire temporaire");
        let chemin = dir.path().join(NOM_MANIFESTE);

        // Absent : refusé, et rien n'est créé. Écrire un manifeste neuf
        // par-dessus une absence masquerait une installation cassée.
        assert!(matches!(
            declarer(&chemin, ORIGINE_A, false),
            Err(DeclarationEchec::Lecture(_))
        ));
        assert!(!chemin.exists(), "aucun manifeste ne doit être créé");

        std::fs::write(&chemin, manifeste("")).expect("écriture du manifeste d'essai");
        declarer(&chemin, ORIGINE_A, false).expect("déclaration");
        let relu = std::fs::read_to_string(&chemin).expect("relecture");
        assert_eq!(origines_de(&relu), vec![ORIGINE_A.to_owned()]);
    }
```

- [ ] **Step 17 : lancer toute la vérification**

Run: `cargo test -p sidvault-cli commands::extension atomic_write`
Expected: PASS

Run: `cargo fmt --all --check` puis `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucune sortie, code de retour 0

- [ ] **Step 18 : commit**

```bash
git add crates/sidvault-cli/src/atomic_write.rs crates/sidvault-cli/src/commands/extension.rs
git commit -m "feat(cli): écriture atomique du manifeste d'hôte natif"
```

---

### Task 2 : la sous-commande `declarer-extension`

Câblage CLI, détection d'élévation, et messages français. Après cette tâche, la déclaration est utilisable à la main depuis un terminal élevé.

**Files:**
- Create: `crates/sidvault-cli/src/elevation.rs`
- Modify: `crates/sidvault-cli/src/lib.rs` (déclarer `pub mod elevation;`)
- Modify: `crates/sidvault-cli/src/errors.rs` (trois variantes)
- Modify: `crates/sidvault-cli/src/bin/sidvault.rs` (variante de `Commande`, traitement précoce, fonction `run_`)
- Test: `mod tests` dans `crates/sidvault-cli/src/elevation.rs`

**Interfaces:**
- Consumes: `commands::extension::{normaliser_identifiant, declarer, chemin_manifeste_installe, DeclarationEchec, ErreurManifeste}` (Task 1).
- Produces:
  - `pub fn crate::elevation::processus_eleve() -> bool`
  - `CliError::IdentifiantExtensionInvalide`
  - `CliError::ElevationRequise`
  - `CliError::ManifesteHoteNatif { chemin: PathBuf, cause: &'static str }`

Aucune feature `windows-sys` à ajouter : `Win32_Foundation`, `Win32_Security` et `Win32_System_Threading` sont déjà déclarées par `crates/sidvault-cli/Cargo.toml`.

- [ ] **Step 1 : écrire le test d'élévation, qui échoue**

Créer `crates/sidvault-cli/src/elevation.rs` :

```rust
//! Le processus courant est-il élevé ?
//!
//! Une seule question, posée par `sidvault declarer-extension` avant de
//! tenter d'écrire sous `%ProgramFiles%`. La poser plutôt que de découvrir
//! l'échec dans un code d'erreur Win32 permet de rendre une phrase qui dit
//! quoi faire, au lieu d'un « accès refusé » que l'utilisateur devra
//! interpréter.

#![allow(unsafe_code)]

/// Vrai si le jeton du processus courant est élevé.
///
/// Rend `false` sur toute impossibilité de trancher — jeton illisible,
/// information refusée. Un doute se traduit en « non élevé », donc en refus
/// avec une phrase utile, jamais en tentative d'écriture optimiste.
pub fn processus_eleve() -> bool {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ne_panique_jamais_et_rend_un_booleen() {
        // Pas d'assertion sur la valeur : la suite de tests peut tourner
        // élevée comme non élevée selon la machine, et l'un ou l'autre est
        // légitime. Ce test garantit l'absence de panique et de fuite de
        // handle détectable par un plantage — même forme que
        // `sidvault_proxy::parent::resoudre_le_pid_du_parent_ne_panique_jamais`.
        let _ = processus_eleve();
    }

    #[test]
    fn le_verdict_est_stable_sur_plusieurs_appels() {
        // L'élévation d'un processus ne change pas de son vivant : deux
        // appels doivent s'accorder. Un désaccord signalerait un handle mal
        // fermé ou une lecture non initialisée.
        assert_eq!(processus_eleve(), processus_eleve());
    }
}
```

Déclarer le module dans `crates/sidvault-cli/src/lib.rs`, à sa place alphabétique :

```rust
pub mod elevation;
```

Et l'ajouter au `use` groupé du binaire, qui liste déjà ses voisins par ordre alphabétique (`crates/sidvault-cli/src/bin/sidvault.rs`, autour de la ligne 67) :

```rust
use sidvault_cli::{
    agent, argon2_calib, atomic_write, clipboard, commands, elevation, master_password,
    recovery_kit, selector, terminal, time_fmt, vault_ops, wallet_window,
};
```

`run_declarer_extension` écrit alors `elevation::processus_eleve()` sans préfixe, comme le reste du fichier.

- [ ] **Step 2 : lancer les tests pour vérifier qu'ils échouent**

Run: `cargo test -p sidvault-cli elevation`
Expected: FAIL — panique `not yet implemented` sur les deux tests

- [ ] **Step 3 : implémenter `processus_eleve`**

Remplacer le corps `todo!()` :

```rust
pub fn processus_eleve() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut jeton: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess` rend un pseudo-handle qui n'a pas à être
    // fermé ; `jeton` est un pointeur valide où écrire le handle obtenu, et
    // l'échec est vérifié avant tout usage.
    let ouvert = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut jeton) };
    if ouvert == 0 {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut rendus: u32 = 0;
    // SAFETY: `jeton` vient d'être ouvert avec succès ; le pointeur désigne un
    // `TOKEN_ELEVATION` valide dont la taille est passée à l'API, qui le
    // remplit sans le lire.
    let lu = unsafe {
        GetTokenInformation(
            jeton,
            TokenElevation,
            std::ptr::from_mut(&mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut rendus,
        )
    };

    // SAFETY: `jeton` a été ouvert par l'appel ci-dessus, jamais fermé
    // ailleurs dans cette fonction.
    unsafe { CloseHandle(jeton) };

    lu != 0 && elevation.TokenIsElevated != 0
}
```

- [ ] **Step 4 : lancer les tests pour vérifier qu'ils passent**

Run: `cargo test -p sidvault-cli elevation`
Expected: PASS, 2 tests

- [ ] **Step 5 : commit**

```bash
git add crates/sidvault-cli/src/elevation.rs crates/sidvault-cli/src/lib.rs
git commit -m "feat(cli): détecte si le processus courant est élevé"
```

- [ ] **Step 6 : ajouter les trois variantes d'erreur**

Dans `crates/sidvault-cli/src/errors.rs`, ajouter à l'`enum CliError` (à la fin, avant l'accolade fermante) :

```rust
    /// L'argument de « declarer-extension » n'est pas un identifiant
    /// d'extension Chromium.
    IdentifiantExtensionInvalide,
    /// « declarer-extension » a été lancée sans élévation. Le manifeste vit
    /// sous %ProgramFiles%, inscriptible aux seuls administrateurs — c'est la
    /// propriété de sécurité, pas un obstacle à contourner.
    ElevationRequise,
    /// Le manifeste d'hôte natif n'a pas pu être lu, compris, ou réécrit.
    /// `cause` est une constante du programme, jamais une donnée lue.
    ManifesteHoteNatif {
        chemin: std::path::PathBuf,
        cause: &'static str,
    },
```

Et dans l'`impl fmt::Display for CliError`, les trois bras correspondants :

```rust
            Self::IdentifiantExtensionInvalide => write!(
                f,
                "identifiant d'extension invalide : attendu 32 lettres de « a » à « p », ou \
                 « chrome-extension://<identifiant>/ ». Il se lit dans chrome://extensions \
                 après avoir chargé l'extension"
            ),
            Self::ElevationRequise => write!(
                f,
                "cette commande écrit le manifeste d'hôte natif sous %ProgramFiles%, et exige \
                 donc un terminal administrateur. Ce répertoire n'est pas inscriptible par \
                 votre compte, et c'est délibéré : c'est ce qui empêche un programme \
                 quelconque d'y déclarer sa propre extension"
            ),
            Self::ManifesteHoteNatif { chemin, cause } => write!(
                f,
                "manifeste d'hôte natif inutilisable ({cause}) : {}. Rien n'a été écrit. \
                 Réinstallez SidVault, ou relancez scripts/install.ps1",
                chemin.display()
            ),
```

- [ ] **Step 7 : ajouter la variante de `Commande`**

Dans `crates/sidvault-cli/src/bin/sidvault.rs`, dans l'`enum Commande`, après `ListerSauvegardes` :

```rust
    /// Déclare une extension navigateur auprès du relais : son identifiant
    /// est ajouté à la liste d'autorisation du manifeste d'hôte natif.
    ///
    /// Exige un terminal administrateur — le manifeste vit sous
    /// %ProgramFiles%. Ne touche ni au coffre, ni à l'agent, ni au registre.
    #[command(name = "declarer-extension")]
    DeclarerExtension {
        /// Identifiant que VOTRE navigateur a attribué à l'extension, lu dans
        /// chrome://extensions. Accepté nu (32 lettres) ou en origine
        /// complète « chrome-extension://<identifiant>/ ».
        identifiant: String,
        /// Repartir d'une liste d'autorisation vide au lieu d'ajouter à
        /// l'existante. C'est le chemin de révocation d'un identifiant
        /// périmé ou compromis.
        #[arg(long = "remplacer")]
        remplacer: bool,
    },
```

- [ ] **Step 8 : traiter la commande avant toute résolution de coffre**

Dans `run` de `crates/sidvault-cli/src/bin/sidvault.rs`, juste après le bloc `if let Commande::ClipboardClear { .. }` et **avant** `let paths = VaultPaths::resolve(...)` :

```rust
    // Traitée ici, comme « clipboard-clear » juste au-dessus : cette commande
    // ne touche ni au coffre, ni au fichier-clé, ni à l'agent. Résoudre un
    // chemin de coffre avant elle ferait échouer une déclaration parfaitement
    // valide sur une machine où aucun coffre n'existe encore — or déclarer
    // l'extension avant de créer son coffre est un ordre légitime.
    if let Commande::DeclarerExtension {
        identifiant,
        remplacer,
    } = &commande
    {
        return run_declarer_extension(identifiant, *remplacer);
    }
```

Et dans le `match commande` final, la variante devient inatteignable, comme sa voisine :

```rust
        Commande::DeclarerExtension { .. } => unreachable!("traité plus haut"),
```

- [ ] **Step 9 : écrire `run_declarer_extension`**

À ajouter dans `crates/sidvault-cli/src/bin/sidvault.rs`, à côté des autres fonctions `run_` :

```rust
/// Déclare une extension auprès du relais.
///
/// L'ordre des contrôles est délibéré : identifiant d'abord, élévation
/// ensuite. Une faute de frappe se dit sans avoir exigé un terminal
/// administrateur, et l'utilisateur corrige sans changer de fenêtre.
fn run_declarer_extension(identifiant: &str, remplacer: bool) -> Result<(), CliError> {
    let Some(origine) = commands::extension::normaliser_identifiant(identifiant) else {
        return Err(CliError::IdentifiantExtensionInvalide);
    };

    if !elevation::processus_eleve() {
        return Err(CliError::ElevationRequise);
    }

    let chemin = commands::extension::chemin_manifeste_installe().map_err(|_| {
        CliError::ManifesteHoteNatif {
            chemin: std::path::PathBuf::from(commands::extension::NOM_MANIFESTE),
            cause: "chemin d'installation introuvable",
        }
    })?;

    use commands::extension::{DeclarationEchec, ErreurManifeste};
    commands::extension::declarer(&chemin, &origine, remplacer).map_err(|echec| {
        let cause = match echec {
            DeclarationEchec::Lecture(_) => "illisible ou absent",
            DeclarationEchec::Manifeste(ErreurManifeste::Illisible) => "ce n'est pas du JSON",
            DeclarationEchec::Manifeste(ErreurManifeste::PasUnObjet) => "ce n'est pas un objet",
            DeclarationEchec::Manifeste(ErreurManifeste::OriginesInvalides) => {
                "sa liste d'autorisation n'est pas un tableau de chaînes"
            }
            DeclarationEchec::Ecriture(_) => "réécriture impossible",
        };
        CliError::ManifesteHoteNatif {
            chemin: chemin.clone(),
            cause,
        }
    })?;

    println!("Extension déclarée : {origine}");
    if remplacer {
        println!("La liste d'autorisation est repartie de zéro : elle ne contient que celle-ci.");
    }
    println!(
        "Fermez complètement le navigateur puis rouvrez-le pour qu'il relise sa liste d'hôtes \
         natifs."
    );
    Ok(())
}
```

- [ ] **Step 10 : vérifier le comportement à la main**

Run (terminal **non** élevé) : `cargo run -p sidvault-cli --bin sidvault -- declarer-extension abcdefghijklmnopabcdefghijklmnop`
Expected: message d'élévation requise, code de retour non nul

Run: `cargo run -p sidvault-cli --bin sidvault -- declarer-extension pas-un-identifiant`
Expected: message d'identifiant invalide, **sans** exiger l'élévation

Run: `cargo run -p sidvault-cli --bin sidvault -- declarer-extension --help`
Expected: l'aide en français, les deux formes d'identifiant décrites

- [ ] **Step 11 : lancer toute la vérification**

Run: `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`
Expected: tout passe

- [ ] **Step 12 : commit**

```bash
git add crates/sidvault-cli/src/errors.rs crates/sidvault-cli/src/bin/sidvault.rs
git commit -m "feat(cli): sous-commande declarer-extension"
```

---

### Task 3 : le script Inno Setup, et le test qui empêche la divergence

**Files:**
- Create: `packaging/sidvault.iss`
- Modify: `crates/sidvault-ui/src/registre.rs` (rendre `NOM_MANIFESTE` visible au crate)
- Test: Create `crates/sidvault-ui/tests/accord_installeur.rs`

**Interfaces:**
- Consumes: `sidvault_ui::registre::{SOUS_CLES, NOM_MANIFESTE}`.
- Produces: `packaging/sidvault.iss`, qui accepte `/DVersion=<version>` et produit `dist/SidVault-<version>-installeur.exe`.

- [ ] **Step 1 : écrire le test d'accord, qui échoue**

Le test lit le `.iss` comme du texte : il n'exécute rien et ne dépend pas d'Inno Setup.

Créer `crates/sidvault-ui/tests/accord_installeur.rs` :

```rust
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
```

Rendre les deux constantes visibles au crate. Dans `crates/sidvault-ui/src/registre.rs` :

```rust
/// `pub` et non `pub(crate)` : `tests/accord_installeur.rs` la relit pour
/// vérifier que `packaging/sidvault.iss` pose le manifeste sous ce nom.
pub const NOM_MANIFESTE: &str = "ch.sidvault.proxy.json";
```

Et `SOUS_CLES` passe de `pub(crate)` à `pub`, avec la même justification ajoutée à son commentaire :

```rust
/// `pub` : `crate::diagnostic` relit ces mêmes clés pour dire, avant toute
/// réparation, laquelle est en cause — et `tests/accord_installeur.rs` les
/// compare à celles que `packaging/sidvault.iss` écrit.
pub const SOUS_CLES: [(&str, &str, &str); 2] = [
```

`registre` est déjà `pub mod` dans `crates/sidvault-ui/src/lib.rs` : rien à changer de ce côté, seules les deux constantes passent de `pub(crate)` à `pub`.

- [ ] **Step 2 : lancer les tests pour vérifier qu'ils échouent**

Run: `cargo test -p sidvault-ui --test accord_installeur`
Expected: FAIL — les quatre tests paniquent sur `packaging/sidvault.iss illisible`

- [ ] **Step 3 : écrire `packaging/sidvault.iss`**

```
; Installeur SidVault — script Inno Setup 6.
;
; Ce que ce fichier ne fait pas, et qui est un choix : il ne demande pas
; l'identifiant de l'extension. Celui d'une extension chargée non empaquetée
; est dérivé de son chemin et n'existe donc pas encore au moment d'installer
; (docs/extension.md §2). C'est « sidvault declarer-extension », lancée depuis
; la fenêtre SidVault, qui s'en charge après coup.
;
; Il n'écrit rien sous HKCU non plus. Un installeur élevé y écrirait la ruche
; de l'administrateur qui a validé l'invite UAC, pas celle de l'utilisateur
; qui installe — voir docs/conception/specs/2026-09-01-installeur-exe-design.md
; §4.3. D'où HKLM pour les clés de native messaging, le PATH machine, et le
; dossier Démarrage commun.

#ifndef Version
  #define Version "0.0.0-dev"
#endif

#define MonNom "SidVault"
#define MonEditeur "SidVault"
#define MonUrl "https://github.com/zubulmuk92/SidVault"
#define NomManifeste "ch.sidvault.proxy.json"
#define CleChrome "Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy"
#define CleEdge "Software\Microsoft\Edge\NativeMessagingHosts\ch.sidvault.proxy"

[Setup]
; Stable pour toujours : c'est lui qui fait reconnaître une version déjà
; installée, donc une mise à jour plutôt qu'une seconde installation.
AppId={{3F7A9C21-6B4E-4D18-9A52-1C8E0D6F4B37}
AppName={#MonNom}
AppVersion={#Version}
AppPublisher={#MonEditeur}
AppPublisherURL={#MonUrl}
AppSupportURL={#MonUrl}/issues
VersionInfoVersion={#Version}

; Pas de page de sélection du répertoire. Laisser choisir un dossier
; inscriptible par le compte de l'utilisateur annulerait la garantie que
; l'agent tire de %ProgramFiles% (docs/design.md §5.2) — et aucun
; avertissement d'installeur n'est lu. « install.ps1 -Prefix » reste
; disponible pour qui veut essayer ailleurs en connaissance de cause.
DefaultDirName={autopf}\{#MonNom}
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=yes

; Élévation exigée, pour la même raison.
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=

ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

; Fait diffuser WM_SETTINGCHANGE : le PATH ajouté vaut sans fermer la session.
ChangesEnvironment=yes

LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=SidVault-{#Version}-installeur
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Files]
Source: "..\target\release\sidvault.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sidvault-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sidvault-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sidvault-proxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
; Le dossier de l'extension, pour qu'il n'y ait pas de dépôt à cloner.
Source: "..\extension\*"; DestDir: "{app}\extension"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{app}"

[Registry]
; Les deux clés que Chromium lit pour trouver un hôte de messagerie native.
; Opera n'en a pas : constaté en usage, il relit celle de Chrome
; (crates/sidvault-proxy/src/parent.rs, NAVIGATEURS_CONNUS).
Root: HKLM; Subkey: "{#CleChrome}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#NomManifeste}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "{#CleEdge}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#NomManifeste}"; Flags: uninsdeletekey

[Icons]
Name: "{group}\SidVault"; Filename: "{app}\sidvault-ui.exe"
; L'agent démarre pour chaque session, et c'est la bonne sémantique : son tube
; est nommé d'après le SID de l'utilisateur (docs/j2a-spec.md §4.1) et le
; coffre vit dans %LOCALAPPDATA%. Chaque utilisateur obtient donc son agent,
; servant son coffre.
Name: "{commonstartup}\SidVault Agent"; Filename: "{app}\sidvault-agent.exe"

[Run]
Filename: "{app}\sidvault-ui.exe"; Description: "Ouvrir SidVault"; Flags: postinstall nowait skipifsilent

[Code]
{ ------------------------------------------------------------------ }
{ Manifeste d'hôte natif                                             }
{ ------------------------------------------------------------------ }

{ Écrit avec une liste d'autorisation VIDE, et c'est la direction sûre : une
  liste vide refuse tout, là où une liste permissive laisserait passer
  n'importe quelle extension. Le diagnostic de la fenêtre le dit déjà en
  propres termes, et « sidvault declarer-extension » la remplit. }
procedure EcrireManifeste();
var
  Lignes: TArrayOfString;
  CheminRelais: String;
begin
  { JSON exige des barres obliques inverses doublées dans une chaîne. }
  CheminRelais := ExpandConstant('{app}\sidvault-proxy.exe');
  StringChangeEx(CheminRelais, '\', '\\', True);

  SetArrayLength(Lignes, 7);
  Lignes[0] := '{';
  Lignes[1] := '  "name": "ch.sidvault.proxy",';
  Lignes[2] := '  "description": "Relais SidVault entre l''extension et l''agent",';
  Lignes[3] := '  "path": "' + CheminRelais + '",';
  Lignes[4] := '  "type": "stdio",';
  Lignes[5] := '  "allowed_origins": []';
  Lignes[6] := '}';

  if not SaveStringsToUTF8File(ExpandConstant('{app}\{#NomManifeste}'), Lignes, False) then
    RaiseException('Le manifeste d''hôte natif n''a pas pu être écrit.');
end;

{ ------------------------------------------------------------------ }
{ PATH machine                                                       }
{ ------------------------------------------------------------------ }

const
  CleEnvironnement = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function PathContient(const Path, Repertoire: String): Boolean;
begin
  Result := Pos(';' + Lowercase(Repertoire) + ';', ';' + Lowercase(Path) + ';') > 0;
end;

procedure AjouterAuPath();
var
  Path: String;
  Repertoire: String;
begin
  Repertoire := ExpandConstant('{app}');
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path) then
    Path := '';
  { Idempotent : réinstaller ne doit pas empiler des doublons. }
  if PathContient(Path, Repertoire) then
    Exit;
  if (Path <> '') and (Copy(Path, Length(Path), 1) <> ';') then
    Path := Path + ';';
  RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path + Repertoire);
end;

procedure RetirerDuPath();
var
  Path: String;
  Repertoire: String;
  Avant: String;
begin
  Repertoire := ExpandConstant('{app}');
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path) then
    Exit;
  Avant := Path;
  StringChangeEx(Path, ';' + Repertoire + ';', ';', True);
  StringChangeEx(Path, ';' + Repertoire, '', True);
  StringChangeEx(Path, Repertoire + ';', '', True);
  if Path = Repertoire then
    Path := '';
  if Path <> Avant then
    RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path);
end;

{ ------------------------------------------------------------------ }
{ Arrêt de l'agent                                                   }
{ ------------------------------------------------------------------ }

{ L'agent tient son propre exécutable ouvert, et Windows refuse de supprimer
  un fichier image en cours d'exécution : l'arrêter n'est pas une politesse,
  c'est ce qui rend la désinstallation possible. L'agent d'une AUTRE session
  ouverte reste hors de portée — d'où le message plutôt qu'un succès qui n'en
  serait pas un. }
function ArreterLAgent(): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\taskkill.exe'),
    '/IM sidvault-agent.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  { Code 128 : aucun processus de ce nom. C'est un succès, pas un échec. }
  if Result then
    Result := (Code = 0) or (Code = 128);
end;

{ ------------------------------------------------------------------ }
{ Points d'accroche d'Inno Setup                                     }
{ ------------------------------------------------------------------ }

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    ArreterLAgent();
  if CurStep = ssPostInstall then
  begin
    EcrireManifeste();
    AjouterAuPath();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    if not ArreterLAgent() then
      MsgBox('L''agent SidVault n''a pas pu être arrêté. S''il tourne dans une autre session ' +
             'ouverte, fermez-la (ou redémarrez) puis relancez la désinstallation, sinon des ' +
             'fichiers resteront en place.', mbError, MB_OK);
    RetirerDuPath();
    DeleteFile(ExpandConstant('{app}\{#NomManifeste}'));
  end;

  { Le coffre n'est jamais touché : le supprimer détruirait irrémédiablement
    les mots de passe de l'utilisateur (docs/design.md §7.5). Son chemin est
    dit, pour qu'il en décide lui-même.

    La constante n'est délibérément pas développée : `%LOCALAPPDATA%` est
    écrit en toutes lettres, à coller dans l'Explorateur. Un installeur qui
    développe ce chemin est un installeur qui sait où vit le coffre, et le
    test `l_installeur_ne_touche_pas_au_coffre` interdit qu'il le sache. }
  if CurUninstallStep = usPostUninstall then
    MsgBox('SidVault est désinstallé.' + #13#10#13#10 +
           'Votre coffre n''a pas été touché. Il reste dans le dossier ' +
           'SidVault de vos données d''application locales — ' +
           '%LOCALAPPDATA%\SidVault, à coller dans l''Explorateur.' + #13#10#13#10 +
           'Supprimez ce dossier vous-même si, et seulement si, vous voulez ' +
           'détruire définitivement les mots de passe qu''il contient.',
           mbInformation, MB_OK);
end;
```

- [ ] **Step 4 : lancer les tests pour vérifier qu'ils passent**

Run: `cargo test -p sidvault-ui --test accord_installeur`
Expected: PASS, 4 tests

- [ ] **Step 5 : compiler l'installeur à la main**

Run: `& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" packaging\sidvault.iss /DVersion=0.1.0`

Si Inno Setup n'est pas installé localement, sauter cette étape et la mener sur la CI (Task 5, `workflow_dispatch`). Si elle est menée : `cargo build --release` doit avoir été lancé avant, sinon la section `[Files]` échoue sur des sources absentes — et c'est le bon comportement.

Expected: `dist\SidVault-0.1.0-installeur.exe` produit, aucune erreur de compilation du script

- [ ] **Step 6 : ignorer `dist/`**

Ajouter à `.gitignore` :

```
# Sortie de l'installeur (packaging/sidvault.iss). L'artefact publié est
# construit par la CI, jamais commis.
/dist/
```

- [ ] **Step 7 : lancer toute la vérification**

Run: `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`
Expected: tout passe

- [ ] **Step 8 : commit**

```bash
git add packaging/sidvault.iss crates/sidvault-ui/src/registre.rs crates/sidvault-ui/tests/accord_installeur.rs .gitignore
git commit -m "feat(packaging): script Inno Setup, et le test qui le tient d'accord avec la fenetre"
```

---

### Task 4 : le bouton « Déclarer l'extension » et son élévation

**Files:**
- Create: `crates/sidvault-ui/src/elevation.rs`
- Modify: `crates/sidvault-ui/Cargo.toml` (deux features `windows-sys`)
- Modify: `crates/sidvault-ui/src/lib.rs` (déclarer le module, enregistrer la commande)
- Modify: `crates/sidvault-ui/src/errors.rs` (deux variantes)
- Modify: `crates/sidvault-ui/src/commands.rs` (la commande Tauri)
- Modify: `crates/sidvault-ui/ui/index.html` (champ et bouton)
- Modify: `crates/sidvault-ui/ui/app.js` (câblage)
- Test: `mod tests` dans `crates/sidvault-ui/src/elevation.rs`

**Interfaces:**
- Consumes: `sidvault_cli` n'est **pas** lié — la fenêtre lance le binaire, elle ne l'appelle pas. La validation d'identifiant est donc redite ici, et le commentaire doit dire pourquoi.
- Produces:
  - `pub enum LancementEleve { Reussi, RefusUac, EchecSortie(u32) }`
  - `pub fn lancer_eleve(executable: &Path, arguments: &str) -> std::io::Result<LancementEleve>`
  - Commande Tauri `declarer_extension(identifiant: String) -> Result<String, UiError>`

Features `windows-sys` à ajouter dans `crates/sidvault-ui/Cargo.toml`, avec la justification à côté comme le fait déjà ce fichier :

```toml
    # `Win32_UI_Shell` et `Win32_UI_WindowsAndMessaging` : `ShellExecuteExW` et
    # `SW_HIDE`, qui lancent « sidvault declarer-extension » avec élévation.
    # Le manifeste d'hôte natif vit sous %ProgramFiles% et cette fenêtre
    # tourne sans élévation : elle ne peut pas l'écrire elle-même
    # (docs/conception/specs/2026-09-01-installeur-exe-design.md §4.5).
    "Win32_UI_Shell",
    "Win32_UI_WindowsAndMessaging",
```

- [ ] **Step 1 : écrire le test du lancement élevé, qui échoue**

Créer `crates/sidvault-ui/src/elevation.rs` :

```rust
//! Lancer un exécutable avec élévation, et savoir ce qu'il en est advenu.
//!
//! Cette fenêtre tourne sans élévation, et c'est voulu. Une seule chose lui
//! échappe pour cette raison : écrire le manifeste d'hôte natif, qui vit sous
//! %ProgramFiles% précisément pour qu'aucun programme du compte de
//! l'utilisateur ne puisse y déclarer sa propre extension. Elle délègue donc
//! cette écriture à `sidvault declarer-extension`, lancée élevée.
//!
//! **Elle attend la fin du processus.** Sans cela, elle ne pourrait rien dire
//! d'autre que « lancé », et l'utilisateur devrait deviner. Attendre permet de
//! distinguer les trois issues qui ne veulent pas dire la même chose : réussi,
//! invite UAC refusée, échec de la commande.

#![allow(unsafe_code)]

use std::path::Path;

/// Ce qu'un lancement élevé a produit.
#[derive(Debug, PartialEq, Eq)]
pub enum LancementEleve {
    /// Le processus s'est terminé avec un code nul.
    Reussi,
    /// L'utilisateur a refusé l'invite UAC. **Ce n'est pas une panne**, c'est
    /// une décision, et le message qui en découle ne doit pas ressembler à une
    /// erreur.
    RefusUac,
    /// Le processus a été lancé mais s'est terminé sur un code non nul.
    EchecSortie(u32),
}

/// Lance `executable` avec le verbe `runas`, fenêtre masquée, et attend sa fin.
pub fn lancer_eleve(executable: &Path, arguments: &str) -> std::io::Result<LancementEleve> {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_executable_introuvable_rend_une_erreur_et_ne_panique_pas() {
        // Pas d'élévation réelle exercée ici : une invite UAC ne peut pas
        // apparaître dans une suite de tests. Ce qui se vérifie est le chemin
        // d'échec, seul atteignable sans interaction.
        let resultat = lancer_eleve(
            Path::new(r"C:\ceci\n-existe\pas\sidvault.exe"),
            "declarer-extension abcdefghijklmnopabcdefghijklmnop",
        );
        assert!(resultat.is_err(), "un exécutable absent doit rendre Err");
    }

    #[test]
    fn les_trois_issues_sont_distinctes() {
        // Les confondre est le défaut que ce type existe pour empêcher : un
        // refus d'UAC affiché comme une erreur ferait chercher une panne
        // là où l'utilisateur a simplement dit non.
        assert_ne!(LancementEleve::Reussi, LancementEleve::RefusUac);
        assert_ne!(LancementEleve::RefusUac, LancementEleve::EchecSortie(1));
        assert_ne!(LancementEleve::Reussi, LancementEleve::EchecSortie(0));
    }
}
```

Déclarer le module dans `crates/sidvault-ui/src/lib.rs` : `mod elevation;`

- [ ] **Step 2 : lancer les tests pour vérifier qu'ils échouent**

Run: `cargo test -p sidvault-ui elevation`
Expected: FAIL — panique `not yet implemented` sur le premier test

- [ ] **Step 3 : implémenter `lancer_eleve`**

```rust
pub fn lancer_eleve(executable: &Path, arguments: &str) -> std::io::Result<LancementEleve> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn large(valeur: &std::ffi::OsStr) -> Vec<u16> {
        valeur.encode_wide().chain(std::iter::once(0)).collect()
    }

    let verbe = large(std::ffi::OsStr::new("runas"));
    let fichier = large(executable.as_os_str());
    let parametres = large(std::ffi::OsStr::new(arguments));

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lpVerb: verbe.as_ptr(),
        lpFile: fichier.as_ptr(),
        lpParameters: parametres.as_ptr(),
        lpDirectory: std::ptr::null(),
        nShow: SW_HIDE.0,
        hInstApp: std::ptr::null_mut(),
        lpIDList: std::ptr::null_mut(),
        lpClass: std::ptr::null(),
        hkeyClass: std::ptr::null_mut(),
        dwHotKey: 0,
        Anonymous: unsafe { std::mem::zeroed() },
        hProcess: std::ptr::null_mut(),
    };

    // SAFETY: `info` est entièrement initialisée, `cbSize` posé comme l'exige
    // cette API, et les trois chaînes larges vivent jusqu'à la fin de l'appel.
    let lance = unsafe { ShellExecuteExW(&mut info) };
    if lance == 0 {
        let erreur = std::io::Error::last_os_error();
        // Le refus de l'invite UAC arrive ici, et ce n'est pas une panne.
        if erreur.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Ok(LancementEleve::RefusUac);
        }
        return Err(erreur);
    }

    if info.hProcess.is_null() {
        // Lancé sans handle : rien à attendre, et rien à conclure. Traité en
        // échec plutôt qu'en succès supposé.
        return Ok(LancementEleve::EchecSortie(0));
    }

    // SAFETY: `hProcess` est non nul, obtenu par `SEE_MASK_NOCLOSEPROCESS`.
    let attente = unsafe { WaitForSingleObject(info.hProcess, INFINITE) };
    let mut code: u32 = 0;
    // SAFETY: même handle, toujours ouvert ; `code` est un pointeur valide.
    let lu = unsafe { GetExitCodeProcess(info.hProcess, &mut code) };
    // SAFETY: le handle a été obtenu ci-dessus et n'est fermé qu'ici.
    unsafe { CloseHandle(info.hProcess) };

    if attente != WAIT_OBJECT_0 || lu == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if code == 0 {
        Ok(LancementEleve::Reussi)
    } else {
        Ok(LancementEleve::EchecSortie(code))
    }
}
```

Note d'implémentation : `SW_HIDE.0` suppose que `windows-sys` expose `SW_HIDE` comme un type enveloppé. En 0.59 il s'agit d'un `SHOW_WINDOW_CMD` (alias de `i32`) : écrire alors `nShow: SW_HIDE` directement, et retirer le `.0`. Laisser le compilateur trancher, il le dit sans ambiguïté.

- [ ] **Step 4 : lancer les tests pour vérifier qu'ils passent**

Run: `cargo test -p sidvault-ui elevation`
Expected: PASS, 2 tests

- [ ] **Step 5 : commit**

```bash
git add crates/sidvault-ui/Cargo.toml crates/sidvault-ui/src/elevation.rs crates/sidvault-ui/src/lib.rs
git commit -m "feat(ui): lance un executable avec elevation, et distingue les trois issues"
```

- [ ] **Step 6 : ajouter les deux variantes d'erreur**

Dans `crates/sidvault-ui/src/errors.rs`, à l'`enum UiError` :

```rust
    /// L'identifiant saisi n'est pas un identifiant d'extension Chromium.
    /// Vérifié ici pour éviter une invite UAC sur une faute de frappe — la
    /// décision reste celle du CLI, qui le revalide.
    IdentifiantExtensionInvalide,
    /// La déclaration a échoué. Le code de sortie de « declarer-extension »
    /// est rapporté tel quel : c'est un entier du programme, jamais une donnée.
    DeclarationExtension(u32),
```

Ajouter les deux messages français dans le même `match` que ses voisines, en suivant leur forme exacte (voir comment `SaisieInvalide` est rendue).

- [ ] **Step 7 : écrire la commande Tauri**

Dans `crates/sidvault-ui/src/commands.rs`, à côté de `reparer_hote_natif` :

```rust
/// Déclare une extension navigateur, en élevant « sidvault declarer-extension ».
///
/// **Pourquoi ce détour.** Le manifeste d'hôte natif vit sous %ProgramFiles%,
/// et c'est ce qui empêche un programme du compte de l'utilisateur d'y
/// déclarer sa propre extension. Cette fenêtre tourne sans élévation : elle ne
/// peut donc pas l'écrire, et déléguer est la seule forme correcte.
///
/// Le chemin de `sidvault.exe` est dérivé du **répertoire de cet exécutable**,
/// jamais du `PATH` : élever ce que le `PATH` de l'utilisateur désigne serait
/// offrir une élévation à qui sait y placer un fichier.
///
/// Rend la phrase à afficher. La page relance ensuite le diagnostic plutôt que
/// de croire cette phrase : il n'y a alors qu'une source de vérité sur l'état
/// de l'installation.
#[tauri::command(async)]
pub fn declarer_extension(identifiant: String) -> Result<String, UiError> {
    if crate::extension_id::normaliser(&identifiant).is_none() {
        return Err(UiError::IdentifiantExtensionInvalide);
    }

    let executable = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("sidvault.exe")))
        .ok_or_else(|| UiError::Reparation("chemin d'installation introuvable".to_owned()))?;

    let arguments = format!("declarer-extension {identifiant}");
    match crate::elevation::lancer_eleve(&executable, &arguments) {
        Ok(crate::elevation::LancementEleve::Reussi) => Ok(
            "Extension déclarée. Fermez complètement le navigateur puis rouvrez-le pour qu'il \
             relise sa liste d'hôtes natifs."
                .to_owned(),
        ),
        Ok(crate::elevation::LancementEleve::RefusUac) => Ok(
            "Déclaration annulée : l'élévation a été refusée. Rien n'a été modifié.".to_owned(),
        ),
        Ok(crate::elevation::LancementEleve::EchecSortie(code)) => {
            Err(UiError::DeclarationExtension(code))
        }
        Err(e) => Err(UiError::Reparation(format!(
            "« sidvault declarer-extension » n'a pas pu être lancé : {e}"
        ))),
    }
}
```

Créer `crates/sidvault-ui/src/extension_id.rs`, avec la validation redite et le commentaire qui dit pourquoi elle l'est :

```rust
//! Validation d'un identifiant d'extension, du côté de la fenêtre.
//!
//! **Redite, et assumée.** La même règle vit dans
//! `sidvault_cli::commands::extension::normaliser_identifiant`, et c'est elle
//! qui décide : cette fenêtre lance le binaire, elle ne le lie pas. Lier
//! `sidvault-cli` depuis `sidvault-ui` ferait entrer dans cette fenêtre un
//! crate qui lit le fichier-clé et sait demander un mot de passe maître —
//! trois capacités dont elle n'a pas besoin, et `docs/design.md` §3 fait
//! appliquer cette frontière par le compilateur.
//!
//! Ce que cette copie apporte : ne pas faire apparaître une invite UAC pour
//! une faute de frappe. Elle ne décide de rien d'autre.

const PREFIXE_ORIGINE: &str = "chrome-extension://";

/// Rend l'origine complète, ou `None` si ce n'est pas un identifiant Chromium.
pub fn normaliser(brut: &str) -> Option<String> {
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
    fn accepte_les_deux_formes_et_refuse_le_reste() {
        assert!(normaliser("abcdefghijklmnopabcdefghijklmnop").is_some());
        assert!(normaliser("chrome-extension://abcdefghijklmnopabcdefghijklmnop/").is_some());
        assert!(normaliser("").is_none());
        assert!(normaliser("trop-court").is_none());
        assert!(normaliser("qbcdefghijklmnopabcdefghijklmnop").is_none());
        assert!(normaliser("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP").is_none());
    }
}
```

Déclarer `mod extension_id;` dans `lib.rs`, et ajouter `commands::declarer_extension,` à la liste de `tauri::generate_handler!`.

- [ ] **Step 8 : ajouter le champ et le bouton**

Dans `crates/sidvault-ui/ui/index.html`, dans la section « Extension navigateur », après le bouton de réparation :

```html
          <p class="aide">
            Après avoir chargé l'extension dans chrome://extensions, collez
            ici l'identifiant que votre navigateur lui a attribué. Cette
            déclaration écrit sous Program Files : Windows demandera votre
            accord.
          </p>
          <input
            type="text"
            id="champ-identifiant-extension"
            placeholder="abcdefghijklmnopabcdefghijklmnop"
            spellcheck="false"
            autocomplete="off"
          />
          <button
            type="button"
            id="bouton-declarer-extension"
            class="secondaire"
          >
            Déclarer l'extension…
          </button>
```

- [ ] **Step 9 : câbler le bouton**

Dans `crates/sidvault-ui/ui/app.js`, à côté de `reparerConnexionNavigateur` :

```js
/**
 * Déclare l'extension dont l'identifiant est saisi.
 *
 * Relance le diagnostic après un succès plutôt que de s'en tenir à la phrase
 * rendue : c'est le geste que l'utilisateur ferait pour vérifier, et il n'y a
 * alors qu'une seule source de vérité sur l'état de l'installation.
 */
async function declarerLExtension() {
  const champ = $("champ-identifiant-extension");
  const identifiant = champ.value.trim();
  if (identifiant === "") {
    annoncer("Collez d'abord l'identifiant lu dans chrome://extensions.", "echec");
    return;
  }
  const texte = await appeler("declarer_extension", { identifiant });
  if (texte === undefined) return;
  annoncer(texte);
  champ.value = "";
  await lancerDiagnostic();
}
```

Et l'enregistrement, à côté de ses voisins :

```js
  $("bouton-declarer-extension").addEventListener("click", declarerLExtension);
```

- [ ] **Step 10 : vérifier**

Run: `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`
Expected: tout passe

Run: `node --check crates/sidvault-ui/ui/app.js`
Expected: aucune sortie

- [ ] **Step 11 : commit**

```bash
git add crates/sidvault-ui/src crates/sidvault-ui/ui crates/sidvault-ui/Cargo.toml
git commit -m "feat(ui): declare une extension depuis Parametres, avec elevation"
```

---

### Task 5 : le workflow de publication

**Files:**
- Create: `.github/workflows/release.yml`

**Interfaces:**
- Consumes: `packaging/sidvault.iss` (Task 3), qui accepte `/DVersion=`.
- Produces: une release GitHub portant `SidVault-<version>-installeur.exe`, `SidVault-<version>-binaires-x86_64.zip`, `SHA256SUMS.txt`.

- [ ] **Step 1 : écrire le workflow**

```yaml
name: Release

# Un tag publie, `workflow_dispatch` répète à blanc. Le second n'est pas un
# confort : le script Inno Setup ne se vérifie qu'en s'exécutant, et un tag
# rejoué est une release à supprimer.
on:
  push:
    tags: ["v*"]
  workflow_dispatch:

env:
  CARGO_TERM_COLOR: always

permissions:
  contents: write

jobs:
  publier:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@1.97
        with:
          components: rustfmt, clippy
      - uses: Swatinem/rust-cache@v2

      # La version publiée est celle du workspace, jamais celle du tag :
      # l'artefact ne doit pas pouvoir mentir sur son contenu. Sur un tag, les
      # deux doivent coïncider, et le workflow s'arrête ici sinon — avant tout
      # build, pour ne pas produire un binaire qu'il faudrait jeter.
      - name: Résoudre et contrôler la version
        id: version
        shell: pwsh
        run: |
          $manifeste = Get-Content Cargo.toml -Raw
          if ($manifeste -notmatch '(?m)^\s*version\s*=\s*"([^"]+)"') {
            throw "version du workspace introuvable dans Cargo.toml"
          }
          $version = $Matches[1]
          "version=$version" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
          if ($env:GITHUB_REF -like 'refs/tags/*') {
            $tag = $env:GITHUB_REF -replace '^refs/tags/', ''
            if ($tag -ne "v$version") {
              throw "le tag $tag ne correspond pas a la version du workspace $version"
            }
          }
          Write-Host "version publiee : $version"

      # La même vérification que `ci.yml`, rejouée. Une release ne se construit
      # pas sur du code non vérifié, même si la CI est déjà passée sur ce
      # commit : c'est ici que l'artefact naît.
      - run: cargo fmt --all --check
      - run: cargo clippy --all-targets --all-features -- -D warnings
      - run: cargo build --workspace --all-features
      - run: cargo test --workspace --all-features

      - run: cargo build --release

      # Inno Setup 6 est préinstallé sur les images `windows-2022` et
      # `windows-2025` : rien n'est téléchargé ici, ce qui préserve la posture
      # que le job `supply-chain` de `ci.yml` défend.
      - name: Construire l'installeur
        shell: pwsh
        run: |
          $iscc = Get-ChildItem 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe' -ErrorAction SilentlyContinue
          if (-not $iscc) { throw "ISCC.exe introuvable sur l'image de l'executeur" }
          & $iscc.FullName packaging\sidvault.iss "/DVersion=${{ steps.version.outputs.version }}"
          if ($LASTEXITCODE -ne 0) { throw "Inno Setup a echoue ($LASTEXITCODE)" }

      # L'archive des binaires nus n'est pas du zèle : c'est elle qui rend la
      # vérification praticable. L'installeur n'est pas reproductible octet
      # pour octet (Inno Setup y incorpore un horodatage) ; les binaires le
      # sont, et ce sont eux qui s'exécutent.
      - name: Archiver les binaires et calculer les empreintes
        shell: pwsh
        run: |
          $v = "${{ steps.version.outputs.version }}"
          $binaires = @(
            'target\release\sidvault.exe',
            'target\release\sidvault-agent.exe',
            'target\release\sidvault-ui.exe',
            'target\release\sidvault-proxy.exe'
          )
          foreach ($b in $binaires) {
            if (-not (Test-Path $b)) { throw "binaire manquant : $b" }
          }
          New-Item -ItemType Directory -Force dist | Out-Null
          Compress-Archive -Path $binaires -DestinationPath "dist\SidVault-$v-binaires-x86_64.zip" -Force

          $lignes = @()
          $aEmpreindre = @("dist\SidVault-$v-installeur.exe", "dist\SidVault-$v-binaires-x86_64.zip") + $binaires
          foreach ($f in $aEmpreindre) {
            $h = (Get-FileHash -Algorithm SHA256 -Path $f).Hash.ToLower()
            $lignes += "$h  $(Split-Path $f -Leaf)"
          }
          $lignes | Out-File -FilePath 'dist\SHA256SUMS.txt' -Encoding utf8
          Get-Content 'dist\SHA256SUMS.txt'

      - name: Rédiger les notes de release
        shell: pwsh
        run: |
          $v = "${{ steps.version.outputs.version }}"
          $notes = @"
## Installation

Téléchargez ``SidVault-$v-installeur.exe`` et lancez-le. Il demande les droits
administrateur : SidVault s'installe sous ``%ProgramFiles%``, dont seuls les
administrateurs peuvent écrire — c'est ce qui empêche un programme quelconque
de votre compte d'y déposer un faux client.

**Windows affichera « Éditeur inconnu ».** C'est attendu : cet installeur
n'est pas signé, et il ne le sera pas. La confiance ne repose pas ici sur un
certificat payé à un tiers, mais sur le fait que vous pouvez vérifier
vous-même ce que vous exécutez. Pour passer l'avertissement : « Informations
complémentaires », puis « Exécuter quand même ».

## Vérifier ce que vous téléchargez

``SHA256SUMS.txt`` porte l'empreinte de chaque fichier, installeur compris.

Les **binaires** sont reproductibles : recompilez depuis le tag ``v$v`` et
vous obtiendrez exactement les mêmes octets, donc les mêmes empreintes que
celles de ``SidVault-$v-binaires-x86_64.zip``. La procédure est dans
``docs/reproducible-builds.md``.

**L'installeur, lui, ne l'est pas** : Inno Setup incorpore un horodatage dans
sa sortie, et deux constructions du même commit diffèrent donc de quelques
octets. La promesse porte sur les binaires — c'est-à-dire sur ce qui
s'exécute réellement — et c'est précisément pour que ce chemin de vérification
reste praticable que l'archive des binaires nus est publiée ici.

## L'extension navigateur

Chargez ``%ProgramFiles%\SidVault\extension`` dans ``chrome://extensions``
(mode développeur, « Charger l'extension non empaquetée »), puis collez
l'identifiant obtenu dans SidVault → Paramètres → « Déclarer l'extension ».
Cet identifiant dépend du chemin et change à chaque rechargement : il ne peut
pas être connu à l'avance, d'où cette étape.
"@
          $notes | Out-File -FilePath 'dist\NOTES.md' -Encoding utf8

      - name: Publier la release
        if: startsWith(github.ref, 'refs/tags/')
        uses: softprops/action-gh-release@v2
        with:
          body_path: dist/NOTES.md
          files: |
            dist/SidVault-${{ steps.version.outputs.version }}-installeur.exe
            dist/SidVault-${{ steps.version.outputs.version }}-binaires-x86_64.zip
            dist/SHA256SUMS.txt

      # Sur `workflow_dispatch`, rien n'est publié : les artefacts sont
      # attachés à l'exécution, pour qu'on puisse les inspecter avant de
      # taguer quoi que ce soit.
      - name: Conserver les artefacts pour inspection
        if: "!startsWith(github.ref, 'refs/tags/')"
        uses: actions/upload-artifact@v4
        with:
          name: installeur-a-blanc
          path: dist/
```

- [ ] **Step 2 : exercer le workflow à blanc**

Pousser la branche, puis déclencher `Release` par `workflow_dispatch` depuis l'onglet Actions.

Expected: le job passe, et l'artefact `installeur-a-blanc` contient l'installeur, l'archive, `SHA256SUMS.txt` et `NOTES.md`. Aucune release n'est créée.

Si `ISCC.exe` n'est pas au chemin attendu, l'étape s'arrête en le nommant — corriger le chemin plutôt que d'installer Inno Setup, et vérifier l'inventaire de l'image de l'exécuteur.

- [ ] **Step 3 : télécharger l'artefact et vérifier l'installeur à la main**

Sur une machine ou une VM propre : lancer l'installeur, puis contrôler dans l'ordre — `sidvault --version` depuis un terminal **neuf** (le PATH), l'agent démarré après une ouverture de session, `%ProgramFiles%\SidVault\extension` chargeable dans `chrome://extensions`, la déclaration depuis la fenêtre avec l'invite UAC, le diagnostic entièrement vert, un remplissage réel sur un site, puis la désinstallation par « Applications et fonctionnalités » et la vérification que `%LOCALAPPDATA%\SidVault` est toujours là.

Aucun test automatisé ne remplace ce passage. Le consigner.

- [ ] **Step 4 : commit**

```bash
git add .github/workflows/release.yml
git commit -m "ci: publie l'installeur et les empreintes sur un tag"
```

---

### Task 6 : la documentation

**Files:**
- Modify: `docs/installation.md`
- Modify: `README.md`
- Modify: `docs/reproducible-builds.md`
- Modify: `docs/extension.md` (§2 et §13, la déclaration par la fenêtre)

- [ ] **Step 1 : réécrire `docs/installation.md` pour son nouveau public**

Le document parle aujourd'hui à quelqu'un qui a cloné le dépôt. Le restructurer en deux chemins, dans cet ordre :

1. **Installer depuis une release** — télécharger, l'avertissement SmartScreen traité franchement (quoi cliquer, et pourquoi il existe pour un logiciel non signé, sans le minimiser), vérifier les empreintes, charger l'extension, la déclarer depuis la fenêtre.
2. **Installer depuis les sources** — le contenu actuel, présenté comme le chemin des développeurs, avec `scripts/install.ps1` et ses options.

Ajouter une section **Désinstaller** qui dit les deux chemins (« Applications et fonctionnalités » ou `scripts/uninstall.ps1`) et **que le coffre survit**, avec son chemin.

Ajouter le résidu nommé dans la spec §4.4 : après une désinstallation, une clé `HKCU` écrite par la fenêtre peut rester et pointer vers un fichier disparu. Effet bénin, et le diagnostic le nomme.

- [ ] **Step 2 : mettre `README.md` à jour**

Dans la section d'installation, mettre le lien vers la dernière release **avant** les instructions de compilation, et retirer l'implication que compiler soit le seul chemin. Une phrase suffit pour l'avertissement de signature, avec un renvoi vers `docs/installation.md`.

- [ ] **Step 3 : compléter `docs/reproducible-builds.md`**

Ajouter une section **Ce que la promesse ne couvre pas** : l'installeur `.exe` n'est pas reproductible octet pour octet, Inno Setup y incorpore un horodatage. La promesse porte sur les binaires, et l'archive des binaires nus est publiée dans chaque release pour que la vérification reste praticable. Dire aussi comment vérifier : recompiler depuis le tag, comparer à `SHA256SUMS.txt`.

- [ ] **Step 4 : mettre `docs/extension.md` à jour**

§2 (« Charger l'extension ») : ajouter que l'extension est livrée dans `%ProgramFiles%\SidVault\extension` par l'installeur, et que la déclaration de son identifiant se fait dans SidVault → Paramètres → « Déclarer l'extension », qui demande une élévation. Dire pourquoi : le manifeste vit sous `%ProgramFiles%`, et c'est ce qui empêche un programme du compte de l'utilisateur d'y déclarer sa propre extension.

§13 (« Installer et déclarer le relais ») : renvoyer vers cette nouvelle voie plutôt que vers `install.ps1 -ExtensionId` seul, qui reste le chemin des développeurs.

- [ ] **Step 5 : vérifier**

Run: `cargo test --workspace --all-features` (les tests de manifeste de l'extension lisent des documents)
Expected: tout passe

Relire chaque document modifié en entier : aucun lien mort, aucune instruction qui suppose un dépôt cloné dans le chemin destiné à l'utilisateur d'une release.

- [ ] **Step 6 : commit**

```bash
git add docs/installation.md README.md docs/reproducible-builds.md docs/extension.md
git commit -m "docs: installer depuis une release, et ce que la reproductibilite couvre"
```

---

## Après le plan

Le jalon appelle un rapport, comme les précédents (`docs/conception/` et la convention du dépôt) : ce qui a été différé et pourquoi, les simplifications assumées, et le compte rendu du passage manuel de la Task 5 Step 3 — c'est la seule preuve que l'installation fonctionne, et elle n'est pas automatisable.

Deux points laissés ouverts par ce plan, à trancher au moment de publier :

- **Le premier tag.** `v0.1.0` correspond à la version du workspace. Publier une `0.1.0` comme première release publique d'un gestionnaire de mots de passe non audité est cohérent avec ce que `README.md` dit déjà du projet, mais c'est une décision de l'auteur.
- **La release en brouillon ou publiée d'emblée.** `softprops/action-gh-release` accepte `draft: true`. Le brouillon laisse relire les notes et les artefacts avant que quiconque puisse télécharger. À décider avant le premier tag, pas après.
