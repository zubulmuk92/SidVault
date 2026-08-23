# Page Paramètres, Phase 1 (export + machines enrôlées) — Plan d'implémentation


**Goal:** Ajouter une section « Paramètres » à `sidvault-ui` avec deux outils fonctionnels — exporter une copie du fichier coffre chiffré, consulter la liste des machines enrôlées — plus deux entrées visibles mais désactivées annonçant la Phase 2.

**Architecture:** Un nouveau message protocolaire `ExportVault` (agent : copie de fichier chiffré, aucun déchiffrement) ; réutilisation intégrale du message `ListKeyslots` déjà livré pour les machines enrôlées (aucun changement d'agent nécessaire pour cette partie) ; un nouveau panneau HTML/JS dans `sidvault-ui`, au même schéma que le panneau de formulaire existant (`#voile`).

**Tech Stack:** Rust (workspace existant : `sidvault-proto`, `sidvault-agent`, `sidvault-ui`), Tauri 2, HTML/CSS/JS sans framework (`crates/sidvault-ui/ui/`), `tauri-plugin-dialog` (nouvelle dépendance, boîte de dialogue native).

**Spec:** `docs/conception/specs/2026-08-23-parametres-phase1-design.md`

## Global Constraints

- Aucune commande de `sidvault-ui` ne reçoit ni ne renvoie de secret sauf celui que son propriétaire vient de saisir — `crates/sidvault-ui/src/commands.rs` en tête de fichier. Le fichier coffre exporté est chiffré, donc pas un secret au sens de cette règle, mais son chemin de destination n'a besoin d'aucune protection particulière non plus.
- `sidvault-ui` ne dépend ni de `sidvault-core` ni de `sidvault-cli` — commentaire de tête de `crates/sidvault-ui/Cargo.toml`. N'ajouter aucune dépendance vers ces deux crates dans ce plan.
- Les énumérations protocolaires (`RequestKind`, `Request`, `ErrorKind`) s'encodent par nom de variante en CBOR : une nouvelle variante s'ajoute **en fin d'énumération**, jamais au milieu ni par ordre alphabétique (`crates/sidvault-proto/src/message.rs`, tête de fichier).
- `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings` et `cargo test --workspace --all-features` doivent rester verts après chaque tâche qui touche du Rust (`.github/workflows/ci.yml`).
- Tous les identifiants et commentaires sont en français, dans le style déjà en place : le commentaire explique *pourquoi*, jamais *quoi* quand le code le dit déjà.
- Aucune commande Tauri ne journalise, ni ne transforme, quoi que ce soit avec le contenu du fichier coffre : `ExportVault` copie des octets, un point.

---

### Task 1: Message protocolaire `ExportVault`

**Files:**
- Modify: `crates/sidvault-proto/src/message.rs`

**Interfaces:**
- Produces: `sidvault_proto::message::ExportVaultArgs { pub destination: String }`, `sidvault_proto::message::RequestKind::ExportVault`, `sidvault_proto::message::Request::ExportVault(ExportVaultArgs)`.

- [ ] **Step 1: Écrire le test de correspondance kind/variante qui échoue**

Dans `crates/sidvault-proto/src/message.rs`, module `tests` (fin de fichier), ajouter :

```rust
#[test]
fn export_vault_a_sa_propre_variante_de_kind() {
    let requete = Request::ExportVault(ExportVaultArgs {
        destination: r"D:\sauvegardes\coffre.svault".to_owned(),
    });
    assert_eq!(requete.kind(), RequestKind::ExportVault);
}

#[test]
fn export_vault_encode_et_decode_sa_destination() {
    let requete = Request::ExportVault(ExportVaultArgs {
        destination: r"D:\sauvegardes\coffre.svault".to_owned(),
    });
    let corps = requete.encode().expect("l'encodage doit réussir");
    let enveloppe = Request::decode_envelope(&corps).expect("le décodage doit réussir");
    assert_eq!(enveloppe.kind, RequestKind::ExportVault);
    let relue = Request::decode_payload(enveloppe.kind, &enveloppe.payload)
        .expect("le décodage de la charge utile doit réussir");
    assert_eq!(relue, requete);
}
```

- [ ] **Step 2: Vérifier que le test échoue à la compilation**

Run: `cargo test -p sidvault-proto export_vault 2>&1 | head -30`
Expected: échec de compilation — `ExportVaultArgs` et `RequestKind::ExportVault` n'existent pas encore.

- [ ] **Step 3: Ajouter la structure de champs**

Juste avant `/// Requête complète, une fois sa charge utile décodée.` (juste avant `pub enum Request`), ajouter :

```rust
/// Champs de `ExportVault`.
///
/// # Ce que ce message fait, et ce qu'il ne fait pas
///
/// Demande à l'agent de copier le fichier coffre **chiffré**, octet pour
/// octet, vers `destination`. Aucun déchiffrement, aucune transformation :
/// c'est le fichier `.svault` tel qu'il est sur disque, pas son contenu.
/// `destination` n'est donc pas un secret — c'est un chemin de fichier sur
/// la machine de l'utilisateur, choisi par lui via une boîte de dialogue
/// native — au même titre que n'importe quel autre argument de commande de
/// ce protocole.
///
/// # Pourquoi ouvert à `Renderer`
///
/// Contrairement au mot de passe maître ou à la clé de récupération, le
/// contenu copié reste chiffré à chaque étape : `sidvault-ui` ne voit ni ne
/// transporte jamais la clé de coffre. `docs/design.md` §7.1 n'a donc rien
/// à dire sur ce message, à la différence de `Unlock` ou d'un futur
/// `ChangeMasterPassword`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportVaultArgs {
    /// Chemin de destination absolu, choisi par l'utilisateur.
    pub destination: String,
}
```

- [ ] **Step 4: Ajouter la variante à `RequestKind`, en fin d'énumération**

Dans `pub enum RequestKind`, juste après le variant `RevealTotpConfig` (dernier variant actuel, juste avant l'accolade fermante), ajouter :

```rust
    /// Copie du fichier coffre chiffré vers une destination choisie par le
    /// client. Aucun déchiffrement : voir la documentation de
    /// [`crate::message::ExportVaultArgs`].
    ExportVault,
```

Puis mettre à jour `pub const ALL: [RequestKind; 16]` en `[RequestKind; 17]` et ajouter `Self::ExportVault,` à la fin de la liste (juste après `Self::RevealTotpConfig,`).

- [ ] **Step 5: Ajouter la variante à `Request`, en fin d'énumération**

Dans `pub enum Request`, juste après le variant `RevealTotpConfig(RevealTotpArgs),` (dernier variant), ajouter :

```rust
    /// Copie du fichier coffre chiffré vers une destination choisie par le
    /// client.
    ExportVault(ExportVaultArgs),
```

- [ ] **Step 6: Câbler `kind()`, `encode()` et `decode_payload()`**

Dans `impl Request`, méthode `kind()`, ajouter juste après `Self::RevealTotpConfig(_) => RequestKind::RevealTotpConfig,` :

```rust
            Self::ExportVault(_) => RequestKind::ExportVault,
```

Méthode `encode()`, dans le bloc `match self { ... }` qui produit `payload`, ajouter juste après `Self::RevealTotpConfig(a) => encoder(a)?,` :

```rust
            Self::ExportVault(a) => encoder(a)?,
```

Méthode `decode_payload()`, ajouter juste après `RequestKind::RevealTotpConfig => Self::RevealTotpConfig(decoder(payload)?),` :

```rust
            RequestKind::ExportVault => Self::ExportVault(decoder(payload)?),
```

- [ ] **Step 7: Ajouter un exemplaire à la liste `exemples()` des tests**

Dans `mod tests`, fonction `pub(crate) fn exemples() -> Vec<Request>`, ajouter à la fin du `vec![...]` (juste avant la parenthèse fermante), en suivant le style des entrées existantes :

```rust
            Request::ExportVault(ExportVaultArgs {
                destination: r"D:\sauvegardes\coffre.svault".to_owned(),
            }),
```

- [ ] **Step 8: Lancer les tests et vérifier qu'ils passent**

Run: `cargo test -p sidvault-proto 2>&1 | tail -40`
Expected: tous les tests passent, y compris les deux nouveaux et tout test qui itère sur `exemples()`/`RequestKind::ALL`.

- [ ] **Step 9: Vérifier `cargo clippy` et `cargo fmt`**

Run: `cargo fmt -p sidvault-proto --check && cargo clippy -p sidvault-proto --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 10: Commit**

```bash
git add crates/sidvault-proto/src/message.rs
git commit -m "feat(proto): message ExportVault"
```

---

### Task 2: Table d'autorisation (`policy.rs`)

**Files:**
- Modify: `crates/sidvault-proto/src/policy.rs`

**Interfaces:**
- Consumes: `RequestKind::ExportVault` (Task 1).
- Produces: `policy::is_allowed(RequestKind::ExportVault, class)` et `policy::required_state(RequestKind::ExportVault)` correctement définis.

- [ ] **Step 1: Écrire le test qui échoue**

Trouver le module `tests` de `crates/sidvault-proto/src/policy.rs` (`grep -n "mod tests" crates/sidvault-proto/src/policy.rs`) et y ajouter :

```rust
#[test]
fn export_vault_est_ouvert_a_terminal_et_renderer_mais_pas_a_browser() {
    use RequestKind as K;
    use TrustClass as C;
    assert!(is_allowed(K::ExportVault, C::Terminal));
    assert!(is_allowed(K::ExportVault, C::Renderer));
    assert!(!is_allowed(K::ExportVault, C::Browser));
}

#[test]
fn export_vault_ne_requiert_aucun_etat() {
    assert_eq!(required_state(RequestKind::ExportVault), RequiredState::Any);
}
```

- [ ] **Step 2: Vérifier que le test échoue à la compilation**

Run: `cargo test -p sidvault-proto export_vault 2>&1 | head -30`
Expected: échec de compilation — le `match` sur `RequestKind` dans `is_allowed`/`required_state` n'est pas exhaustif tant que `ExportVault` n'y figure pas (Rust refuse de compiler un `match` non exhaustif).

- [ ] **Step 3: Ajouter `ExportVault` à `is_allowed`**

Dans `pub fn is_allowed`, ajouter une nouvelle branche juste après `K::RevealSecret | K::DeleteEntry => matches!(class, C::Terminal | C::Renderer),` :

```rust
        // Le fichier copié reste chiffré à chaque étape : ce n'est pas le
        // mot de passe maître qui traverserait `Renderer`, seulement des
        // octets déjà scellés. `Browser` est exclu parce qu'aucune
        // extension n'a besoin d'exporter le coffre — ouvrir cette capacité
        // à une page web serait une surface sans aucun usage en face.
        K::ExportVault => matches!(class, C::Terminal | C::Renderer),
```

- [ ] **Step 4: Ajouter `ExportVault` à `required_state`**

Dans `pub fn required_state`, ajouter `K::ExportVault` au groupe `RequiredState::Any` :

```rust
        K::Hello
        | K::Status
        | K::Lock
        | K::GeneratePassword
        | K::GeneratePassphrase
        | K::ExportVault => RequiredState::Any,
```

(remplace la ligne existante `K::Hello | K::Status | K::Lock | K::GeneratePassword | K::GeneratePassphrase => { RequiredState::Any }`)

- [ ] **Step 5: Lancer les tests et vérifier qu'ils passent**

Run: `cargo test -p sidvault-proto 2>&1 | tail -40`
Expected: tous les tests passent.

- [ ] **Step 6: Vérifier `cargo clippy` et `cargo fmt`**

Run: `cargo fmt -p sidvault-proto --check && cargo clippy -p sidvault-proto --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-proto/src/policy.rs
git commit -m "feat(proto): ExportVault ouvert à Terminal/Renderer, état Any"
```

---

### Task 3: Copie de fichier côté agent (`export.rs`)

**Files:**
- Create: `crates/sidvault-agent/src/export.rs`
- Modify: `crates/sidvault-agent/src/lib.rs` (ajout de `mod export;`)

**Interfaces:**
- Produces: `sidvault_agent::export::export_bytes(destination: &std::path::Path, bytes: &[u8]) -> std::io::Result<()>`.

- [ ] **Step 1: Trouver où déclarer le module**

Run: `grep -n "^mod \|^pub mod " crates/sidvault-agent/src/lib.rs`

- [ ] **Step 2: Écrire le fichier avec ses tests, en TDD sur place**

Créer `crates/sidvault-agent/src/export.rs` :

```rust
//! Copie du fichier coffre chiffré vers une destination choisie par
//! l'utilisateur (`Request::ExportVault`).
//!
//! **Pas un réemploi de `crate::store::write_vault_atomically`** : cette
//! fonction-là est câblée sur `VaultPaths::vault()`, jamais un chemin
//! arbitraire, et elle sauvegarde l'ancien contenu avant d'écrire — une
//! destination d'export n'a pas d'« ancien contenu » à protéger de cette
//! façon : si un fichier existe déjà là, l'utilisateur vient de choisir de
//! l'écraser dans sa propre boîte de dialogue. Le schéma repris ici —
//! fichier temporaire adjacent, puis renommage — sert la même raison que
//! là-bas : ne jamais laisser un fichier partiel à la destination si
//! l'écriture est interrompue en chemin (disque plein, support amovible
//! éjecté).

use std::io;
use std::path::{Path, PathBuf};

/// Écrit `bytes` à `destination`, par un fichier temporaire adjacent puis un
/// renommage.
///
/// Le renommage a lieu dans le même dossier que `destination` : un
/// renommage entre deux volumes différents échoue sous Windows, et créer le
/// fichier temporaire à côté de la destination finale garantit qu'ils sont
/// toujours sur le même volume.
pub fn export_bytes(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = match destination.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;

    let tmp_path = unique_temp_path(parent, destination);
    let resultat =
        std::fs::write(&tmp_path, bytes).and_then(|()| std::fs::rename(&tmp_path, destination));
    if resultat.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    resultat
}

fn unique_temp_path(parent: &Path, destination: &Path) -> PathBuf {
    let nom = destination
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".to_owned());
    parent.join(format!(".{nom}.sidvault-export-tmp"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_contenu_copie_est_identique_a_l_octet_pres() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        let contenu = vec![0xDEu8, 0xAD, 0xBE, 0xEF, 0x00, 0xFFu8];

        export_bytes(&destination, &contenu).expect("l'export doit réussir");

        let relu = std::fs::read(&destination).expect("le fichier copié doit exister");
        assert_eq!(relu, contenu);
    }

    #[test]
    fn aucun_fichier_temporaire_ne_reste_apres_un_export_reussi() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        export_bytes(&destination, b"contenu").expect("l'export doit réussir");

        let fichiers: Vec<_> = std::fs::read_dir(dossier.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(fichiers, vec![std::ffi::OsString::from("copie.svault")]);
    }

    #[test]
    fn un_dossier_parent_inexistant_est_cree() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("sous-dossier/nouveau").join("copie.svault");
        export_bytes(&destination, b"contenu").expect("les dossiers manquants doivent se créer");
        assert!(destination.exists());
    }

    #[test]
    fn ecraser_une_destination_existante_ne_laisse_pas_l_ancien_contenu() {
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        std::fs::write(&destination, b"ancien").unwrap();

        export_bytes(&destination, b"nouveau").expect("l'export doit réussir");

        assert_eq!(std::fs::read(&destination).unwrap(), b"nouveau");
    }

    #[test]
    fn un_contenu_binaire_arbitraire_ne_fait_pas_paniquer_l_export() {
        // Le contenu n'est jamais interprété : un coffre volontairement
        // corrompu doit s'exporter à l'identique, sans qu'aucun code de ce
        // fichier ne tente de le comprendre.
        let dossier = tempfile::tempdir().unwrap();
        let destination = dossier.path().join("copie.svault");
        let octets: Vec<u8> = (0u16..=255).map(|b| b as u8).collect();
        export_bytes(&destination, &octets).expect("l'export doit réussir");
        assert_eq!(std::fs::read(&destination).unwrap(), octets);
    }
}
```

- [ ] **Step 3: Vérifier que `tempfile` est déjà une dépendance de test**

Run: `grep -n "tempfile" crates/sidvault-agent/Cargo.toml`
Expected: une ligne `tempfile = ...` sous `[dev-dependencies]`. Si absente, l'ajouter (`tempfile = { workspace = true }` si le workspace la porte déjà — vérifier `grep -n "tempfile" Cargo.toml` à la racine — sinon `tempfile = "3"`).

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-agent/src/lib.rs`, ajouter `pub mod export;` à côté des autres déclarations `pub mod` (ordre alphabétique si c'est déjà l'ordre observé — vérifier avec la commande du Step 1 avant d'insérer).

- [ ] **Step 5: Lancer les tests et vérifier qu'ils passent**

Run: `cargo test -p sidvault-agent export 2>&1 | tail -40`
Expected: les cinq tests passent.

- [ ] **Step 6: Vérifier `cargo clippy` et `cargo fmt`**

Run: `cargo fmt -p sidvault-agent --check && cargo clippy -p sidvault-agent --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-agent/src/export.rs crates/sidvault-agent/src/lib.rs crates/sidvault-agent/Cargo.toml
git commit -m "feat(agent): export::export_bytes, copie atomique vers une destination arbitraire"
```

---

### Task 4: `handle_export_vault` et câblage du dispatch

**Files:**
- Modify: `crates/sidvault-agent/src/actor.rs`
- Test: `crates/sidvault-agent/tests/wire.rs`

**Interfaces:**
- Consumes: `sidvault_proto::message::ExportVaultArgs` (Task 1), `sidvault_agent::export::export_bytes` (Task 3), `crate::store::{vault_exists, read_vault_bytes}` (déjà existants), `crate::journal::error_correlated` (déjà existant).
- Produces: `Actor::handle_export_vault(&self, args: ExportVaultArgs, correlation_id: u64) -> Response`, câblé dans `dispatch_request`.

- [ ] **Step 1: Écrire les tests d'intégration qui échouent**

Dans `crates/sidvault-agent/tests/wire.rs`, ajouter en fin de fichier :

```rust
/* ------------------------------------------------------------------ *
 * `ExportVault`
 * ------------------------------------------------------------------ */

use sidvault_proto::message::ExportVaultArgs;

fn exporter(destination: &std::path::Path) -> Request {
    Request::ExportVault(ExportVaultArgs {
        destination: destination.to_string_lossy().into_owned(),
    })
}

/// Le cas nominal : le fichier copié est identique, à l'octet près, au
/// fichier coffre sur disque.
#[tokio::test]
async fn un_terminal_exporte_le_coffre_a_l_identique() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);
    let source = std::fs::read(paths.vault()).unwrap();

    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;

    let destination = tempfile::tempdir().unwrap().path().join("copie.svault");
    assert_eq!(terminal.call(&exporter(&destination)).await, Response::Ok);
    assert_eq!(std::fs::read(&destination).unwrap(), source);
}

/// Copier des octets chiffrés n'exige aucune clé : l'export réussit sur un
/// coffre **verrouillé**, ce qui est précisément la propriété que justifie
/// `RequiredState::Any` (`crates/sidvault-proto/src/policy.rs`).
#[tokio::test]
async fn un_coffre_verrouille_s_exporte_quand_meme() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);

    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    // Jamais de `Unlock` envoyé : le coffre reste verrouillé tout du long.

    let destination = tempfile::tempdir().unwrap().path().join("copie.svault");
    assert_eq!(terminal.call(&exporter(&destination)).await, Response::Ok);
    assert!(destination.exists());
}

/// Un `Renderer` peut exporter, un `Browser` non.
#[tokio::test]
async fn export_vault_est_refuse_a_browser_mais_ouvert_a_renderer() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);
    let handle = spawn_actor(dir.path());

    let destination_renderer = tempfile::tempdir().unwrap().path().join("copie.svault");
    let mut renderer = connecter(handle.clone(), TrustClass::Renderer).await;
    assert_eq!(
        renderer.call(&exporter(&destination_renderer)).await,
        Response::Ok
    );

    let destination_browser = tempfile::tempdir().unwrap().path().join("copie.svault");
    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert_eq!(
        navigateur.call(&exporter(&destination_browser)).await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );
    assert!(!destination_browser.exists());
}

/// Sans fichier coffre, l'export échoue explicitement plutôt que de créer
/// un fichier vide ou de paniquer.
#[tokio::test]
async fn export_vault_sans_coffre_repond_novault() {
    let dir = tempfile::tempdir().unwrap();
    // Aucun `ecrire_un_coffre` : le fichier n'existe pas.
    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;

    let destination = tempfile::tempdir().unwrap().path().join("copie.svault");
    assert_eq!(
        terminal.call(&exporter(&destination)).await,
        Response::Error(ErrorKind::NoVault)
    );
    assert!(!destination.exists());
}

/// Le contenu n'est jamais interprété : un fichier coffre volontairement
/// corrompu s'exporte tout de même, ce qui prouve qu'aucun déchiffrement
/// n'est tenté en chemin.
#[tokio::test]
async fn un_coffre_corrompu_s_exporte_quand_meme_sans_tentative_de_dechiffrement() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    let octets_corrompus = vec![0xFFu8; 128];
    sidvault_agent::store::write_vault_atomically(&paths, &octets_corrompus, 1_700_000_000_000)
        .unwrap();

    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;

    let destination = tempfile::tempdir().unwrap().path().join("copie.svault");
    assert_eq!(terminal.call(&exporter(&destination)).await, Response::Ok);
    assert_eq!(std::fs::read(&destination).unwrap(), octets_corrompus);
}
```

- [ ] **Step 2: Vérifier que les tests échouent à la compilation**

Run: `cargo test -p sidvault-agent --test wire export_vault 2>&1 | head -40`
Expected: échec de compilation — `Request::ExportVault` n'est pas encore traité par `dispatch_request` (le `match` n'est pas exhaustif, ou `handle_export_vault` n'existe pas).

- [ ] **Step 3: Écrire `handle_export_vault`**

Dans `crates/sidvault-agent/src/actor.rs`, ajouter juste après la méthode `handle_list_keyslots` (repérée en Task de recherche `grep -n "fn handle_list_keyslots" crates/sidvault-agent/src/actor.rs`) :

```rust
    /// Sert un `ExportVault` : copie le fichier coffre chiffré, octet pour
    /// octet, vers `args.destination` — jamais un déchiffrement, jamais une
    /// lecture du contenu.
    ///
    /// # État requis, et pourquoi ce n'est pas `Unlocked`
    ///
    /// `sidvault_proto::policy::required_state(RequestKind::ExportVault)`
    /// rend `RequiredState::Any`, donc `state_verdict` laisse toujours
    /// passer : c'est cette fonction, et elle seule, qui vérifie
    /// l'existence du fichier avant de copier quoi que ce soit.
    fn handle_export_vault(
        &self,
        args: sidvault_proto::message::ExportVaultArgs,
        correlation_id: u64,
    ) -> Response {
        if !store::vault_exists(&self.paths) {
            return Response::Error(ErrorKind::NoVault);
        }
        let bytes = match store::read_vault_bytes(&self.paths) {
            Ok(bytes) => bytes,
            Err(_) => {
                journal::error_correlated(correlation_id, "ExportVault : lecture du coffre");
                return Response::Error(ErrorKind::Internal);
            }
        };
        let destination = std::path::Path::new(&args.destination);
        match crate::export::export_bytes(destination, &bytes) {
            Ok(()) => Response::Ok,
            Err(_) => {
                journal::error_correlated(correlation_id, "ExportVault : écriture de la destination");
                Response::Error(ErrorKind::Internal)
            }
        }
    }
```

- [ ] **Step 4: Câbler dans `dispatch_request`**

Dans la méthode `dispatch_request` (repérée avec `grep -n "fn dispatch_request" crates/sidvault-agent/src/actor.rs`), ajouter juste après `Request::ListKeyslots => self.handle_list_keyslots(),` :

```rust
            Request::ExportVault(args) => self.handle_export_vault(args, correlation_id),
```

- [ ] **Step 5: Lancer les tests et vérifier qu'ils passent**

Run: `cargo test -p sidvault-agent --test wire export_vault 2>&1 | tail -60`
Expected: les cinq tests passent.

- [ ] **Step 6: Lancer toute la suite de l'agent**

Run: `cargo test -p sidvault-agent 2>&1 | tail -30`
Expected: `test result: ok` partout, 0 échec — le câblage dans `dispatch_request` ne doit rien casser des messages existants.

- [ ] **Step 7: Vérifier `cargo clippy` et `cargo fmt`**

Run: `cargo fmt -p sidvault-agent --check && cargo clippy -p sidvault-agent --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault-agent/src/actor.rs crates/sidvault-agent/tests/wire.rs
git commit -m "feat(agent): handle_export_vault, câblé dans le dispatch"
```

---

### Task 5: `Liaison::export_vault` et `Liaison::list_keyslots`

**Files:**
- Modify: `crates/sidvault-ui/src/agent/liaison.rs`

**Interfaces:**
- Consumes: `Request::ExportVault(ExportVaultArgs)` (Task 1), `Request::ListKeyslots` / `Response::Keyslots(Vec<KeyslotSummary>)` (déjà livrés).
- Produces: `Liaison::export_vault(&mut self, destination: &str) -> Result<(), UiError>`, `Liaison::list_keyslots(&mut self) -> Result<Vec<KeyslotSummary>, UiError>`.

- [ ] **Step 1: Écrire les tests qui échouent**

Dans `crates/sidvault-ui/src/agent/liaison.rs`, module `tests`, ajouter :

```rust
    /// Sans agent, l'export comme la liste des machines sont des refus
    /// racontés, pas des paniques — même exigence que les autres méthodes de
    /// ce fichier.
    #[test]
    fn sans_agent_l_export_et_les_machines_sont_des_refus_racontes() {
        let mut liaison =
            Liaison::new(r"\\.\pipe\sidvault-aucun-agent-ne-porte-ce-nom-9f2b7c1e".to_owned());
        assert_eq!(
            liaison.export_vault(r"D:\copie.svault").unwrap_err(),
            UiError::AgentAbsent
        );
        assert_eq!(liaison.list_keyslots().unwrap_err(), UiError::AgentAbsent);
    }
```

Et étendre le test existant `le_deverrouillage_est_refuse_a_la_classe_de_cette_fenetre` : ajouter `RequestKind::ListKeyslots` et `RequestKind::ExportVault` à la liste des `RequestKind` vérifiés ouverts à `TrustClass::Renderer` dans sa boucle `for kind in [...]`.

- [ ] **Step 2: Vérifier que les tests échouent à la compilation**

Run: `cargo test -p sidvault-ui liaison 2>&1 | head -30`
Expected: échec de compilation — `export_vault`/`list_keyslots` n'existent pas encore sur `Liaison`.

- [ ] **Step 3: Ajouter les deux méthodes**

Dans `crates/sidvault-ui/src/agent/liaison.rs`, ajouter l'import `KeyslotSummary` à la ligne `use sidvault_proto::response::{EntrySummary, SecretField, StatusInfo, TotpAnswer};` (devient `use sidvault_proto::response::{EntrySummary, KeyslotSummary, SecretField, StatusInfo, TotpAnswer};`) et ajouter `ExportVaultArgs` à l'import de `sidvault_proto::message` en tête de fichier.

Puis, juste après la méthode `list_entries`, ajouter :

```rust
    /// Métadonnées de tous les keyslots — dont ceux de type `Machine`, qui
    /// donnent la liste des machines enrôlées (`docs/design.md` §11).
    ///
    /// **Jamais un secret** : `KeyslotSummary` ne porte ni le sel, ni la clé
    /// enveloppée, ni aucun matériau cryptographique — voir sa
    /// documentation dans `sidvault_proto::response`.
    pub fn list_keyslots(&mut self) -> Result<Vec<KeyslotSummary>, UiError> {
        match self.appeler(Request::ListKeyslots)? {
            Response::Keyslots(slots) => Ok(slots),
            autre => Err(Self::refus(autre, "ListKeyslots")),
        }
    }

    /// Copie le fichier coffre chiffré vers `destination`, choisie par
    /// l'utilisateur via une boîte de dialogue native.
    ///
    /// **Jamais un secret en transit** : le fichier copié reste chiffré à
    /// chaque étape, et cette méthode ne lit ni ne transporte son contenu —
    /// c'est l'agent qui lit le fichier et écrit la copie
    /// (`crates/sidvault-agent/src/actor.rs::handle_export_vault`).
    pub fn export_vault(&mut self, destination: &str) -> Result<(), UiError> {
        let requete = Request::ExportVault(sidvault_proto::message::ExportVaultArgs {
            destination: destination.to_owned(),
        });
        match self.appeler(requete)? {
            Response::Ok => Ok(()),
            autre => Err(Self::refus(autre, "ExportVault")),
        }
    }
```

- [ ] **Step 4: Lancer les tests et vérifier qu'ils passent**

Run: `cargo test -p sidvault-ui liaison 2>&1 | tail -40`
Expected: tous les tests de `liaison.rs` passent.

- [ ] **Step 5: Lancer toute la suite de `sidvault-ui`**

Run: `cargo test -p sidvault-ui 2>&1 | tail -30`
Expected: `test result: ok` partout, 0 échec.

- [ ] **Step 6: Vérifier `cargo clippy` et `cargo fmt`**

Run: `cargo fmt -p sidvault-ui --check && cargo clippy -p sidvault-ui --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-ui/src/agent/liaison.rs
git commit -m "feat(ui): Liaison::export_vault et Liaison::list_keyslots"
```

---

### Task 6: `MachineRow` et commandes Tauri (`vue.rs`, `commands.rs`)

**Files:**
- Modify: `crates/sidvault-ui/src/vue.rs`
- Modify: `crates/sidvault-ui/src/commands.rs`

**Interfaces:**
- Consumes: `Liaison::list_keyslots`, `Liaison::export_vault` (Task 5), `sidvault_proto::response::{KeyslotSummary, KeyslotKindWire}` (déjà livrés).
- Produces: `sidvault_ui::vue::MachineRow { pub label_id: u64 }`, fonction libre `sidvault_ui::vue::machines_enrolees(slots: &[KeyslotSummary]) -> Vec<MachineRow>`, commandes Tauri `lister_machines` et `exporter_coffre`.

- [ ] **Step 1: Écrire le test qui échoue, dans `vue.rs`**

D'abord, vérifier la forme exacte de `KeyslotSummary`/`KeyslotKindWire` :

Run: `grep -n "pub enum KeyslotKindWire" -A 10 crates/sidvault-proto/src/response.rs`

Dans `crates/sidvault-ui/src/vue.rs`, module `tests`, ajouter (adapter les variantes de `KeyslotKindWire` à ce que la commande ci-dessus a montré si elles diffèrent de `PasswordKeyfile`/`Recovery`/`Machine`/`PasswordYubikey`) :

```rust
    #[test]
    fn seuls_les_keyslots_machine_apparaissent_dans_les_machines_enrolees() {
        use sidvault_proto::response::{KeyslotKindWire, KeyslotSummary};

        let slots = vec![
            KeyslotSummary {
                index: 0,
                kind: KeyslotKindWire::PasswordKeyfile,
                label_id: 0,
            },
            KeyslotSummary {
                index: 1,
                kind: KeyslotKindWire::Recovery,
                label_id: 0,
            },
            KeyslotSummary {
                index: 2,
                kind: KeyslotKindWire::Machine,
                label_id: 42,
            },
            KeyslotSummary {
                index: 3,
                kind: KeyslotKindWire::Machine,
                label_id: 43,
            },
        ];

        let machines = machines_enrolees(&slots);
        assert_eq!(machines.len(), 2);
        assert_eq!(machines[0].label_id, 42);
        assert_eq!(machines[1].label_id, 43);
    }

    #[test]
    fn aucun_keyslot_machine_rend_une_liste_vide() {
        use sidvault_proto::response::{KeyslotKindWire, KeyslotSummary};

        let slots = vec![KeyslotSummary {
            index: 0,
            kind: KeyslotKindWire::PasswordKeyfile,
            label_id: 0,
        }];
        assert!(machines_enrolees(&slots).is_empty());
    }
```

- [ ] **Step 2: Vérifier que le test échoue à la compilation**

Run: `cargo test -p sidvault-ui vue:: 2>&1 | head -30`
Expected: échec de compilation — `MachineRow` et `machines_enrolees` n'existent pas encore.

- [ ] **Step 3: Ajouter `MachineRow` et `machines_enrolees` dans `vue.rs`**

Ajouter, à côté de `EntryRow`/`EntryRow::from_summary` :

```rust
use sidvault_proto::response::{KeyslotKindWire, KeyslotSummary};

/// Une machine enrôlée, telle qu'affichée dans la page Paramètres.
///
/// Projection délibérément minimale : le format `.svault` ne porte aucun nom
/// lisible pour une machine enrôlée, seulement `label_id`
/// (`docs/conception/specs/2026-08-23-parametres-phase1-design.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct MachineRow {
    /// Identifiant technique du keyslot machine.
    pub label_id: u64,
}

/// Filtre les keyslots de type `Machine` parmi tous ceux du coffre.
pub fn machines_enrolees(slots: &[KeyslotSummary]) -> Vec<MachineRow> {
    slots
        .iter()
        .filter(|s| s.kind == KeyslotKindWire::Machine)
        .map(|s| MachineRow {
            label_id: s.label_id,
        })
        .collect()
}
```

- [ ] **Step 4: Lancer les tests de `vue.rs` et vérifier qu'ils passent**

Run: `cargo test -p sidvault-ui vue:: 2>&1 | tail -30`
Expected: les deux nouveaux tests passent.

- [ ] **Step 5: Ajouter les deux commandes Tauri dans `commands.rs`**

Dans `crates/sidvault-ui/src/commands.rs`, mettre à jour l'import `use crate::vue::{CopyReceipt, EntryList, EntryRow, SecretFieldUi, TotpRow};` en `use crate::vue::{CopyReceipt, EntryList, EntryRow, MachineRow, SecretFieldUi, TotpRow};`, puis ajouter, à côté de `verrouiller`/`demander_deverrouillage` :

```rust
/// Machines enrôlées du coffre. **Jamais un secret** : voir
/// `crate::vue::MachineRow`.
#[tauri::command(async)]
pub fn lister_machines(etat: State<'_, Etat>) -> Result<Vec<MachineRow>, UiError> {
    let slots = etat.liaison().list_keyslots()?;
    Ok(crate::vue::machines_enrolees(&slots))
}

/// Copie le fichier coffre chiffré vers `destination`, choisie par
/// l'utilisateur via une boîte de dialogue native côté page.
#[tauri::command(async)]
pub fn exporter_coffre(etat: State<'_, Etat>, destination: String) -> Result<(), UiError> {
    etat.liaison().export_vault(&destination)
}
```

- [ ] **Step 6: Lancer toute la suite de `sidvault-ui`**

Run: `cargo test -p sidvault-ui 2>&1 | tail -30`
Expected: `test result: ok` partout, 0 échec.

- [ ] **Step 7: Vérifier `cargo clippy` et `cargo fmt`**

Run: `cargo fmt -p sidvault-ui --check && cargo clippy -p sidvault-ui --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur. **Attention** : à ce stade, `lister_machines`/`exporter_coffre` ne sont pas encore dans `generate_handler!` (Task 7) — clippy peut signaler `dead_code`/`unused` sur ces fonctions `pub`. Si c'est le cas, ce n'est pas un défaut à corriger ici : la Task 7 les enregistre. Si `-D warnings` échoue à cause de ça, vérifier d'abord que ce sont bien des fonctions `pub` (elles le sont, donc `dead_code` ne devrait pas se déclencher) avant de s'inquiéter.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault-ui/src/vue.rs crates/sidvault-ui/src/commands.rs
git commit -m "feat(ui): MachineRow, lister_machines et exporter_coffre"
```

---

### Task 7: Dépendance `tauri-plugin-dialog` et câblage du Builder

**Files:**
- Modify: `crates/sidvault-ui/Cargo.toml`
- Modify: `crates/sidvault-ui/src/lib.rs`
- Modify: `crates/sidvault-ui/capabilities/default.json`

**Interfaces:**
- Produces: le plugin `tauri-plugin-dialog` enregistré dans le `Builder`, `lister_machines`/`exporter_coffre` (Task 6) enregistrées dans `generate_handler!`, la permission de dialogue accordée dans les capacités.

- [ ] **Step 1: Ajouter la dépendance**

Dans `crates/sidvault-ui/Cargo.toml`, section `[dependencies]`, ajouter, juste après la ligne `tauri = { version = "2", ... }` :

```toml
# Boîte de dialogue native « Enregistrer sous », pour choisir la
# destination d'un export de coffre (`ExportVault`). Fermée par défaut par
# `capabilities/default.json` avant cette dépendance ; ce fichier est mis à
# jour dans cette même tâche pour l'ouvrir explicitement.
tauri-plugin-dialog = "2"
```

- [ ] **Step 2: Enregistrer le plugin dans le `Builder`**

Dans `crates/sidvault-ui/src/lib.rs`, fonction `pub fn run()`, ajouter `.plugin(tauri_plugin_dialog::init())` à la chaîne du `Builder`, juste après `.manage(Etat::new(pipe.clone()))` :

```rust
    tauri::Builder::default()
        .manage(Etat::new(pipe.clone()))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
```

- [ ] **Step 3: Enregistrer les deux nouvelles commandes**

Dans la même liste `tauri::generate_handler![...]`, ajouter à la fin (juste après `commands::demander_deverrouillage,`) :

```rust
            commands::lister_machines,
            commands::exporter_coffre,
```

- [ ] **Step 4: Compiler pour de vrai et régénérer le schéma des capacités**

Run: `cargo build -p sidvault-ui 2>&1 | tail -60`
Expected : compilation réussie. Cette étape régénère aussi `crates/sidvault-ui/gen/schemas/desktop-schema.json`, qui liste les permissions exactes que `tauri-plugin-dialog` expose (leur nom précis dépend de la version résolue du plugin — ne pas le deviner).

- [ ] **Step 5: Trouver le nom exact de la permission « enregistrer sous »**

Run: `grep -n "dialog:allow-save\|\"identifier\": \"dialog" crates/sidvault-ui/gen/schemas/desktop-schema.json | head -10`

Utiliser le résultat exact de cette commande pour l'étape suivante — probablement `dialog:allow-save`, mais **vérifier**, ne pas supposer.

- [ ] **Step 6: Ouvrir la permission dans `capabilities/default.json`**

Modifier `crates/sidvault-ui/capabilities/default.json`. Le fichier actuel :

```json
{
  "$schema": "../gen/schemas/desktop-schema.json",
  "identifier": "default",
  "description": "Permissions accordées à la fenêtre principale. Volontairement réduites au strict nécessaire : seul le système d'événements de Tauri est ouvert, parce que la fenêtre doit apprendre par un événement que l'agent vient de se verrouiller. Les commandes définies par cette application ne passent pas par ce fichier ; tout le reste du noyau Tauri — presse-papiers, système de fichiers, dialogues, shell, HTTP — reste fermé, et rien ici ne peut donc ouvrir un accès réseau ou disque à la page.",
  "local": true,
  "windows": ["principale"],
  "permissions": ["core:event:default"]
}
```

Le remplacer par (en ajustant `dialog:allow-save` si l'étape 5 a donné un autre identifiant exact) :

```json
{
  "$schema": "../gen/schemas/desktop-schema.json",
  "identifier": "default",
  "description": "Permissions accordées à la fenêtre principale. Volontairement réduites au strict nécessaire : le système d'événements de Tauri (la fenêtre doit apprendre par un événement que l'agent vient de se verrouiller), et depuis la page Paramètres, la seule capacité « choisir un fichier de destination » du plugin de dialogue — jamais la lecture ni l'écriture directes d'un fichier par la page, qui restent fermées. Les commandes définies par cette application ne passent pas par ce fichier ; tout le reste du noyau Tauri — presse-papiers, système de fichiers, shell, HTTP — reste fermé, et rien ici ne peut donc ouvrir un accès réseau à la page.",
  "local": true,
  "windows": ["principale"],
  "permissions": ["core:event:default", "dialog:allow-save"]
}
```

- [ ] **Step 7: Recompiler**

Run: `cargo build -p sidvault-ui 2>&1 | tail -60`
Expected: compilation réussie, aucune erreur de capacité au démarrage (une capacité mal nommée fait échouer Tauri à la construction du contexte, pas seulement à l'exécution — une erreur ici apparaît dans cette sortie).

- [ ] **Step 8: Lancer toute la suite de `sidvault-ui`**

Run: `cargo test -p sidvault-ui 2>&1 | tail -30`
Expected: `test result: ok` partout, 0 échec.

- [ ] **Step 9: Vérifier `cargo clippy` et `cargo fmt`**

Run: `cargo fmt -p sidvault-ui --check && cargo clippy -p sidvault-ui --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 10: Commit**

```bash
git add crates/sidvault-ui/Cargo.toml crates/sidvault-ui/src/lib.rs crates/sidvault-ui/capabilities/default.json crates/sidvault-ui/gen crates/sidvault-ui/Cargo.lock Cargo.lock
git commit -m "feat(ui): plugin tauri-plugin-dialog, capacité dialog:allow-save"
```

---

### Task 8: Panneau Paramètres — HTML, CSS, JS

**Files:**
- Modify: `crates/sidvault-ui/ui/index.html`
- Modify: `crates/sidvault-ui/ui/app.css`
- Modify: `crates/sidvault-ui/ui/app.js`

**Interfaces:**
- Consumes: commandes Tauri `lister_machines`, `exporter_coffre` (Task 6/7), fonctions JS existantes `appeler(nom, args)`, `annoncer(texte, genre, duree)` (`app.js`, déjà en place), API globale `window.__TAURI__.dialog.save(...)` (fournie par `tauri-plugin-dialog`, `withGlobalTauri: true` déjà activé dans `tauri.conf.json`).

Cette tâche n'a pas de test Rust — c'est du HTML/CSS/JS sans framework, sans exécuteur de tests dans ce dépôt pour `sidvault-ui/ui/`. La vérification est manuelle (Step final) : lancer l'application et cliquer.

- [ ] **Step 1: Ajouter le bouton d'ouverture dans l'en-tête**

Dans `crates/sidvault-ui/ui/index.html`, dans `<div class="actions-barre">`, ajouter un bouton juste avant `bouton-verrouiller` :

```html
          <button type="button" id="bouton-parametres" class="secondaire">
            Paramètres
          </button>
```

- [ ] **Step 2: Ajouter le panneau Paramètres**

Dans `crates/sidvault-ui/ui/index.html`, juste après la fermeture du `<div id="voile" ...>` existant (avant `<div id="messages" ...>`), ajouter :

```html
    <!-- Panneau Paramètres. -->
    <div id="voile-parametres" class="voile" hidden>
      <div class="formulaire" id="panneau-parametres">
        <h2>Paramètres</h2>

        <section class="ligne">
          <h3>Export du coffre</h3>
          <p class="aide">
            Copie le fichier coffre chiffré vers un emplacement de votre
            choix. Aucun déchiffrement n'a lieu : c'est le même fichier
            protégé, ailleurs.
          </p>
          <button type="button" id="bouton-exporter-coffre" class="secondaire">
            Exporter le coffre…
          </button>
        </section>

        <section class="ligne">
          <h3>Machines enrôlées</h3>
          <p class="aide" id="machines-vide" hidden>
            Aucune machine enrôlée pour l'instant.
          </p>
          <ul id="liste-machines" class="liste"></ul>
        </section>

        <section class="ligne">
          <h3>À venir</h3>
          <button type="button" class="secondaire" disabled title="Arrive dans une prochaine version">
            Changer le mot de passe maître…
          </button>
          <button type="button" class="secondaire" disabled title="Arrive dans une prochaine version">
            Renouveler la clé de récupération…
          </button>
        </section>

        <div class="actions-formulaire">
          <button type="button" class="discret" id="bouton-fermer-parametres">
            Fermer
          </button>
        </div>
      </div>
    </div>
```

- [ ] **Step 3: Ajouter la logique JS**

Dans `crates/sidvault-ui/ui/app.js`, ajouter une nouvelle section juste avant `function cabler() {` :

```javascript
/* ------------------------------------------------------------------ *
 * Paramètres
 * ------------------------------------------------------------------ */

async function ouvrirParametres() {
  $("voile-parametres").hidden = false;
  await rafraichirMachines();
}

function fermerParametres() {
  $("voile-parametres").hidden = true;
}

async function rafraichirMachines() {
  const machines = await appeler("lister_machines");
  if (machines === undefined) return;

  const liste = $("liste-machines");
  liste.textContent = "";
  $("machines-vide").hidden = machines.length > 0;

  for (const machine of machines) {
    const item = document.createElement("li");
    item.textContent = `Machine ${machine.label_id}`;
    liste.append(item);
  }
}

async function exporterLeCoffre() {
  const { save } = window.__TAURI__.dialog;
  const destination = await save({
    defaultPath: `sidvault-${nomDeFichierHorodate()}.svault`,
    filters: [{ name: "Coffre SidVault", extensions: ["svault"] }],
  });
  if (!destination) return;

  const fait = await appeler("exporter_coffre", { destination });
  if (fait === undefined) return;
  annoncer(`Coffre exporté vers ${destination}.`);
}

/** Date du jour au format `AAAA-MM-JJ`, pour le nom de fichier suggéré. */
function nomDeFichierHorodate() {
  const maintenant = new Date();
  const deuxChiffres = (n) => String(n).padStart(2, "0");
  return `${maintenant.getFullYear()}-${deuxChiffres(maintenant.getMonth() + 1)}-${deuxChiffres(maintenant.getDate())}`;
}
```

Puis, dans `function cabler() {`, ajouter, à côté des autres écouteurs de la barre d'en-tête :

```javascript
  $("bouton-parametres").addEventListener("click", ouvrirParametres);
  $("bouton-fermer-parametres").addEventListener("click", fermerParametres);
  $("bouton-exporter-coffre").addEventListener("click", exporterLeCoffre);
```

Et étendre la gestion de la touche `Escape` (bloc `document.addEventListener("keydown", ...)`) pour fermer aussi le panneau Paramètres — remplacer :

```javascript
    if (e.key === "Escape") {
      if (!$("voile").hidden) {
        fermerFormulaire();
      } else if (etat.selection) {
        fermerDetail();
      }
      return;
    }
```

par :

```javascript
    if (e.key === "Escape") {
      if (!$("voile-parametres").hidden) {
        fermerParametres();
      } else if (!$("voile").hidden) {
        fermerFormulaire();
      } else if (etat.selection) {
        fermerDetail();
      }
      return;
    }
```

- [ ] **Step 4: Styles minimaux**

Dans `crates/sidvault-ui/ui/app.css`, vérifier que `.formulaire h2`, `.ligne`, `.aide`, `.actions-formulaire`, `.liste` existent déjà (ils sont réutilisés tels quels par ce panneau). Si le panneau Paramètres a besoin d'un espacement propre entre ses trois `<section class="ligne">` que les règles existantes ne couvrent pas, ajouter seulement :

```css
#panneau-parametres section.ligne {
  margin-bottom: 24px;
}

#panneau-parametres h3 {
  margin: 0 0 8px;
  font-size: 0.95rem;
}
```

(Vérifier d'abord par une lecture rapide de `app.css` — `grep -n "\.formulaire h2\|\.ligne {" crates/sidvault-ui/ui/app.css` — si une règle suffisamment proche existe déjà ; ne pas dupliquer si c'est le cas.)

- [ ] **Step 5: Vérification manuelle**

Run: `cargo tauri dev --config crates/sidvault-ui/tauri.conf.json` **ou**, si cette commande n'est pas configurée dans ce dépôt, consulter `docs/installation.md`/le `README.md` pour la commande de lancement en développement déjà documentée par le projet, puis :

1. Avec un coffre existant et un agent lancé (`sidvault-agent`), ouvrir `sidvault-ui`, déverrouiller.
2. Cliquer « Paramètres » → le panneau s'ouvre, la liste des machines enrôlées s'affiche (vide si aucune machine TPM enrôlée sur cette machine de test — c'est un résultat valide).
3. Cliquer « Exporter le coffre… » → la boîte de dialogue « Enregistrer sous » native s'ouvre, nom suggéré `sidvault-AAAA-MM-JJ.svault`. Choisir un dossier, confirmer.
4. Vérifier qu'un message de succès apparaît, et que le fichier existe bien à l'emplacement choisi (`Get-Item <chemin>` en PowerShell) avec la même taille que le fichier coffre original (`crates/sidvault-agent`'s `store::vault_exists`/paths — le chemin du coffre de test est visible dans les journaux ou dans la configuration utilisée pour le lancer).
5. Annuler la boîte de dialogue (bouton Annuler ou Échap) → aucun appel à `exporter_coffre` ne doit avoir lieu (vérifiable en observant qu'aucun message de succès/échec n'apparaît).
6. Touche Échap avec le panneau Paramètres ouvert → il se ferme. Rouvrir, cliquer « Fermer » → il se ferme aussi.
7. Les deux boutons « À venir » sont visiblement désactivés et portent une info-bulle au survol.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-ui/ui/index.html crates/sidvault-ui/ui/app.css crates/sidvault-ui/ui/app.js
git commit -m "feat(ui): panneau Paramètres — export du coffre, machines enrôlées"
```

---

### Task 9: Vérification finale du workspace

**Files:** aucun — tâche de vérification seule.

- [ ] **Step 1: Suite complète**

Run: `cargo fmt --all --check`
Expected: aucune sortie.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucune sortie, `Finished` sans erreur.

Run: `cargo test --workspace --all-features 2>&1 | grep -E "test result:|FAILED"`
Expected: chaque ligne `test result: ok`, aucune ligne `FAILED`.

- [ ] **Step 2: `cargo deny`, comme le reste du projet**

Run: `cargo deny check`
Expected: `advisories ok, bans ok, licenses ok, sources ok` — la nouvelle dépendance `tauri-plugin-dialog` ne doit introduire ni faille connue ni licence incompatible.

- [ ] **Step 3: Relire le diff complet une dernière fois**

Run: `git log --oneline -10` puis `git diff main --stat` (si ce plan a été exécuté sur une branche/un worktree) pour confirmer que seuls les fichiers attendus par les huit tâches précédentes ont changé.

- [ ] **Step 4: Rien à committer à cette étape** — c'est une tâche de vérification, pas de code neuf. Si un défaut est trouvé, revenir à la tâche concernée, corriger, committer là.

---

## Self-Review

**Couverture de la spec** (`docs/conception/specs/2026-08-23-parametres-phase1-design.md`) :
- §4.1 `ExportVault` (message, classes, état, erreurs) → Task 1, Task 2.
- §4.2 `handle_export_vault` (existence, lecture, écriture atomique, `Response::Ok`) → Task 3, Task 4.
- §4.3 Machines enrôlées (`list_keyslots`, filtre `Machine`, `MachineRow`) → Task 5, Task 6.
- §4.4 Export du coffre côté `sidvault-ui` (dépendance dialogue, `Liaison::export_vault`, commande Tauri, bouton, message de confirmation) → Task 5, Task 6, Task 7, Task 8.
- §4.5 Panneau Paramètres (bouton d'ouverture, contenu, fermeture, entrées désactivées de Phase 2) → Task 8.
- §5 Tests (proto, agent, `sidvault-ui`) → couverts dans chaque tâche correspondante.
- §6 Notes pour l'auteur du plan : point 1 (grep des correspondances exhaustives) → traité dans Task 1/Task 2 en modifiant directement les `match` concernés ; point 2 (capacités du plugin) → Task 7 ; point 3 (`label_id`) → Task 6, Step 1 demande explicitement de vérifier la forme réelle avant d'écrire le test.

**Aucun placeholder** : chaque étape de code porte du code réel, pas une description. Les deux seuls points laissés à vérifier *au moment de l'exécution* plutôt que figés dans ce plan sont volontairement non devinés — le nom exact de la permission `tauri-plugin-dialog` (Task 7, Step 5) et l'existence éventuelle de `tempfile` en dépendance de test (Task 3, Step 3) — parce que les deviner risquerait d'écrire une valeur fausse qu'un exécuteur recopierait sans vérifier ; chacun est accompagné d'une commande exacte à lancer pour obtenir la vraie valeur.

**Cohérence des types** : `ExportVaultArgs { destination: String }` (Task 1) est le seul type traversant Task 1 → Task 4 (agent) → Task 5 (`Liaison::export_vault` le construit) ; `MachineRow { label_id: u64 }` (Task 6) est le seul type traversant Task 6 → Task 8 (JS le lit par `machine.label_id`) — vérifié cohérent partout.
