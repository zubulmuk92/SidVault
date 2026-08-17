# Jalon J1 — `sidvault-core` : plan d'implémentation

**Goal:** Construire `sidvault-core`, la bibliothèque Rust pure qui détient toute la cryptographie, le format de fichier `.svault`, le modèle de données, le générateur de mots de passe et le calcul TOTP — sans aucune I/O ni dépendance au système d'exploitation.

**Architecture:** Bibliothèque déterministe. Toute source de non-déterminisme (aléa, horloge) est **injectée** par l'appelant via un paramètre, jamais lue depuis le système à l'intérieur de la crate. Les octets du fichier entrent et sortent par des `&[u8]` / `Vec<u8>` ; c'est `sidvault-agent` (jalon J2) qui les lit et les écrit sur disque. Cette contrainte rend chaque comportement testable sans mock ni fichier temporaire.

**Tech Stack:** Rust 2021, `argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `hmac`, `zeroize`, `subtle`, `getrandom`, `serde` + `ciborium`, `data-encoding`, `thiserror`. Tests : `proptest`, `cargo-fuzz`.

**Spec:** [`docs/design.md`](design.md)

## Global Constraints

Ces règles s'appliquent à **toutes** les tâches du plan. Elles viennent de la spec et ne se renégocient pas tâche par tâche.

- **Aucune primitive cryptographique écrite à la main.** Uniquement des crates RustCrypto. (Spec §4.4)
- **Aucune I/O, aucun réseau, aucune notion de processus dans `sidvault-core`.** Pas de `std::fs`, pas de `std::net`, pas de `std::time`. (Spec §3)
- **Aucun secret dans un journal ou un `Debug`.** Tout type portant un secret implémente `Debug` en affichant `[REDACTED]`. (Spec §8)
- **Aléa et horloge injectés.** Toute fonction ayant besoin d'aléa prend un `&mut impl Rng` ; toute fonction ayant besoin de l'heure prend un `now_ms: i64`. (Spec §3)
- **Nombre de dépendances tenu au minimum**, revue explicite de tout ajout. `Cargo.lock` versionné. (Spec §9)
- **Messages d'erreur en français, destinés à un humain**, jamais un code système. (Spec §8)
- **Zéro appel réseau**, y compris dans les tests et l'outillage. (Spec §11)
- `rust-version = "1.97"`, `edition = "2021"`. **Mise à jour lors de la revue finale de J1** : la valeur déclarée était "1.82" alors que la chaîne d'outils et la CI sont pinnées sur 1.97 et que rien ne vérifiait 1.82 — une MSRV non vérifiée est pire qu'une MSRV honnête mais plus haute.
- Licence provisoire `GPL-3.0-or-later` — décision définitive en spec §13.

---

## Structure de fichiers

| Fichier | Responsabilité |
|---|---|
| `Cargo.toml` (racine) | Workspace, dépendances partagées, profils |
| `deny.toml` | Politique `cargo-deny` (licences, avis, sources) |
| `.github/workflows/ci.yml` | fmt, clippy, test, audit, deny |
| `crates/sidvault-core/src/lib.rs` | Surface publique, réexports, documentation de crate |
| `crates/sidvault-core/src/error.rs` | `Error`, `Result` |
| `crates/sidvault-core/src/secret.rs` | `SecretBytes<N>`, `SecretVec`, `Key` — zeroization et `Debug` masqué |
| `crates/sidvault-core/src/rng.rs` | Trait `Rng`, `OsRng`, `TestRng` |
| `crates/sidvault-core/src/crypto/aead.rs` | `seal` / `open` XChaCha20-Poly1305 |
| `crates/sidvault-core/src/crypto/kdf.rs` | `Argon2Params`, dérivation Argon2id avec poivre |
| `crates/sidvault-core/src/crypto/kx.rs` | HKDF-SHA256 pour la clé de récupération |
| `crates/sidvault-core/src/crypto/mod.rs` | Regroupement du sous-module |
| `crates/sidvault-core/src/recovery.rs` | Génération et encodage Base32 groupé de la clé de récupération |
| `crates/sidvault-core/src/model/ids.rs` | `EntryId`, `VaultId` |
| `crates/sidvault-core/src/model/entry.rs` | `EntryMeta`, `EntryKind`, `EntrySecret`, `TotpConfig` |
| `crates/sidvault-core/src/model/mod.rs` | Regroupement du sous-module |
| `crates/sidvault-core/src/keyslot.rs` | `Keyslot`, `KeyslotKind`, `Credentials`, enveloppe/désenveloppe de la clé de coffre |
| `crates/sidvault-core/src/vault/header.rs` | Sérialisation binaire de l'en-tête, calcul des AAD |
| `crates/sidvault-core/src/vault/blob.rs` | Index chiffré et corps d'entrées chiffrés |
| `crates/sidvault-core/src/vault/mod.rs` | `LockedVault`, `UnlockedVault` — création, ouverture, modification, sérialisation |
| `crates/sidvault-core/src/generator/password.rs` | Générateur de mots de passe |
| `crates/sidvault-core/src/generator/passphrase.rs` | Générateur de phrases de passe |
| `crates/sidvault-core/src/generator/wordlist.txt` | Liste EFF large (7776 mots), embarquée |
| `crates/sidvault-core/src/generator/mod.rs` | Regroupement du sous-module |
| `crates/sidvault-core/src/totp.rs` | RFC 6238 |
| `crates/sidvault-core/tests/properties.rs` | Tests par propriétés `proptest` |
| `crates/sidvault-core/tests/format_corpus.rs` | Corpus de compatibilité de format |
| `crates/sidvault-core/tests/fixtures/` | Fichiers `.svault` de référence par version |
| `fuzz/fuzz_targets/parse_header.rs` | Cible de fuzzing du parseur d'en-tête |
| `fuzz/fuzz_targets/parse_vault.rs` | Cible de fuzzing du parseur de fichier complet |

**Principe de découpage :** `crypto/` ne connaît que des octets et des clés ; `model/` ne connaît que des données ; `vault/` assemble les deux et est le seul module à connaître la disposition binaire du fichier. Aucun module de `crypto/` n'importe `model/`, et réciproquement.

---

## Format binaire `.svault` (référence normative pour les tâches 9 à 12)

Toutes les valeurs multi-octets sont en **little-endian**.

### En-tête

| Offset | Taille | Champ |
|---|---|---|
| 0 | 8 | Magic `SIDVAULT` (`53 49 44 56 41 55 4C 54`) |
| 8 | 2 | `format_version` (u16) = `1` |
| 10 | 2 | `header_len` (u16) — taille totale de l'en-tête, keyslots compris |
| 12 | 1 | `keyslot_count` (u8) |
| 13 | 3 | Réservé, doit valoir zéro |
| 16 | 32 | `vault_id` — aléatoire, immuable pour la durée de vie du coffre |
| 48 | 24 | `index_nonce` |
| 72 | 8 | `index_len` (u64) — longueur du blob d'index chiffré |
| 80 | 4 | `entry_count` (u32) |
| 84 | 4 | `generation` (u32) — compteur de génération, incrémenté à chaque sauvegarde, sans borne. Voir `docs/format-svault.md` §6.3 et §12.1 : ce champ était réservé dans la toute première publication de la spec, avant d'être affecté ici quelques minutes plus tard, avant toute publication d'un coffre réel — `FORMAT_VERSION` n'a donc pas eu à changer |
| 88 | 128 × N | Enregistrements de keyslot |

`header_len = 88 + 128 * keyslot_count`.

> **Correction (revue du contrôleur, tâche 10) :** une version antérieure de ce
> tableau plaçait `index_len` à l'offset 56, ce qui recouvrait les 16 derniers
> octets d'`index_nonce` (48..72, puisque `NONCE_LEN = 24`). Le préfixe fait
> donc **88 octets**, pas 72 : un nonce de 24 octets et un `vault_id` de 32
> octets ne tiennent pas dans 72 octets une fois `magic`, `format_version`,
> `header_len`, `keyslot_count` et le réservé comptés. Réduire le nonce
> n'était pas une option : c'est justement sa taille de 192 bits (XChaCha20)
> qui rend un nonce aléatoire sûr sans compteur ni coordination.

### Enregistrement de keyslot (128 octets fixes)

| Offset | Taille | Champ |
|---|---|---|
| 0 | 1 | `kind` — `0` mot de passe + fichier-clé, `1` récupération, `2` machine |
| 1 | 1 | `flags` — réservé, zéro |
| 2 | 2 | Réservé, zéro |
| 4 | 4 | `argon2_m_kib` (u32) — `0` pour `kind = 1` |
| 8 | 4 | `argon2_t` (u32) — `0` pour `kind = 1` |
| 12 | 4 | `argon2_p` (u32) — `0` pour `kind = 1` |
| 16 | 32 | `salt` |
| 48 | 24 | `nonce` |
| 72 | 48 | `wrapped_vault_key` — 32 octets de clé + 16 octets de tag Poly1305 |
| 120 | 8 | `label_id` (u64) — identifiant de machine pour `kind = 2`, `0` sinon |

### Corps du fichier

```
[en-tête] [index chiffré : index_len octets] [enregistrement d'entrée] × entry_count
```

Enregistrement d'entrée, longueur variable :

| Taille | Champ |
|---|---|
| 16 | `entry_id` |
| 24 | `nonce` |
| 4 | `len` (u32) — longueur du texte chiffré, tag compris |
| `len` | texte chiffré |

### Données associées (AAD)

C'est la précision qui lève la circularité de la spec §4.5 : l'en-tête ne peut pas s'authentifier lui-même en entier, puisque les keyslots qu'il contient sont eux-mêmes des textes chiffrés.

Soit **`AAD_CORE` = octets 0..48 de l'en-tête** (magic, version, `header_len`, `keyslot_count`, réservé, `vault_id`).

| Opération AEAD | AAD |
|---|---|
| Enveloppe d'un keyslot | `AAD_CORE` ‖ octets 0..72 de l'enregistrement de keyslot |
| Index | `AAD_CORE` ‖ `generation` (u32 LE, 4 octets) |
| Corps d'une entrée | `AAD_CORE` ‖ `entry_id` (16 octets) |

> **Ajout ultérieur (compteur de génération) :** `generation` a été affecté à l'offset 84, jusque-là réservé, quelques minutes après la première publication de `docs/format-svault.md` — avant toute distribution d'un coffre réel, donc sans bump de `FORMAT_VERSION` ni migration. Il est lié à l'AAD de l'index et **volontairement pas** à `AAD_CORE` ni à l'AAD d'un corps d'entrée : l'index est de toute façon entièrement rescellé à chaque sauvegarde, alors que lier `generation` à `AAD_CORE` forcerait un rechiffrement de chaque entrée à chaque sauvegarde, y compris celles inchangées. Voir `docs/format-svault.md` §6.3 et §12.1 pour le détail et pour ce que ce compteur ne fournit pas à lui seul : la détection réelle exigerait un état monotone conservé hors du fichier, et aucune primitive Windows 11 accessible à un processus utilisateur ne fournit un tel état résistant à l'attaquant que ce compteur viserait à arrêter — ce n'est pas un manque que le jalon J2 comblerait, voir `docs/design.md` §4.6.

Propriétés obtenues, à vérifier par les tests :

- Modifier `argon2_m_kib`, `argon2_t`, `argon2_p` ou `salt` d'un keyslot rend son désenveloppement impossible. **Un attaquant ne peut pas affaiblir les paramètres de dérivation** — c'est l'objectif de sécurité de la spec §4.5.
- Modifier `vault_id` ou `format_version` casse tout déchiffrement.
- Échanger le corps de deux entrées est détecté, l'`entry_id` étant lié.
- Ajouter ou retirer un keyslot n'invalide **pas** l'index ni les entrées, `keyslot_count` étant hors de `AAD_CORE`… **non** : `keyslot_count` est à l'offset 12, donc *dans* `AAD_CORE`.

> **Décision :** `AAD_CORE` est réduit aux **octets 0..10 ‖ 16..48**, c'est-à-dire magic ‖ `format_version` ‖ `vault_id`, en excluant `header_len`, `keyslot_count` et les octets réservés. Ces trois champs sont purement structurels : les falsifier produit une erreur d'analyse ou un échec d'authentification, jamais un affaiblissement cryptographique. Cette exclusion est ce qui permet d'ajouter un keyslot sans réchiffrer le coffre, exigence de la spec §4.2.

`AAD_CORE` fait donc **42 octets** : `magic(8) ‖ format_version(2) ‖ vault_id(32)`.

---

## Tâches

Dix-sept tâches, chacune terminée par un commit. L'ordre est contraint : chaque tâche ne consomme que des interfaces produites par les précédentes.

---

### Task 1: Workspace, crate et intégration continue

**Files:**
- Create: `Cargo.toml`
- Create: `deny.toml`
- Create: `rust-toolchain.toml`
- Create: `crates/sidvault-core/Cargo.toml`
- Create: `crates/sidvault-core/src/lib.rs`
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: rien
- Produces: la crate `sidvault_core` compile et `cargo test` s'exécute à vide.

- [ ] **Step 1: Créer le manifeste de workspace**

`Cargo.toml` :

```toml
[workspace]
resolver = "2"
members = ["crates/sidvault-core"]

[workspace.package]
edition = "2021"
rust-version = "1.82"
license = "GPL-3.0-or-later"
repository = "https://github.com/zubulmuk92/SidVault"

[workspace.dependencies]
argon2 = { version = "0.5", default-features = false, features = ["alloc", "password-hash"] }
chacha20poly1305 = { version = "0.10", default-features = false, features = ["alloc"] }
ciborium = "0.2"
data-encoding = "2"
getrandom = "0.2"
hkdf = "0.12"
hmac = "0.12"
serde = { version = "1", features = ["derive"] }
sha1 = "0.10"
sha2 = "0.10"
subtle = "2.6"
thiserror = "2"
zeroize = { version = "1.8", features = ["derive"] }
proptest = "1"

# `panic = "abort"` interdit les vidages mémoire contenant des clés (spec §8).
[profile.release]
panic = "abort"
lto = true
codegen-units = 1
strip = true
```

- [ ] **Step 2: Épingler la chaîne d'outils**

`rust-toolchain.toml` :

```toml
[toolchain]
channel = "1.82"
components = ["rustfmt", "clippy"]
```

- [ ] **Step 3: Créer le manifeste de la crate**

`crates/sidvault-core/Cargo.toml` :

```toml
[package]
name = "sidvault-core"
version = "0.1.0"
description = "Noyau cryptographique et format de coffre de SidVault"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true

[dependencies]
argon2.workspace = true
chacha20poly1305.workspace = true
ciborium.workspace = true
data-encoding.workspace = true
getrandom.workspace = true
hkdf.workspace = true
hmac.workspace = true
serde.workspace = true
sha1.workspace = true
sha2.workspace = true
subtle.workspace = true
thiserror.workspace = true
zeroize.workspace = true

[dev-dependencies]
proptest.workspace = true
```

- [ ] **Step 4: Créer la racine de la crate**

`crates/sidvault-core/src/lib.rs` :

```rust
//! Noyau de SidVault : cryptographie, format de coffre, modèle de données.
//!
//! Cette crate est **pure** : aucune I/O, aucun accès réseau, aucune lecture
//! de l'horloge système. Toute source de non-déterminisme est injectée par
//! l'appelant. C'est `sidvault-agent` qui lit et écrit les fichiers.
//!
//! Elle ne doit jamais être liée par `sidvault-ui` ni par `sidvault-proxy`.

#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(missing_docs)]

#[cfg(test)]
mod tests {
    #[test]
    fn le_workspace_compile() {
        assert_eq!(2 + 2, 4);
    }
}
```

- [ ] **Step 5: Configurer `cargo-deny`**

`deny.toml` :

```toml
[advisories]
yanked = "deny"

[licenses]
allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "Unicode-3.0", "GPL-3.0-or-later"]
confidence-threshold = 0.9

[bans]
multiple-versions = "warn"
wildcards = "deny"

[sources]
unknown-registry = "deny"
unknown-git = "deny"
```

- [ ] **Step 6: Configurer l'intégration continue**

`.github/workflows/ci.yml` :

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:

env:
  CARGO_TERM_COLOR: always
  RUSTFLAGS: "-D warnings"

jobs:
  test:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@1.82
        with:
          components: rustfmt, clippy
      - uses: Swatinem/rust-cache@v2
      - run: cargo fmt --all --check
      - run: cargo clippy --all-targets --all-features
      - run: cargo test --all-features

  supply-chain:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: EmbarkStudios/cargo-deny-action@v2
```

- [ ] **Step 7: Vérifier que tout compile et passe**

Run: `cargo test --all-features`
Expected: PASS, un test `le_workspace_compile`.

Run: `cargo clippy --all-targets -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 8: Commit**

```bash
git add Cargo.toml Cargo.lock rust-toolchain.toml deny.toml .github/ crates/
git commit -m "build: set up cargo workspace and continuous integration

Add the sidvault-core crate skeleton, pin the toolchain to 1.82, and
wire up fmt, clippy, test and cargo-deny in CI.

The release profile uses panic = \"abort\" so that a crash can never
produce a memory dump containing vault keys."
```

---

### Task 2: Types d'erreur et types secrets

**Files:**
- Create: `crates/sidvault-core/src/error.rs`
- Create: `crates/sidvault-core/src/secret.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: rien
- Produces:
  - `Error` (enum), `Result<T> = core::result::Result<T, Error>`
  - `SecretBytes<const N: usize>` avec `new([u8; N]) -> Self`, `expose(&self) -> &[u8; N]`, `zeroed() -> Self`
  - `SecretVec` avec `new(Vec<u8>) -> Self`, `expose(&self) -> &[u8]`
  - `type Key = SecretBytes<32>`

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/secret.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_ne_revele_jamais_le_contenu() {
        let k = Key::new([0xAB; 32]);
        let rendu = format!("{k:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("ab"), "le contenu a fuité : {rendu}");
        assert!(!rendu.contains("171"), "le contenu a fuité : {rendu}");
    }

    #[test]
    fn expose_rend_les_octets_fournis() {
        let k = Key::new([7u8; 32]);
        assert_eq!(k.expose(), &[7u8; 32]);
    }

    #[test]
    fn zeroed_produit_des_octets_nuls() {
        assert_eq!(Key::zeroed().expose(), &[0u8; 32]);
    }

    #[test]
    fn secret_vec_masque_aussi_son_debug() {
        let v = SecretVec::new(vec![0xCD; 8]);
        let rendu = format!("{v:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("cd"), "le contenu a fuité : {rendu}");
        assert_eq!(v.expose(), &[0xCD; 8]);
    }

    #[test]
    fn egalite_en_temps_constant() {
        let a = Key::new([1u8; 32]);
        let b = Key::new([1u8; 32]);
        let c = Key::new([2u8; 32]);
        assert!(a == b);
        assert!(a != c);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core secret`
Expected: FAIL à la compilation — `secret` module not found.

- [ ] **Step 3: Écrire `error.rs`**

```rust
//! Type d'erreur unique de la crate.
//!
//! Les messages sont rédigés pour un lecteur humain, en français, et ne
//! contiennent jamais de donnée secrète (spec §8).

/// Erreurs produites par `sidvault-core`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Le fichier ne commence pas par le magic SidVault.
    #[error("ce fichier n'est pas un coffre SidVault")]
    BadMagic,

    /// La version de format est postérieure à celle prise en charge.
    #[error("version de format non prise en charge : {0}")]
    UnsupportedVersion(u16),

    /// Le fichier est tronqué, ou un champ structurel est incohérent.
    #[error("le fichier coffre est tronqué ou malformé")]
    Malformed,

    /// Un champ réservé du format ne vaut pas zéro.
    #[error("le fichier coffre contient un champ réservé non nul")]
    ReservedFieldSet,

    /// Aucun keyslot n'a pu être ouvert avec les facteurs fournis.
    #[error("aucun keyslot ne correspond aux facteurs fournis")]
    NoMatchingKeyslot,

    /// Une vérification d'authenticité AEAD a échoué.
    #[error("le fichier coffre a été modifié ou endommagé depuis la dernière ouverture")]
    IntegrityFailure,

    /// Les paramètres Argon2 sont hors des bornes admises.
    #[error("paramètres de dérivation invalides")]
    InvalidKdfParams,

    /// L'entrée demandée n'existe pas dans ce coffre.
    #[error("entrée introuvable")]
    EntryNotFound,

    /// Le nombre maximal de keyslots est atteint.
    #[error("le nombre maximal de keyslots est atteint")]
    TooManyKeyslots,

    /// Échec de sérialisation ou de désérialisation du contenu chiffré.
    #[error("le contenu du coffre n'a pas pu être interprété")]
    Serialization,

    /// Une clé de récupération saisie ne respecte pas le format attendu.
    #[error("la clé de récupération est mal formée")]
    MalformedRecoveryKey,

    /// Paramètre de génération incohérent (longueur nulle, jeu de caractères vide…).
    #[error("paramètres de génération invalides")]
    InvalidGeneratorParams,
}

/// Alias de résultat de la crate.
pub type Result<T> = core::result::Result<T, Error>;
```

- [ ] **Step 4: Écrire `secret.rs`**

```rust
//! Conteneurs de secrets : effacement à la destruction, `Debug` masqué,
//! comparaison en temps constant.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Tableau d'octets secret de taille fixe.
///
/// Efface son contenu à la destruction et refuse de le révéler via `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Prend possession des octets fournis.
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Construit un secret entièrement nul.
    pub fn zeroed() -> Self {
        Self([0u8; N])
    }

    /// Emprunte les octets. À n'appeler qu'au plus près de l'usage.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Emprunte les octets en écriture, pour un remplissage en place.
    pub fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> core::fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

/// Suite d'octets secrète de longueur variable.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    /// Prend possession des octets fournis.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Emprunte les octets.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Longueur en octets.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Indique si le secret est vide.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretVec({} octets, [REDACTED])", self.0.len())
    }
}

impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretVec {}

/// Clé symétrique de 256 bits.
pub type Key = SecretBytes<32>;
```

- [ ] **Step 5: Déclarer les modules**

Dans `crates/sidvault-core/src/lib.rs`, remplacer le module `tests` par :

```rust
pub mod error;
pub mod secret;

pub use error::{Error, Result};
pub use secret::{Key, SecretBytes, SecretVec};
```

- [ ] **Step 6: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 5 tests.

Run: `cargo clippy --all-targets -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add error type and zeroizing secret containers

SecretBytes and SecretVec zero their contents on drop, compare in
constant time, and render as [REDACTED] through Debug. Keeping secrets
out of logs is enforced by the type system rather than by developer
discipline."
```

---

### Task 3: Source d'aléa injectable

**Files:**
- Create: `crates/sidvault-core/src/rng.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: `Key`, `SecretBytes` (tâche 2)
- Produces:
  - `trait Rng { fn fill_bytes(&mut self, dest: &mut [u8]); }`
  - `OsRng` — implémentation système
  - `TestRng` — implémentation déterministe pour les tests, `TestRng::new(seed: u8)`
  - `fn random_key(rng: &mut impl Rng) -> Key`
  - `fn random_array<const N: usize>(rng: &mut impl Rng) -> [u8; N]`
  - `fn random_below(rng: &mut impl Rng, bound: u32) -> u32` — tirage uniforme sans biais

**Note de conception :** on définit un trait maison au lieu de dépendre de `rand`. Cela retire une dépendance (contrainte globale), rend tous les tests déterministes, et empêche structurellement qu'un code de production lise l'aléa autrement que par ce point unique.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/rng.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_rng_produit_des_octets_differents() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut a);
        OsRng.fill_bytes(&mut b);
        assert_ne!(a, b, "deux tirages identiques : CSPRNG suspect");
        assert_ne!(a, [0u8; 32], "tirage entièrement nul");
    }

    #[test]
    fn test_rng_est_reproductible() {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        TestRng::new(42).fill_bytes(&mut a);
        TestRng::new(42).fill_bytes(&mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn test_rng_change_avec_la_graine() {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        TestRng::new(1).fill_bytes(&mut a);
        TestRng::new(2).fill_bytes(&mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn random_below_reste_dans_les_bornes() {
        let mut rng = TestRng::new(3);
        for _ in 0..10_000 {
            assert!(random_below(&mut rng, 7) < 7);
        }
    }

    #[test]
    fn random_below_couvre_toutes_les_valeurs() {
        let mut rng = OsRng;
        let mut vus = [false; 6];
        for _ in 0..10_000 {
            vus[random_below(&mut rng, 6) as usize] = true;
        }
        assert!(vus.iter().all(|v| *v), "distribution incomplète : {vus:?}");
    }

    #[test]
    fn random_key_n_est_pas_nulle() {
        let k = random_key(&mut OsRng);
        assert_ne!(k.expose(), &[0u8; 32]);
    }

    #[test]
    fn le_seuil_de_rejet_laisse_un_multiple_exact_de_la_borne() {
        // L'ensemble accepté est [seuil, u32::MAX], soit 2^32 - seuil valeurs.
        // Pour que `% bound` soit uniforme, ce cardinal doit être un multiple
        // exact de `bound`.
        for bound in [1u32, 2, 3, 5, 6, 7, 10, 26, 62, 91, 7776, 0xFFFF, u32::MAX] {
            let seuil = bound.wrapping_neg() % bound;
            let cardinal = (1u64 << 32) - seuil as u64;
            assert_eq!(
                cardinal % bound as u64,
                0,
                "borne {bound} : {cardinal} valeurs acceptées, non multiple de {bound}"
            );
        }
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core rng`
Expected: FAIL à la compilation — `rng` module not found.

- [ ] **Step 3: Écrire `rng.rs`**

```rust
//! Source d'aléa, injectée partout où elle est nécessaire.
//!
//! `sidvault-core` ne lit jamais le CSPRNG système implicitement : toute
//! fonction ayant besoin d'aléa reçoit un `&mut impl Rng`. Les tests
//! peuvent donc être entièrement déterministes.

use crate::secret::Key;

/// Source d'octets aléatoires.
///
/// Le contrat se limite à remplir un tampon d'octets aléatoires ; il
/// n'implique aucune garantie de qualité cryptographique. Cette garantie,
/// quand elle existe, est documentée par l'implémentation concernée (voir
/// [`OsRng`]).
pub trait Rng {
    /// Remplit `dest` d'octets aléatoires.
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

/// Générateur du système d'exploitation, de qualité cryptographique.
pub struct OsRng;

impl Rng for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // Un CSPRNG système indisponible est une condition dont on ne peut
        // pas se relever sans produire des clés faibles : on abandonne.
        getrandom::getrandom(dest).expect("le CSPRNG du système est indisponible");
    }
}

/// Générateur déterministe réservé aux tests et au fuzzing.
///
/// Il s'agit d'un SplitMix64, un simple mélangeur de bits sans revue
/// cryptographique : suffisant pour produire des suites reproductibles et
/// bien réparties dans des tests, sans aucune prétention cryptographique.
/// Ne jamais l'utiliser en production.
pub struct TestRng {
    state: u64,
}

impl TestRng {
    /// Construit un générateur à partir d'une graine.
    pub fn new(seed: u8) -> Self {
        Self {
            state: 0x9E37_79B9_7F4A_7C15 ^ (seed as u64).wrapping_mul(0x1234_5678_9ABC_DEF1),
        }
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64.
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for morceau in dest.chunks_mut(8) {
            let bloc = self.next_u64().to_le_bytes();
            morceau.copy_from_slice(&bloc[..morceau.len()]);
        }
    }
}

/// Tire un tableau d'octets aléatoire de taille fixe.
pub fn random_array<const N: usize>(rng: &mut impl Rng) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}

/// Tire une clé symétrique de 256 bits.
pub fn random_key(rng: &mut impl Rng) -> Key {
    Key::new(random_array::<32>(rng))
}

/// Tire un entier uniformément réparti dans `0..bound`, sans biais modulo.
///
/// # Panics
///
/// Panique si `bound` vaut zéro.
pub fn random_below(rng: &mut impl Rng, bound: u32) -> u32 {
    assert!(bound > 0, "borne nulle");
    // On écarte les valeurs basses qui rendraient le modulo non uniforme.
    // `bound.wrapping_neg()` vaut 2^32 - bound, dont le reste modulo `bound`
    // est 2^32 mod bound : exactement le nombre de valeurs à rejeter pour que
    // l'ensemble accepté soit un multiple exact de `bound`.
    let seuil = bound.wrapping_neg() % bound;
    loop {
        let v = u32::from_le_bytes(random_array::<4>(rng));
        if v >= seuil {
            return v % bound;
        }
    }
}
```

- [ ] **Step 4: Déclarer le module**

Dans `lib.rs`, après `pub mod secret;` :

```rust
pub mod rng;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 12 tests.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add injectable randomness source

Randomness enters the crate through a single Rng trait rather than
being read implicitly from the OS. This removes the rand dependency,
makes every test deterministic, and leaves exactly one place where
production code can obtain entropy.

random_below uses rejection sampling so that the password generator
draws uniformly rather than with modulo bias."
```

---

### Task 4: Chiffrement authentifié XChaCha20-Poly1305

**Files:**
- Create: `crates/sidvault-core/src/crypto/mod.rs`
- Create: `crates/sidvault-core/src/crypto/aead.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: `Key`, `Error`, `Result` (tâche 2), `Rng`, `random_array` (tâche 3)
- Produces:
  - `pub const NONCE_LEN: usize = 24;`
  - `pub const TAG_LEN: usize = 16;`
  - `fn seal(key: &Key, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>`
  - `fn open(key: &Key, nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>`
  - `fn random_nonce(rng: &mut impl Rng) -> [u8; NONCE_LEN]`

**Note sur les vecteurs de référence :** la spec §9 impose de tester contre les vecteurs officiels afin de vérifier que la crate est *appelée* correctement. Pour XChaCha20-Poly1305 l'usage correct se réduit à trois propriétés — taille de clé, taille de nonce, et liaison effective de l'AAD — qui sont vérifiées ici par des tests de comportement. Les vecteurs de la primitive elle-même sont déjà couverts par la suite de tests amont de RustCrypto ; les rejouer ne testerait pas notre code. Les vecteurs de référence sont en revanche indispensables pour Argon2id (tâche 6), HKDF (tâche 5) et TOTP (tâche 15), où notre paramétrage est réellement susceptible d'être faux.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/crypto/aead.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{random_key, TestRng};

    fn fixture() -> (Key, [u8; NONCE_LEN], Vec<u8>, Vec<u8>) {
        let mut rng = TestRng::new(1);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        (key, nonce, b"en-tete-associee".to_vec(), b"mot de passe tres secret".to_vec())
    }

    #[test]
    fn aller_retour_restitue_le_clair() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        assert_ne!(chiffre, clair);
        assert_eq!(chiffre.len(), clair.len() + TAG_LEN);
        assert_eq!(open(&key, &nonce, &aad, &chiffre).unwrap(), clair);
    }

    #[test]
    fn un_octet_modifie_est_detecte() {
        let (key, nonce, aad, clair) = fixture();
        let mut chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        chiffre[0] ^= 0x01;
        assert_eq!(open(&key, &nonce, &aad, &chiffre), Err(Error::IntegrityFailure));
    }

    #[test]
    fn un_tag_modifie_est_detecte() {
        let (key, nonce, aad, clair) = fixture();
        let mut chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        let dernier = chiffre.len() - 1;
        chiffre[dernier] ^= 0x01;
        assert_eq!(open(&key, &nonce, &aad, &chiffre), Err(Error::IntegrityFailure));
    }

    #[test]
    fn un_aad_different_est_rejete() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        assert_eq!(
            open(&key, &nonce, b"autre-en-tete", &chiffre),
            Err(Error::IntegrityFailure),
            "l'AAD n'est pas réellement liée au texte chiffré"
        );
    }

    #[test]
    fn une_cle_differente_est_rejetee() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        let autre = random_key(&mut TestRng::new(99));
        assert_eq!(open(&autre, &nonce, &aad, &chiffre), Err(Error::IntegrityFailure));
    }

    #[test]
    fn un_nonce_different_est_rejete() {
        let (key, nonce, aad, clair) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &clair).unwrap();
        let mut autre = nonce;
        autre[0] ^= 0xFF;
        assert_eq!(open(&key, &autre, &aad, &chiffre), Err(Error::IntegrityFailure));
    }

    #[test]
    fn deux_nonces_donnent_deux_textes_chiffres() {
        let (key, nonce, aad, clair) = fixture();
        let mut autre = nonce;
        autre[23] ^= 0x01;
        assert_ne!(
            seal(&key, &nonce, &aad, &clair).unwrap(),
            seal(&key, &autre, &aad, &clair).unwrap()
        );
    }

    #[test]
    fn texte_chiffre_trop_court_est_rejete() {
        let (key, nonce, aad, _) = fixture();
        assert_eq!(open(&key, &nonce, &aad, &[0u8; 4]), Err(Error::IntegrityFailure));
        assert_eq!(open(&key, &nonce, &aad, &[]), Err(Error::IntegrityFailure));
    }

    #[test]
    fn clair_vide_est_accepte() {
        let (key, nonce, aad, _) = fixture();
        let chiffre = seal(&key, &nonce, &aad, &[]).unwrap();
        assert_eq!(chiffre.len(), TAG_LEN);
        assert_eq!(open(&key, &nonce, &aad, &chiffre).unwrap(), Vec::<u8>::new());
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core aead`
Expected: FAIL à la compilation — `crypto` module not found.

- [ ] **Step 3: Écrire `crypto/aead.rs`**

```rust
//! Chiffrement authentifié XChaCha20-Poly1305.
//!
//! Le nonce de 192 bits permet de tirer les nonces aléatoirement sans
//! risque de collision en pratique, ce qui supprime toute la classe de
//! bugs liée à la gestion d'un compteur de nonce (spec §4.4).

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};

use crate::error::{Error, Result};
use crate::rng::{random_array, Rng};
use crate::secret::Key;

/// Longueur d'un nonce XChaCha20, en octets.
pub const NONCE_LEN: usize = 24;

/// Longueur d'un tag Poly1305, en octets.
pub const TAG_LEN: usize = 16;

/// Tire un nonce aléatoire.
pub fn random_nonce(rng: &mut impl Rng) -> [u8; NONCE_LEN] {
    random_array::<NONCE_LEN>(rng)
}

/// Chiffre et authentifie `plaintext`, en liant `aad` au texte chiffré.
///
/// Le résultat fait `plaintext.len() + TAG_LEN` octets.
pub fn seal(key: &Key, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::IntegrityFailure)
}

/// Déchiffre et vérifie `ciphertext`.
///
/// Échoue avec [`Error::IntegrityFailure`] dès que la clé, le nonce, l'AAD
/// ou le texte chiffré ne correspondent pas — sans distinguer les cas, afin
/// de ne rien révéler à l'appelant.
pub fn open(key: &Key, nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| Error::IntegrityFailure)
}
```

- [ ] **Step 4: Écrire `crypto/mod.rs`**

```rust
//! Primitives cryptographiques.
//!
//! Ce module ne connaît que des octets et des clés : il n'importe jamais
//! `crate::model` ni `crate::vault`.

pub mod aead;
```

- [ ] **Step 5: Déclarer le module**

Dans `lib.rs`, après `pub mod error;` :

```rust
pub mod crypto;
```

- [ ] **Step 6: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 20 tests.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add XChaCha20-Poly1305 authenticated encryption

seal and open wrap the RustCrypto implementation with the crate's own
Key and Error types. The 192-bit nonce lets nonces be drawn at random
without collision risk, removing the need for counter management.

Tests assert the properties our own usage can get wrong: that the AAD
is genuinely bound to the ciphertext, that a wrong key, nonce or tag is
rejected, and that decryption failures are indistinguishable from one
another."
```

---

### Task 5: HKDF-SHA256 pour la clé de récupération

**Files:**
- Create: `crates/sidvault-core/src/crypto/kx.rs`
- Modify: `crates/sidvault-core/src/crypto/mod.rs`

**Interfaces:**
- Consumes: `Key`, `SecretBytes`, `Error`, `Result` (tâche 2)
- Produces:
  - `fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()>`
  - `fn derive_from_recovery_key(recovery: &SecretBytes<32>, salt: &[u8; 32]) -> Result<Key>`
  - `pub const RECOVERY_INFO: &[u8] = b"sidvault-recovery-v1";`

**Pourquoi HKDF et non Argon2 :** la clé de récupération est déjà un secret aléatoire de 256 bits (spec §4.4). Un KDF coûteux n'ajouterait aucune résistance — il n'y a rien à deviner — et rendrait seulement la récupération plus lente.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/crypto/kx.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    /// Décode une chaîne hexadécimale de test.
    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "chaîne hexadécimale de longueur impaire");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hexadécimal invalide"))
            .collect()
    }

    /// RFC 5869, appendice A.1 — cas de test 1, HKDF-SHA256.
    ///
    /// Ce vecteur vérifie que l'on appelle bien HKDF complet (extraction
    /// puis expansion) avec SHA-256, et que le sel et l'info sont
    /// réellement pris en compte. NE JAMAIS ajuster les constantes pour
    /// faire passer le test : c'est le code qui doit changer.
    #[test]
    fn rfc5869_cas_de_test_1() {
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let attendu = hex(concat!(
            "3cb25f25faacd57a90434f64d0362f2a",
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
            "34007208d5b887185865",
        ));
        assert_eq!(attendu.len(), 42);

        let mut obtenu = vec![0u8; 42];
        hkdf_sha256(&ikm, &salt, &info, &mut obtenu).unwrap();
        assert_eq!(obtenu, attendu);
    }

    #[test]
    fn un_sel_different_change_la_sortie() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        hkdf_sha256(b"ikm", b"sel-a", b"info", &mut a).unwrap();
        hkdf_sha256(b"ikm", b"sel-b", b"info", &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn une_info_differente_change_la_sortie() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        hkdf_sha256(b"ikm", b"sel", b"info-a", &mut a).unwrap();
        hkdf_sha256(b"ikm", b"sel", b"info-b", &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn derive_from_recovery_key_est_deterministe() {
        let recovery = SecretBytes::<32>::new([0x5A; 32]);
        let salt = [0x11u8; 32];
        assert_eq!(
            derive_from_recovery_key(&recovery, &salt).unwrap(),
            derive_from_recovery_key(&recovery, &salt).unwrap()
        );
    }

    #[test]
    fn derive_from_recovery_key_depend_de_la_cle_et_du_sel() {
        let a = SecretBytes::<32>::new([0x5A; 32]);
        let b = SecretBytes::<32>::new([0x5B; 32]);
        let sel1 = [0x11u8; 32];
        let sel2 = [0x22u8; 32];

        let k_a1 = derive_from_recovery_key(&a, &sel1).unwrap();
        let k_b1 = derive_from_recovery_key(&b, &sel1).unwrap();
        let k_a2 = derive_from_recovery_key(&a, &sel2).unwrap();

        assert_ne!(k_a1, k_b1, "la clé de récupération n'est pas prise en compte");
        assert_ne!(k_a1, k_a2, "le sel n'est pas pris en compte");
    }

    #[test]
    fn sortie_trop_longue_est_rejetee() {
        // HKDF-SHA256 plafonne à 255 * 32 = 8160 octets.
        let mut trop = vec![0u8; 8161];
        assert!(hkdf_sha256(b"ikm", b"sel", b"info", &mut trop).is_err());
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core kx`
Expected: FAIL à la compilation — `kx` module not found.

- [ ] **Step 3: Écrire `crypto/kx.rs`**

```rust
//! Dérivation HKDF-SHA256, utilisée pour la clé de récupération.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::secret::{Key, SecretBytes};

/// Étiquette de contexte de la dérivation de récupération.
///
/// Le suffixe de version permet de changer la dérivation dans un format
/// ultérieur sans ambiguïté.
pub const RECOVERY_INFO: &[u8] = b"sidvault-recovery-v1";

/// Applique HKDF-SHA256 (extraction puis expansion) et remplit `out`.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| Error::InvalidKdfParams)
}

/// Dérive la clé qui enveloppe la clé de coffre dans le keyslot de récupération.
///
/// La clé de récupération portant déjà 256 bits d'entropie, un KDF coûteux
/// serait sans effet : HKDF suffit et reste instantané (spec §4.4).
pub fn derive_from_recovery_key(recovery: &SecretBytes<32>, salt: &[u8; 32]) -> Result<Key> {
    let mut sortie = Key::zeroed();
    hkdf_sha256(recovery.expose(), salt, RECOVERY_INFO, sortie.expose_mut())?;
    Ok(sortie)
}
```

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-core/src/crypto/mod.rs` :

```rust
pub mod aead;
pub mod kx;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 26 tests. Le test `rfc5869_cas_de_test_1` doit passer du premier coup ; s'il échoue, l'implémentation est fausse, pas le vecteur.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add HKDF-SHA256 derivation for the recovery key

Checked against RFC 5869 test case 1. The recovery key already carries
256 bits of entropy, so an expensive KDF would add no resistance and
only slow recovery down; HKDF is the correct choice here."
```

---

### Task 6: Dérivation Argon2id et calibration des paramètres

**Files:**
- Create: `crates/sidvault-core/src/crypto/kdf.rs`
- Modify: `crates/sidvault-core/src/crypto/mod.rs`

**Interfaces:**
- Consumes: `Key`, `Error`, `Result` (tâche 2)
- Produces:
  - `struct Argon2Params { pub m_kib: u32, pub t: u32, pub p: u32 }`
  - `Argon2Params::validate(&self) -> Result<()>`
  - `Argon2Params::recommended(ram_budget_mib: u32) -> Argon2Params`
  - `fn derive_master_key(password: &[u8], salt: &[u8; 32], pepper: Option<&[u8]>, params: &Argon2Params) -> Result<Key>`
  - `fn calibrate(target_ms: u64, ram_budget_mib: u32, measure: impl FnMut(&Argon2Params) -> u64) -> Argon2Params`
  - Constantes de bornes : `M_KIB_MIN`, `M_KIB_MAX`, `T_MIN`, `T_MAX`, `P_MIN`, `P_MAX`

**Bornes retenues :** `m_kib` de 8 192 (8 Mio) à 4 194 304 (4 Gio) ; `t` de 1 à 16 ; `p` de 1 à 16. Un fichier déclarant des paramètres hors bornes est rejeté — c'est ce qui empêche un en-tête trafiqué de provoquer une allocation démesurée à l'ouverture.

**Sur la calibration :** mesurer une durée demanderait une horloge, interdite dans cette crate. `calibrate` reçoit donc une **fonction de mesure** en paramètre. `sidvault-agent` lui passera un vrai chronomètre ; les tests lui passent un modèle de coût synthétique, ce qui rend la calibration déterministe et vérifiable.

**Sur les vecteurs de référence :** la conformité de la primitive Argon2id à la RFC 9106 est déjà couverte en amont par la suite de tests de la crate `argon2` ; la rejouer ne testerait rien de notre code. Ce qui peut réellement être faux ici, c'est **notre paramétrage** — mauvaise variante (Argon2i ou Argon2d), mauvaise version, poivre oublié, longueur de sortie erronée. Les tests ci-dessous caractérisent exactement ces quatre points, en construisant les variantes concurrentes dans le test lui-même et en vérifiant que notre sortie en diffère. Rejouer le vecteur RFC 9106 directement contre notre API n'est de toute façon pas possible : ce vecteur utilise un sel de 16 octets et `m = 32 Kio`, alors que `derive_master_key` exige `salt: &[u8; 32]` et que `validate` plafonne la mémoire à `M_KIB_MIN = 8 192`. Le vecteur ne serait donc testable qu'en appelant `argon2::Argon2` directement, ce qui reviendrait à tester la dépendance, pas notre code.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/crypto/kdf.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, Params, Version};

    /// Paramètres volontairement minuscules : ces tests vérifient un
    /// paramétrage, pas une résistance.
    fn rapides() -> Argon2Params {
        Argon2Params { m_kib: 8192, t: 1, p: 1 }
    }

    #[test]
    fn derivation_deterministe_et_de_32_octets() {
        let p = rapides();
        let a = derive_master_key(b"motdepasse", &[1u8; 32], None, &p).unwrap();
        let b = derive_master_key(b"motdepasse", &[1u8; 32], None, &p).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.expose().len(), 32);
        assert_ne!(a.expose(), &[0u8; 32]);
    }

    #[test]
    fn le_poivre_est_reellement_pris_en_compte() {
        let p = rapides();
        let sans = derive_master_key(b"motdepasse", &[1u8; 32], None, &p).unwrap();
        let avec = derive_master_key(b"motdepasse", &[1u8; 32], Some(&[9u8; 32]), &p).unwrap();
        assert_ne!(sans, avec, "le fichier-clé n'est pas transmis à Argon2");

        let autre = derive_master_key(b"motdepasse", &[1u8; 32], Some(&[8u8; 32]), &p).unwrap();
        assert_ne!(avec, autre, "deux poivres différents donnent la même clé");
    }

    #[test]
    fn le_sel_et_le_mot_de_passe_sont_pris_en_compte() {
        let p = rapides();
        let base = derive_master_key(b"mdp", &[1u8; 32], None, &p).unwrap();
        assert_ne!(base, derive_master_key(b"mdp", &[2u8; 32], None, &p).unwrap());
        assert_ne!(base, derive_master_key(b"autre", &[1u8; 32], None, &p).unwrap());
    }

    #[test]
    fn les_parametres_sont_honores() {
        let base = derive_master_key(b"mdp", &[1u8; 32], None, &rapides()).unwrap();
        let m = Argon2Params { m_kib: 16384, t: 1, p: 1 };
        let t = Argon2Params { m_kib: 8192, t: 2, p: 1 };
        let par = Argon2Params { m_kib: 8192, t: 1, p: 2 };
        assert_ne!(base, derive_master_key(b"mdp", &[1u8; 32], None, &m).unwrap());
        assert_ne!(base, derive_master_key(b"mdp", &[1u8; 32], None, &t).unwrap());
        assert_ne!(base, derive_master_key(b"mdp", &[1u8; 32], None, &par).unwrap());
    }

    /// Vérifie que l'on utilise bien Argon2**id** en version 0x13, et pas
    /// une variante voisine. Les concurrents sont construits ici même.
    #[test]
    fn c_est_bien_argon2id_version_0x13() {
        let p = rapides();
        let notre = derive_master_key(b"mdp", &[1u8; 32], None, &p).unwrap();

        let cost = Params::new(p.m_kib, p.t, p.p, Some(32)).unwrap();
        let mut concurrent = [0u8; 32];

        for (algo, version, nom) in [
            (Algorithm::Argon2i, Version::V0x13, "Argon2i"),
            (Algorithm::Argon2d, Version::V0x13, "Argon2d"),
            (Algorithm::Argon2id, Version::V0x10, "Argon2id v0x10"),
        ] {
            Argon2::new(algo, version, cost.clone())
                .hash_password_into(b"mdp", &[1u8; 32], &mut concurrent)
                .unwrap();
            assert_ne!(
                notre.expose(),
                &concurrent,
                "la dérivation coïncide avec {nom} : mauvaise variante ou mauvaise version"
            );
        }
    }

    #[test]
    fn parametres_hors_bornes_rejetes() {
        for mauvais in [
            Argon2Params { m_kib: 1024, t: 1, p: 1 },
            Argon2Params { m_kib: 8_388_608, t: 1, p: 1 },
            Argon2Params { m_kib: 8192, t: 0, p: 1 },
            Argon2Params { m_kib: 8192, t: 17, p: 1 },
            Argon2Params { m_kib: 8192, t: 1, p: 0 },
            Argon2Params { m_kib: 8192, t: 1, p: 17 },
        ] {
            assert_eq!(mauvais.validate(), Err(Error::InvalidKdfParams), "{mauvais:?}");
            assert_eq!(
                derive_master_key(b"mdp", &[1u8; 32], None, &mauvais),
                Err(Error::InvalidKdfParams),
                "{mauvais:?} accepté par derive_master_key"
            );
        }
    }

    #[test]
    fn recommended_reste_dans_les_bornes() {
        for ram in [512u32, 2048, 8192, 65536] {
            let p = Argon2Params::recommended(ram);
            assert_eq!(p.validate(), Ok(()), "ram = {ram} Mio → {p:?}");
        }
    }

    /// Modèle de coût synthétique : une passe sur 1 Mio coûte 2 ms.
    fn cout_synthetique(p: &Argon2Params) -> u64 {
        (p.m_kib as u64 / 1024) * p.t as u64 * 2
    }

    #[test]
    fn calibrate_atteint_la_cible_sans_la_depasser() {
        let p = calibrate(1500, 1024, cout_synthetique);
        let cout = cout_synthetique(&p);
        assert_eq!(p.validate(), Ok(()));
        assert!(cout <= 1500, "cible dépassée : {cout} ms pour {p:?}");
        assert!(cout >= 750, "cible manquée de trop : {cout} ms pour {p:?}");
    }

    #[test]
    fn calibrate_privilegie_la_memoire_sur_les_passes() {
        // Avec un budget mémoire large, la mémoire doit être consommée
        // avant que le nombre de passes n'augmente (spec §4.4).
        let p = calibrate(4000, 4096, cout_synthetique);
        assert!(p.m_kib >= 524_288, "mémoire sous-utilisée : {p:?}");
    }

    #[test]
    fn calibrate_reste_valide_sur_machine_tres_lente() {
        // Une machine si lente que même le minimum dépasse la cible : on
        // renvoie tout de même des paramètres valides, jamais dégradés
        // sous le plancher.
        let p = calibrate(1, 4096, |_| 100_000);
        assert_eq!(p.validate(), Ok(()));
        assert!(p.m_kib >= M_KIB_MIN);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core kdf`
Expected: FAIL à la compilation — `kdf` module not found.

- [ ] **Step 3: Écrire `crypto/kdf.rs`**

```rust
//! Dérivation de la clé maîtresse par Argon2id.
//!
//! Le fichier-clé est passé en paramètre `secret` d'Argon2 — l'usage prévu
//! par la spécification pour un poivre (spec §4.4).

use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::{Error, Result};
use crate::secret::Key;

/// Mémoire minimale acceptée, en kibioctets (8 Mio).
pub const M_KIB_MIN: u32 = 8_192;
/// Mémoire maximale acceptée, en kibioctets (4 Gio).
pub const M_KIB_MAX: u32 = 4_194_304;
/// Nombre de passes minimal.
pub const T_MIN: u32 = 1;
/// Nombre de passes maximal.
pub const T_MAX: u32 = 16;
/// Parallélisme minimal.
pub const P_MIN: u32 = 1;
/// Parallélisme maximal.
pub const P_MAX: u32 = 16;

/// Plafond de mémoire retenu par la calibration : 1 Gio.
const M_KIB_PLAFOND_CALIBRATION: u32 = 1_048_576;

/// Paramètres de coût d'Argon2id, tels qu'inscrits dans l'en-tête du coffre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Mémoire en kibioctets.
    pub m_kib: u32,
    /// Nombre de passes.
    pub t: u32,
    /// Parallélisme.
    pub p: u32,
}

impl Argon2Params {
    /// Vérifie que les paramètres sont dans les bornes admises.
    ///
    /// Cette validation est appliquée à l'ouverture de tout fichier : elle
    /// plafonne l'allocation qu'un en-tête trafiqué peut réclamer, sans
    /// garantir qu'elle reste petite — la borne haute (4 Gio) est une marge
    /// d'interopérabilité délibérée, bien au-delà du 1 Gio que nous émettons
    /// nous-mêmes.
    pub fn validate(&self) -> Result<()> {
        let ok = (M_KIB_MIN..=M_KIB_MAX).contains(&self.m_kib)
            && (T_MIN..=T_MAX).contains(&self.t)
            && (P_MIN..=P_MAX).contains(&self.p);
        if ok {
            Ok(())
        } else {
            Err(Error::InvalidKdfParams)
        }
    }

    /// Point de départ raisonnable avant calibration, pour un budget mémoire donné.
    pub fn recommended(ram_budget_mib: u32) -> Self {
        let m_kib = (ram_budget_mib / 2)
            .saturating_mul(1024)
            .clamp(M_KIB_MIN, M_KIB_PLAFOND_CALIBRATION);
        Self { m_kib, t: 3, p: 4 }
    }
}

/// Dérive la clé maîtresse à partir du mot de passe et, le cas échéant, du poivre.
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; 32],
    pepper: Option<&[u8]>,
    params: &Argon2Params,
) -> Result<Key> {
    params.validate()?;

    let cost = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| Error::InvalidKdfParams)?;

    let argon = match pepper {
        Some(secret) => Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, cost)
            .map_err(|_| Error::InvalidKdfParams)?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, cost),
    };

    let mut sortie = Key::zeroed();
    argon
        .hash_password_into(password, salt, sortie.expose_mut())
        .map_err(|_| Error::InvalidKdfParams)?;
    Ok(sortie)
}

/// Choisit des paramètres atteignant `target_ms` sans le dépasser.
///
/// `measure` renvoie la durée observée, en millisecondes, pour un jeu de
/// paramètres donné. La mesure est fournie par l'appelant : cette crate
/// n'a pas accès à l'horloge.
///
/// La mémoire est augmentée en priorité — c'est elle qui pénalise une
/// attaque parallélisée — et le nombre de passes n'intervient que lorsque
/// le budget mémoire est épuisé (spec §4.4).
pub fn calibrate(
    target_ms: u64,
    ram_budget_mib: u32,
    mut measure: impl FnMut(&Argon2Params) -> u64,
) -> Argon2Params {
    let plafond = (ram_budget_mib / 2)
        .saturating_mul(1024)
        .clamp(M_KIB_MIN, M_KIB_PLAFOND_CALIBRATION);

    let mut retenu = Argon2Params { m_kib: M_KIB_MIN, t: T_MIN, p: 4 };

    // Phase 1 — doubler la mémoire tant que l'on reste sous la cible.
    while retenu.m_kib < plafond {
        let suivant = Argon2Params { m_kib: retenu.m_kib.saturating_mul(2).min(plafond), ..retenu };
        if measure(&suivant) > target_ms {
            break;
        }
        retenu = suivant;
    }

    // Phase 2 — le budget mémoire est épuisé : ajouter des passes.
    while retenu.t < T_MAX {
        let suivant = Argon2Params { t: retenu.t + 1, ..retenu };
        if measure(&suivant) > target_ms {
            break;
        }
        retenu = suivant;
    }

    debug_assert_eq!(retenu.validate(), Ok(()));
    retenu
}
```

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-core/src/crypto/mod.rs` :

```rust
pub mod aead;
pub mod kdf;
pub mod kx;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 36 tests.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add Argon2id derivation and cost calibration

The keyfile is passed as Argon2's secret parameter, the use the
specification intends for a pepper. Parameters are validated on every
read so a tampered header cannot trigger an oversized allocation.

Tests characterise what our own parameterisation can get wrong: they
build Argon2i, Argon2d and version 0x10 in the test itself and assert
our output differs from all three, and assert the pepper actually
reaches the primitive. RFC 9106 conformance of the primitive itself is
already covered upstream by the argon2 crate.

calibrate takes a measurement closure rather than reading a clock,
which keeps the crate free of I/O and makes calibration deterministic
under test. Memory is consumed before passes are added, since memory is
what penalises a parallel attacker."
```

---

### Task 7: Clé de récupération et son encodage transcriptible

**Files:**
- Create: `crates/sidvault-core/src/recovery.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: `SecretBytes`, `Error`, `Result` (tâche 2), `Rng`, `random_array` (tâche 3)
- Produces:
  - `type RecoveryKey = SecretBytes<32>`
  - `fn generate_recovery_key(rng: &mut impl Rng) -> RecoveryKey`
  - `fn encode_recovery_key(key: &RecoveryKey) -> String`
  - `fn parse_recovery_key(saisie: &str) -> Result<RecoveryKey>`

**Format de l'encodage.** La clé est recopiée à la main depuis un papier : le format doit tolérer les erreurs humaines et détecter les fautes de frappe. On encode `clé (32 octets) ‖ empreinte (3 octets)` en Base32 RFC 4648 sans remplissage, soit exactement **56 caractères**, présentés en **8 groupes de 7 séparés par des tirets**. L'empreinte est constituée des 3 premiers octets de SHA-256 de la clé : une faute de frappe est signalée immédiatement au lieu de produire silencieusement une clé fausse.

L'alphabet Base32 (`A`–`Z`, `2`–`7`) exclut les chiffres `0`, `1`, `8` et `9`, ce qui écarte les confusions les plus fréquentes avec `O`, `I`, `B` et `G`. L'analyse accepte les minuscules, les espaces et l'absence de tirets.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/recovery.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;

    #[test]
    fn encodage_fait_8_groupes_de_7() {
        let k = generate_recovery_key(&mut TestRng::new(1));
        let s = encode_recovery_key(&k);
        let groupes: Vec<&str> = s.split('-').collect();
        assert_eq!(groupes.len(), 8, "obtenu : {s}");
        assert!(groupes.iter().all(|g| g.len() == 7), "obtenu : {s}");
        assert_eq!(s.len(), 8 * 7 + 7);
    }

    #[test]
    fn alphabet_sans_caracteres_ambigus() {
        let k = generate_recovery_key(&mut TestRng::new(2));
        let s = encode_recovery_key(&k);
        for c in s.chars().filter(|c| *c != '-') {
            assert!(c.is_ascii_uppercase() || ('2'..='7').contains(&c), "caractère {c} dans {s}");
        }
    }

    #[test]
    fn aller_retour_restitue_la_cle() {
        for graine in 0..16u8 {
            let k = generate_recovery_key(&mut TestRng::new(graine));
            assert_eq!(parse_recovery_key(&encode_recovery_key(&k)).unwrap(), k);
        }
    }

    #[test]
    fn analyse_tolerante_a_la_casse_aux_espaces_et_aux_tirets() {
        let k = generate_recovery_key(&mut TestRng::new(3));
        let canonique = encode_recovery_key(&k);
        for variante in [
            canonique.to_lowercase(),
            canonique.replace('-', ""),
            canonique.replace('-', " "),
            format!("  {canonique}  "),
            canonique.replace('-', " - "),
        ] {
            assert_eq!(parse_recovery_key(&variante).unwrap(), k, "variante : {variante}");
        }
    }

    #[test]
    fn une_faute_de_frappe_est_detectee() {
        let k = generate_recovery_key(&mut TestRng::new(4));
        let s = encode_recovery_key(&k);
        let mut caracteres: Vec<char> = s.chars().collect();
        // Substitue le premier caractère alphanumérique par un autre.
        let position = caracteres.iter().position(|c| *c != '-').unwrap();
        caracteres[position] = if caracteres[position] == 'A' { 'B' } else { 'A' };
        let altere: String = caracteres.into_iter().collect();
        assert_eq!(
            parse_recovery_key(&altere),
            Err(Error::MalformedRecoveryKey),
            "faute de frappe non détectée : {altere}"
        );
    }

    #[test]
    fn saisies_invalides_rejetees() {
        for mauvaise in ["", "trop-court", "!!!!", &"A".repeat(56), &"A".repeat(200)] {
            assert_eq!(
                parse_recovery_key(mauvaise),
                Err(Error::MalformedRecoveryKey),
                "accepté à tort : {mauvaise}"
            );
        }
    }

    #[test]
    fn deux_cles_generees_different() {
        let a = generate_recovery_key(&mut TestRng::new(5));
        let b = generate_recovery_key(&mut TestRng::new(6));
        assert_ne!(a, b);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core recovery`
Expected: FAIL à la compilation — `recovery` module not found.

- [ ] **Step 3: Écrire `recovery.rs`**

```rust
//! Clé de récupération et son encodage destiné au kit papier (spec §4.8).
//!
//! La clé ouvre le coffre **à elle seule** : sa sécurité tient entièrement
//! à ses 256 bits d'entropie et à son rangement physique hors ligne.

use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::rng::{random_array, Rng};
use crate::secret::SecretBytes;

/// Clé de récupération de 256 bits.
pub type RecoveryKey = SecretBytes<32>;

/// Nombre d'octets d'empreinte ajoutés pour détecter les fautes de frappe.
const CHECKSUM_LEN: usize = 3;
/// Nombre de caractères par groupe dans la présentation.
const TAILLE_GROUPE: usize = 7;
/// Nombre total de caractères Base32, hors tirets.
const CARACTERES: usize = 56;

/// Tire une clé de récupération aléatoire.
pub fn generate_recovery_key(rng: &mut impl Rng) -> RecoveryKey {
    RecoveryKey::new(random_array::<32>(rng))
}

fn empreinte(key: &RecoveryKey) -> [u8; CHECKSUM_LEN] {
    let condense = Sha256::digest(key.expose());
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&condense[..CHECKSUM_LEN]);
    out
}

/// Encode la clé pour impression : 8 groupes de 7 caractères séparés par des tirets.
pub fn encode_recovery_key(key: &RecoveryKey) -> String {
    let mut charge = Vec::with_capacity(32 + CHECKSUM_LEN);
    charge.extend_from_slice(key.expose());
    charge.extend_from_slice(&empreinte(key));

    let brut = BASE32_NOPAD.encode(&charge);
    debug_assert_eq!(brut.len(), CARACTERES);

    brut.as_bytes()
        .chunks(TAILLE_GROUPE)
        .map(|c| core::str::from_utf8(c).expect("Base32 est de l'ASCII"))
        .collect::<Vec<_>>()
        .join("-")
}

/// Analyse une clé recopiée à la main.
///
/// Tolère les minuscules, les espaces et l'absence de tirets. Rejette toute
/// saisie dont l'empreinte ne correspond pas — une faute de frappe est
/// signalée plutôt que de produire silencieusement une clé fausse.
pub fn parse_recovery_key(saisie: &str) -> Result<RecoveryKey> {
    let normalise: String = saisie
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if normalise.len() != CARACTERES {
        return Err(Error::MalformedRecoveryKey);
    }

    let charge = BASE32_NOPAD
        .decode(normalise.as_bytes())
        .map_err(|_| Error::MalformedRecoveryKey)?;

    if charge.len() != 32 + CHECKSUM_LEN {
        return Err(Error::MalformedRecoveryKey);
    }

    let mut octets = [0u8; 32];
    octets.copy_from_slice(&charge[..32]);
    let key = RecoveryKey::new(octets);

    if empreinte(&key) != charge[32..] {
        return Err(Error::MalformedRecoveryKey);
    }
    Ok(key)
}
```

- [ ] **Step 4: Déclarer le module**

Dans `lib.rs`, après `pub mod rng;` :

```rust
pub mod recovery;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 43 tests.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add recovery key generation and transcribable encoding

The key is printed on paper and copied back by hand, so the encoding
carries a three-byte checksum: a typo is reported instead of silently
yielding a wrong key. Parsing accepts lowercase, spaces and missing
dashes.

The Base32 alphabet excludes 0, 1, 8 and 9, which removes the most
common confusions with O, I, B and G."
```

---

### Task 8: Modèle de données

**Files:**
- Create: `crates/sidvault-core/src/model/ids.rs`
- Create: `crates/sidvault-core/src/model/entry.rs`
- Create: `crates/sidvault-core/src/model/mod.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: `Rng`, `random_array` (tâche 3)
- Produces:
  - `struct EntryId([u8; 16])` avec `generate(rng)`, `as_bytes() -> &[u8; 16]`, `from_bytes([u8; 16])`
  - `struct VaultId([u8; 32])` avec `generate(rng)`, `as_bytes()`, `from_bytes`
  - `enum EntryKind { Login, SecureNote }`
  - `struct EntryMeta { id, kind, title, urls, username, folder, tags, created_at, updated_at }`
  - `struct EntrySecret { password: Option<String>, note: Option<String>, totp: Option<TotpConfig> }`
  - `struct TotpConfig { secret: Vec<u8>, digits: u8, period_secs: u32, algorithm: TotpAlgorithm }`
  - `enum TotpAlgorithm { Sha1, Sha256, Sha512 }`

**Séparation métadonnées / secret.** `EntryMeta` va dans l'index, déchiffré en bloc à l'ouverture ; `EntrySecret` est chiffré entrée par entrée et n'est déchiffré qu'à la demande (spec §4.5).

`username` est placé dans les **métadonnées** et non dans le secret. C'est un arbitrage délibéré : l'extension doit pouvoir afficher « lequel de vos trois comptes sur ce site ? » sans réclamer de secret, ce que la règle du protocole (spec §5.1) interdirait autrement. Le nom d'utilisateur reste chiffré au repos comme le reste de l'index ; il est simplement exposé aux clients par `ListEntries`, contrairement au mot de passe.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/model/entry.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;

    fn exemple() -> (EntryMeta, EntrySecret) {
        let mut rng = TestRng::new(1);
        let meta = EntryMeta {
            id: EntryId::generate(&mut rng),
            kind: EntryKind::Login,
            title: "Banque".to_owned(),
            urls: vec!["https://banque.example".to_owned()],
            username: Some("chris".to_owned()),
            folder: Some("Finance".to_owned()),
            tags: vec!["important".to_owned()],
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_000,
        };
        let secret = EntrySecret {
            password: Some("correct-cheval-batterie-agrafe".to_owned()),
            note: None,
            totp: Some(TotpConfig {
                secret: b"12345678901234567890".to_vec(),
                digits: 6,
                period_secs: 30,
                algorithm: TotpAlgorithm::Sha1,
            }),
        };
        (meta, secret)
    }

    #[test]
    fn metadonnees_font_un_aller_retour_cbor() {
        let (meta, _) = exemple();
        let mut octets = Vec::new();
        ciborium::into_writer(&meta, &mut octets).unwrap();
        let relu: EntryMeta = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(relu, meta);
    }

    #[test]
    fn secret_fait_un_aller_retour_cbor() {
        let (_, secret) = exemple();
        let mut octets = Vec::new();
        ciborium::into_writer(&secret, &mut octets).unwrap();
        let relu: EntrySecret = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(relu, secret);
    }

    #[test]
    fn debug_du_secret_ne_revele_rien() {
        let (_, secret) = exemple();
        let rendu = format!("{secret:?}");
        assert!(rendu.contains("REDACTED"), "rendu : {rendu}");
        assert!(!rendu.contains("cheval"), "le mot de passe a fuité : {rendu}");
        assert!(!rendu.contains("1234567890"), "le secret TOTP a fuité : {rendu}");
    }

    #[test]
    fn debug_des_metadonnees_reste_lisible() {
        // Les métadonnées ne sont pas des secrets : leur Debug doit rester
        // exploitable pour le diagnostic.
        let (meta, _) = exemple();
        let rendu = format!("{meta:?}");
        assert!(rendu.contains("Banque"), "rendu : {rendu}");
    }

    #[test]
    fn identifiants_generes_sont_distincts() {
        let mut rng = TestRng::new(7);
        let a = EntryId::generate(&mut rng);
        let b = EntryId::generate(&mut rng);
        assert_ne!(a, b);
        assert_eq!(a.as_bytes().len(), 16);
    }

    #[test]
    fn identifiants_font_un_aller_retour_binaire() {
        let mut rng = TestRng::new(8);
        let id = EntryId::generate(&mut rng);
        assert_eq!(EntryId::from_bytes(*id.as_bytes()), id);

        let vid = VaultId::generate(&mut rng);
        assert_eq!(VaultId::from_bytes(*vid.as_bytes()), vid);
        assert_eq!(vid.as_bytes().len(), 32);
    }

    #[test]
    fn le_secret_est_efface_a_la_destruction() {
        // On vérifie que le type porte bien ZeroizeOnDrop : sans lui, ce
        // code ne compilerait pas.
        fn exige_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let (_, secret) = exemple();
        exige_zeroize_on_drop(&secret);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core model`
Expected: FAIL à la compilation — `model` module not found.

- [ ] **Step 3: Écrire `model/ids.rs`**

```rust
//! Identifiants opaques du modèle.

use serde::{Deserialize, Serialize};

use crate::rng::{random_array, Rng};

/// Identifiant d'une entrée : 128 bits aléatoires.
///
/// Opaque et sans structure : il ne révèle ni l'ordre de création, ni la
/// date, ni le nombre d'entrées du coffre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntryId([u8; 16]);

impl EntryId {
    /// Tire un identifiant aléatoire.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self(random_array::<16>(rng))
    }

    /// Reconstruit un identifiant à partir de ses octets.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Emprunte les octets de l'identifiant.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Identifiant d'un coffre : 256 bits aléatoires, immuables pour sa durée de vie.
///
/// Il entre dans les données associées de toutes les opérations AEAD du
/// fichier, ce qui lie chaque texte chiffré à ce coffre précis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VaultId([u8; 32]);

impl VaultId {
    /// Tire un identifiant de coffre aléatoire.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self(random_array::<32>(rng))
    }

    /// Reconstruit un identifiant à partir de ses octets.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Emprunte les octets de l'identifiant.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
```

- [ ] **Step 4: Écrire `model/entry.rs`**

```rust
//! Entrées du coffre : métadonnées indexées et corps secret.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use super::ids::{EntryId, VaultId};

/// Nature d'une entrée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    /// Identifiant de connexion à un site ou service.
    Login,
    /// Note sécurisée libre.
    SecureNote,
}

/// Métadonnées d'une entrée : ce qui vit dans l'index.
///
/// L'index est déchiffré en bloc à l'ouverture du coffre, la recherche
/// instantanée l'exigeant. Ces champs sont donc en mémoire dès le
/// déverrouillage — aucun secret ne doit y figurer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMeta {
    /// Identifiant stable de l'entrée.
    pub id: EntryId,
    /// Nature de l'entrée.
    pub kind: EntryKind,
    /// Titre affiché.
    pub title: String,
    /// URLs associées, servant à la correspondance d'origine.
    pub urls: Vec<String>,
    /// Nom d'utilisateur, exposé aux clients pour départager plusieurs
    /// comptes sur un même site sans révéler de secret.
    pub username: Option<String>,
    /// Dossier de rangement.
    pub folder: Option<String>,
    /// Étiquettes libres.
    pub tags: Vec<String>,
    /// Date de création, en millisecondes Unix, fournie par l'appelant.
    pub created_at: i64,
    /// Date de dernière modification, en millisecondes Unix.
    pub updated_at: i64,
}

/// Fonction de condensation d'un générateur TOTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    /// SHA-1, valeur par défaut de la RFC 6238 et de tous les émetteurs courants.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

/// Paramètres d'un générateur TOTP.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    /// Secret partagé, déjà décodé depuis sa représentation Base32.
    pub secret: Vec<u8>,
    /// Nombre de chiffres du code, 6 ou 8.
    #[zeroize(skip)]
    pub digits: u8,
    /// Durée d'un pas, en secondes, généralement 30.
    #[zeroize(skip)]
    pub period_secs: u32,
    /// Fonction de condensation.
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
}

impl core::fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Corps secret d'une entrée : chiffré individuellement, déchiffré à la demande.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EntrySecret {
    /// Mot de passe, pour une entrée de type `Login`.
    pub password: Option<String>,
    /// Contenu libre, pour une entrée de type `SecureNote`.
    pub note: Option<String>,
    /// Générateur TOTP associé.
    pub totp: Option<TotpConfig>,
}

impl core::fmt::Debug for EntrySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntrySecret")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("note", &self.note.as_ref().map(|_| "[REDACTED]"))
            .field("totp", &self.totp)
            .finish()
    }
}
```

- [ ] **Step 5: Écrire `model/mod.rs` et déclarer le module**

`crates/sidvault-core/src/model/mod.rs` :

```rust
//! Modèle de données du coffre.
//!
//! Ce module ne connaît ni cryptographie ni disposition binaire : il ne
//! décrit que des données.

pub mod entry;
pub mod ids;

pub use entry::{EntryKind, EntryMeta, EntrySecret, TotpAlgorithm, TotpConfig};
pub use ids::{EntryId, VaultId};
```

Dans `lib.rs`, après `pub mod error;` :

```rust
pub mod model;
```

- [ ] **Step 6: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 50 tests.

Run: `cargo clippy --all-targets -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add the vault data model

EntryMeta lives in the index, decrypted as one block on unlock because
instant search requires it. EntrySecret is encrypted per entry and
decrypted only on demand, which limits what a memory dump of an
unlocked agent can yield.

The username sits in the metadata rather than the secret, deliberately:
the extension must be able to ask which of several accounts on a site
the user means without requesting a secret. It stays encrypted at rest
like the rest of the index.

Entry and vault identifiers are opaque random values, revealing neither
creation order nor entry count."
```

---

### Task 9: Keyslots — enveloppe et désenveloppe de la clé de coffre

**Files:**
- Create: `crates/sidvault-core/src/keyslot.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

> **Précision par rapport au tableau de structure :** `keyslot.rs` porte aussi le codec de son propre enregistrement de 128 octets. `vault/header.rs` (tâche 10) ne gère que le préfixe de 72 octets, le calcul de `AAD_CORE` et l'assemblage. Chaque type sérialise ainsi sa propre disposition binaire.

**Interfaces:**
- Consumes: `Key`, `Error`, `Result` (t2), `Rng`, `random_array` (t3), `aead::{seal, open, random_nonce, NONCE_LEN}` (t4), `derive_from_recovery_key` (t5), `Argon2Params`, `derive_master_key` (t6), `RecoveryKey` (t7)
- Produces:
  - `enum KeyslotKind { PasswordKeyfile, Recovery, Machine }` avec `as_u8()`, `from_u8(u8) -> Result<Self>`
  - `enum Credentials<'a> { PasswordKeyfile { password: &'a [u8], keyfile: &'a [u8] }, Recovery { key: &'a RecoveryKey }, Machine { password: &'a [u8], machine_secret: &'a [u8] } }`
  - `struct Keyslot { kind, argon2: Option<Argon2Params>, salt: [u8; 32], nonce: [u8; NONCE_LEN], wrapped: [u8; 48], label_id: u64 }`
  - `pub const KEYSLOT_RECORD_LEN: usize = 128;`
  - `pub const MAX_KEYSLOTS: usize = 32;`
  - `Keyslot::create(credentials: &Credentials, vault_key: &Key, argon2: Argon2Params, label_id: u64, aad_core: &[u8], rng: &mut impl Rng) -> Result<Keyslot>`
  - `Keyslot::unwrap_vault_key(&self, credentials: &Credentials, aad_core: &[u8]) -> Result<Key>`
  - `Keyslot::to_record(&self) -> [u8; KEYSLOT_RECORD_LEN]`
  - `Keyslot::from_record(record: &[u8; KEYSLOT_RECORD_LEN]) -> Result<Keyslot>`
  - `Keyslot::aad(&self, aad_core: &[u8]) -> Vec<u8>`

**La propriété de sécurité centrale de cette tâche.** L'AAD d'un keyslot vaut `AAD_CORE ‖ octets 0..72 de son enregistrement`, ce qui couvre `kind`, les trois paramètres Argon2, le sel et le nonce. Falsifier `argon2_m_kib` pour ramener la dérivation à un coût dérisoire rend donc le désenveloppement impossible. C'est ce qui réalise concrètement l'objectif de la spec §4.5 : **on ne peut pas affaiblir les paramètres de dérivation d'un coffre volé.**

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/keyslot.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::generate_recovery_key;
    use crate::rng::{random_key, TestRng};

    const AAD: &[u8] = b"aad-core-de-test-42-octets-simules-ici----";

    fn params() -> Argon2Params {
        Argon2Params { m_kib: 8192, t: 1, p: 1 }
    }

    #[test]
    fn aller_retour_mot_de_passe_et_fichier_cle() {
        let mut rng = TestRng::new(1);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] };

        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        assert_eq!(slot.kind, KeyslotKind::PasswordKeyfile);
        assert_eq!(slot.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn aller_retour_recuperation() {
        let mut rng = TestRng::new(2);
        let vault_key = random_key(&mut rng);
        let cle = generate_recovery_key(&mut rng);
        let creds = Credentials::Recovery { key: &cle };

        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        assert_eq!(slot.kind, KeyslotKind::Recovery);
        assert!(slot.argon2.is_none(), "un slot de récupération n'a pas de paramètres Argon2");
        assert_eq!(slot.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn aller_retour_machine() {
        let mut rng = TestRng::new(3);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::Machine { password: b"mdp", machine_secret: &[0xAB; 32] };

        let slot = Keyslot::create(&creds, &vault_key, params(), 77, AAD, &mut rng).unwrap();
        assert_eq!(slot.kind, KeyslotKind::Machine);
        assert_eq!(slot.label_id, 77);
        assert_eq!(slot.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn le_fichier_cle_est_indispensable() {
        let mut rng = TestRng::new(4);
        let vault_key = random_key(&mut rng);
        let bon = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] };
        let slot = Keyslot::create(&bon, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        let mauvais = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[8u8; 32] };
        assert_eq!(
            slot.unwrap_vault_key(&mauvais, AAD),
            Err(Error::IntegrityFailure),
            "un fichier-clé erroné ouvre le slot"
        );
    }

    #[test]
    fn le_mot_de_passe_est_indispensable() {
        let mut rng = TestRng::new(5);
        let vault_key = random_key(&mut rng);
        let bon = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] };
        let slot = Keyslot::create(&bon, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        let mauvais = Credentials::PasswordKeyfile { password: b"autre", keyfile: &[7u8; 32] };
        assert_eq!(slot.unwrap_vault_key(&mauvais, AAD), Err(Error::IntegrityFailure));
    }

    #[test]
    fn le_secret_machine_est_indispensable() {
        let mut rng = TestRng::new(6);
        let vault_key = random_key(&mut rng);
        let bon = Credentials::Machine { password: b"mdp", machine_secret: &[0xAB; 32] };
        let slot = Keyslot::create(&bon, &vault_key, params(), 1, AAD, &mut rng).unwrap();

        let autre_machine = Credentials::Machine { password: b"mdp", machine_secret: &[0xCD; 32] };
        assert_eq!(
            slot.unwrap_vault_key(&autre_machine, AAD),
            Err(Error::IntegrityFailure),
            "le slot machine s'ouvre sur une autre machine"
        );
    }

    #[test]
    fn un_type_de_facteur_ne_peut_pas_en_ouvrir_un_autre() {
        let mut rng = TestRng::new(7);
        let vault_key = random_key(&mut rng);
        let cle = generate_recovery_key(&mut rng);

        let slot_mdp = Keyslot::create(
            &Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] },
            &vault_key, params(), 0, AAD, &mut rng,
        ).unwrap();

        assert_eq!(
            slot_mdp.unwrap_vault_key(&Credentials::Recovery { key: &cle }, AAD),
            Err(Error::NoMatchingKeyslot)
        );
    }

    /// Propriété de sécurité centrale : affaiblir les paramètres Argon2
    /// d'un coffre volé casse le déchiffrement (spec §4.5).
    #[test]
    fn affaiblir_les_parametres_argon2_casse_le_slot() {
        let mut rng = TestRng::new(8);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] };
        let slot = Keyslot::create(&creds, &vault_key, Argon2Params { m_kib: 16384, t: 2, p: 1 },
                                   0, AAD, &mut rng).unwrap();

        let mut affaibli = slot.clone();
        affaibli.argon2 = Some(Argon2Params { m_kib: 8192, t: 1, p: 1 });
        assert_eq!(
            affaibli.unwrap_vault_key(&creds, AAD),
            Err(Error::IntegrityFailure),
            "les paramètres Argon2 ne sont pas liés au texte chiffré"
        );
    }

    #[test]
    fn modifier_le_sel_casse_le_slot() {
        let mut rng = TestRng::new(9);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] };
        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        let mut altere = slot.clone();
        altere.salt[0] ^= 0x01;
        assert_eq!(altere.unwrap_vault_key(&creds, AAD), Err(Error::IntegrityFailure));
    }

    #[test]
    fn un_aad_core_different_casse_le_slot() {
        let mut rng = TestRng::new(10);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] };
        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        assert_eq!(
            slot.unwrap_vault_key(&creds, b"un-autre-coffre-entierement-different-4242"),
            Err(Error::IntegrityFailure),
            "le slot n'est pas lié à son coffre"
        );
    }

    #[test]
    fn deux_slots_du_meme_facteur_ont_des_sels_distincts() {
        let mut rng = TestRng::new(11);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] };
        let a = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        let b = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.wrapped, b.wrapped);
    }

    #[test]
    fn enregistrement_fait_un_aller_retour_binaire() {
        let mut rng = TestRng::new(12);
        let vault_key = random_key(&mut rng);
        for creds in [
            Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] },
            Credentials::Machine { password: b"mdp", machine_secret: &[0xAB; 32] },
        ] {
            let slot = Keyslot::create(&creds, &vault_key, params(), 5, AAD, &mut rng).unwrap();
            let record = slot.to_record();
            assert_eq!(record.len(), KEYSLOT_RECORD_LEN);
            assert_eq!(Keyslot::from_record(&record).unwrap(), slot);
        }
    }

    #[test]
    fn enregistrement_de_recuperation_fait_un_aller_retour() {
        let mut rng = TestRng::new(13);
        let vault_key = random_key(&mut rng);
        let cle = generate_recovery_key(&mut rng);
        let slot = Keyslot::create(&Credentials::Recovery { key: &cle }, &vault_key,
                                   params(), 0, AAD, &mut rng).unwrap();
        let relu = Keyslot::from_record(&slot.to_record()).unwrap();
        assert_eq!(relu, slot);
        assert!(relu.argon2.is_none());
        assert_eq!(relu.unwrap_vault_key(&Credentials::Recovery { key: &cle }, AAD).unwrap(),
                   vault_key);
    }

    #[test]
    fn enregistrement_invalide_rejete() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];

        // Type inconnu.
        record[0] = 9;
        assert_eq!(Keyslot::from_record(&record), Err(Error::Malformed));

        // Champ réservé non nul.
        record[0] = 0;
        record[1] = 1;
        assert_eq!(Keyslot::from_record(&record), Err(Error::ReservedFieldSet));

        // Paramètres Argon2 hors bornes sur un slot qui en exige.
        record[1] = 0;
        assert_eq!(Keyslot::from_record(&record), Err(Error::InvalidKdfParams));
    }

    #[test]
    fn un_slot_de_recuperation_refuse_des_parametres_argon2() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];
        record[0] = KeyslotKind::Recovery.as_u8();
        record[4..8].copy_from_slice(&8192u32.to_le_bytes());
        assert_eq!(Keyslot::from_record(&record), Err(Error::Malformed));
    }

    #[test]
    fn un_slot_non_machine_refuse_un_label_id() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];
        record[0] = KeyslotKind::PasswordKeyfile.as_u8();
        record[4..8].copy_from_slice(&8192u32.to_le_bytes());
        record[8..12].copy_from_slice(&1u32.to_le_bytes());
        record[12..16].copy_from_slice(&1u32.to_le_bytes());
        record[120] = 1;
        assert_eq!(Keyslot::from_record(&record), Err(Error::Malformed));
    }

    #[test]
    fn la_disposition_binaire_est_figee() {
        let mut rng = TestRng::new(20);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::Machine { password: b"mdp", machine_secret: &[0xAB; 32] };
        let slot = Keyslot::create(&creds, &vault_key, params(), 0x0102_0304_0506_0708,
                                   AAD, &mut rng).unwrap();
        let r = slot.to_record();

        assert_eq!(r[0], KeyslotKind::Machine.as_u8(), "kind hors position 0");
        assert_eq!(&r[1..4], &[0u8; 3], "octets réservés non nuls");
        assert_eq!(u32::from_le_bytes(r[4..8].try_into().unwrap()), 8192, "m_kib hors position 4");
        assert_eq!(u32::from_le_bytes(r[8..12].try_into().unwrap()), 1, "t hors position 8");
        assert_eq!(u32::from_le_bytes(r[12..16].try_into().unwrap()), 1, "p hors position 12");
        assert_eq!(&r[16..48], &slot.salt, "sel hors position 16");
        assert_eq!(&r[48..72], &slot.nonce, "nonce hors position 48");
        assert_eq!(&r[72..120], &slot.wrapped, "wrapped hors position 72");
        assert_eq!(
            u64::from_le_bytes(r[120..128].try_into().unwrap()),
            0x0102_0304_0506_0708,
            "label_id hors position 120 ou mauvais boutisme"
        );
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core keyslot`
Expected: FAIL à la compilation — `keyslot` module not found.

- [ ] **Step 3: Écrire `keyslot.rs`**

```rust
//! Keyslots : la clé de coffre, enveloppée une fois par méthode de
//! déverrouillage (spec §4.2).
//!
//! Ce mécanisme est calqué sur LUKS. Il permet de changer le mot de passe
//! maître sans réchiffrer le coffre, d'ouvrir le coffre par une clé de
//! récupération sans affaiblir les autres facteurs, et d'enrôler une
//! machine en ajoutant simplement un slot.

use zeroize::Zeroize;

use crate::crypto::aead::{open, random_nonce, seal, NONCE_LEN, TAG_LEN};
use crate::crypto::kdf::{derive_master_key, Argon2Params};
use crate::crypto::kx::derive_from_recovery_key;
use crate::error::{Error, Result};
use crate::recovery::RecoveryKey;
use crate::rng::{random_array, Rng};
use crate::secret::Key;

/// Taille d'un enregistrement de keyslot dans le fichier, en octets.
pub const KEYSLOT_RECORD_LEN: usize = 128;

/// Longueur de la clé de coffre enveloppée : 32 octets de clé, 16 de tag.
pub const WRAPPED_LEN: usize = 48;

/// Nombre maximal de keyslots dans un coffre.
pub const MAX_KEYSLOTS: usize = 32;

/// Longueur du préfixe d'enregistrement entrant dans les données associées.
const AAD_RECORD_PREFIX: usize = 72;

// La disposition binaire fige ces tailles : un changement d'AEAD doit
// échouer à la compilation, pas produire une panique à l'exécution.
const _: () = assert!(NONCE_LEN == 24);
const _: () = assert!(WRAPPED_LEN == 32 + TAG_LEN);

/// Méthode de déverrouillage portée par un keyslot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyslotKind {
    /// Mot de passe maître combiné au fichier-clé. Obligatoire sur toute
    /// machine non enrôlée.
    PasswordKeyfile,
    /// Clé de récupération du kit papier. Ouvre le coffre à elle seule.
    Recovery,
    /// Mot de passe maître combiné au secret scellé par le TPM d'une machine.
    Machine,
}

impl KeyslotKind {
    /// Code de ce type dans le format de fichier.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::PasswordKeyfile => 0,
            Self::Recovery => 1,
            Self::Machine => 2,
        }
    }

    /// Décode un type depuis le format de fichier.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::PasswordKeyfile),
            1 => Ok(Self::Recovery),
            2 => Ok(Self::Machine),
            _ => Err(Error::Malformed),
        }
    }

    /// Indique si ce type dérive sa clé par Argon2id.
    fn utilise_argon2(self) -> bool {
        !matches!(self, Self::Recovery)
    }
}

/// Facteurs présentés pour ouvrir un keyslot.
pub enum Credentials<'a> {
    /// Mot de passe maître et fichier-clé.
    PasswordKeyfile {
        /// Mot de passe maître, en octets UTF-8.
        password: &'a [u8],
        /// Contenu du fichier-clé.
        keyfile: &'a [u8],
    },
    /// Clé de récupération seule.
    Recovery {
        /// Clé issue du kit papier.
        key: &'a RecoveryKey,
    },
    /// Mot de passe maître et secret de machine fourni par le TPM.
    Machine {
        /// Mot de passe maître, en octets UTF-8.
        password: &'a [u8],
        /// Secret non exportable descellé par Windows Hello.
        machine_secret: &'a [u8],
    },
}

impl Credentials<'_> {
    /// Type de keyslot que ces facteurs peuvent ouvrir.
    pub fn kind(&self) -> KeyslotKind {
        match self {
            Self::PasswordKeyfile { .. } => KeyslotKind::PasswordKeyfile,
            Self::Recovery { .. } => KeyslotKind::Recovery,
            Self::Machine { .. } => KeyslotKind::Machine,
        }
    }
}

/// Une enveloppe de la clé de coffre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyslot {
    /// Méthode de déverrouillage.
    pub kind: KeyslotKind,
    /// Paramètres Argon2id, absents pour un slot de récupération.
    pub argon2: Option<Argon2Params>,
    /// Sel de dérivation, propre à ce slot.
    pub salt: [u8; 32],
    /// Nonce de l'enveloppe.
    pub nonce: [u8; NONCE_LEN],
    /// Clé de coffre enveloppée, tag compris.
    pub wrapped: [u8; WRAPPED_LEN],
    /// Identifiant de machine pour un slot `Machine`, zéro sinon.
    pub label_id: u64,
}

impl Keyslot {
    /// Données associées de ce slot : `aad_core` suivi du préfixe de son
    /// propre enregistrement.
    ///
    /// Inclure le préfixe lie `kind`, les paramètres Argon2, le sel et le
    /// nonce au texte chiffré : les falsifier rend le slot inouvrable.
    pub fn aad(&self, aad_core: &[u8]) -> Vec<u8> {
        let record = self.to_record();
        let mut aad = Vec::with_capacity(aad_core.len() + AAD_RECORD_PREFIX);
        aad.extend_from_slice(aad_core);
        aad.extend_from_slice(&record[..AAD_RECORD_PREFIX]);
        aad
    }

    /// Dérive la clé d'enveloppe correspondant aux facteurs fournis.
    fn derive_wrapping_key(&self, credentials: &Credentials) -> Result<Key> {
        if credentials.kind() != self.kind {
            return Err(Error::NoMatchingKeyslot);
        }
        match credentials {
            Credentials::PasswordKeyfile { password, keyfile } => {
                let params = self.argon2.ok_or(Error::Malformed)?;
                derive_master_key(password, &self.salt, Some(keyfile), &params)
            }
            Credentials::Machine { password, machine_secret } => {
                let params = self.argon2.ok_or(Error::Malformed)?;
                derive_master_key(password, &self.salt, Some(machine_secret), &params)
            }
            Credentials::Recovery { key } => derive_from_recovery_key(key, &self.salt),
        }
    }

    /// Crée un keyslot enveloppant `vault_key` pour les facteurs fournis.
    pub fn create(
        credentials: &Credentials,
        vault_key: &Key,
        argon2: Argon2Params,
        label_id: u64,
        aad_core: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let kind = credentials.kind();
        argon2.validate()?;

        let mut slot = Self {
            kind,
            argon2: kind.utilise_argon2().then_some(argon2),
            salt: random_array::<32>(rng),
            nonce: random_nonce(rng),
            wrapped: [0u8; WRAPPED_LEN],
            label_id: if kind == KeyslotKind::Machine { label_id } else { 0 },
        };

        let wrapping = slot.derive_wrapping_key(credentials)?;
        let aad = slot.aad(aad_core);
        let chiffre = seal(&wrapping, &slot.nonce, &aad, vault_key.expose())?;

        if chiffre.len() != WRAPPED_LEN {
            return Err(Error::Serialization);
        }
        slot.wrapped.copy_from_slice(&chiffre);
        Ok(slot)
    }

    /// Ouvre le slot et restitue la clé de coffre.
    ///
    /// Renvoie [`Error::NoMatchingKeyslot`] si les facteurs ne sont pas du
    /// bon type, et [`Error::IntegrityFailure`] s'ils sont du bon type mais
    /// incorrects — ou si l'enregistrement a été falsifié.
    pub fn unwrap_vault_key(&self, credentials: &Credentials, aad_core: &[u8]) -> Result<Key> {
        let wrapping = self.derive_wrapping_key(credentials)?;
        let aad = self.aad(aad_core);
        let mut clair = open(&wrapping, &self.nonce, &aad, &self.wrapped)?;

        if clair.len() != 32 {
            clair.zeroize();
            return Err(Error::IntegrityFailure);
        }
        let mut octets = [0u8; 32];
        octets.copy_from_slice(&clair);
        clair.zeroize();
        let key = Key::new(octets);
        octets.zeroize();
        Ok(key)
    }

    /// Sérialise le slot en son enregistrement de 128 octets.
    pub fn to_record(&self) -> [u8; KEYSLOT_RECORD_LEN] {
        let mut r = [0u8; KEYSLOT_RECORD_LEN];
        r[0] = self.kind.as_u8();
        // r[1..4] : drapeaux et réservé, laissés à zéro.
        if let Some(p) = self.argon2 {
            r[4..8].copy_from_slice(&p.m_kib.to_le_bytes());
            r[8..12].copy_from_slice(&p.t.to_le_bytes());
            r[12..16].copy_from_slice(&p.p.to_le_bytes());
        }
        r[16..48].copy_from_slice(&self.salt);
        r[48..72].copy_from_slice(&self.nonce);
        r[72..120].copy_from_slice(&self.wrapped);
        r[120..128].copy_from_slice(&self.label_id.to_le_bytes());
        r
    }

    /// Analyse un enregistrement de 128 octets.
    pub fn from_record(record: &[u8; KEYSLOT_RECORD_LEN]) -> Result<Self> {
        let kind = KeyslotKind::from_u8(record[0])?;

        if record[1] != 0 || record[2] != 0 || record[3] != 0 {
            return Err(Error::ReservedFieldSet);
        }

        let lire_u32 = |a: usize| u32::from_le_bytes(record[a..a + 4].try_into().expect("4 octets"));
        let m_kib = lire_u32(4);
        let t = lire_u32(8);
        let p = lire_u32(12);

        let argon2 = if kind.utilise_argon2() {
            let params = Argon2Params { m_kib, t, p };
            params.validate()?;
            Some(params)
        } else {
            // Un slot de récupération ne dérive pas par Argon2 : des
            // paramètres non nuls signalent un fichier incohérent.
            if m_kib != 0 || t != 0 || p != 0 {
                return Err(Error::Malformed);
            }
            None
        };

        let mut salt = [0u8; 32];
        salt.copy_from_slice(&record[16..48]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&record[48..72]);
        let mut wrapped = [0u8; WRAPPED_LEN];
        wrapped.copy_from_slice(&record[72..120]);
        let label_id = u64::from_le_bytes(record[120..128].try_into().expect("8 octets"));

        if kind != KeyslotKind::Machine && label_id != 0 {
            return Err(Error::Malformed);
        }

        Ok(Self { kind, argon2, salt, nonce, wrapped, label_id })
    }
}
```

- [ ] **Step 4: Déclarer le module**

Dans `lib.rs`, après `pub mod error;` :

```rust
pub mod keyslot;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 65 tests.

Run: `cargo clippy --all-targets -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add keyslots wrapping the vault key

The vault key is drawn once and wrapped separately per unlock method,
the way LUKS does it. Changing the master password rewrites 128 bytes
instead of the whole vault, the recovery key opens the vault without
weakening any other factor, and enrolling a machine is one more slot
rather than a format change.

Each slot binds its own Argon2 parameters, salt and nonce into the AEAD
associated data. Rewriting the memory cost of a stolen vault down to
something brute-forceable therefore makes the slot impossible to open
at all, which is the property the specification asks for."
```

---

### Task 10: En-tête du fichier et calcul des AAD

**Files:**
- Create: `crates/sidvault-core/src/vault/header.rs`
- Create: `crates/sidvault-core/src/vault/mod.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: `VaultId` (t8), `Keyslot`, `KEYSLOT_RECORD_LEN`, `MAX_KEYSLOTS` (t9), `NONCE_LEN` (t4), `Error`, `Result` (t2)
- Produces:
  - `pub const MAGIC: [u8; 8] = *b"SIDVAULT";`
  - `pub const FORMAT_VERSION: u16 = 1;`
  - `pub const HEADER_PREFIX_LEN: usize = 88;`
  - `pub const AAD_CORE_LEN: usize = 42;`
  - `pub const MAX_INDEX_LEN: u64 = 64 * 1024 * 1024;`
  - `pub const MAX_ENTRY_COUNT: u32 = 100_000;`
  - `struct Header { vault_id, index_nonce, index_len, entry_count, keyslots: Vec<Keyslot> }`
  - `Header::aad_core(&self) -> [u8; AAD_CORE_LEN]`
  - `Header::encoded_len(&self) -> usize`
  - `Header::encode(&self) -> Vec<u8>`
  - `Header::decode(bytes: &[u8]) -> Result<Header>`

**C'est le parseur exposé aux octets d'un attaquant.** Il analyse un fichier qui a pu être entièrement fabriqué : chaque champ de longueur est borné avant toute allocation, chaque champ réservé est vérifié nul, et aucune arithmétique ne peut déborder. C'est la cible principale du fuzzing de la tâche 17.

`MAX_INDEX_LEN` et `MAX_ENTRY_COUNT` existent uniquement pour cette raison : sans elles, un en-tête déclarant un index de 2⁶⁴ octets provoquerait une tentative d'allocation démesurée avant même la moindre vérification cryptographique.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/vault/header.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::Argon2Params;
    use crate::keyslot::{Credentials, Keyslot};
    // `Rng` est requis dans la portée pour appeler `fill_bytes`.
    use crate::rng::{random_key, Rng, TestRng};

    fn en_tete_exemple() -> Header {
        let mut rng = TestRng::new(1);
        let vault_key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let aad_core = aad_core_pour(&vault_id);
        let params = Argon2Params { m_kib: 8192, t: 1, p: 1 };

        let slot = Keyslot::create(
            &Credentials::PasswordKeyfile { password: b"mdp", keyfile: &[7u8; 32] },
            &vault_key, params, 0, &aad_core, &mut rng,
        ).unwrap();

        Header {
            vault_id,
            index_nonce: [0x33; NONCE_LEN],
            index_len: 512,
            entry_count: 3,
            keyslots: vec![slot],
        }
    }

    #[test]
    fn aad_core_fait_42_octets_et_est_stable() {
        let h = en_tete_exemple();
        let a = h.aad_core();
        assert_eq!(a.len(), AAD_CORE_LEN);
        assert_eq!(&a[..8], &MAGIC);
        assert_eq!(&a[8..10], &FORMAT_VERSION.to_le_bytes());
        assert_eq!(&a[10..42], h.vault_id.as_bytes());
        assert_eq!(a, h.aad_core());
    }

    /// L'AAD ne doit dépendre ni du nombre de keyslots ni de la taille de
    /// l'index : c'est ce qui permet d'ajouter un slot sans réchiffrer le
    /// coffre (spec §4.2).
    #[test]
    fn aad_core_ignore_les_champs_structurels() {
        let h = en_tete_exemple();
        let attendu = h.aad_core();

        let mut variante = en_tete_exemple();
        variante.index_len = 999_999;
        variante.entry_count = 42;
        variante.keyslots.push(variante.keyslots[0].clone());
        assert_eq!(variante.aad_core(), attendu);
    }

    #[test]
    fn aller_retour_binaire() {
        let h = en_tete_exemple();
        let octets = h.encode();
        assert_eq!(octets.len(), h.encoded_len());
        assert_eq!(octets.len(), HEADER_PREFIX_LEN + KEYSLOT_RECORD_LEN);
        assert_eq!(Header::decode(&octets).unwrap(), h);
    }

    #[test]
    fn aller_retour_avec_plusieurs_slots() {
        let mut h = en_tete_exemple();
        h.keyslots.push(h.keyslots[0].clone());
        h.keyslots.push(h.keyslots[0].clone());
        assert_eq!(Header::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn magic_errone_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[0] = b'X';
        assert_eq!(Header::decode(&octets), Err(Error::BadMagic));
    }

    #[test]
    fn version_future_rejetee_explicitement() {
        let mut octets = en_tete_exemple().encode();
        octets[8..10].copy_from_slice(&999u16.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::UnsupportedVersion(999)));
    }

    #[test]
    fn champs_reserves_non_nuls_rejetes() {
        for position in [13usize, 14, 15, 84, 85, 86, 87] {
            let mut octets = en_tete_exemple().encode();
            octets[position] = 1;
            assert_eq!(
                Header::decode(&octets),
                Err(Error::ReservedFieldSet),
                "octet réservé {position} accepté"
            );
        }
    }

    #[test]
    fn header_len_incoherent_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[10..12].copy_from_slice(&12345u16.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn troncature_rejetee_sans_paniquer() {
        let octets = en_tete_exemple().encode();
        for longueur in 0..octets.len() {
            assert!(
                Header::decode(&octets[..longueur]).is_err(),
                "un en-tête tronqué à {longueur} octets a été accepté"
            );
        }
    }

    #[test]
    fn index_len_demesure_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[72..80].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn entry_count_demesure_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn trop_de_keyslots_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[12] = (MAX_KEYSLOTS + 1) as u8;
        assert!(matches!(
            Header::decode(&octets),
            Err(Error::TooManyKeyslots) | Err(Error::Malformed)
        ));
    }

    #[test]
    fn zero_keyslot_rejete() {
        // Un coffre sans aucun keyslot est définitivement inouvrable :
        // c'est un fichier incohérent, pas un cas nominal.
        let mut octets = en_tete_exemple().encode();
        octets.truncate(HEADER_PREFIX_LEN);
        octets[10..12].copy_from_slice(&(HEADER_PREFIX_LEN as u16).to_le_bytes());
        octets[12] = 0;
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn la_disposition_de_l_en_tete_est_figee() {
        let mut h = en_tete_exemple();
        h.index_nonce = [0xA5; NONCE_LEN];
        h.index_len = 0x0102_0304_0506_0708;
        h.entry_count = 0x0A0B_0C0D;
        let o = h.encode();

        assert_eq!(&o[..8], &MAGIC, "magic hors position 0");
        assert_eq!(u16::from_le_bytes(o[8..10].try_into().unwrap()), FORMAT_VERSION);
        assert_eq!(u16::from_le_bytes(o[10..12].try_into().unwrap()) as usize, h.encoded_len());
        assert_eq!(o[12] as usize, h.keyslots.len(), "keyslot_count hors position 12");
        assert_eq!(&o[13..16], &[0u8; 3], "premiers octets réservés non nuls");
        assert_eq!(&o[16..48], h.vault_id.as_bytes(), "vault_id hors position 16");
        assert_eq!(&o[48..72], &h.index_nonce, "index_nonce hors position 48");
        assert_eq!(
            u64::from_le_bytes(o[72..80].try_into().unwrap()),
            0x0102_0304_0506_0708,
            "index_len hors position 72 ou mauvais boutisme"
        );
        assert_eq!(
            u32::from_le_bytes(o[80..84].try_into().unwrap()),
            0x0A0B_0C0D,
            "entry_count hors position 80 ou mauvais boutisme"
        );
        assert_eq!(&o[84..88], &[0u8; 4], "seconds octets réservés non nuls");
        assert_eq!(o.len(), HEADER_PREFIX_LEN + KEYSLOT_RECORD_LEN);
    }

    #[test]
    fn aucune_entree_de_fuzzing_ne_panique() {
        // Balayage grossier : aucune suite d'octets ne doit provoquer de
        // panique, seulement des erreurs.
        let mut rng = TestRng::new(99);
        let mut tampon = vec![0u8; 300];
        for _ in 0..2_000 {
            rng.fill_bytes(&mut tampon);
            let _ = Header::decode(&tampon);
        }
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core header`
Expected: FAIL à la compilation — `vault` module not found.

- [ ] **Step 3: Écrire `vault/header.rs`**

```rust
//! En-tête du fichier `.svault` : disposition binaire et données associées.
//!
//! Ce parseur lit des octets qui ont pu être entièrement fabriqués par un
//! attaquant. Chaque longueur déclarée est bornée avant toute allocation et
//! chaque champ réservé est vérifié nul.

use crate::crypto::aead::NONCE_LEN;
use crate::error::{Error, Result};
use crate::keyslot::{Keyslot, KEYSLOT_RECORD_LEN, MAX_KEYSLOTS};
use crate::model::VaultId;

/// Signature du format.
pub const MAGIC: [u8; 8] = *b"SIDVAULT";

/// Version de format produite par cette version du code.
pub const FORMAT_VERSION: u16 = 1;

/// Taille du préfixe d'en-tête, hors keyslots.
pub const HEADER_PREFIX_LEN: usize = 88;

/// Taille des données associées communes : magic, version, identifiant de coffre.
pub const AAD_CORE_LEN: usize = 42;

/// Taille maximale admise pour l'index chiffré : 64 Mio.
pub const MAX_INDEX_LEN: u64 = 64 * 1024 * 1024;

/// Nombre maximal d'entrées dans un coffre.
pub const MAX_ENTRY_COUNT: u32 = 100_000;

// La somme des champs du préfixe doit valoir exactement HEADER_PREFIX_LEN.
// Un champ ajouté ou redimensionné doit casser la compilation, pas produire
// un recouvrement silencieux.
const _: () = assert!(HEADER_PREFIX_LEN == 8 + 2 + 2 + 1 + 3 + 32 + NONCE_LEN + 8 + 4 + 4);

/// Calcule les données associées communes à partir d'un identifiant de coffre.
pub fn aad_core_pour(vault_id: &VaultId) -> [u8; AAD_CORE_LEN] {
    let mut aad = [0u8; AAD_CORE_LEN];
    aad[..8].copy_from_slice(&MAGIC);
    aad[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad[10..42].copy_from_slice(vault_id.as_bytes());
    aad
}

/// En-tête décodé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Identifiant immuable du coffre.
    pub vault_id: VaultId,
    /// Nonce du blob d'index.
    pub index_nonce: [u8; NONCE_LEN],
    /// Longueur du blob d'index chiffré.
    pub index_len: u64,
    /// Nombre d'enregistrements d'entrée qui suivent l'index.
    pub entry_count: u32,
    /// Keyslots, au moins un.
    pub keyslots: Vec<Keyslot>,
}

impl Header {
    /// Données associées communes à l'index et aux entrées.
    ///
    /// Volontairement limitées au magic, à la version et à l'identifiant de
    /// coffre. `header_len`, `keyslot_count`, `index_len` et `entry_count`
    /// en sont exclus : ce sont des champs structurels, dont la
    /// falsification produit une erreur d'analyse ou un échec
    /// d'authentification, jamais un affaiblissement cryptographique. Cette
    /// exclusion est ce qui permet d'ajouter un keyslot sans réchiffrer le
    /// coffre (spec §4.2).
    pub fn aad_core(&self) -> [u8; AAD_CORE_LEN] {
        aad_core_pour(&self.vault_id)
    }

    /// Taille de l'en-tête encodé, keyslots compris.
    pub fn encoded_len(&self) -> usize {
        HEADER_PREFIX_LEN + self.keyslots.len() * KEYSLOT_RECORD_LEN
    }

    /// Sérialise l'en-tête.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.encoded_len()];
        out[..8].copy_from_slice(&MAGIC);
        out[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&(self.encoded_len() as u16).to_le_bytes());
        out[12] = self.keyslots.len() as u8;
        // out[13..16] : réservé, nul.
        out[16..48].copy_from_slice(self.vault_id.as_bytes());
        out[48..72].copy_from_slice(&self.index_nonce);
        out[72..80].copy_from_slice(&self.index_len.to_le_bytes());
        out[80..84].copy_from_slice(&self.entry_count.to_le_bytes());
        // out[84..88] : réservé, nul.

        for (i, slot) in self.keyslots.iter().enumerate() {
            let debut = HEADER_PREFIX_LEN + i * KEYSLOT_RECORD_LEN;
            out[debut..debut + KEYSLOT_RECORD_LEN].copy_from_slice(&slot.to_record());
        }
        out
    }

    /// Analyse un en-tête depuis le début de `bytes`.
    ///
    /// `bytes` peut être plus long que l'en-tête : le reste est ignoré.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_PREFIX_LEN {
            return Err(Error::Malformed);
        }
        if bytes[..8] != MAGIC {
            return Err(Error::BadMagic);
        }

        let version = u16::from_le_bytes(bytes[8..10].try_into().expect("2 octets"));
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }

        let header_len = u16::from_le_bytes(bytes[10..12].try_into().expect("2 octets")) as usize;
        let keyslot_count = bytes[12] as usize;

        if bytes[13] != 0 || bytes[14] != 0 || bytes[15] != 0 {
            return Err(Error::ReservedFieldSet);
        }
        if bytes[84] != 0 || bytes[85] != 0 || bytes[86] != 0 || bytes[87] != 0 {
            return Err(Error::ReservedFieldSet);
        }

        if keyslot_count == 0 {
            // Un coffre sans keyslot est définitivement inouvrable.
            return Err(Error::Malformed);
        }
        if keyslot_count > MAX_KEYSLOTS {
            return Err(Error::TooManyKeyslots);
        }
        if header_len != HEADER_PREFIX_LEN + keyslot_count * KEYSLOT_RECORD_LEN {
            return Err(Error::Malformed);
        }
        if bytes.len() < header_len {
            return Err(Error::Malformed);
        }

        let mut vault_id_octets = [0u8; 32];
        vault_id_octets.copy_from_slice(&bytes[16..48]);
        let mut index_nonce = [0u8; NONCE_LEN];
        index_nonce.copy_from_slice(&bytes[48..72]);

        let index_len = u64::from_le_bytes(bytes[72..80].try_into().expect("8 octets"));
        if index_len > MAX_INDEX_LEN {
            return Err(Error::Malformed);
        }

        let entry_count = u32::from_le_bytes(bytes[80..84].try_into().expect("4 octets"));
        if entry_count > MAX_ENTRY_COUNT {
            return Err(Error::Malformed);
        }

        let mut keyslots = Vec::with_capacity(keyslot_count);
        for i in 0..keyslot_count {
            let debut = HEADER_PREFIX_LEN + i * KEYSLOT_RECORD_LEN;
            let record: &[u8; KEYSLOT_RECORD_LEN] = bytes[debut..debut + KEYSLOT_RECORD_LEN]
                .try_into()
                .expect("tranche de taille fixe");
            keyslots.push(Keyslot::from_record(record)?);
        }

        Ok(Self {
            vault_id: VaultId::from_bytes(vault_id_octets),
            index_nonce,
            index_len,
            entry_count,
            keyslots,
        })
    }
}
```

- [ ] **Step 4: Écrire `vault/mod.rs` provisoire et déclarer le module**

`crates/sidvault-core/src/vault/mod.rs` :

```rust
//! Format de fichier `.svault` et orchestration du coffre.
//!
//! Seul module de la crate à connaître la disposition binaire du fichier.

pub mod header;
```

Dans `lib.rs`, après `pub mod secret;` :

```rust
pub mod vault;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 78 tests.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add the vault header format

This parser reads bytes that may have been entirely fabricated, so
every declared length is bounded before any allocation and every
reserved field is checked to be zero. A header claiming a 2^64-byte
index is rejected before anything is allocated.

The associated data deliberately covers only the magic, the format
version and the vault id. Header length, keyslot count, index length
and entry count are excluded: they are structural, and tampering with
them yields a parse error or an authentication failure rather than any
cryptographic weakening. Excluding them is what lets a keyslot be added
without re-encrypting the vault."
```

---

### Task 11: Index chiffré et enregistrements d'entrée

**Files:**
- Create: `crates/sidvault-core/src/vault/blob.rs`
- Modify: `crates/sidvault-core/src/vault/mod.rs`

**Interfaces:**
- Consumes: `Key` (t2), `Rng` (t3), `aead::{seal, open, random_nonce, NONCE_LEN, TAG_LEN}` (t4), `EntryId`, `EntryMeta`, `EntrySecret` (t8), `AAD_CORE_LEN` (t10)
- Produces:
  - `pub const MAX_ENTRY_CIPHERTEXT_LEN: u32 = 1024 * 1024;`
  - `fn seal_index(key: &Key, aad_core: &[u8], metas: &[EntryMeta], nonce: &[u8; NONCE_LEN]) -> Result<Vec<u8>>`
  - `fn open_index(key: &Key, aad_core: &[u8], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<EntryMeta>>`
  - `fn entry_aad(aad_core: &[u8], id: &EntryId) -> Vec<u8>`
  - `struct EntryRecord { pub id: EntryId, pub nonce: [u8; NONCE_LEN], pub ciphertext: Vec<u8> }`
  - `EntryRecord::seal(id: EntryId, secret: &EntrySecret, key: &Key, aad_core: &[u8], rng: &mut impl Rng) -> Result<EntryRecord>`
  - `EntryRecord::open(&self, key: &Key, aad_core: &[u8]) -> Result<EntrySecret>`
  - `EntryRecord::encode(&self) -> Vec<u8>`
  - `EntryRecord::decode_all(bytes: &[u8], count: u32) -> Result<Vec<EntryRecord>>`

**Liaison de l'identifiant.** L'AAD d'un corps d'entrée vaut `AAD_CORE ‖ entry_id`. Échanger deux corps d'entrées dans le fichier — pour substituer le mot de passe d'un compte à celui d'un autre — est donc détecté au déchiffrement. Sans cette liaison, l'attaque passerait inaperçue.

**Effacement du clair intermédiaire.** Sceller un `EntrySecret` demande de le sérialiser en CBOR : ce tampon contient le mot de passe en clair et doit être effacé explicitement après chiffrement, `Vec<u8>` n'ayant aucune garantie de ce genre.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/vault/blob.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, TotpAlgorithm, TotpConfig};
    // `Rng` est requis dans la portée pour appeler `fill_bytes`.
    use crate::rng::{random_key, Rng, TestRng};

    const AAD: &[u8] = b"aad-core-de-test-42-octets-simules-ici----";

    fn meta(rng: &mut TestRng, titre: &str) -> EntryMeta {
        EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: titre.to_owned(),
            urls: vec!["https://exemple.test".to_owned()],
            username: Some("chris".to_owned()),
            folder: None,
            tags: vec![],
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_000,
        }
    }

    fn secret(mdp: &str) -> EntrySecret {
        EntrySecret {
            password: Some(mdp.to_owned()),
            note: None,
            totp: Some(TotpConfig {
                secret: b"12345678901234567890".to_vec(),
                digits: 6,
                period_secs: 30,
                algorithm: TotpAlgorithm::Sha1,
            }),
        }
    }

    #[test]
    fn index_fait_un_aller_retour() {
        let mut rng = TestRng::new(1);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        let metas = vec![meta(&mut rng, "Banque"), meta(&mut rng, "Courriel")];

        let chiffre = seal_index(&key, AAD, &metas, &nonce).unwrap();
        assert_eq!(open_index(&key, AAD, &nonce, &chiffre).unwrap(), metas);
    }

    #[test]
    fn index_vide_fait_un_aller_retour() {
        let mut rng = TestRng::new(2);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        let chiffre = seal_index(&key, AAD, &[], &nonce).unwrap();
        assert!(open_index(&key, AAD, &nonce, &chiffre).unwrap().is_empty());
    }

    #[test]
    fn index_altere_est_detecte() {
        let mut rng = TestRng::new(3);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        let mut chiffre = seal_index(&key, AAD, &[meta(&mut rng, "X")], &nonce).unwrap();
        chiffre[0] ^= 0x01;
        assert_eq!(open_index(&key, AAD, &nonce, &chiffre), Err(Error::IntegrityFailure));
    }

    #[test]
    fn entree_fait_un_aller_retour() {
        let mut rng = TestRng::new(4);
        let key = random_key(&mut rng);
        let id = EntryId::generate(&mut rng);
        let s = secret("correct-cheval");

        let rec = EntryRecord::seal(id, &s, &key, AAD, &mut rng).unwrap();
        assert_eq!(rec.id, id);
        assert_eq!(rec.open(&key, AAD).unwrap(), s);
    }

    /// Échanger deux corps d'entrées doit être détecté (liaison de l'id).
    #[test]
    fn echanger_deux_corps_est_detecte() {
        let mut rng = TestRng::new(5);
        let key = random_key(&mut rng);
        let id_a = EntryId::generate(&mut rng);
        let id_b = EntryId::generate(&mut rng);

        let a = EntryRecord::seal(id_a, &secret("mdp-a"), &key, AAD, &mut rng).unwrap();

        // On prétend que le corps de A appartient à B.
        let usurpe = EntryRecord { id: id_b, nonce: a.nonce, ciphertext: a.ciphertext.clone() };
        assert_eq!(
            usurpe.open(&key, AAD),
            Err(Error::IntegrityFailure),
            "l'identifiant n'est pas lié au corps chiffré"
        );
    }

    #[test]
    fn enregistrements_font_un_aller_retour_binaire() {
        let mut rng = TestRng::new(6);
        let key = random_key(&mut rng);
        let recs: Vec<EntryRecord> = (0..3)
            .map(|i| {
                let id = EntryId::generate(&mut rng);
                EntryRecord::seal(id, &secret(&format!("mdp-{i}")), &key, AAD, &mut rng).unwrap()
            })
            .collect();

        let mut octets = Vec::new();
        for r in &recs {
            octets.extend_from_slice(&r.encode());
        }
        assert_eq!(EntryRecord::decode_all(&octets, 3).unwrap(), recs);
    }

    #[test]
    fn nombre_annonce_different_du_reel_rejete() {
        let mut rng = TestRng::new(7);
        let key = random_key(&mut rng);
        let id = EntryId::generate(&mut rng);
        let octets = EntryRecord::seal(id, &secret("x"), &key, AAD, &mut rng).unwrap().encode();

        assert_eq!(EntryRecord::decode_all(&octets, 2), Err(Error::Malformed));
        assert_eq!(EntryRecord::decode_all(&octets, 0), Err(Error::Malformed));
    }

    #[test]
    fn troncature_rejetee_sans_paniquer() {
        let mut rng = TestRng::new(8);
        let key = random_key(&mut rng);
        let id = EntryId::generate(&mut rng);
        let octets = EntryRecord::seal(id, &secret("x"), &key, AAD, &mut rng).unwrap().encode();
        for longueur in 0..octets.len() {
            assert!(
                EntryRecord::decode_all(&octets[..longueur], 1).is_err(),
                "tronqué à {longueur} octets et pourtant accepté"
            );
        }
    }

    #[test]
    fn longueur_declaree_demesuree_rejetee() {
        let mut octets = vec![0u8; 16 + NONCE_LEN + 4];
        octets[16 + NONCE_LEN..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(EntryRecord::decode_all(&octets, 1), Err(Error::Malformed));
    }

    #[test]
    fn texte_chiffre_plus_court_que_le_tag_rejete() {
        let mut octets = vec![0u8; 16 + NONCE_LEN + 4];
        octets[16 + NONCE_LEN..].copy_from_slice(&(TAG_LEN as u32 - 1).to_le_bytes());
        octets.extend_from_slice(&[0u8; TAG_LEN - 1]);
        assert_eq!(EntryRecord::decode_all(&octets, 1), Err(Error::Malformed));
    }

    #[test]
    fn aucune_entree_de_fuzzing_ne_panique() {
        let mut rng = TestRng::new(99);
        let mut tampon = vec![0u8; 200];
        for _ in 0..2_000 {
            rng.fill_bytes(&mut tampon);
            let _ = EntryRecord::decode_all(&tampon, 1);
            let _ = EntryRecord::decode_all(&tampon, 5);
        }
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core blob`
Expected: FAIL à la compilation — `blob` module not found.

- [ ] **Step 3: Écrire `vault/blob.rs`**

```rust
//! Blobs chiffrés du fichier : index en un bloc, corps d'entrées un par un.

use zeroize::Zeroize;

use crate::crypto::aead::{open, random_nonce, seal, NONCE_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::model::{EntryId, EntryMeta, EntrySecret};
use crate::rng::Rng;
use crate::secret::Key;

/// Taille maximale admise pour le corps chiffré d'une entrée : 1 Mio.
pub const MAX_ENTRY_CIPHERTEXT_LEN: u32 = 1024 * 1024;

/// Taille de l'en-tête d'un enregistrement d'entrée : id, nonce, longueur.
const ENTRY_PREFIX_LEN: usize = 16 + NONCE_LEN + 4;

/// Chiffre l'index complet.
pub fn seal_index(
    key: &Key,
    aad_core: &[u8],
    metas: &[EntryMeta],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let mut clair = Vec::new();
    ciborium::into_writer(metas, &mut clair).map_err(|_| Error::Serialization)?;
    let resultat = seal(key, nonce, aad_core, &clair);
    // L'index n'est pas un secret au même titre qu'un mot de passe, mais il
    // décrit intégralement le coffre : on ne laisse pas traîner le clair.
    clair.zeroize();
    resultat
}

/// Déchiffre l'index complet.
pub fn open_index(
    key: &Key,
    aad_core: &[u8],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<EntryMeta>> {
    let mut clair = open(key, nonce, aad_core, ciphertext)?;
    let resultat = ciborium::from_reader(&clair[..]).map_err(|_| Error::Serialization);
    clair.zeroize();
    resultat
}

/// Données associées du corps d'une entrée : le noyau, suivi de son identifiant.
///
/// Lier l'identifiant empêche d'échanger deux corps d'entrées dans le
/// fichier pour substituer un mot de passe à un autre.
pub fn entry_aad(aad_core: &[u8], id: &EntryId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(aad_core.len() + 16);
    aad.extend_from_slice(aad_core);
    aad.extend_from_slice(id.as_bytes());
    aad
}

/// Corps chiffré d'une entrée, tel qu'il figure dans le fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRecord {
    /// Identifiant de l'entrée.
    pub id: EntryId,
    /// Nonce propre à ce corps.
    pub nonce: [u8; NONCE_LEN],
    /// Corps chiffré, tag compris.
    pub ciphertext: Vec<u8>,
}

impl EntryRecord {
    /// Chiffre le corps secret d'une entrée.
    pub fn seal(
        id: EntryId,
        secret: &EntrySecret,
        key: &Key,
        aad_core: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let nonce = random_nonce(rng);

        let mut clair = Vec::new();
        ciborium::into_writer(secret, &mut clair).map_err(|_| Error::Serialization)?;
        let chiffre = seal(key, &nonce, &entry_aad(aad_core, &id), &clair);
        // Ce tampon contient le mot de passe en clair : `Vec<u8>` n'offre
        // aucune garantie d'effacement, on le fait explicitement.
        clair.zeroize();

        Ok(Self { id, nonce, ciphertext: chiffre? })
    }

    /// Déchiffre le corps secret d'une entrée.
    pub fn open(&self, key: &Key, aad_core: &[u8]) -> Result<EntrySecret> {
        let mut clair = open(key, &self.nonce, &entry_aad(aad_core, &self.id), &self.ciphertext)?;
        let resultat = ciborium::from_reader(&clair[..]).map_err(|_| Error::Serialization);
        clair.zeroize();
        resultat
    }

    /// Sérialise l'enregistrement.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENTRY_PREFIX_LEN + self.ciphertext.len());
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Analyse exactement `count` enregistrements consécutifs.
    ///
    /// Échoue si les octets fournis en contiennent un nombre différent :
    /// des octets résiduels signalent un fichier incohérent.
    pub fn decode_all(bytes: &[u8], count: u32) -> Result<Vec<Self>> {
        let mut records = Vec::new();
        let mut position = 0usize;

        for _ in 0..count {
            let reste = bytes.len().checked_sub(position).ok_or(Error::Malformed)?;
            if reste < ENTRY_PREFIX_LEN {
                return Err(Error::Malformed);
            }

            let mut id_octets = [0u8; 16];
            id_octets.copy_from_slice(&bytes[position..position + 16]);
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&bytes[position + 16..position + 16 + NONCE_LEN]);

            let debut_len = position + 16 + NONCE_LEN;
            let len = u32::from_le_bytes(
                bytes[debut_len..debut_len + 4].try_into().expect("4 octets"),
            );

            if len > MAX_ENTRY_CIPHERTEXT_LEN || (len as usize) < TAG_LEN {
                return Err(Error::Malformed);
            }

            let debut_ct = debut_len + 4;
            let fin_ct = debut_ct.checked_add(len as usize).ok_or(Error::Malformed)?;
            if fin_ct > bytes.len() {
                return Err(Error::Malformed);
            }

            records.push(Self {
                id: EntryId::from_bytes(id_octets),
                nonce,
                ciphertext: bytes[debut_ct..fin_ct].to_vec(),
            });
            position = fin_ct;
        }

        if position != bytes.len() {
            return Err(Error::Malformed);
        }
        Ok(records)
    }
}
```

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-core/src/vault/mod.rs` :

```rust
pub mod blob;
pub mod header;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 89 tests.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add the encrypted index and per-entry bodies

The index is sealed as one block because instant search needs all
metadata at once; entry bodies are sealed individually and opened only
on demand, so a memory dump of an unlocked agent yields only recently
viewed entries.

Each body binds its entry id into the associated data. Swapping two
bodies in the file to substitute one account's password for another's
is therefore detected on decryption.

Serialising a secret to CBOR produces a plaintext buffer holding the
password; Vec<u8> offers no erasure guarantee, so it is zeroized
explicitly after sealing."
```

---

### Task 12: Orchestration du coffre

**Files:**
- Modify: `crates/sidvault-core/src/vault/mod.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: tout ce qui précède
- Produces:
  - `struct LockedVault` avec `parse(bytes: &[u8]) -> Result<Self>`, `keyslot_kinds(&self) -> Vec<KeyslotKind>`, `has_machine_slot(&self, label_id: u64) -> bool`, `unlock(self, credentials: &Credentials) -> Result<UnlockedVault>`
  - `struct UnlockedVault` avec :
    - `create(password: &[u8], keyfile: &[u8], argon2: Argon2Params, now_ms: i64, rng: &mut impl Rng) -> Result<(UnlockedVault, RecoveryKey)>`
    - `vault_id(&self) -> &VaultId`
    - `list(&self) -> &[EntryMeta]`
    - `reveal(&self, id: &EntryId) -> Result<EntrySecret>`
    - `upsert(&mut self, meta: EntryMeta, secret: &EntrySecret, now_ms: i64, rng: &mut impl Rng) -> Result<()>`
    - `remove(&mut self, id: &EntryId) -> Result<()>`
    - `add_keyslot(&mut self, credentials: &Credentials, argon2: Argon2Params, label_id: u64, rng: &mut impl Rng) -> Result<()>`
    - `remove_keyslot(&mut self, position: usize) -> Result<()>`
    - `change_master_password(&mut self, password: &[u8], keyfile: &[u8], argon2: Argon2Params, rng: &mut impl Rng) -> Result<()>`
    - `serialize(&mut self, rng: &mut impl Rng) -> Result<Vec<u8>>`

**Invariant du modèle.** `create` produit toujours **deux** keyslots : le slot 0 mot de passe + fichier-clé, et le slot 1 de récupération. La clé de récupération est renvoyée une seule fois, à la création — c'est à l'appelant de la présenter à l'impression, la crate ne la conserve nulle part (spec §4.8).

**`remove_keyslot` refuse de retirer le dernier**, ce qui rendrait le coffre définitivement inouvrable.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/vault/mod.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, EntryMeta};
    use crate::rng::TestRng;

    const MDP: &[u8] = b"un mot de passe maitre assez long";
    const KEYFILE: &[u8] = &[0x42; 32];
    const T0: i64 = 1_700_000_000_000;

    fn params() -> Argon2Params {
        Argon2Params { m_kib: 8192, t: 1, p: 1 }
    }

    fn creds() -> Credentials<'static> {
        Credentials::PasswordKeyfile { password: MDP, keyfile: KEYFILE }
    }

    fn nouveau(rng: &mut TestRng) -> (UnlockedVault, RecoveryKey) {
        UnlockedVault::create(MDP, KEYFILE, params(), T0, rng).unwrap()
    }

    fn meta(rng: &mut TestRng, titre: &str) -> EntryMeta {
        EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: titre.to_owned(),
            urls: vec![],
            username: Some("chris".to_owned()),
            folder: None,
            tags: vec![],
            created_at: T0,
            updated_at: T0,
        }
    }

    fn secret(mdp: &str) -> EntrySecret {
        EntrySecret { password: Some(mdp.to_owned()), note: None, totp: None }
    }

    #[test]
    fn creation_produit_deux_keyslots() {
        let mut rng = TestRng::new(1);
        let (coffre, _) = nouveau(&mut rng);
        assert_eq!(coffre.header.keyslots.len(), 2);
        assert_eq!(coffre.header.keyslots[0].kind, KeyslotKind::PasswordKeyfile);
        assert_eq!(coffre.header.keyslots[1].kind, KeyslotKind::Recovery);
        assert!(coffre.list().is_empty());
    }

    #[test]
    fn cycle_complet_ecriture_lecture() {
        let mut rng = TestRng::new(2);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Banque");
        let id = m.id;
        coffre.upsert(m, &secret("correct-cheval"), T0, &mut rng).unwrap();

        let octets = coffre.serialize(&mut rng).unwrap();
        let relu = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        assert_eq!(relu.list().len(), 1);
        assert_eq!(relu.list()[0].title, "Banque");
        assert_eq!(relu.reveal(&id).unwrap(), secret("correct-cheval"));
    }

    #[test]
    fn la_cle_de_recuperation_ouvre_seule_le_coffre() {
        let mut rng = TestRng::new(3);
        let (mut coffre, recuperation) = nouveau(&mut rng);
        let m = meta(&mut rng, "Courriel");
        let id = m.id;
        coffre.upsert(m, &secret("mdp-courriel"), T0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        let relu = LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::Recovery { key: &recuperation })
            .unwrap();
        assert_eq!(relu.reveal(&id).unwrap(), secret("mdp-courriel"));
    }

    #[test]
    fn de_mauvais_facteurs_sont_refuses() {
        // Le slot PasswordKeyfile existe : un mauvais mot de passe est du
        // bon type de facteur mais d'une valeur incorrecte, donc
        // `IntegrityFailure`, pas `NoMatchingKeyslot`.
        let mut rng = TestRng::new(4);
        let (mut coffre, _) = nouveau(&mut rng);
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        let mauvais = Credentials::PasswordKeyfile { password: b"faux", keyfile: KEYFILE };
        assert_eq!(verrouille.unlock(&mauvais).unwrap_err(), Error::IntegrityFailure);
    }

    #[test]
    fn un_type_de_facteur_absent_du_coffre_est_signale_distinctement() {
        // À distinguer du cas ci-dessus : un coffre fraîchement créé ne
        // porte aucun slot Machine, donc présenter des facteurs Machine
        // doit rapporter `NoMatchingKeyslot`.
        let mut rng = TestRng::new(28);
        let (mut coffre, _) = nouveau(&mut rng);
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        let machine = Credentials::Machine { password: MDP, machine_secret: &[0xAB; 32] };
        assert_eq!(verrouille.unlock(&machine).unwrap_err(), Error::NoMatchingKeyslot);
    }

    /// Un index corrompu, ouvert avec les **bons** facteurs, ne doit jamais
    /// se confondre avec un mauvais mot de passe. La mutation ne porte que
    /// sur `index_ciphertext` — le keyslot s'ouvre normalement, donc
    /// l'échec ne peut venir que de la phase suivante : l'authentification
    /// de l'index.
    #[test]
    fn un_index_corrompu_avec_les_bons_facteurs_est_un_vault_corrupted() {
        let mut rng = TestRng::new(32);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre.upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        let mut verrouille = LockedVault::parse(&octets).unwrap();
        verrouille.index_ciphertext[0] ^= 0x01;

        assert_eq!(
            verrouille.unlock(&creds()).unwrap_err(),
            Error::VaultCorrupted,
            "un index corrompu ouvert avec les bons facteurs a été confondu avec un mauvais mot de passe"
        );
    }

    #[test]
    fn enrolement_de_machine_puis_ouverture() {
        let mut rng = TestRng::new(5);
        let (mut coffre, _) = nouveau(&mut rng);
        let machine = Credentials::Machine { password: MDP, machine_secret: &[0xAB; 32] };
        coffre.add_keyslot(&machine, params(), 1234, &mut rng).unwrap();

        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();
        assert!(verrouille.has_machine_slot(1234));
        assert!(!verrouille.has_machine_slot(9999));
        assert!(verrouille.unlock(&machine).is_ok());
    }

    #[test]
    fn changement_de_mot_de_passe_conserve_le_contenu() {
        let mut rng = TestRng::new(6);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Banque");
        let id = m.id;
        coffre.upsert(m, &secret("inchange"), T0, &mut rng).unwrap();

        coffre.change_master_password(b"nouveau mot de passe maitre", KEYFILE, params(), &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        // Le slot PasswordKeyfile existe toujours (renouvelé) : l'ancien mot
        // de passe est du bon type mais d'une valeur qui n'est plus la
        // bonne, donc `IntegrityFailure`, pas `NoMatchingKeyslot`.
        assert_eq!(verrouille.clone().unlock(&creds()).unwrap_err(), Error::IntegrityFailure);
        let relu = verrouille
            .unlock(&Credentials::PasswordKeyfile {
                password: b"nouveau mot de passe maitre",
                keyfile: KEYFILE,
            })
            .unwrap();
        assert_eq!(relu.reveal(&id).unwrap(), secret("inchange"));
    }

    #[test]
    fn le_changement_de_mot_de_passe_neutralise_tout_ancien_slot() {
        // `add_keyslot` accepte des `Credentials::PasswordKeyfile` : un
        // coffre peut donc porter plusieurs slots de ce type. Le changement
        // de mot de passe doit tous les neutraliser, pas seulement le
        // premier trouvé.
        let mut rng = TestRng::new(16);
        let (mut coffre, _) = nouveau(&mut rng);
        let second: &[u8] = b"un deuxieme mot de passe maitre";
        coffre.add_keyslot(
            &Credentials::PasswordKeyfile { password: second, keyfile: KEYFILE },
            params(), 0, &mut rng,
        ).unwrap();

        coffre.change_master_password(b"le nouveau mot de passe", KEYFILE, params(), &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        assert!(verrouille.clone().unlock(&creds()).is_err(), "l'ancien mot de passe ouvre encore");
        assert!(
            verrouille.clone()
                .unlock(&Credentials::PasswordKeyfile { password: second, keyfile: KEYFILE })
                .is_err(),
            "le second ancien mot de passe ouvre encore"
        );
        assert!(verrouille
            .unlock(&Credentials::PasswordKeyfile { password: b"le nouveau mot de passe", keyfile: KEYFILE })
            .is_ok());
    }

    #[test]
    fn suppression_d_entree() {
        let mut rng = TestRng::new(7);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Temporaire");
        let id = m.id;
        coffre.upsert(m, &secret("x"), T0, &mut rng).unwrap();
        assert_eq!(coffre.list().len(), 1);

        coffre.remove(&id).unwrap();
        assert!(coffre.list().is_empty());
        assert_eq!(coffre.reveal(&id).unwrap_err(), Error::EntryNotFound);
        assert_eq!(coffre.remove(&id).unwrap_err(), Error::EntryNotFound);
    }

    #[test]
    fn mise_a_jour_d_entree_existante() {
        let mut rng = TestRng::new(8);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Site");
        let id = m.id;
        coffre.upsert(m.clone(), &secret("ancien"), T0, &mut rng).unwrap();
        coffre.upsert(m, &secret("nouveau"), T0 + 1000, &mut rng).unwrap();

        assert_eq!(coffre.list().len(), 1, "un doublon a été créé");
        assert_eq!(coffre.list()[0].updated_at, T0 + 1000);
        assert_eq!(coffre.reveal(&id).unwrap(), secret("nouveau"));
    }

    #[test]
    fn retirer_le_dernier_keyslot_est_refuse() {
        let mut rng = TestRng::new(9);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre.remove_keyslot(1).unwrap();
        assert_eq!(coffre.remove_keyslot(0).unwrap_err(), Error::Malformed);
        assert_eq!(coffre.remove_keyslot(5).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn ajouter_un_slot_ne_rechiffre_pas_le_contenu() {
        // Propriété de la spec §4.2 : l'AAD des données ne dépend pas des
        // keyslots, donc l'index et les entrées restent inchangés.
        let mut rng = TestRng::new(10);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre.upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng).unwrap();
        let avant = coffre.records.clone();

        coffre.add_keyslot(
            &Credentials::Machine { password: MDP, machine_secret: &[1u8; 32] },
            params(), 7, &mut rng,
        ).unwrap();
        assert_eq!(coffre.records, avant, "les corps d'entrées ont été réécrits");
    }

    #[test]
    fn un_fichier_altere_est_detecte() {
        let mut rng = TestRng::new(11);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre.upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        // Altération d'un octet de l'identifiant de coffre : tout doit casser.
        let mut altere = octets.clone();
        altere[16] ^= 0x01;
        let resultat = LockedVault::parse(&altere).and_then(|v| v.unlock(&creds()));
        assert!(resultat.is_err(), "identifiant de coffre falsifié et pourtant accepté");
    }

    #[test]
    fn un_corps_duplique_est_rejete() {
        // `collect` dans une `BTreeMap` déduplique en silence : sans
        // comparer le nombre de corps lus au nombre d'ids distincts, un
        // fichier portant deux fois le même enregistrement passerait le
        // contrôle de cohérence.
        let mut rng = TestRng::new(17);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre.upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        // Le fichier contient un seul enregistrement, après l'en-tête et
        // l'index. On le recopie et on annonce deux entrées.
        let debut_corps = LockedVault::parse(&octets).unwrap().taille_avant_corps_pour_test();
        let corps = octets[debut_corps..].to_vec();

        let mut altere = octets.clone();
        altere.extend_from_slice(&corps);
        // entry_count est un u32 LE à l'offset 80 de l'en-tête.
        altere[80..84].copy_from_slice(&2u32.to_le_bytes());

        // La clé de coffre s'obtient normalement avant ce contrôle : c'est
        // une corruption du contenu déjà déverrouillé, pas un défaut de
        // structure détectable sans clé — `VaultCorrupted`, pas `Malformed`.
        assert_eq!(
            LockedVault::parse(&altere).and_then(|v| v.unlock(&creds())).unwrap_err(),
            Error::VaultCorrupted,
            "un corps dupliqué passe le contrôle de cohérence"
        );
    }

    #[test]
    fn octets_residuels_rejetes() {
        let mut rng = TestRng::new(12);
        let (mut coffre, _) = nouveau(&mut rng);
        let mut octets = coffre.serialize(&mut rng).unwrap();
        octets.push(0);
        assert_eq!(LockedVault::parse(&octets).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn troncature_rejetee_sans_paniquer() {
        let mut rng = TestRng::new(13);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre.upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        for longueur in 0..octets.len() {
            assert!(
                LockedVault::parse(&octets[..longueur]).is_err(),
                "tronqué à {longueur} octets et pourtant accepté"
            );
        }
    }

    #[test]
    fn index_len_trop_court_rejete() {
        // Aucun texte chiffré AEAD ne peut faire moins que TAG_LEN octets :
        // une longueur d'index dans 1..TAG_LEN est structurellement
        // impossible, quel que soit le contenu du fichier.
        let mut rng = TestRng::new(14);
        let vault_key = crate::rng::random_key(&mut rng);
        let vault_id = crate::model::VaultId::generate(&mut rng);
        let aad_core = header::aad_core_pour(&vault_id);
        let slot = Keyslot::create(&creds(), &vault_key, params(), 0, &aad_core, &mut rng).unwrap();

        let h = Header {
            vault_id,
            index_nonce: random_nonce(&mut rng),
            index_len: (TAG_LEN - 1) as u64,
            entry_count: 0,
            keyslots: vec![slot],
        };
        let mut octets = h.encode();
        // Assez d'octets de bourrage pour satisfaire la borne générique de
        // longueur : seule la nouvelle règle doit rejeter ce fichier.
        octets.extend_from_slice(&[0u8; TAG_LEN - 1]);

        assert_eq!(LockedVault::parse(&octets).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn index_vide_avec_des_entrees_rejete() {
        // Un index de longueur nulle ne peut décrire zéro entrée que si
        // `entry_count` vaut lui aussi zéro : la combinaison inverse est
        // incohérente.
        let mut rng = TestRng::new(15);
        let vault_key = crate::rng::random_key(&mut rng);
        let vault_id = crate::model::VaultId::generate(&mut rng);
        let aad_core = header::aad_core_pour(&vault_id);
        let slot = Keyslot::create(&creds(), &vault_key, params(), 0, &aad_core, &mut rng).unwrap();

        let h = Header {
            vault_id,
            index_nonce: random_nonce(&mut rng),
            index_len: 0,
            entry_count: 1,
            keyslots: vec![slot],
        };
        let mut octets = h.encode();
        // Un enregistrement d'entrée valide, pour que seule la nouvelle
        // règle (et non un simple manque d'octets) rejette ce fichier.
        let entree = EntryRecord::seal(
            EntryId::generate(&mut rng), &secret("x"), &vault_key, &aad_core, &mut rng,
        ).unwrap();
        octets.extend_from_slice(&entree.encode());

        assert_eq!(LockedVault::parse(&octets).unwrap_err(), Error::Malformed);
    }
}
```

> **Pourquoi `LockedVault` dérive `Clone` :** `unlock` consomme `self`, afin qu'un coffre verrouillé ne puisse pas rester accessible après ouverture. Le test `changement_de_mot_de_passe_conserve_le_contenu` doit pourtant tenter deux ouvertures successives ; dériver `Clone` le permet sans affaiblir l'API, `LockedVault` ne contenant que du texte chiffré.

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core vault`
Expected: FAIL à la compilation — `LockedVault` not found.

- [ ] **Step 3: Écrire `vault/mod.rs`**

Remplacer intégralement le contenu par :

```rust
//! Format de fichier `.svault` et orchestration du coffre.
//!
//! Seul module de la crate à connaître la disposition binaire du fichier.
//! Il n'écrit ni ne lit aucun fichier : les octets entrent et sortent par
//! des tranches, `sidvault-agent` s'occupant des I/O.

pub mod blob;
pub mod header;

use std::collections::BTreeMap;

use crate::crypto::aead::{random_nonce, TAG_LEN};
use crate::crypto::kdf::Argon2Params;
use crate::error::{Error, Result};
use crate::keyslot::{Credentials, Keyslot, KeyslotKind, MAX_KEYSLOTS};
use crate::model::{EntryId, EntryMeta, EntrySecret, VaultId};
use crate::recovery::{generate_recovery_key, RecoveryKey};
use crate::rng::{random_key, Rng};
use crate::secret::Key;

use blob::{open_index, seal_index, EntryRecord};
use header::Header;

/// Coffre lu depuis un fichier, encore chiffré.
#[derive(Debug, Clone)]
pub struct LockedVault {
    header: Header,
    index_ciphertext: Vec<u8>,
    records: Vec<EntryRecord>,
}

impl LockedVault {
    /// Analyse un fichier `.svault` complet.
    ///
    /// Rejette tout octet résiduel : un fichier plus long que ce que son
    /// en-tête décrit est incohérent. Rejette également un `index_len`
    /// structurellement impossible (compris entre 1 et `TAG_LEN` exclu, un
    /// texte chiffré AEAD ne pouvant jamais être plus court qu'un tag) et
    /// un index vide annonçant pourtant des entrées.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let header = Header::decode(bytes)?;

        if header.index_len == 0 {
            if header.entry_count != 0 {
                // Un index vide ne peut décrire que zéro entrée.
                return Err(Error::Malformed);
            }
        } else if header.index_len < TAG_LEN as u64 {
            // Aucun texte chiffré AEAD ne peut faire moins que TAG_LEN
            // octets : cette longueur est structurellement impossible.
            return Err(Error::Malformed);
        }

        let debut_index = header.encoded_len();

        let fin_index = debut_index
            .checked_add(header.index_len as usize)
            .ok_or(Error::Malformed)?;
        if fin_index > bytes.len() {
            return Err(Error::Malformed);
        }

        let index_ciphertext = bytes[debut_index..fin_index].to_vec();
        let records = EntryRecord::decode_all(&bytes[fin_index..], header.entry_count)?;

        Ok(Self { header, index_ciphertext, records })
    }

    /// Nombre d'octets précédant le premier enregistrement d'entrée.
    #[cfg(test)]
    pub(crate) fn taille_avant_corps_pour_test(&self) -> usize {
        self.header.encoded_len() + self.header.index_len as usize
    }

    /// Types de keyslots présents, dans l'ordre du fichier.
    pub fn keyslot_kinds(&self) -> Vec<KeyslotKind> {
        self.header.keyslots.iter().map(|s| s.kind).collect()
    }

    /// Indique si ce coffre contient un keyslot pour la machine donnée.
    ///
    /// C'est ce qui permet à l'agent de savoir s'il doit réclamer le
    /// fichier-clé ou se contenter de Windows Hello (spec §4.3).
    pub fn has_machine_slot(&self, label_id: u64) -> bool {
        self.header
            .keyslots
            .iter()
            .any(|s| s.kind == KeyslotKind::Machine && s.label_id == label_id)
    }

    /// Ouvre le coffre avec les facteurs fournis.
    ///
    /// Essaie chaque keyslot du type correspondant à `credentials`. Renvoie
    /// [`Error::NoMatchingKeyslot`] si aucun keyslot de ce type n'existe
    /// dans l'en-tête, et [`Error::IntegrityFailure`] si au moins un
    /// keyslot de ce type existe mais qu'aucun ne s'ouvre avec les facteurs
    /// fournis : les deux cas sont distincts, à ne pas confondre l'un avec
    /// l'autre en les faisant remonter sous une même erreur.
    ///
    /// Une fois un keyslot ouvert, deux échecs distincts restent possibles
    /// et rapportent [`Error::VaultCorrupted`], jamais `IntegrityFailure` :
    /// l'index chiffré n'authentifie pas, ou l'index et les corps d'entrées
    /// décrivent des ensembles différents. Ces deux causes ne peuvent
    /// apparaître qu'après une clé de coffre déjà retrouvée, donc les
    /// confondre avec un mauvais mot de passe ferait manquer une vraie
    /// corruption (spec §2.5).
    pub fn unlock(self, credentials: &Credentials) -> Result<UnlockedVault> {
        let aad_core = self.header.aad_core();
        let kind = credentials.kind();

        if !self.header.keyslots.iter().any(|s| s.kind == kind) {
            return Err(Error::NoMatchingKeyslot);
        }
        let vault_key = self
            .header
            .keyslots
            .iter()
            .filter(|s| s.kind == kind)
            .find_map(|s| s.unwrap_vault_key(credentials, &aad_core).ok())
            .ok_or(Error::IntegrityFailure)?;

        // La clé de coffre est déjà retrouvée à ce point : tout échec
        // ci-dessous est une corruption du contenu, jamais un mauvais
        // facteur, et ne doit donc jamais remonter en `IntegrityFailure`.
        let metas = open_index(
            &vault_key,
            &aad_core,
            &self.header.index_nonce,
            &self.index_ciphertext,
        )
        .map_err(|erreur| match erreur {
            Error::IntegrityFailure => Error::VaultCorrupted,
            autre => autre,
        })?;

        let nb_records = self.records.len();
        let records: BTreeMap<EntryId, EntryRecord> =
            self.records.into_iter().map(|r| (r.id, r)).collect();

        // `collect` dans une BTreeMap déduplique en silence : sans cette
        // comparaison, un fichier portant deux fois le même corps passerait
        // le contrôle de cohérence en n'en gardant qu'un. L'index et les
        // corps doivent décrire exactement le même ensemble, sans doublon.
        // Corruption du contenu déjà déverrouillé, pas un défaut de
        // structure détectable sans clé : `VaultCorrupted`, pas `Malformed`.
        if nb_records != records.len()
            || records.len() != metas.len()
            || metas.iter().any(|m| !records.contains_key(&m.id))
        {
            return Err(Error::VaultCorrupted);
        }

        Ok(UnlockedVault { vault_key, header: self.header, metas, records })
    }
}

/// Coffre déverrouillé, détenant la clé de coffre.
pub struct UnlockedVault {
    vault_key: Key,
    header: Header,
    metas: Vec<EntryMeta>,
    records: BTreeMap<EntryId, EntryRecord>,
}

impl core::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("vault_id", &self.header.vault_id)
            .field("entrees", &self.metas.len())
            .field("keyslots", &self.header.keyslots.len())
            .finish()
    }
}

impl UnlockedVault {
    /// Crée un coffre vide.
    ///
    /// Produit deux keyslots — mot de passe + fichier-clé, et récupération —
    /// et renvoie la clé de récupération. Celle-ci n'est conservée nulle
    /// part : c'est à l'appelant de la présenter immédiatement à
    /// l'impression du kit (spec §4.8).
    pub fn create(
        password: &[u8],
        keyfile: &[u8],
        argon2: Argon2Params,
        now_ms: i64,
        rng: &mut impl Rng,
    ) -> Result<(Self, RecoveryKey)> {
        let _ = now_ms; // Aucune entrée à horodater à la création.
        argon2.validate()?;

        let vault_key = random_key(rng);
        let vault_id = VaultId::generate(rng);
        let aad_core = header::aad_core_pour(&vault_id);

        let slot_mdp = Keyslot::create(
            &Credentials::PasswordKeyfile { password, keyfile },
            &vault_key, argon2, 0, &aad_core, rng,
        )?;

        let recuperation = generate_recovery_key(rng);
        let slot_recup = Keyslot::create(
            &Credentials::Recovery { key: &recuperation },
            &vault_key, argon2, 0, &aad_core, rng,
        )?;

        let header = Header {
            vault_id,
            index_nonce: random_nonce(rng),
            index_len: 0,
            entry_count: 0,
            keyslots: vec![slot_mdp, slot_recup],
        };

        Ok((
            Self { vault_key, header, metas: Vec::new(), records: BTreeMap::new() },
            recuperation,
        ))
    }

    /// Identifiant du coffre.
    pub fn vault_id(&self) -> &VaultId {
        &self.header.vault_id
    }

    /// Métadonnées de toutes les entrées.
    ///
    /// Ne contient jamais de secret : c'est ce que l'agent peut renvoyer à
    /// ses clients sans autorisation particulière (spec §5.1).
    pub fn list(&self) -> &[EntryMeta] {
        &self.metas
    }

    /// Déchiffre le corps secret d'une entrée.
    pub fn reveal(&self, id: &EntryId) -> Result<EntrySecret> {
        let record = self.records.get(id).ok_or(Error::EntryNotFound)?;
        record.open(&self.vault_key, &self.header.aad_core())
    }

    /// Crée l'entrée si son identifiant est inconnu, la remplace sinon.
    pub fn upsert(
        &mut self,
        mut meta: EntryMeta,
        secret: &EntrySecret,
        now_ms: i64,
        rng: &mut impl Rng,
    ) -> Result<()> {
        meta.updated_at = now_ms;
        let record = EntryRecord::seal(
            meta.id, secret, &self.vault_key, &self.header.aad_core(), rng,
        )?;

        match self.metas.iter_mut().find(|m| m.id == meta.id) {
            Some(existant) => *existant = meta,
            None => self.metas.push(meta),
        }
        self.records.insert(record.id, record);
        Ok(())
    }

    /// Supprime une entrée.
    pub fn remove(&mut self, id: &EntryId) -> Result<()> {
        if self.records.remove(id).is_none() {
            return Err(Error::EntryNotFound);
        }
        self.metas.retain(|m| m.id != *id);
        Ok(())
    }

    /// Ajoute un keyslot pour de nouveaux facteurs.
    ///
    /// N'affecte ni l'index ni les corps d'entrées : l'AAD des données ne
    /// dépend pas des keyslots (spec §4.2).
    pub fn add_keyslot(
        &mut self,
        credentials: &Credentials,
        argon2: Argon2Params,
        label_id: u64,
        rng: &mut impl Rng,
    ) -> Result<()> {
        if self.header.keyslots.len() >= MAX_KEYSLOTS {
            return Err(Error::TooManyKeyslots);
        }
        let slot = Keyslot::create(
            credentials, &self.vault_key, argon2, label_id, &self.header.aad_core(), rng,
        )?;
        self.header.keyslots.push(slot);
        Ok(())
    }

    /// Retire un keyslot, sauf s'il est le dernier.
    pub fn remove_keyslot(&mut self, position: usize) -> Result<()> {
        if position >= self.header.keyslots.len() || self.header.keyslots.len() <= 1 {
            return Err(Error::Malformed);
        }
        self.header.keyslots.remove(position);
        Ok(())
    }

    /// Remplace le keyslot mot de passe + fichier-clé.
    ///
    /// Ne réécrit que 128 octets : la clé de coffre, elle, ne change jamais
    /// (spec §4.2). Tout autre slot `PasswordKeyfile` — l'API publique
    /// permet d'en créer plusieurs via `add_keyslot` — est supprimé : le
    /// laisser survivre permettrait à l'ancien mot de passe d'ouvrir encore
    /// le coffre après le changement.
    pub fn change_master_password(
        &mut self,
        password: &[u8],
        keyfile: &[u8],
        argon2: Argon2Params,
        rng: &mut impl Rng,
    ) -> Result<()> {
        let position = self
            .header
            .keyslots
            .iter()
            .position(|s| s.kind == KeyslotKind::PasswordKeyfile)
            .ok_or(Error::NoMatchingKeyslot)?;

        let nouveau = Keyslot::create(
            &Credentials::PasswordKeyfile { password, keyfile },
            &self.vault_key, argon2, 0, &self.header.aad_core(), rng,
        )?;
        self.header.keyslots[position] = nouveau;

        let mut i = 0usize;
        self.header.keyslots.retain(|s| {
            let garder = i == position || s.kind != KeyslotKind::PasswordKeyfile;
            i += 1;
            garder
        });
        Ok(())
    }

    /// Sérialise le coffre complet.
    ///
    /// Un nonce d'index neuf est tiré à chaque appel : le contenu de
    /// l'index ayant pu changer, réutiliser le nonce briserait la sécurité
    /// du chiffrement par flot.
    pub fn serialize(&mut self, rng: &mut impl Rng) -> Result<Vec<u8>> {
        let aad_core = self.header.aad_core();

        self.header.index_nonce = random_nonce(rng);
        let index = seal_index(&self.vault_key, &aad_core, &self.metas, &self.header.index_nonce)?;

        self.header.index_len = index.len() as u64;
        self.header.entry_count = self.metas.len() as u32;

        // Échouer à l'écriture plutôt que produire un fichier que `parse`
        // refusera : le second cas ferait perdre le coffre en silence.
        if self.header.index_len > header::MAX_INDEX_LEN
            || self.header.entry_count > header::MAX_ENTRY_COUNT
        {
            return Err(Error::Malformed);
        }

        let mut out = self.header.encode();
        out.extend_from_slice(&index);
        // Les corps sont écrits dans l'ordre de l'index, pour que deux
        // sérialisations d'un même état produisent le même fichier.
        for m in &self.metas {
            let record = self.records.get(&m.id).ok_or(Error::Malformed)?;
            out.extend_from_slice(&record.encode());
        }
        Ok(out)
    }
}
```

- [ ] **Step 4: Exposer l'API publique**

Dans `lib.rs`, après les déclarations de modules :

```rust
pub use keyslot::{Credentials, KeyslotKind};
pub use recovery::{encode_recovery_key, parse_recovery_key, RecoveryKey};
pub use vault::{LockedVault, UnlockedVault};
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 103 tests.

Run: `cargo clippy --all-targets -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add vault orchestration

LockedVault parses a file and exposes only what can be known without a
key: which unlock methods exist, and whether this machine is enrolled.
UnlockedVault holds the vault key and hands out entry secrets one at a
time, which is the shape the agent's IPC contract requires.

Creating a vault always produces both a password slot and a recovery
slot. The recovery key is returned once and kept nowhere: the caller
must present it for printing immediately.

Adding a keyslot leaves the index and entry bodies untouched, and a
test asserts it. Removing the last keyslot is refused, since it would
render the vault permanently unopenable."
```

---

### Task 13: Générateur de mots de passe

**Files:**
- Create: `crates/sidvault-core/src/generator/password.rs`
- Create: `crates/sidvault-core/src/generator/mod.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: `Rng`, `random_below` (t3), `Error`, `Result` (t2)
- Produces:
  - `struct PasswordPolicy { length: usize, lowercase: bool, uppercase: bool, digits: bool, symbols: bool, exclude_ambiguous: bool }`
  - `PasswordPolicy::default()` — 20 caractères, les quatre classes, sans exclusion
  - `fn generate_password(policy: &PasswordPolicy, rng: &mut impl Rng) -> Result<String>`
  - `fn entropy_bits(policy: &PasswordPolicy) -> f64`

**Deux exigences de correction.** D'abord, le mot de passe doit contenir **au moins un caractère de chaque classe activée** — sans quoi il sera refusé par les sites qui l'imposent, et l'utilisateur régénérera jusqu'à obtenir satisfaction, ce qui est absurde. On garantit donc un caractère par classe, on complète, puis on **mélange par Fisher-Yates** : sans ce mélange, les premiers caractères seraient prévisibles par classe.

Ensuite, le tirage passe par `random_below` (t3), qui rejette les valeurs biaisées. Un simple `octet % taille_alphabet` favoriserait les premiers caractères de l'alphabet.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/generator/password.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{OsRng, TestRng};

    #[test]
    fn longueur_respectee() {
        let mut rng = TestRng::new(1);
        for longueur in [8usize, 16, 20, 64, 128] {
            let p = PasswordPolicy { length: longueur, ..Default::default() };
            assert_eq!(generate_password(&p, &mut rng).unwrap().chars().count(), longueur);
        }
    }

    #[test]
    fn toutes_les_classes_activees_sont_presentes() {
        let mut rng = OsRng;
        let p = PasswordPolicy { length: 8, ..Default::default() };
        for _ in 0..500 {
            let m = generate_password(&p, &mut rng).unwrap();
            assert!(m.chars().any(|c| c.is_ascii_lowercase()), "pas de minuscule : {m}");
            assert!(m.chars().any(|c| c.is_ascii_uppercase()), "pas de majuscule : {m}");
            assert!(m.chars().any(|c| c.is_ascii_digit()), "pas de chiffre : {m}");
            assert!(m.chars().any(|c| SYMBOLES.contains(c)), "pas de symbole : {m}");
        }
    }

    #[test]
    fn seules_les_classes_activees_apparaissent() {
        let mut rng = OsRng;
        let p = PasswordPolicy {
            length: 32, lowercase: true, uppercase: false,
            digits: false, symbols: false, exclude_ambiguous: false,
        };
        for _ in 0..200 {
            let m = generate_password(&p, &mut rng).unwrap();
            assert!(m.chars().all(|c| c.is_ascii_lowercase()), "classe interdite : {m}");
        }
    }

    #[test]
    fn exclusion_des_caracteres_ambigus() {
        let mut rng = OsRng;
        let p = PasswordPolicy { length: 64, exclude_ambiguous: true, ..Default::default() };
        for _ in 0..200 {
            let m = generate_password(&p, &mut rng).unwrap();
            for c in AMBIGUS.chars() {
                assert!(!m.contains(c), "caractère ambigu {c} dans {m}");
            }
        }
    }

    /// Sans mélange, les premiers caractères seraient prévisibles par classe.
    #[test]
    fn la_premiere_position_n_est_pas_toujours_de_la_meme_classe() {
        let mut rng = OsRng;
        let p = PasswordPolicy { length: 8, ..Default::default() };
        let mut classes = std::collections::HashSet::new();
        for _ in 0..500 {
            let m = generate_password(&p, &mut rng).unwrap();
            let c = m.chars().next().unwrap();
            classes.insert(match c {
                c if c.is_ascii_lowercase() => 0,
                c if c.is_ascii_uppercase() => 1,
                c if c.is_ascii_digit() => 2,
                _ => 3,
            });
        }
        assert_eq!(classes.len(), 4, "le mélange final est absent ou insuffisant");
    }

    #[test]
    fn deux_generations_different() {
        let mut rng = OsRng;
        let p = PasswordPolicy::default();
        let a = generate_password(&p, &mut rng).unwrap();
        let b = generate_password(&p, &mut rng).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn politiques_invalides_rejetees() {
        let mut rng = TestRng::new(2);
        // Aucune classe activée.
        let aucune = PasswordPolicy {
            length: 16, lowercase: false, uppercase: false,
            digits: false, symbols: false, exclude_ambiguous: false,
        };
        assert_eq!(generate_password(&aucune, &mut rng), Err(Error::InvalidGeneratorParams));

        // Longueur nulle.
        let vide = PasswordPolicy { length: 0, ..Default::default() };
        assert_eq!(generate_password(&vide, &mut rng), Err(Error::InvalidGeneratorParams));

        // Longueur inférieure au nombre de classes exigées.
        let trop_court = PasswordPolicy { length: 3, ..Default::default() };
        assert_eq!(generate_password(&trop_court, &mut rng), Err(Error::InvalidGeneratorParams));

        // Longueur démesurée.
        let enorme = PasswordPolicy { length: 100_000, ..Default::default() };
        assert_eq!(generate_password(&enorme, &mut rng), Err(Error::InvalidGeneratorParams));
    }

    #[test]
    fn entropie_coherente() {
        let p = PasswordPolicy { length: 20, ..Default::default() };
        let bits = entropy_bits(&p);
        // 26 + 26 + 10 + 29 symboles = 91 caractères, soit ~6,5 bits chacun.
        assert!(bits > 125.0 && bits < 135.0, "entropie obtenue : {bits}");
        assert_eq!(entropy_bits(&PasswordPolicy { length: 0, ..Default::default() }), 0.0);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core password`
Expected: FAIL à la compilation — `generator` module not found.

- [ ] **Step 3: Écrire `generator/password.rs`**

```rust
//! Générateur de mots de passe aléatoires.

use crate::error::{Error, Result};
use crate::rng::{random_below, Rng};

/// Minuscules disponibles.
pub const MINUSCULES: &str = "abcdefghijklmnopqrstuvwxyz";
/// Majuscules disponibles.
pub const MAJUSCULES: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Chiffres disponibles.
pub const CHIFFRES: &str = "0123456789";
/// Symboles disponibles.
pub const SYMBOLES: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Caractères visuellement confondables, exclus sur demande.
pub const AMBIGUS: &str = "0O1lI|";

/// Longueur maximale acceptée.
pub const LONGUEUR_MAX: usize = 1024;

/// Règles de génération.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// Nombre de caractères.
    pub length: usize,
    /// Inclure des minuscules.
    pub lowercase: bool,
    /// Inclure des majuscules.
    pub uppercase: bool,
    /// Inclure des chiffres.
    pub digits: bool,
    /// Inclure des symboles.
    pub symbols: bool,
    /// Écarter les caractères visuellement confondables.
    pub exclude_ambiguous: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

impl PasswordPolicy {
    /// Alphabets des classes activées, après exclusion éventuelle.
    fn classes(&self) -> Vec<Vec<char>> {
        [
            (self.lowercase, MINUSCULES),
            (self.uppercase, MAJUSCULES),
            (self.digits, CHIFFRES),
            (self.symbols, SYMBOLES),
        ]
        .into_iter()
        .filter(|(actif, _)| *actif)
        .map(|(_, alphabet)| {
            alphabet
                .chars()
                .filter(|c| !self.exclude_ambiguous || !AMBIGUS.contains(*c))
                .collect::<Vec<char>>()
        })
        .filter(|classe: &Vec<char>| !classe.is_empty())
        .collect()
    }
}

/// Entropie du mot de passe produit, en bits.
pub fn entropy_bits(policy: &PasswordPolicy) -> f64 {
    let taille: usize = policy.classes().iter().map(|c| c.len()).sum();
    if taille == 0 || policy.length == 0 {
        return 0.0;
    }
    policy.length as f64 * (taille as f64).log2()
}

/// Tire un mot de passe respectant la politique.
///
/// Garantit au moins un caractère de chaque classe activée, puis mélange
/// l'ensemble pour qu'aucune position ne soit prévisible.
pub fn generate_password(policy: &PasswordPolicy, rng: &mut impl Rng) -> Result<String> {
    let classes = policy.classes();
    if classes.is_empty()
        || policy.length == 0
        || policy.length < classes.len()
        || policy.length > LONGUEUR_MAX
    {
        return Err(Error::InvalidGeneratorParams);
    }

    let complet: Vec<char> = classes.iter().flatten().copied().collect();

    // Un caractère imposé par classe, pour satisfaire les règles des sites.
    let mut sortie: Vec<char> = classes
        .iter()
        .map(|classe| classe[random_below(rng, classe.len() as u32) as usize])
        .collect();

    while sortie.len() < policy.length {
        sortie.push(complet[random_below(rng, complet.len() as u32) as usize]);
    }

    // Mélange de Fisher-Yates : sans lui, les premières positions
    // trahiraient l'ordre des classes.
    for i in (1..sortie.len()).rev() {
        let j = random_below(rng, (i + 1) as u32) as usize;
        sortie.swap(i, j);
    }

    Ok(sortie.into_iter().collect())
}
```

- [ ] **Step 4: Écrire `generator/mod.rs` et déclarer le module**

`crates/sidvault-core/src/generator/mod.rs` :

```rust
//! Générateurs de secrets.

pub mod password;

pub use password::{entropy_bits, generate_password, PasswordPolicy};
```

Dans `lib.rs`, après `pub mod error;` :

```rust
pub mod generator;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 110 tests.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add the password generator

One character is forced from each enabled class, so a generated
password is never rejected by a site that demands a digit or a symbol
and the user never has to regenerate until it happens to comply.

The result is then Fisher-Yates shuffled: without that, the first
characters would betray the class ordering. A test asserts the first
position takes all four classes across repeated draws.

Character selection goes through random_below, which rejection-samples;
a plain modulo would favour the start of each alphabet."
```

---

### Task 14: Générateur de phrases de passe

**Files:**
- Create: `crates/sidvault-core/src/generator/passphrase.rs`
- Create: `crates/sidvault-core/src/generator/wordlist.txt`
- Modify: `crates/sidvault-core/src/generator/mod.rs`

**Interfaces:**
- Consumes: `Rng`, `random_below` (t3), `Error`, `Result` (t2)
- Produces:
  - `pub const WORDS: usize = 7776;`
  - `fn wordlist() -> &'static [&'static str]`
  - `struct PassphrasePolicy { word_count: usize, separator: char, capitalize: bool, append_digit: bool }`
  - `PassphrasePolicy::default()` — 6 mots, point, sans capitalisation ni chiffre
  - `fn generate_passphrase(policy: &PassphrasePolicy, rng: &mut impl Rng) -> Result<String>`
  - `fn passphrase_entropy_bits(policy: &PassphrasePolicy) -> f64`

**Sur la liste de mots et la contrainte « zéro réseau ».** Cette contrainte porte sur le **logiciel livré**, jamais sur l'outillage de développement. Récupérer une fois la liste EFF, la vérifier et la committer est légitime ; c'est même préférable à l'embarquer par une dépendance, puisque le fichier devient auditable dans le dépôt.

- [ ] **Step 1: Constituer la liste de mots**

Récupérer la liste large de l'EFF (`eff_large_wordlist.txt`, publiée par l'Electronic Frontier Foundation), dont chaque ligne est `<5 chiffres><tabulation><mot>`. En extraire la seconde colonne, une par ligne, dans `crates/sidvault-core/src/generator/wordlist.txt`.

**Correction post-implémentation.** La liste réellement publiée par l'EFF contient quatre mots
composés à trait d'union : `drop-down`, `felt-tip`, `t-shirt`, `yo-yo`. Ce n'est pas une erreur
d'extraction ni de téléchargement — elle a été vérifiée octet par octet contre le fichier source
(`https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt`) et les quatre entrées y figurent
déjà, tabulation comprise. La vérification « minuscules ASCII uniquement » ci-dessous, telle
qu'écrite initialement, échoue donc sur la liste authentique. Elle est corrigée pour accepter `-`
en plus des minuscules ASCII. Les longueurs mesurées sur le fichier réel sont exactement 3 (mots
les plus courts, ex. `aim`, `art`) et 9 (mots les plus longs, ex. `zoologist`), ce qui correspond
à la borne `3..=9` déjà prévue — elle n'a donc pas besoin d'être élargie.

Cette découverte a une conséquence sur le choix du séparateur par défaut : `-` ne peut plus être
le séparateur par défaut de `PassphrasePolicy`, car un mot tiré comme `drop-down` rendrait la
phrase produite ambiguë à découper. Le séparateur par défaut devient `.`, un caractère qu'aucun
mot de la liste ne contient. Le champ reste un `char` libre : un appelant peut toujours choisir
`-` explicitement.

Vérifier avant de committer — ces quatre propriétés sont exactement ce que testera l'étape 2 :

```bash
# Exactement 7776 lignes
test "$(wc -l < crates/sidvault-core/src/generator/wordlist.txt)" -eq 7776

# Aucun doublon
test "$(sort -u crates/sidvault-core/src/generator/wordlist.txt | wc -l)" -eq 7776

# Uniquement des minuscules ASCII ou le trait d'union (mots composés de la liste EFF)
! grep -qv '^[a-z-]\+$' crates/sidvault-core/src/generator/wordlist.txt

# Longueurs entre 3 et 9 caractères (bornes mesurées sur le fichier réel)
! awk 'length($0) < 3 || length($0) > 9' crates/sidvault-core/src/generator/wordlist.txt | grep -q .
```

Consigner l'empreinte du fichier retenu dans le message de commit, afin que toute modification ultérieure soit visible :

```bash
sha256sum crates/sidvault-core/src/generator/wordlist.txt
```

- [ ] **Step 2: Écrire les tests qui échouent**

`crates/sidvault-core/src/generator/passphrase.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{OsRng, TestRng};

    #[test]
    fn la_liste_est_conforme() {
        let mots = wordlist();
        assert_eq!(mots.len(), WORDS, "la liste ne compte pas 7776 mots");

        let uniques: std::collections::HashSet<&str> = mots.iter().copied().collect();
        assert_eq!(uniques.len(), WORDS, "la liste contient des doublons");

        for m in mots {
            assert!(!m.is_empty(), "mot vide");
            assert!((3..=9).contains(&m.len()), "longueur inattendue : {m}");
            assert!(
                m.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
                "caractère inattendu : {m}"
            );
        }
    }

    #[test]
    fn nombre_de_mots_respecte() {
        let mut rng = TestRng::new(1);
        for nombre in [4usize, 6, 8, 12] {
            let p = PassphrasePolicy { word_count: nombre, ..Default::default() };
            let phrase = generate_passphrase(&p, &mut rng).unwrap();
            assert_eq!(phrase.split('.').count(), nombre, "obtenu : {phrase}");
        }
    }

    #[test]
    fn separateur_respecte() {
        let mut rng = TestRng::new(2);
        let p = PassphrasePolicy { separator: '.', word_count: 5, ..Default::default() };
        let phrase = generate_passphrase(&p, &mut rng).unwrap();
        assert_eq!(phrase.split('.').count(), 5, "obtenu : {phrase}");
    }

    #[test]
    fn capitalisation_et_chiffre() {
        let mut rng = OsRng;
        let p = PassphrasePolicy {
            word_count: 5, separator: '.', capitalize: true, append_digit: true,
        };
        for _ in 0..100 {
            let phrase = generate_passphrase(&p, &mut rng).unwrap();
            for mot in phrase.split('.') {
                let nu = mot.trim_end_matches(|c: char| c.is_ascii_digit());
                let premier = nu.chars().next().unwrap();
                assert!(premier.is_ascii_uppercase(), "non capitalisé : {phrase}");
            }
            assert!(phrase.ends_with(|c: char| c.is_ascii_digit()), "sans chiffre : {phrase}");
        }
    }

    #[test]
    fn deux_generations_different() {
        let mut rng = OsRng;
        let p = PassphrasePolicy::default();
        assert_ne!(
            generate_passphrase(&p, &mut rng).unwrap(),
            generate_passphrase(&p, &mut rng).unwrap()
        );
    }

    #[test]
    fn tous_les_mots_sont_atteignables() {
        // Vérifie l'absence de biais grossier sur les bornes de la liste.
        let mut rng = OsRng;
        let p = PassphrasePolicy { word_count: 12, ..Default::default() };
        let mut vus = std::collections::HashSet::new();
        for _ in 0..5_000 {
            for mot in generate_passphrase(&p, &mut rng).unwrap().split('.') {
                vus.insert(mot.to_owned());
            }
        }
        assert!(vus.len() > 6_000, "seulement {} mots distincts tirés", vus.len());
    }

    #[test]
    fn politiques_invalides_rejetees() {
        let mut rng = TestRng::new(3);
        for mauvaise in [
            PassphrasePolicy { word_count: 0, ..Default::default() },
            PassphrasePolicy { word_count: 129, ..Default::default() },
        ] {
            assert_eq!(
                generate_passphrase(&mauvaise, &mut rng),
                Err(Error::InvalidGeneratorParams),
                "{mauvaise:?}"
            );
        }
    }

    #[test]
    fn entropie_de_129_bits_pour_dix_mots() {
        // log2(7776) ≈ 12,925 bits par mot.
        let p = PassphrasePolicy { word_count: 10, ..Default::default() };
        let bits = passphrase_entropy_bits(&p);
        assert!(bits > 129.0 && bits < 129.5, "entropie obtenue : {bits}");
    }

    #[test]
    fn le_separateur_par_defaut_n_apparait_dans_aucun_mot() {
        // La liste EFF contient des mots à trait d'union (drop-down, felt-tip,
        // t-shirt, yo-yo). Le séparateur par défaut doit donc être un caractère
        // qu'aucun mot ne peut contenir, sans quoi la phrase produite serait
        // ambiguë à découper.
        let separateur = PassphrasePolicy::default().separator;
        for mot in wordlist() {
            assert!(
                !mot.contains(separateur),
                "le mot {mot} contient le séparateur par défaut {separateur}"
            );
        }
    }
}
```

- [ ] **Step 3: Écrire `generator/passphrase.rs`**

```rust
//! Générateur de phrases de passe, sur la liste large de l'EFF.
//!
//! 7776 mots correspondent à cinq lancers de dé, soit environ 12,9 bits
//! par mot. Six mots donnent ~77 bits, dix mots ~129.
//!
//! La liste comporte quatre mots composés à trait d'union (`drop-down`,
//! `felt-tip`, `t-shirt`, `yo-yo`) : ce n'est pas une erreur d'extraction,
//! c'est ainsi que l'EFF la publie. C'est pourquoi le séparateur par défaut
//! n'est pas `-` (voir [`PassphrasePolicy::separator`]).

use crate::error::{Error, Result};
use crate::rng::{random_below, Rng};

/// Nombre de mots de la liste.
pub const WORDS: usize = 7776;

/// Nombre maximal de mots par phrase.
pub const MOTS_MAX: usize = 128;

/// Liste embarquée, vérifiée par les tests à chaque exécution.
static WORDLIST_BRUTE: &str = include_str!("wordlist.txt");

/// Liste de mots, une entrée par ligne.
pub fn wordlist() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static LISTE: OnceLock<Vec<&'static str>> = OnceLock::new();
    LISTE.get_or_init(|| WORDLIST_BRUTE.lines().map(str::trim).filter(|l| !l.is_empty()).collect())
}

/// Règles de génération d'une phrase de passe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphrasePolicy {
    /// Nombre de mots.
    pub word_count: usize,
    /// Caractère de séparation.
    ///
    /// La liste EFF contient quatre mots à trait d'union
    /// (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`) : `-` est donc un
    /// mauvais séparateur, car il rendrait le résultat ambigu à découper.
    /// Le champ reste un `char` libre — un appelant peut toujours choisir
    /// `-` — mais ce n'est pas la valeur par défaut.
    pub separator: char,
    /// Mettre chaque mot en capitale initiale.
    pub capitalize: bool,
    /// Ajouter un chiffre à la fin.
    pub append_digit: bool,
}

impl Default for PassphrasePolicy {
    fn default() -> Self {
        Self { word_count: 6, separator: '.', capitalize: false, append_digit: false }
    }
}

/// Entropie de la phrase produite, en bits.
///
/// Ne compte que les mots : la capitalisation et le chiffre final sont
/// déterministes ou quasi, et les faire entrer dans le calcul donnerait à
/// l'utilisateur une confiance injustifiée.
pub fn passphrase_entropy_bits(policy: &PassphrasePolicy) -> f64 {
    policy.word_count as f64 * (WORDS as f64).log2()
}

/// Tire une phrase de passe respectant la politique.
pub fn generate_passphrase(policy: &PassphrasePolicy, rng: &mut impl Rng) -> Result<String> {
    if policy.word_count == 0 || policy.word_count > MOTS_MAX {
        return Err(Error::InvalidGeneratorParams);
    }
    let mots = wordlist();
    if mots.len() != WORDS {
        return Err(Error::InvalidGeneratorParams);
    }

    let mut sortie = String::new();
    for i in 0..policy.word_count {
        if i > 0 {
            sortie.push(policy.separator);
        }
        let mot = mots[random_below(rng, WORDS as u32) as usize];
        if policy.capitalize {
            let mut caracteres = mot.chars();
            if let Some(premier) = caracteres.next() {
                sortie.extend(premier.to_uppercase());
                sortie.push_str(caracteres.as_str());
            }
        } else {
            sortie.push_str(mot);
        }
    }

    if policy.append_digit {
        sortie.push(char::from(b'0' + random_below(rng, 10) as u8));
    }
    Ok(sortie)
}
```

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-core/src/generator/mod.rs` :

```rust
//! Générateurs de secrets.

pub mod passphrase;
pub mod password;

pub use passphrase::{generate_passphrase, passphrase_entropy_bits, PassphrasePolicy};
pub use password::{entropy_bits, generate_password, PasswordPolicy};
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 129 tests (workspace total; 9 dans `generator::passphrase`).

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add the passphrase generator

Source: https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
Raw file (7776 lines, <dice roll> TAB <word>) SHA-256:
addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e
Extracted wordlist.txt (second column, 7776 lines) SHA-256:
6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522

Committed to the repository rather than pulled in through a dependency
so that the file itself is auditable. Its 7776 entries give roughly
12.9 bits per word; six words reach about 77 bits and ten about 129.

The published list itself contains four hyphenated compound words
(drop-down, felt-tip, t-shirt, yo-yo), verified byte-for-byte against
the source above rather than assumed. Two consequences follow: the
list-shape test accepts lowercase ASCII plus '-' instead of lowercase
only, and the default separator is '.' rather than '-', since '-'
would make a passphrase containing one of those words ambiguous to
split back into its words.

A test re-checks the list on every run: exactly 7776 entries, no
duplicates, lowercase ASCII (or hyphen) only, three to nine characters.
Another confirms the default separator never collides with a word.

Reported entropy counts words only. Capitalisation and the trailing
digit are near-deterministic, and folding them in would give the user
unwarranted confidence."
```

---

### Task 15: TOTP (RFC 6238)

**Files:**
- Create: `crates/sidvault-core/src/totp.rs`
- Modify: `crates/sidvault-core/src/lib.rs`

**Interfaces:**
- Consumes: `TotpConfig`, `TotpAlgorithm` (t8), `Error`, `Result` (t2)
- Produces:
  - `fn decode_base32_secret(saisie: &str) -> Result<Vec<u8>>`
  - `fn totp_code(config: &TotpConfig, unix_seconds: i64) -> Result<String>`
  - `fn seconds_remaining(config: &TotpConfig, unix_seconds: i64) -> Result<u32>`
  - `fn parse_otpauth_uri(uri: &str) -> Result<(String, TotpConfig)>` — renvoie l'étiquette et la configuration

**Pourquoi l'analyse d'URI `otpauth://` vit ici et non dans l'interface.** C'est de la logique pure, et l'architecture interdit à `sidvault-ui` de porter de la logique (spec §3). Le décodage d'un QR code reste côté interface ; la chaîne qu'il produit est analysée ici.

**L'heure est injectée**, comme partout dans cette crate : `unix_seconds` est un paramètre. C'est aussi ce qui rend les vecteurs de la RFC directement rejouables.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/src/totp.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn config_rfc(digits: u8) -> TotpConfig {
        TotpConfig {
            // La RFC 6238 utilise la chaîne ASCII "12345678901234567890".
            secret: b"12345678901234567890".to_vec(),
            digits,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        }
    }

    /// RFC 6238, appendice B — vecteurs SHA-1 sur 8 chiffres.
    ///
    /// NE JAMAIS ajuster ces constantes pour faire passer le test : c'est
    /// le code qui doit changer.
    #[test]
    fn rfc6238_vecteurs_sha1() {
        let c = config_rfc(8);
        for (temps, attendu) in [
            (59i64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(totp_code(&c, temps).unwrap(), attendu, "à t = {temps}");
        }
    }

    #[test]
    fn six_chiffres_sont_les_six_derniers_des_huit() {
        let huit = config_rfc(8);
        let six = config_rfc(6);
        for temps in [59i64, 1_111_111_109, 1_234_567_890] {
            let a = totp_code(&huit, temps).unwrap();
            let b = totp_code(&six, temps).unwrap();
            assert_eq!(b, &a[2..], "à t = {temps}");
            assert_eq!(b.len(), 6);
        }
    }

    #[test]
    fn le_code_est_stable_dans_son_pas_et_change_au_suivant() {
        let c = config_rfc(6);
        assert_eq!(totp_code(&c, 60).unwrap(), totp_code(&c, 89).unwrap());
        assert_ne!(totp_code(&c, 89).unwrap(), totp_code(&c, 90).unwrap());
    }

    #[test]
    fn temps_restant() {
        let c = config_rfc(6);
        assert_eq!(seconds_remaining(&c, 60).unwrap(), 30);
        assert_eq!(seconds_remaining(&c, 75).unwrap(), 15);
        assert_eq!(seconds_remaining(&c, 89).unwrap(), 1);
        assert_eq!(seconds_remaining(&c, 90).unwrap(), 30);
    }

    #[test]
    fn les_autres_algorithmes_produisent_des_codes_valides_et_differents() {
        let base = config_rfc(6);
        for algo in [TotpAlgorithm::Sha256, TotpAlgorithm::Sha512] {
            // `secret` est nommé explicitement : `TotpConfig` implémente
            // `Drop` (via `ZeroizeOnDrop`), et Rust interdit de déplacer un
            // champ non-`Copy` hors d'un type `Drop` par syntaxe de mise à
            // jour fonctionnelle.
            let c = TotpConfig { algorithm: algo, secret: base.secret.clone(), ..base.clone() };
            let code = totp_code(&c, 59).unwrap();
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()), "code : {code}");
            assert_ne!(code, totp_code(&base, 59).unwrap(), "{algo:?} coïncide avec SHA-1");
        }
    }

    #[test]
    fn configurations_invalides_rejetees() {
        // `secret` est nommé explicitement dans les trois premiers cas : voir
        // la remarque de `les_autres_algorithmes_produisent_des_codes_valides_et_differents`.
        let base = config_rfc(6);
        for mauvaise in [
            TotpConfig { digits: 5, secret: base.secret.clone(), ..base.clone() },
            TotpConfig { digits: 9, secret: base.secret.clone(), ..base.clone() },
            TotpConfig { period_secs: 0, secret: base.secret.clone(), ..base.clone() },
            TotpConfig { secret: vec![], ..base.clone() },
        ] {
            assert!(totp_code(&mauvaise, 59).is_err(), "acceptée à tort : {mauvaise:?}");
        }
    }

    #[test]
    fn temps_negatif_rejete() {
        assert!(totp_code(&config_rfc(6), -1).is_err());
    }

    #[test]
    fn decodage_base32_du_secret() {
        // "12345678901234567890" en Base32.
        assert_eq!(
            decode_base32_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890".to_vec()
        );
        // Tolérance : minuscules, espaces, remplissage.
        assert_eq!(
            decode_base32_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(),
            b"12345678901234567890".to_vec()
        );
        assert!(decode_base32_secret("").is_err());
        assert!(decode_base32_secret("1!8@").is_err());
    }

    #[test]
    fn analyse_d_uri_otpauth() {
        let (etiquette, c) = parse_otpauth_uri(
            "otpauth://totp/Exemple:chris@exemple.test\
             ?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Exemple&digits=8&period=60&algorithm=SHA256",
        ).unwrap();

        assert_eq!(etiquette, "Exemple:chris@exemple.test");
        assert_eq!(c.secret, b"12345678901234567890".to_vec());
        assert_eq!(c.digits, 8);
        assert_eq!(c.period_secs, 60);
        assert_eq!(c.algorithm, TotpAlgorithm::Sha256);
    }

    #[test]
    fn analyse_d_uri_avec_valeurs_par_defaut() {
        let (_, c) = parse_otpauth_uri(
            "otpauth://totp/Site?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ).unwrap();
        assert_eq!(c.digits, 6);
        assert_eq!(c.period_secs, 30);
        assert_eq!(c.algorithm, TotpAlgorithm::Sha1);
    }

    #[test]
    fn uris_invalides_rejetees() {
        for mauvaise in [
            "",
            "https://exemple.test",
            "otpauth://hotp/Site?secret=GEZDGNBVGY3TQOJQ",
            "otpauth://totp/Site",
            "otpauth://totp/Site?secret=!!!!",
            "otpauth://totp/Site?secret=GEZDGNBVGY3TQOJQ&digits=99",
        ] {
            assert!(parse_otpauth_uri(mauvaise).is_err(), "acceptée à tort : {mauvaise}");
        }
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-core totp`
Expected: FAIL à la compilation — `totp` module not found.

- [ ] **Step 3: Écrire `totp.rs`**

```rust
//! Codes TOTP (RFC 6238).
//!
//! L'heure est un paramètre, jamais lue depuis le système : les vecteurs
//! de la RFC sont donc rejouables tels quels.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::error::{Error, Result};
use crate::model::{TotpAlgorithm, TotpConfig};

fn valider(config: &TotpConfig) -> Result<()> {
    if config.secret.is_empty()
        || !(6..=8).contains(&config.digits)
        || config.period_secs == 0
    {
        return Err(Error::InvalidGeneratorParams);
    }
    Ok(())
}

// Trois branches écrites à la main plutôt qu'une fonction générique : `hmac`
// réexporte `digest` (`hmac::digest`), donc la borne générique aurait pu être
// nommée par ce chemin sans ajouter de dépendance. La forme explicite est un
// choix délibéré : elle évite de dépendre de détails de chemins de traits qui
// varient d'une version de `digest` à l'autre, et se lit plus simplement à
// seulement trois algorithmes.
fn hmac_de(algorithme: TotpAlgorithm, cle: &[u8], message: &[u8]) -> Vec<u8> {
    match algorithme {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(cle).expect("HMAC accepte toute longueur");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(cle).expect("HMAC accepte toute longueur");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(cle).expect("HMAC accepte toute longueur");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// Calcule le code TOTP pour l'instant donné.
pub fn totp_code(config: &TotpConfig, unix_seconds: i64) -> Result<String> {
    valider(config)?;
    if unix_seconds < 0 {
        return Err(Error::InvalidGeneratorParams);
    }

    let compteur = (unix_seconds as u64) / config.period_secs as u64;
    let condense = hmac_de(config.algorithm, &config.secret, &compteur.to_be_bytes());

    // Troncature dynamique, RFC 4226 §5.3.
    let decalage = (condense[condense.len() - 1] & 0x0F) as usize;
    let binaire = u32::from_be_bytes(
        condense[decalage..decalage + 4].try_into().expect("4 octets"),
    ) & 0x7FFF_FFFF;

    let modulo = 10u32.pow(config.digits as u32);
    Ok(format!("{:0width$}", binaire % modulo, width = config.digits as usize))
}

/// Secondes restantes avant l'expiration du code courant.
pub fn seconds_remaining(config: &TotpConfig, unix_seconds: i64) -> Result<u32> {
    valider(config)?;
    if unix_seconds < 0 {
        return Err(Error::InvalidGeneratorParams);
    }
    let periode = config.period_secs as u64;
    Ok((periode - (unix_seconds as u64) % periode) as u32)
}

/// Décode un secret TOTP saisi en Base32.
///
/// Tolère les minuscules, les espaces, les tirets `-` et le remplissage
/// `=`, que les émetteurs présentent de façon très variable.
pub fn decode_base32_secret(saisie: &str) -> Result<Vec<u8>> {
    let normalise: String = saisie
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if normalise.is_empty() {
        return Err(Error::InvalidGeneratorParams);
    }
    BASE32_NOPAD
        .decode(normalise.as_bytes())
        .map_err(|_| Error::InvalidGeneratorParams)
}

/// Analyse une URI `otpauth://totp/...`.
///
/// Renvoie l'étiquette affichée et la configuration. Les paramètres absents
/// prennent les valeurs par défaut de la RFC : 6 chiffres, 30 secondes,
/// SHA-1. Si un paramètre est répété, c'est sa dernière valeur qui est
/// retenue.
pub fn parse_otpauth_uri(uri: &str) -> Result<(String, TotpConfig)> {
    let reste = uri
        .strip_prefix("otpauth://totp/")
        .ok_or(Error::InvalidGeneratorParams)?;

    let (etiquette_brute, requete) = match reste.split_once('?') {
        Some((e, q)) => (e, q),
        None => return Err(Error::InvalidGeneratorParams),
    };

    let mut secret = None;
    let mut digits = 6u8;
    let mut period_secs = 30u32;
    let mut algorithm = TotpAlgorithm::Sha1;

    for paire in requete.split('&') {
        let (cle, valeur) = paire.split_once('=').ok_or(Error::InvalidGeneratorParams)?;
        match cle.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decode_base32_secret(valeur)?),
            "digits" => {
                digits = valeur.parse().map_err(|_| Error::InvalidGeneratorParams)?;
            }
            "period" => {
                period_secs = valeur.parse().map_err(|_| Error::InvalidGeneratorParams)?;
            }
            "algorithm" => {
                algorithm = match valeur.to_ascii_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => return Err(Error::InvalidGeneratorParams),
                };
            }
            // Les paramètres inconnus (issuer, image…) sont ignorés.
            _ => {}
        }
    }

    let config = TotpConfig {
        secret: secret.ok_or(Error::InvalidGeneratorParams)?,
        digits,
        period_secs,
        algorithm,
    };
    valider(&config)?;

    Ok((etiquette_brute.to_owned(), config))
}
```

> **Note sur `hmac_de` :** le bloc ci-dessus utilise directement trois branches écrites à la main, pas une fonction générique interne. `hmac` réexporte `digest` (`hmac::digest`), donc une borne générique du type `D: digest::core_api::CoreProxy` *aurait pu* être nommée par ce chemin sans ajouter `digest` aux dépendances — ce n'est donc pas une impossibilité de compilation. La forme à trois branches reste préférable : elle évite de dépendre de détails de chemins de traits qui varient d'une version de `digest` à l'autre, et se lit plus simplement à seulement trois algorithmes.

- [ ] **Step 4: Déclarer le module**

Dans `lib.rs`, après `pub mod secret;` :

```rust
pub mod totp;
```

- [ ] **Step 5: Vérifier que les tests passent**

Run: `cargo test -p sidvault-core`
Expected: PASS, 129 tests. Les vecteurs RFC 6238 doivent passer du premier coup.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-core/src/
git commit -m "feat(core): add TOTP code generation

Checked against all six RFC 6238 SHA-1 test vectors. Time is a
parameter rather than read from the system clock, which is what makes
those vectors replayable as written.

otpauth:// URI parsing lives here rather than in the UI: it is pure
logic, and the architecture keeps logic out of the UI crate. QR
decoding stays on the UI side; the string it produces is parsed here.

Base32 secret decoding tolerates lowercase, spaces and padding, since
issuers present secrets in widely varying shapes."
```

---

### Task 16: Tests par propriétés

**Files:**
- Create: `crates/sidvault-core/tests/properties.rs`

**Interfaces:**
- Consumes: l'API publique de `sidvault-core`
- Produces: rien de nouveau — filet de sécurité sur des invariants que les tests par l'exemple ne peuvent pas couvrir exhaustivement.

**Ce que ces tests apportent en plus.** Les tâches précédentes vérifient des cas choisis. `proptest` explore l'espace des entrées et réduit automatiquement tout contre-exemple au plus petit cas fautif. Les invariants ci-dessous sont ceux de la spec §9 : aller-retour intégral, détection de toute altération d'un octet, préservation du contenu lors d'un changement de mot de passe, et neutralité des opérations sur les keyslots.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-core/tests/properties.rs` :

```rust
//! Invariants de `sidvault-core`, vérifiés par exploration (spec §9).

use proptest::prelude::*;

use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::generator::{
    generate_passphrase, generate_password, PassphrasePolicy, PasswordPolicy,
};
use sidvault_core::keyslot::Credentials;
use sidvault_core::model::{EntryId, EntryKind, EntryMeta, EntrySecret};
use sidvault_core::rng::TestRng;
use sidvault_core::{LockedVault, UnlockedVault};

const MDP: &[u8] = b"un mot de passe maitre assez long";
const KEYFILE: &[u8] = &[0x42; 32];
const T0: i64 = 1_700_000_000_000;

/// Paramètres minimaux : ces tests vérifient des invariants, pas un coût.
fn params() -> Argon2Params {
    Argon2Params { m_kib: 8192, t: 1, p: 1 }
}

fn creds() -> Credentials<'static> {
    Credentials::PasswordKeyfile { password: MDP, keyfile: KEYFILE }
}

/// Construit un coffre contenant les entrées décrites, et le sérialise.
fn coffre_avec(entrees: &[(String, String)], graine: u8) -> (Vec<u8>, Vec<EntryId>) {
    let mut rng = TestRng::new(graine);
    let (mut coffre, _) = UnlockedVault::create(MDP, KEYFILE, params(), T0, &mut rng).unwrap();

    let mut ids = Vec::new();
    for (titre, mot_de_passe) in entrees {
        let id = EntryId::generate(&mut rng);
        ids.push(id);
        let meta = EntryMeta {
            id,
            kind: EntryKind::Login,
            title: titre.clone(),
            urls: vec![],
            username: None,
            folder: None,
            tags: vec![],
            created_at: T0,
            updated_at: T0,
        };
        let secret = EntrySecret {
            password: Some(mot_de_passe.clone()),
            note: None,
            totp: None,
        };
        coffre.upsert(meta, &secret, T0, &mut rng).unwrap();
    }
    (coffre.serialize(&mut rng).unwrap(), ids)
}

/// Jusqu'à 8 entrées, titres et mots de passe UTF-8 arbitraires non vides.
fn entrees() -> impl Strategy<Value = Vec<(String, String)>> {
    prop::collection::vec((".{1,40}", ".{1,60}"), 0..8)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Tout coffre sérialisé se relit à l'identique.
    #[test]
    fn aller_retour_integral(entrees in entrees()) {
        let (octets, ids) = coffre_avec(&entrees, 1);
        let relu = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        prop_assert_eq!(relu.list().len(), entrees.len());
        for (id, (titre, mot_de_passe)) in ids.iter().zip(&entrees) {
            let meta = relu.list().iter().find(|m| m.id == *id).unwrap();
            prop_assert_eq!(&meta.title, titre);
            prop_assert_eq!(relu.reveal(id).unwrap().password.as_ref(), Some(mot_de_passe));
        }
    }

    /// Toute modification d'un seul octet est détectée — jamais une
    /// ouverture silencieuse sur un contenu altéré.
    #[test]
    fn tout_octet_modifie_est_detecte(
        entrees in prop::collection::vec((".{1,20}", ".{1,20}"), 1..4),
        position in 0usize..4096,
        masque in 1u8..=255,
    ) {
        let (octets, ids) = coffre_avec(&entrees, 2);
        prop_assume!(position < octets.len());

        let mut altere = octets.clone();
        altere[position] ^= masque;
        prop_assume!(altere != octets);

        let resultat = LockedVault::parse(&altere).and_then(|v| v.unlock(&creds()));
        match resultat {
            Err(_) => {}
            Ok(coffre) => {
                // Une altération dans une zone non couverte reste possible si
                // et seulement si le contenu est rigoureusement inchangé.
                // `list()` ne reflète que l'index : il faut aussi déchiffrer au
                // moins un corps d'entrée, car `unlock` ne les ouvre pas et un
                // octet retourné dans un nonce ou un texte chiffré d'entrée
                // passerait sinon inaperçu.
                let intact = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();
                prop_assert_eq!(coffre.list(), intact.list(),
                    "octet {} altéré et pourtant index différent accepté", position);

                // `unlock` n'authentifie pas les corps d'entrées : chacun est
                // chiffré et scellé (AEAD) individuellement, et n'est ouvert
                // qu'à la demande. Une altération logée dans le nonce ou le
                // texte chiffré d'un corps n'est donc détectée qu'à sa
                // lecture — via l'échec d'authentification `reveal` renvoie
                // alors une erreur, ce qui est correct et déjà couvert par
                // `intact` réussissant toujours. Le seul résultat que cette
                // propriété doit refuser est un corps altéré qui s'ouvre tout
                // de même, avec un contenu différent de l'original : la vraie
                // ouverture silencieuse sur un contenu falsifié.
                for id in &ids {
                    if let Ok(revele) = coffre.reveal(id) {
                        let attendu = intact.reveal(id).unwrap();
                        prop_assert_eq!(
                            revele, attendu,
                            "octet {} altéré et pourtant entrée déchiffrée différente acceptée",
                            position
                        );
                    }
                }
            }
        }
    }

    /// Changer de mot de passe maître préserve intégralement le contenu.
    #[test]
    fn changement_de_mot_de_passe_preserve_le_contenu(entrees in entrees()) {
        let (octets, ids) = coffre_avec(&entrees, 3);
        let mut rng = TestRng::new(30);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        let nouveau: &[u8] = b"un tout autre mot de passe maitre";
        coffre.change_master_password(nouveau, KEYFILE, params(), &mut rng).unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        let relu = LockedVault::parse(&apres)
            .unwrap()
            .unlock(&Credentials::PasswordKeyfile { password: nouveau, keyfile: KEYFILE })
            .unwrap();

        prop_assert_eq!(relu.list().len(), entrees.len());
        for (id, (_, mot_de_passe)) in ids.iter().zip(&entrees) {
            prop_assert_eq!(relu.reveal(id).unwrap().password.as_ref(), Some(mot_de_passe));
        }
    }

    /// L'ancien mot de passe n'ouvre plus rien après changement.
    #[test]
    fn l_ancien_mot_de_passe_ne_fonctionne_plus(entrees in entrees()) {
        let (octets, _) = coffre_avec(&entrees, 4);
        let mut rng = TestRng::new(40);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();
        coffre.change_master_password(b"autre chose entierement", KEYFILE, params(), &mut rng)
            .unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        prop_assert!(LockedVault::parse(&apres).unwrap().unlock(&creds()).is_err());
    }

    /// Ajouter puis retirer un keyslot laisse le contenu intact.
    #[test]
    fn les_operations_sur_keyslots_sont_neutres(entrees in entrees()) {
        let (octets, ids) = coffre_avec(&entrees, 5);
        let mut rng = TestRng::new(50);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        coffre.add_keyslot(
            &Credentials::Machine { password: MDP, machine_secret: &[0xAB; 32] },
            params(), 1234, &mut rng,
        ).unwrap();
        coffre.remove_keyslot(2).unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        let relu = LockedVault::parse(&apres).unwrap().unlock(&creds()).unwrap();
        for (id, (_, mot_de_passe)) in ids.iter().zip(&entrees) {
            prop_assert_eq!(relu.reveal(id).unwrap().password.as_ref(), Some(mot_de_passe));
        }
    }

    /// Aucune suite d'octets ne doit faire paniquer le parseur.
    #[test]
    fn le_parseur_ne_panique_jamais(octets in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = LockedVault::parse(&octets);
    }

    /// Le générateur respecte toujours la longueur demandée.
    #[test]
    fn longueur_de_mot_de_passe_toujours_respectee(longueur in 4usize..=256) {
        let mut rng = TestRng::new(60);
        let politique = PasswordPolicy { length: longueur, ..Default::default() };
        let mot = generate_password(&politique, &mut rng).unwrap();
        prop_assert_eq!(mot.chars().count(), longueur);
    }

    /// Le générateur de phrases respecte toujours le nombre de mots.
    #[test]
    fn nombre_de_mots_toujours_respecte(nombre in 1usize..=32) {
        let mut rng = TestRng::new(61);
        let politique = PassphrasePolicy { word_count: nombre, ..Default::default() };
        let phrase = generate_passphrase(&politique, &mut rng).unwrap();
        prop_assert_eq!(phrase.split('-').count(), nombre);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent, puis passent**

Run: `cargo test -p sidvault-core --test properties`

Ces tests s'appuient uniquement sur l'API déjà construite : ils doivent **passer directement**. S'ils échouent, c'est un défaut réel dans une tâche précédente, pas un test à ajuster. Réduire le contre-exemple fourni par `proptest`, corriger le code fautif, et relancer.

- [ ] **Step 3: Vérifier l'ensemble de la suite**

Run: `cargo test --all-features`
Expected: PASS, 137 tests.

- [ ] **Step 4: Commit**

```bash
git add crates/sidvault-core/tests/
git commit -m "test(core): add property tests over vault invariants

Earlier tasks check chosen cases; these explore the input space and
shrink any counterexample to its smallest failing form.

The invariants are the ones the specification calls for: a serialised
vault always reads back identically, any single flipped byte is
detected rather than silently accepted, changing the master password
preserves the whole contents while retiring the old one, keyslot
operations are content-neutral, and the parser never panics on
arbitrary bytes."
```

---

### Task 17: Fuzzing et corpus de compatibilité de format

**Files:**
- Create: `fuzz/Cargo.toml`
- Create: `fuzz/fuzz_targets/parse_vault.rs`
- Create: `fuzz/fuzz_targets/parse_header.rs`
- Create: `crates/sidvault-core/tests/format_corpus.rs`
- Create: `crates/sidvault-core/tests/fixtures/v1_minimal.svault`
- Create: `crates/sidvault-core/tests/fixtures/v1_complet.svault`
- Modify: `Cargo.toml` (exclure `fuzz` du workspace)
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `LockedVault::parse`, `Header::decode`, l'API de création
- Produces: deux cibles de fuzzing et un corpus versionné.

**Le corpus de compatibilité est la protection contre le pire bug du projet** : une mise à jour qui rendrait illisibles les coffres existants (spec §9). Des fichiers de référence sont générés une fois, committés, et doivent s'ouvrir à jamais. Toute modification du format devra donc soit les préserver, soit ajouter explicitement une migration.

**Le fuzzing vise le parseur**, qui lit des octets potentiellement fabriqués. Il complète les tests par propriétés de la tâche 16 : ceux-ci explorent des octets aléatoires, `cargo-fuzz` explore en s'orientant sur la couverture de code, ce qui atteint des branches que l'aléa uniforme ne trouverait jamais.

- [ ] **Step 1: Écrire le générateur et le test de corpus**

`crates/sidvault-core/tests/format_corpus.rs` :

```rust
//! Corpus de compatibilité de format (spec §9).
//!
//! Ces fichiers sont générés une fois et versionnés. Ils doivent s'ouvrir
//! avec toutes les versions futures du code. Une modification de format qui
//! les casse doit s'accompagner d'une migration explicite.

use std::path::{Path, PathBuf};

use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::keyslot::Credentials;
use sidvault_core::model::{EntryId, EntryKind, EntryMeta, EntrySecret, TotpAlgorithm, TotpConfig};
use sidvault_core::rng::TestRng;
use sidvault_core::{LockedVault, UnlockedVault};

const MDP: &[u8] = b"mot de passe du corpus de reference";
const KEYFILE: &[u8] = &[0x11; 32];
const T0: i64 = 1_700_000_000_000;

fn params() -> Argon2Params {
    Argon2Params { m_kib: 8192, t: 1, p: 1 }
}

fn creds() -> Credentials<'static> {
    Credentials::PasswordKeyfile { password: MDP, keyfile: KEYFILE }
}

fn dossier() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Coffre sans aucune entrée.
fn construire_minimal() -> Vec<u8> {
    let mut rng = TestRng::new(200);
    let (mut coffre, _) = UnlockedVault::create(MDP, KEYFILE, params(), T0, &mut rng).unwrap();
    coffre.serialize(&mut rng).unwrap()
}

/// Coffre exerçant tous les types de keyslot et d'entrée.
fn construire_complet() -> Vec<u8> {
    let mut rng = TestRng::new(201);
    let (mut coffre, _) = UnlockedVault::create(MDP, KEYFILE, params(), T0, &mut rng).unwrap();

    coffre.add_keyslot(
        &Credentials::Machine { password: MDP, machine_secret: &[0xAB; 32] },
        params(), 4242, &mut rng,
    ).unwrap();

    let identifiant = EntryMeta {
        id: EntryId::from_bytes([1u8; 16]),
        kind: EntryKind::Login,
        title: "Banque — accents, émojis 🔐".to_owned(),
        urls: vec!["https://banque.example".to_owned(), "https://m.banque.example".to_owned()],
        username: Some("chris".to_owned()),
        folder: Some("Finance".to_owned()),
        tags: vec!["important".to_owned(), "2fa".to_owned()],
        created_at: T0,
        updated_at: T0 + 5_000,
    };
    coffre.upsert(identifiant, &EntrySecret {
        password: Some("correct-cheval-batterie-agrafe".to_owned()),
        note: None,
        totp: Some(TotpConfig {
            secret: b"12345678901234567890".to_vec(),
            digits: 6,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        }),
    }, T0 + 5_000, &mut rng).unwrap();

    let note = EntryMeta {
        id: EntryId::from_bytes([2u8; 16]),
        kind: EntryKind::SecureNote,
        title: "Codes de secours".to_owned(),
        urls: vec![],
        username: None,
        folder: None,
        tags: vec![],
        created_at: T0,
        updated_at: T0,
    };
    coffre.upsert(note, &EntrySecret {
        password: None,
        note: Some("ligne 1\nligne 2\tavec tabulation".to_owned()),
        totp: None,
    }, T0, &mut rng).unwrap();

    coffre.serialize(&mut rng).unwrap()
}

/// Régénère le corpus. À n'exécuter que lors d'une évolution *volontaire*
/// du format, accompagnée d'une migration :
///
/// ```text
/// cargo test -p sidvault-core --test format_corpus -- --ignored regenerer
/// ```
#[test]
#[ignore = "réécrit le corpus de référence"]
fn regenerer_le_corpus() {
    std::fs::create_dir_all(dossier()).unwrap();
    std::fs::write(dossier().join("v1_minimal.svault"), construire_minimal()).unwrap();
    std::fs::write(dossier().join("v1_complet.svault"), construire_complet()).unwrap();
}

#[test]
fn le_corpus_v1_reste_lisible() {
    for nom in ["v1_minimal.svault", "v1_complet.svault"] {
        let octets = std::fs::read(dossier().join(nom))
            .unwrap_or_else(|e| panic!("corpus {nom} absent : {e}"));
        let coffre = LockedVault::parse(&octets)
            .unwrap_or_else(|e| panic!("corpus {nom} illisible : {e}"))
            .unlock(&creds())
            .unwrap_or_else(|e| panic!("corpus {nom} indéverrouillable : {e}"));

        if nom == "v1_complet.svault" {
            assert_eq!(coffre.list().len(), 2, "corpus {nom}");
            let secret = coffre.reveal(&EntryId::from_bytes([1u8; 16])).unwrap();
            assert_eq!(secret.password.as_deref(), Some("correct-cheval-batterie-agrafe"));
            assert!(secret.totp.is_some());
        } else {
            assert!(coffre.list().is_empty(), "corpus {nom}");
        }
    }
}

/// Le format doit être stable : régénérer doit produire les mêmes octets.
#[test]
fn la_generation_est_reproductible() {
    let attendu = std::fs::read(dossier().join("v1_minimal.svault")).unwrap();
    assert_eq!(
        construire_minimal(),
        attendu,
        "la sérialisation a changé — soit un bug, soit une évolution de format à migrer"
    );
}
```

- [ ] **Step 2: Générer le corpus et vérifier**

Run: `cargo test -p sidvault-core --test format_corpus -- --ignored regenerer`
Expected: PASS, deux fichiers écrits dans `tests/fixtures/`.

Run: `cargo test -p sidvault-core --test format_corpus`
Expected: PASS, 2 tests.

- [ ] **Step 3: Écrire les cibles de fuzzing**

`fuzz/Cargo.toml` :

```toml
[package]
name = "sidvault-fuzz"
version = "0.0.0"
publish = false
edition = "2021"

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"
sidvault-core = { path = "../crates/sidvault-core" }

[[bin]]
name = "parse_vault"
path = "fuzz_targets/parse_vault.rs"
test = false
doc = false

[[bin]]
name = "parse_header"
path = "fuzz_targets/parse_header.rs"
test = false
doc = false
```

`fuzz/fuzz_targets/parse_vault.rs` :

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use sidvault_core::LockedVault;

// Le fichier coffre peut avoir été entièrement fabriqué : son analyse doit
// se solder par une erreur, jamais par une panique ou un débordement.
fuzz_target!(|data: &[u8]| {
    let _ = LockedVault::parse(data);
});
```

`fuzz/fuzz_targets/parse_header.rs` :

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use sidvault_core::vault::header::Header;

fuzz_target!(|data: &[u8]| {
    let _ = Header::decode(data);
});
```

- [ ] **Step 4: Exclure `fuzz` du workspace**

Dans le `Cargo.toml` racine, sous `[workspace]` :

```toml
exclude = ["fuzz"]
```

Sans cette exclusion, `cargo test` à la racine tenterait de compiler les cibles `libfuzzer`, qui exigent la chaîne nightly.

- [ ] **Step 5: Lancer le fuzzing**

Le fuzzing exige la chaîne nightly et `cargo-fuzz` :

```bash
cargo install cargo-fuzz
```

Puis, depuis la racine :

```bash
cargo +nightly fuzz run parse_header -- -max_total_time=120
```

```bash
cargo +nightly fuzz run parse_vault -- -max_total_time=300
```

Expected: aucun plantage. Toute panique découverte est un défaut réel du parseur : corriger le code, puis ajouter le cas trouvé comme test unitaire dans la tâche 10 ou 11 avant de relancer.

- [ ] **Step 6: Ajouter le corpus à l'intégration continue**

Dans `.github/workflows/ci.yml`, ajouter un job. Le fuzzing n'y tourne pas à chaque commit — il est trop lent — mais une passe courte hebdomadaire attrape les régressions :

```yaml
  fuzz-smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@nightly
      - uses: Swatinem/rust-cache@v2
      - run: cargo install cargo-fuzz
      - run: cargo +nightly fuzz run parse_header -- -max_total_time=60
      - run: cargo +nightly fuzz run parse_vault -- -max_total_time=60
```

Et déclencher ce job hebdomadairement en ajoutant au bloc `on:` en tête de fichier :

```yaml
  schedule:
    - cron: "0 4 * * 1"
```

- [ ] **Step 7: Vérifier l'ensemble**

Run: `cargo test --all-features`
Expected: PASS, 140 tests (le test `regenerer_le_corpus` est ignoré).

Run: `cargo clippy --all-targets -- -D warnings`
Expected: aucun avertissement.

Run: `cargo fmt --all --check`
Expected: aucune différence.

- [ ] **Step 8: Commit**

```bash
git add fuzz/ crates/sidvault-core/tests/ Cargo.toml .github/
git commit -m "test(core): add fuzzing targets and a format compatibility corpus

The corpus guards against the worst bug this project could ship: an
update that makes existing vaults unreadable. Reference files are
generated once and committed, and must open forever. A format change
that breaks them has to come with an explicit migration.

A third test asserts serialisation is byte-reproducible, so a silent
format drift shows up as a failure rather than as a corpus that happens
to still open.

Fuzzing targets the parser, which reads bytes that may be fabricated.
It complements the property tests: those draw uniformly random bytes,
while cargo-fuzz steers by coverage and reaches branches uniform
randomness would never find. It runs weekly rather than per commit."
```

---

## Fin du jalon J1

À l'issue de la tâche 17, `sidvault-core` est complet et vérifié :

- 140 tests, dont les vecteurs RFC 5869 et RFC 6238, les tests par propriétés et le corpus de compatibilité
- deux cibles de fuzzing sur le parseur
- `clippy` sans avertissement, `cargo-deny` sans alerte, `Cargo.lock` versionné
- aucune I/O, aucun accès réseau, aucune lecture d'horloge dans la crate

**Ce que J2 pourra consommer :** `LockedVault::parse` / `unlock`, `UnlockedVault` et son API entrée par entrée, `calibrate` (auquel l'agent fournira un vrai chronomètre), et `Credentials::Machine` (auquel l'agent fournira le secret descellé par le TPM).

**Ce qui reste explicitement hors de cette crate**, et relève de J2 : lecture et écriture du fichier, écritures atomiques, rotation des sauvegardes, `VirtualLock`, horloge, et interaction avec Windows Hello.
