# Fenêtre native pour les portefeuilles crypto — Plan d'implémentation


**Goal:** Remplacer, sur demande explicite (`--fenetre`), les prompts terminal de `sidvault add-wallet`/`reveal-wallet-seed` par une vraie fenêtre native Win32/GDI, et donner à `sidvault-ui` un bouton qui la déclenche en sous-processus — sans jamais faire traverser un secret de portefeuille par l'agent ni par WebView2.

**Architecture:** Un nouveau module `sidvault-cli::wallet_window`, sur le modèle de `sidvault-agent::win32::unlock_window` (contrôles `EDIT` natifs, aucun moteur de rendu), avec trois écrans séquentiels (ouverture, puis ajout OU révélation selon la commande). `sidvault-ui` lance `sidvault.exe add-wallet --fenetre` / `reveal-wallet-seed <id> --fenetre` en sous-processus et attend sa sortie — aucun nouveau message protocolaire.

**Tech Stack:** Rust, `windows-sys` (Win32 brut, déjà une dépendance de l'agent — à ajouter à `sidvault-cli`), Tauri 2 (`std::process::Command` côté `sidvault-ui`, pas de nouveau plugin).

**Spec:** `docs/conception/specs/2026-08-23-fenetre-portefeuille-design.md`

## Global Constraints

- Aucun secret (mot de passe maître, fichier-clé, phrase mnémonique) ne transite jamais par un argument de ligne de commande, dans aucune direction — seul un identifiant d'entrée (non secret) peut apparaître en argument.
- `--fenetre` est strictement additif : sans lui, `add-wallet`/`reveal-wallet-seed` gardent leur comportement texte actuel à l'octet près.
- Cette fonctionnalité n'ajoute et ne modifie aucun message de `sidvault-proto`, et ne touche à rien dans `sidvault-agent`.
- La phrase mnémonique n'est jamais copiée automatiquement au presse-papiers à l'ouverture de l'écran de révélation — geste explicite requis (bouton Copier).
- Toute nouvelle fenêtre Win32 doit être `panic = "abort"`-safe : aucune panique possible dans un `WNDPROC` (`docs/design.md` §8).
- Identifiants et commentaires en français, dans le style déjà en place (le commentaire explique *pourquoi*, jamais *quoi*).

---

### Task 1 : Indicateur `--fenetre`, erreur d'annulation, squelette du module

**Files:**
- Modify: `crates/sidvault-cli/Cargo.toml` (ajout de `windows-sys`)
- Modify: `crates/sidvault-cli/src/errors.rs`
- Modify: `crates/sidvault-cli/src/bin/sidvault.rs`
- Create: `crates/sidvault-cli/src/wallet_window/mod.rs`
- Modify: `crates/sidvault-cli/src/lib.rs` (si `wallet_window` doit y être déclaré — vérifier d'abord comment `recovery_kit` y est déclaré et suivre exactement le même schéma)

**Interfaces:**
- Produces: `CliError::FenetrePortefeuilleAnnulee` (variant sans donnée), `pub mod wallet_window;` déclaré au même niveau que `pub mod recovery_kit;`, `Commande::AddWallet { fenetre: bool }`, `Commande::RevealWalletSeed { selecteur: String, afficher: bool, fenetre: bool }`.

- [ ] **Step 1 : Vérifier comment `recovery_kit` est déclaré**

Run: `grep -n "recovery_kit" crates/sidvault-cli/src/lib.rs`

Reproduire exactement le même schéma de déclaration (`pub mod` ou non, `#[cfg(...)]` éventuel) pour `wallet_window`.

- [ ] **Step 2 : Ajouter la dépendance `windows-sys`**

Dans `crates/sidvault-cli/Cargo.toml`, vérifier d'abord si `windows-sys` y figure déjà (`grep -n "windows-sys" crates/sidvault-cli/Cargo.toml`) — `recovery_kit` en dépend déjà pour son propre Win32, donc c'est probablement déjà présent avec les bonnes features. Si les features nécessaires pour créer des fenêtres et des contrôles `EDIT` (`Win32_UI_WindowsAndMessaging`, `Win32_UI_Controls`, `Win32_UI_Input_KeyboardAndMouse`, `Win32_Graphics_Gdi`, `Win32_Foundation`, `Win32_System_LibraryLoader`) n'y sont pas toutes déjà listées, les ajouter — comparer avec la liste de `crates/sidvault-agent/Cargo.toml`'s `windows-sys` pour `unlock_window.rs`.

- [ ] **Step 3 : Ajouter l'erreur d'annulation**

Dans `crates/sidvault-cli/src/errors.rs`, ajouter un nouveau variant `pub enum CliError` (chercher où `CreationNotConfirmed`/`RenewalNotConfirmed`/`RemovalNotConfirmed` sont déclarés et ajouter juste à côté, avec un commentaire de doc sur le même modèle) :

```rust
    /// La fenêtre native de portefeuille (`--fenetre`) a été fermée sans
    /// aboutir — Annuler, Alt+F4, Échap. Pas une erreur de saisie : le
    /// même traitement que refuser une confirmation ailleurs dans ce CLI.
    FenetrePortefeuilleAnnulee,
```

Ajouter son message d'erreur (chercher l'`impl std::fmt::Display for CliError` ou équivalent — `recovery_kit` a probablement déjà un message pour `RecoveryKitUnbuildable` à proximité, suivre le même style) :

```rust
            Self::FenetrePortefeuilleAnnulee => write!(f, "fenêtre fermée sans action"),
```

Ajouter le variant au groupe de code de sortie `2` dans `exit_code()` :

```rust
            Self::StdinNotATerminal
            | Self::PasswordConfirmationMismatch
            | Self::CreationNotConfirmed
            | Self::RenewalNotConfirmed
            | Self::RemovalNotConfirmed
            | Self::FenetrePortefeuilleAnnulee
            | Self::MissingTestPassword => 2,
```

- [ ] **Step 4 : Créer le squelette du module**

Créer `crates/sidvault-cli/src/wallet_window/mod.rs` :

```rust
//! Fenêtre native (Win32/GDI) pour ajouter ou consulter un portefeuille
//! crypto — `sidvault add-wallet --fenetre` / `reveal-wallet-seed --fenetre`.
//!
//! Même raison d'être que `crate::recovery_kit` et
//! `sidvault_agent::win32::unlock_window` : la phrase mnémonique d'un
//! portefeuille a la gravité du mot de passe maître (perte irrécupérable,
//! pas de « changer » possible), donc `docs/design.md` §7.1 lui applique la
//! même règle — jamais dans un processus qui embarque un moteur de rendu
//! web, jamais transmise à l'agent.
//!
//! # Différence avec `recovery_kit` : pas de fil séparé
//!
//! Le kit de récupération tourne sur son propre fil pendant que le
//! terminal continue de dialoguer (la confirmation de création doit rester
//! lisible pendant la saisie). Ici, `--fenetre` est **toute la raison
//! d'être** de cette invocation du processus : la fenêtre s'affiche,
//! bloque jusqu'à sa fermeture, et le processus se termine. Aucune
//! concurrence à gérer.
//!
//! # Découpage
//!
//! - [`ouverture`] : écran partagé, mot de passe maître + fichier-clé,
//!   ouvre le coffre en mode direct.
//! - [`ajout`] : écran du flux `add-wallet --fenetre`.
//! - [`revelation`] : écran du flux `reveal-wallet-seed --fenetre`.

pub mod ajout;
pub mod ouverture;
pub mod revelation;
```

(Les trois sous-modules restent vides pour l'instant — `pub mod ajout;` etc. échoueront à la compilation tant que `ajout.rs`/`ouverture.rs`/`revelation.rs` n'existent pas. Créer trois fichiers vides avec juste un commentaire de tête temporaire à ce stade :)

```rust
// Rempli par une tâche ultérieure de ce plan.
```

(Ce commentaire disparaît dans la tâche qui remplit chaque fichier — ce n'est pas un `TODO` laissé dans le code final, juste un jalon intermédiaire d'une tâche à l'autre dans ce même plan.)

- [ ] **Step 5 : Ajouter le champ `fenetre` aux deux commandes**

Dans `crates/sidvault-cli/src/bin/sidvault.rs`, transformer :

```rust
    #[command(name = "add-wallet")]
    AddWallet,
```

en :

```rust
    #[command(name = "add-wallet")]
    AddWallet {
        /// Ouvre une fenêtre native au lieu des invites du terminal.
        #[arg(long = "fenetre")]
        fenetre: bool,
    },
```

et :

```rust
    #[command(name = "reveal-wallet-seed")]
    RevealWalletSeed {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Imprime la phrase en clair au lieu de la copier.
        #[arg(long = "afficher")]
        afficher: bool,
    },
```

en (ajout du seul champ `fenetre`, rien d'autre ne change) :

```rust
    #[command(name = "reveal-wallet-seed")]
    RevealWalletSeed {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Imprime la phrase en clair au lieu de la copier.
        #[arg(long = "afficher")]
        afficher: bool,
        /// Ouvre une fenêtre native au lieu des invites du terminal.
        #[arg(long = "fenetre")]
        fenetre: bool,
    },
```

Mettre à jour les deux sites d'appel dans `fn run` :

```rust
        Commande::AddWallet => run_add_wallet(&contexte),
```

devient :

```rust
        Commande::AddWallet { fenetre } => run_add_wallet(&contexte, fenetre),
```

```rust
        Commande::RevealWalletSeed {
            selecteur,
            afficher,
        } => run_reveal_wallet_seed(&contexte, &selecteur, afficher),
```

devient :

```rust
        Commande::RevealWalletSeed {
            selecteur,
            afficher,
            fenetre,
        } => run_reveal_wallet_seed(&contexte, &selecteur, afficher, fenetre),
```

- [ ] **Step 6 : Adapter les signatures de `run_add_wallet`/`run_reveal_wallet_seed` pour compiler, sans encore brancher `--fenetre`**

Ajouter le paramètre `fenetre: bool` aux deux fonctions, et à ce stade — avant que les tâches suivantes ne remplissent les écrans — faire échouer explicitement le chemin `fenetre == true` plutôt que de le laisser silencieusement ignoré :

```rust
fn run_add_wallet(contexte: &Contexte, fenetre: bool) -> Result<(), CliError> {
    if fenetre {
        return Err(CliError::FenetrePortefeuilleAnnulee); // provisoire : brancé par une tâche ultérieure
    }
    let mut vault = ouvrir_en_direct(contexte)?;
    // ... reste inchangé
```

(Idem pour `run_reveal_wallet_seed`. Ce court-circuit disparaît dans les tâches 3 et 4 de ce plan, remplacé par le vrai appel à `wallet_window::ajout`/`wallet_window::revelation`.)

- [ ] **Step 7 : Compiler et lancer les tests existants**

Run: `cargo build -p sidvault-cli 2>&1 | tail -40`
Expected: compile proprement (les trois fichiers de `wallet_window` sont vides mais syntaxiquement valides).

Run: `cargo test -p sidvault-cli 2>&1 | tail -20`
Expected: tous les tests existants passent — aucune régression, `--fenetre` non testé ici (rien à tester tant qu'il n'est pas branché).

- [ ] **Step 8 : `cargo fmt`/`cargo clippy`**

Run: `cargo fmt -p sidvault-cli --check && cargo clippy -p sidvault-cli --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 9 : Commit**

```bash
git add crates/sidvault-cli/Cargo.toml crates/sidvault-cli/src/errors.rs crates/sidvault-cli/src/bin/sidvault.rs crates/sidvault-cli/src/wallet_window/ crates/sidvault-cli/src/lib.rs Cargo.lock
git commit -m "feat(cli): indicateur --fenetre, squelette de wallet_window"
```

---

### Task 2 : Écran d'ouverture partagé (mot de passe maître + fichier-clé)

**Files:**
- Modify: `crates/sidvault-cli/src/wallet_window/ouverture.rs`

**Interfaces:**
- Consumes: `crate::vault_ops::{open, open_with_keyfile}` (déjà existants), `crate::paths::VaultPaths` (déjà existant, avec `default_keyfile()`).
- Produces: `pub fn afficher(paths: &VaultPaths) -> Result<Option<sidvault_core::UnlockedVault>, CliError>` — `Ok(Some(vault))` si le mot de passe est accepté et la fenêtre validée, `Ok(None)` si l'utilisateur a annulé (Annuler, Alt+F4, Échap), `Err(_)` pour un vrai échec (fenêtre non affichable, par exemple — pas un mot de passe refusé, qui reste dans la fenêtre pour un nouvel essai comme le fait déjà `unlock_window.rs`).

**Avant d'écrire ce fichier**, lire en entier `crates/sidvault-agent/src/win32/unlock_window.rs` (environ 1050 lignes) — c'est la référence directe à porter et adapter, pas un exemple à s'inspirer de loin. Ce module partage son schéma exact : nom de classe de fenêtre, disposition des contrôles (`MARGE`, `LARGEUR_CLIENT`, deux champs `EDIT` — mot de passe avec `ES_PASSWORD`, fichier-clé sans — deux boutons OK/Annuler), la structure `Etat` posée via `GWLP_USERDATA`, le `WNDPROC` sans panique possible, `EM_SETLIMITTEXT` sur les deux champs, l'effacement du tampon de saisie dans un `Zeroizing` avant de le remettre à l'appelant.

**Ce qui diffère de `unlock_window.rs`, précisément :**

1. **Pas de fil séparé, pas de `KitHandle`/`UnlockWindow`-like.** `unlock_window.rs` tourne dans le fil de l'agent, qui doit continuer à servir d'autres clients pendant que la fenêtre attend une saisie humaine — d'où son architecture par fil + canal de résultat. Ici, `afficher()` est une fonction **bloquante et synchrone** : elle enregistre la classe, crée la fenêtre, pompe elle-même la boucle de messages jusqu'à `WM_QUIT`, et rend son résultat directement — pas de thread, pas de `Arc`, pas de canal.
2. **La validation n'appelle pas `UnlockAttempt`** (ça n'existe pas ici — c'est une abstraction de l'agent pour parler à son `Actor`). Elle appelle directement `crate::vault_ops::open_with_keyfile(paths, mot_de_passe.as_bytes(), &chemin_fichier_cle)` (vérifier la signature exacte de cette fonction dans `crates/sidvault-cli/src/vault_ops.rs` avant d'écrire l'appel — elle existe déjà, utilisée ailleurs dans `sidvault.rs` pour l'ouverture avec fichier-clé explicite). Un échec (`CliError::BadCredentials` ou équivalent) affiche un message dans la fenêtre (contrôle `STATIC` d'état, comme `etiquette_statut` dans `unlock_window.rs`) et laisse les champs pour un nouvel essai — **ne ferme jamais la fenêtre sur un mot de passe refusé**, exactement le comportement actuel de `unlock_window.rs`.
3. **Le champ fichier-clé se pré-remplit** avec `paths.default_keyfile().display()` au lieu d'être vide — c'est une suggestion, pas une lecture automatique (même discipline que documentée sur `VaultPaths::default_keyfile()`), l'utilisateur peut la remplacer.
4. **Nom de classe de fenêtre distinct** : `"SidVaultFenetrePortefeuilleOuverture"` (jamais le même nom qu'une autre classe déjà enregistrée dans le processus — vérifier qu'aucun autre module de `sidvault-cli` n'enregistre déjà une classe Win32 avant de choisir ce nom, `grep -rn "RegisterClassW\|CLASSE" crates/sidvault-cli/src/`).
5. **Titre de fenêtre** : `"SidVault — ouverture du coffre"`.

- [ ] **Step 1 : Écrire `ouverture.rs` en portant `unlock_window.rs`**, avec les cinq différences ci-dessus. Conserver la même rigueur de commentaires (`// SAFETY:` sur chaque appel `unsafe`, doc de tête de module expliquant le *pourquoi*).

- [ ] **Step 2 : Ajouter des tests d'intégration Win32**, dans `#[cfg(test)] mod tests` du même fichier, sur le modèle de `recovery_kit::window::tests::une_vraie_fenetre_s_affiche_puis_se_ferme_sur_demande` (chercher ce test exact dans `crates/sidvault-cli/src/recovery_kit/window.rs` et suivre son schéma : créer un coffre de test avec `UnlockedVault::create`/`vault_ops::save` dans un répertoire temporaire, appeler `afficher()` sur un fil séparé du test lui-même — puisque `afficher()` est bloquante, le test doit la lancer dans son propre `std::thread::spawn` pour pouvoir lui envoyer `WM_CLOSE` depuis le fil principal du test — et vérifier qu'elle rend `Ok(None)` proprement sans paniquer). `Indisponible`/pas de station de fenêtre utilisable en CI : accepter ce cas comme `recovery_kit` le fait déjà (chercher comment ce module distingue ce cas dans ses propres tests et reproduire le même garde-fou).

- [ ] **Step 3 : Compiler et tester**

Run: `cargo test -p sidvault-cli wallet_window 2>&1 | tail -40`
Expected: les nouveaux tests passent (ou sont acceptés comme `Indisponible` selon l'environnement).

- [ ] **Step 4 : `cargo fmt`/`cargo clippy`**

Run: `cargo fmt -p sidvault-cli --check && cargo clippy -p sidvault-cli --all-targets --all-features -- -D warnings`

- [ ] **Step 5 : Commit**

```bash
git add crates/sidvault-cli/src/wallet_window/ouverture.rs
git commit -m "feat(cli): écran natif d'ouverture partagé pour wallet_window"
```

---

### Task 3 : Écran « ajouter un portefeuille » et branchement de `--fenetre` sur `add-wallet`

**Files:**
- Modify: `crates/sidvault-cli/src/wallet_window/ajout.rs`
- Modify: `crates/sidvault-cli/src/bin/sidvault.rs` (`run_add_wallet`)

**Interfaces:**
- Consumes: `wallet_window::ouverture::afficher` (Task 2), `crate::entry_input::WalletFields` (déjà existant), `crate::commands::wallet::add_wallet` (déjà existant), `sidvault_core::wallet_seed::WalletSeed::parse` (déjà existant), `crate::vault_ops::{save, load_wallet_seeds, save_wallet_seeds}` (déjà existants).
- Produces: `pub fn afficher(vault: &mut sidvault_core::UnlockedVault, paths: &VaultPaths) -> Result<bool, CliError>` — `Ok(true)` si un portefeuille a été créé, `Ok(false)` si annulé après l'écran d'ouverture (avant ou pendant ce second écran), `Err(_)` pour un vrai échec.

**Contenu de l'écran** (nouveaux champs `EDIT` ordinaires, pas de `ES_PASSWORD` sauf le dernier) : Titre (obligatoire), Adresse publique (facultative), Note (facultative), un bouton "Enregistrer" qui crée l'entrée, puis — dans la même fenêtre, un second état affiché après la création réussie plutôt qu'une fenêtre séparée — une case à cocher ou un bouton "Enregistrer aussi la phrase mnémonique" qui révèle un champ `EDIT` avec `ES_PASSWORD` pour la saisie de la phrase (12 ou 24 mots séparés par des espaces, comme `sidvault_core::wallet_seed::WalletSeed::parse` l'attend déjà — vérifier sa signature exacte avant d'écrire l'appel).

**Validation du titre vide** : refuser silencieusement le clic sur "Enregistrer" (ne pas fermer la fenêtre, comme un formulaire HTML avec `required` — pas besoin de reproduire `CliError::EmptyTitle`, cette fenêtre ne passe jamais par le chemin qui produirait cette erreur puisqu'elle contrôle la saisie en amont).

- [ ] **Step 1 : Écrire `ajout.rs`**, réutilisant les contrôles/polices/dispositions génériques que Task 2 a introduits dans `ouverture.rs` si elles s'y prêtent — vérifier avant de dupliquer si une petite extraction commune (une fonction `creer_champ_edit` par exemple) simplifie les deux fichiers ; si l'extraction complique plus qu'elle ne simplifie pour seulement deux appelants, la duplication ciblée reste acceptable (YAGNI — ne pas construire un cadriciel de composants pour deux écrans).

- [ ] **Step 2 : Brancher dans `run_add_wallet`**

Remplacer le court-circuit de la Task 1 :

```rust
fn run_add_wallet(contexte: &Contexte, fenetre: bool) -> Result<(), CliError> {
    if fenetre {
        let mut vault = match wallet_window::ouverture::afficher(&contexte.paths)? {
            Some(vault) => vault,
            None => return Err(CliError::FenetrePortefeuilleAnnulee),
        };
        return match wallet_window::ajout::afficher(&mut vault, &contexte.paths)? {
            true => Ok(()),
            false => Err(CliError::FenetrePortefeuilleAnnulee),
        };
    }
    let mut vault = ouvrir_en_direct(contexte)?;
    // ... reste inchangé, identique à avant ce plan
```

- [ ] **Step 3 : Tests d'intégration Win32**, même schéma que Task 2 (fenêtre réelle créée puis fermée par programme, aucune panique, `Indisponible` accepté).

- [ ] **Step 4 : Compiler, tester, fmt, clippy** — mêmes commandes que Task 2.

- [ ] **Step 5 : Commit**

```bash
git add crates/sidvault-cli/src/wallet_window/ajout.rs crates/sidvault-cli/src/bin/sidvault.rs
git commit -m "feat(cli): écran natif d'ajout de portefeuille, --fenetre branché sur add-wallet"
```

---

### Task 4 : Écran « révéler la phrase » et branchement de `--fenetre` sur `reveal-wallet-seed`

**Files:**
- Modify: `crates/sidvault-cli/src/wallet_window/revelation.rs`
- Modify: `crates/sidvault-cli/src/bin/sidvault.rs` (`run_reveal_wallet_seed`)

**Interfaces:**
- Consumes: `wallet_window::ouverture::afficher` (Task 2), `crate::vault_ops::load_wallet_seeds` (déjà existant), `crate::clipboard::{copy_excluded, schedule_clear}` (déjà existants — mêmes fonctions que le CLI texte utilise déjà pour cette même phrase).
- Produces: `pub fn afficher(vault: &sidvault_core::UnlockedVault, paths: &VaultPaths, id: sidvault_core::model::EntryId) -> Result<bool, CliError>` — `Ok(true)` si la fenêtre s'est affichée jusqu'à sa fermeture normale (peu importe si "Copier" a été cliqué ou non — il n'y a rien à annuler sur un écran de lecture seule), `Ok(false)` uniquement si l'écran d'ouverture précédent a été annulé (cohérence avec `ajout::afficher`), `Err(_)` pour un vrai échec.

**Contenu de l'écran** : la phrase affichée en clair, un mot par ligne numérotée (même présentation que le CLI texte `sidvault reveal-wallet-seed --afficher`, qui numérote déjà `{:>2}. {mot}` — reprendre cette mise en forme), un bouton "Copier" qui appelle `clipboard::copy_excluded`/`clipboard::schedule_clear` **exactement comme le fait déjà `run_reveal_wallet_seed` en mode texte** (même fonctions, même délai d'effacement — ne pas réinventer un second mécanisme de presse-papiers), et un bouton "Fermer".

**Cas « aucune graine enregistrée »** : le CLI texte propose alors d'en enregistrer une (`enregistrer_la_graine`). Cette fenêtre fait de même — si `vault_ops::load_wallet_seeds(...).get(&id)` rend `None`, afficher un message dans la fenêtre avec un bouton "Enregistrer maintenant" qui bascule vers le même écran de saisie de phrase que `wallet_window::ajout` utilise pour la saisie (Task 3) plutôt que de dupliquer ce contrôle — vérifier si l'extraction d'une fonction commune `champ_saisie_phrase` entre `ajout.rs` et `revelation.rs` a du sens à ce stade (probablement oui, cette fois, puisque le contenu — pas seulement la disposition — est identique).

- [ ] **Step 1 : Écrire `revelation.rs`**, en extrayant si besoin la fonction commune identifiée ci-dessus (l'extraire dans `ajout.rs` lui-même, exposée `pub(crate)`, plutôt que dans `mod.rs` ou un quatrième fichier — pas de nouveau module pour une seule fonction partagée entre deux fichiers).

- [ ] **Step 2 : Brancher dans `run_reveal_wallet_seed`**

Même schéma que Task 3 : le chemin `fenetre == true` appelle `wallet_window::ouverture::afficher`, résout le sélecteur d'entrée (réutiliser `selector::resolve(vault.list(), selecteur)` déjà existant, appelé **après** l'ouverture puisque l'écran d'ouverture ne connaît pas encore l'entrée visée), puis `wallet_window::revelation::afficher`.

- [ ] **Step 3 : Tests d'intégration Win32** — même schéma que Task 2/3, plus un cas « aucune graine enregistrée » qui vérifie que la fenêtre propose l'enregistrement plutôt que d'échouer sèchement.

- [ ] **Step 4 : Compiler, tester, fmt, clippy.**

- [ ] **Step 5 : Commit**

```bash
git add crates/sidvault-cli/src/wallet_window/revelation.rs crates/sidvault-cli/src/wallet_window/ajout.rs crates/sidvault-cli/src/bin/sidvault.rs
git commit -m "feat(cli): écran natif de révélation, --fenetre branché sur reveal-wallet-seed"
```

---

### Task 5 : Commandes Tauri côté `sidvault-ui`

**Files:**
- Modify: `crates/sidvault-ui/src/commands.rs`
- Modify: `crates/sidvault-ui/src/lib.rs` (enregistrement dans `generate_handler!`)
- Modify: `crates/sidvault-ui/src/errors.rs` (si un nouveau cas d'erreur est nécessaire pour un sous-processus introuvable — vérifier d'abord si `UiError::Transport`/une variante existante suffit avant d'en ajouter une)

**Interfaces:**
- Produces: commandes Tauri `ouvrir_ajout_portefeuille() -> Result<bool, UiError>`, `ouvrir_revelation_portefeuille(id: String) -> Result<(), UiError>`.

**Ces commandes ne parlent ni à l'agent ni au pipe** : elles lancent `sidvault.exe` en sous-processus (`std::process::Command::new("sidvault").arg("add-wallet").arg("--fenetre")` — le nom de binaire seul, résolu par le PATH du processus, jamais un chemin absolu codé en dur) et attendent sa sortie (`.status()` ou `.output()` bloquant — ces commandes sont déjà `#[tauri::command(async)]`, donc bloquer ce fil n'affecte pas le dessin de la fenêtre, même raison que documentée en tête de `commands.rs` pour les autres commandes `async`).

**Traduction du code de sortie** : `0` = succès, tout le reste = échec ou annulation. Distinguer annulation (`CliError::FenetrePortefeuilleAnnulee`, code `2` d'après `errors.rs`) d'un vrai échec n'est pas nécessaire pour `ouvrir_ajout_portefeuille` — la spec (§4.1) demande seulement `true`/`false`, pas la raison précise d'un échec. `ouvrir_revelation_portefeuille` peut se contenter de `Ok(())` dans tous les cas où le sous-processus a pu être lancé (l'utilisateur voit lui-même, dans la fenêtre native, s'il y avait une graine ou non) — seule l'impossibilité de **lancer** le sous-processus (binaire introuvable) est une vraie erreur `UiError`.

- [ ] **Step 1 : Écrire les deux commandes**

```rust
/// Lance `sidvault add-wallet --fenetre` en sous-processus, attend sa
/// fermeture, et rend `true` si un portefeuille a été créé.
///
/// Ne parle ni à l'agent ni au pipe : la fenêtre ouverte par ce
/// sous-processus est la seule à jamais voir un mot de passe maître ou une
/// phrase mnémonique de portefeuille (`docs/design.md` §7.1). Le résultat
/// que cette commande apprend se limite au code de sortie du processus —
/// jamais son contenu.
#[tauri::command(async)]
pub fn ouvrir_ajout_portefeuille() -> Result<bool, UiError> {
    let statut = std::process::Command::new("sidvault")
        .arg("add-wallet")
        .arg("--fenetre")
        .status()
        .map_err(|e| UiError::Transport(e.to_string()))?;
    Ok(statut.success())
}

/// Lance `sidvault reveal-wallet-seed <id> --fenetre` en sous-processus et
/// attend sa fermeture. `id` n'est jamais un secret (même statut qu'un
/// identifiant d'entrée partout ailleurs dans ce protocole) — c'est la
/// fenêtre native, jamais cette commande, qui affiche la phrase.
#[tauri::command(async)]
pub fn ouvrir_revelation_portefeuille(id: String) -> Result<(), UiError> {
    std::process::Command::new("sidvault")
        .arg("reveal-wallet-seed")
        .arg(&id)
        .arg("--fenetre")
        .status()
        .map_err(|e| UiError::Transport(e.to_string()))?;
    Ok(())
}
```

(Vérifier d'abord que `UiError::Transport(String)` existe bien avec cette forme — `grep -n "Transport" crates/sidvault-ui/src/errors.rs` — et l'utiliser telle quelle plutôt que d'ajouter une variante neuve pour un cas déjà couvert.)

- [ ] **Step 2 : Enregistrer les deux commandes**

Dans `crates/sidvault-ui/src/lib.rs`, ajouter à la liste `tauri::generate_handler![...]`, à la fin :

```rust
            commands::ouvrir_ajout_portefeuille,
            commands::ouvrir_revelation_portefeuille,
```

- [ ] **Step 3 : Tests**

Ajouter des tests dans `commands.rs` qui vérifient le comportement de traduction du code de sortie **sans dépendre du vrai `sidvault.exe`** — utiliser un binaire factice contrôlé par le test (par exemple `cmd /C exit 0` / `cmd /C exit 1` sur Windows, invoqué directement plutôt que de renommer temporairement un exécutable) pour prouver que `statut.success()` se traduit bien en `true`/`false`. Si `Command::new` est câblé en dur sur le nom littéral `"sidvault"` dans le code de production, un test unitaire ne peut pas substituer un autre binaire sans un point d'extension — introduire un paramètre interne testable uniquement si c'est nécessaire pour écrire un vrai test (par exemple une fonction privée `fn lancer(programme: &str, args: &[&str]) -> Result<bool, UiError>` que la commande publique appelle avec `"sidvault"` en dur, et que le test appelle avec `"cmd"` ou un script de test) — ne pas complexifier au-delà de ce qu'un test réel exige.

- [ ] **Step 4 : Compiler, tester, fmt, clippy**

Run: `cargo test -p sidvault-ui 2>&1 | tail -30 && cargo fmt -p sidvault-ui --check && cargo clippy -p sidvault-ui --all-targets --all-features -- -D warnings`

- [ ] **Step 5 : Commit**

```bash
git add crates/sidvault-ui/src/commands.rs crates/sidvault-ui/src/lib.rs
git commit -m "feat(ui): commandes Tauri pour lancer les fenêtres natives de portefeuille"
```

---

### Task 6 : Section Portefeuilles dans `sidvault-ui`

**Files:**
- Modify: `crates/sidvault-ui/src/vue.rs`
- Modify: `crates/sidvault-ui/ui/index.html`
- Modify: `crates/sidvault-ui/ui/app.js`

**Interfaces:**
- Consumes: `Liaison::list_entries()` (déjà existant), `commands::ouvrir_ajout_portefeuille`/`ouvrir_revelation_portefeuille` (Task 5).
- Produces: `pub fn portefeuilles(entrees: &[EntrySummary]) -> Vec<WalletRow>` dans `vue.rs`, où `WalletRow { pub id: String, pub title: String, pub address: Option<String> }` — même schéma que `vue::machines_enrolees`/`MachineRow`.

- [ ] **Step 1 : Ajouter `WalletRow`/`portefeuilles` dans `vue.rs`**, avec un test qui vérifie le filtrage sur `EntryKindWire::CryptoWallet` parmi un mélange de types d'entrées (même schéma exact que le test déjà écrit pour `machines_enrolees` — le retrouver et le reproduire pour ce nouveau filtre).

- [ ] **Step 2 : Ajouter la commande `lister_portefeuilles`** dans `commands.rs` (si elle n'a pas déjà été incluse dans Task 5 par erreur de découpage — vérifier avant d'écrire un doublon) :

```rust
#[tauri::command(async)]
pub fn lister_portefeuilles(etat: State<'_, Etat>) -> Result<Vec<WalletRow>, UiError> {
    let entrees = etat.liaison().list_entries()?;
    Ok(crate::vue::portefeuilles(&entrees))
}
```

L'enregistrer dans `generate_handler!` avec les deux commandes de Task 5.

- [ ] **Step 3 : Markup HTML**, dans le panneau Paramètres déjà livré (`crates/sidvault-ui/ui/index.html`, chercher `id="panneau-parametres"`) ou une nouvelle `<section class="ligne">` à la suite des sections existantes (Export du coffre, Machines enrôlées) — reprendre le même schéma de structure (titre `<h3>`, `<ul id="liste-portefeuilles" class="liste">`, message vide, bouton d'action) :

```html
        <section class="ligne">
          <h3>Portefeuilles</h3>
          <p class="aide" id="portefeuilles-vide" hidden>
            Aucun portefeuille enregistré pour l'instant.
          </p>
          <ul id="liste-portefeuilles" class="liste"></ul>
          <button type="button" id="bouton-ajouter-portefeuille" class="secondaire">
            Ajouter un portefeuille…
          </button>
        </section>
```

- [ ] **Step 4 : Logique JS**, dans `app.js`, à côté de `rafraichirMachines()` (même fichier, même schéma) :

```javascript
async function rafraichirPortefeuilles() {
  const portefeuilles = await appeler("lister_portefeuilles");
  if (portefeuilles === undefined) return;

  const liste = $("liste-portefeuilles");
  liste.textContent = "";
  $("portefeuilles-vide").hidden = portefeuilles.length > 0;

  for (const portefeuille of portefeuilles) {
    const item = document.createElement("li");
    const libelle = document.createElement("span");
    libelle.textContent = portefeuille.address
      ? `${portefeuille.title} — ${portefeuille.address}`
      : portefeuille.title;
    const boutonReveler = document.createElement("button");
    boutonReveler.type = "button";
    boutonReveler.className = "discret";
    boutonReveler.textContent = "Révéler la phrase…";
    boutonReveler.addEventListener("click", () =>
      appeler("ouvrir_revelation_portefeuille", { id: portefeuille.id })
    );
    item.append(libelle, boutonReveler);
    liste.append(item);
  }
}
```

**Note sur `document.createElement`** : aucun `innerHTML`, conformément à la règle déjà en place dans ce fichier (titre/adresse d'un portefeuille sont des données du coffre, jamais interprétées comme du balisage).

Ajouter l'appel dans `ouvrirParametres()` (à côté de l'appel existant à `rafraichirMachines()`), et le câblage du bouton dans `cabler()` :

```javascript
  $("bouton-ajouter-portefeuille").addEventListener("click", async () => {
    const cree = await appeler("ouvrir_ajout_portefeuille");
    if (cree === undefined) return;
    if (cree) annoncer("Portefeuille ajouté.");
    await rafraichirPortefeuilles();
  });
```

- [ ] **Step 5 : Vérification**

Run: `node --check crates/sidvault-ui/ui/app.js`
Expected: syntaxe valide.

Cross-vérifier manuellement (comme à la tâche équivalente du plan Paramètres) que chaque `$("...")` ajouté a un `id="..."` correspondant dans le HTML modifié.

- [ ] **Step 6 : Compiler, tester, fmt, clippy** côté Rust.

Run: `cargo build -p sidvault-ui 2>&1 | tail -30 && cargo test -p sidvault-ui 2>&1 | tail -30 && cargo fmt -p sidvault-ui --check && cargo clippy -p sidvault-ui --all-targets --all-features -- -D warnings`

- [ ] **Step 7 : Commit**

```bash
git add crates/sidvault-ui/src/vue.rs crates/sidvault-ui/src/commands.rs crates/sidvault-ui/src/lib.rs crates/sidvault-ui/ui/index.html crates/sidvault-ui/ui/app.js
git commit -m "feat(ui): section Portefeuilles dans Paramètres"
```

---

### Task 7 : Vérification finale du workspace

**Files:** aucun.

- [ ] **Step 1** : `cargo fmt --all --check` — aucune sortie.
- [ ] **Step 2** : `cargo clippy --all-targets --all-features -- -D warnings` — aucune sortie.
- [ ] **Step 3** : `cargo test --workspace --all-features 2>&1 | grep -E "test result:|FAILED"` — chaque ligne `ok`, aucun `FAILED`.
- [ ] **Step 4** : `cargo deny check` — `advisories ok, bans ok, licenses ok, sources ok` (la nouvelle dépendance `windows-sys` de `sidvault-cli`, si de nouvelles features ont été activées, ne doit introduire ni faille ni licence incompatible).
- [ ] **Step 5** : Confirmer manuellement (au sens : documenter dans le rapport final, pas nécessairement exécuter dans cet environnement) que `sidvault add-wallet --fenetre` et `sidvault reveal-wallet-seed <id> --fenetre` restent inaccessibles à toute automatisation non interactive — ce sont des fenêtres qui bloquent le processus, jamais un chemin qu'un script pourrait invoquer par erreur en pensant obtenir une sortie texte.

Aucun commit à cette étape — tâche de vérification seule.

---

## Self-Review

**Couverture de la spec** (`docs/conception/specs/2026-08-23-fenetre-portefeuille-design.md`) :
- §4.1 (section Portefeuilles, deux commandes Tauri, aucun secret en argument) → Task 5, Task 6.
- §4.2 (indicateur `--fenetre` additif) → Task 1, Task 3, Task 4.
- §4.3 (fenêtre native, écran d'ouverture partagé, écrans spécifiques) → Task 2, Task 3, Task 4.
- §5 (sécurité — rien de nouveau dans l'agent, ligne de commande sans secret, copie manuelle) → Task 1 (aucun message protocolaire touché), Task 4 (bouton Copier explicite), Task 5 (id seul en argument).
- §6 (tests) → chaque tâche porte ses propres tests d'intégration Win32 ou ses tests de filtrage, sur les modèles déjà livrés (`recovery_kit::window`, `vue::machines_enrolees`).
- §7 notes pour l'auteur du plan : point 1 (ampleur du travail) → reflété dans le découpage en 4 tâches Win32 distinctes plutôt qu'une seule ; point 2 (ajouter avant révéler) → Task 3 avant Task 4 ; point 3 (réutilisation à vérifier) → chaque tâche Win32 commence par une étape explicite de vérification avant d'écrire du code neuf.

**Aucun placeholder** : chaque étape porte du code réel ou une instruction de portage précise avec les différences exactement nommées (Task 2, Task 3) — jamais « adapte comme il faut » sans dire quoi. Le seul commentaire `// Rempli par une tâche ultérieure` (Task 1, Step 4) est un jalon intra-plan explicitement documenté comme tel, remplacé avant la fin de la Task 2, jamais laissé dans le code final.

**Cohérence des types** : `wallet_window::ouverture::afficher` rend `Result<Option<UnlockedVault>, CliError>`, consommé identiquement par Task 3 et Task 4. `wallet_window::ajout::afficher`/`revelation::afficher` rendent tous deux `Result<bool, CliError>`, avec la même sémantique (`false` = annulé) — vérifié cohérent avec le court-circuit de `run_add_wallet`/`run_reveal_wallet_seed` posé en Task 1 et remplacé en Task 3/4. `WalletRow { id, title, address }` défini en Task 6, consommé identiquement côté JS (`portefeuille.id`, `.title`, `.address`).
