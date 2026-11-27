# Déverrouillage par Windows Hello : plan d'implémentation

**But :** ouvrir le coffre d'un geste Windows Hello depuis la fenêtre native de l'agent (donc depuis l'application et l'extension), le mot de passe restant un secours permanent.

**Architecture :** un keyslot `Hello` (code 4, HKDF d'un secret de 32 octets) dans le coffre ; le secret et son expiration sont scellés dans `hello.bin` par une clé RSA du fournisseur Passport (NGC), adossée au TPM et à Windows Hello. L'agent sert `EnableHello` / `DisableHello` hors de l'acteur (l'invite bloque), et la fenêtre native déchiffre `hello.bin` puis passe le secret à l'acteur par un message interne.

**Pile :** Rust, `windows-sys` 0.59 (NCrypt, BCrypt), Tauri pour l'application, JavaScript sans dépendance pour la page.

**Spec :** `docs/conception/specs/2026-11-27-deverrouillage-windows-hello-design.md`

## Contraintes globales

- Identifiants et commentaires en français ; un commentaire dit pourquoi.
- Jamais de tiret cadratin ; aucune mention d'IA.
- Durée de validité : 7 jours, constante `DUREE_VALIDITE_MS = 7 * 24 * 3_600_000`.
- Le secret Hello ne traverse jamais le protocole : uniquement des messages internes à l'agent.
- `EnableHello` et `DisableHello` : classes `Terminal` et `Renderer`, refusés à `Browser`, état `Unlocked` requis.
- Vérification finale : `cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --all --check`, `npm test` dans `extension/`.

## Points d'attention pour la revue

1. Expiration en clair falsifiée dans `hello.bin` : l'expiration scellée doit seule décider (test agent).
2. `hello.bin` présent mais clé Hello disparue : échec propre, fenêtre utilisable au mot de passe (test avec le faux Hello).
3. Désactivation sans `hello.bin` lisible : tous les keyslots `Hello` retirés (test acteur).
4. Échec d'écriture de `hello.bin` après activation : le keyslot ajouté est retiré (test service).
5. Déverrouillage par mot de passe avec Hello actif : rescellement, l'ancien secret n'ouvre plus (test acteur).

---

### Tâche 1 : keyslot `Hello` dans le noyau

**Fichiers :** `crates/sidvault-core/src/keyslot.rs`, `crates/sidvault-core/src/vault/mod.rs`, `docs/format-svault.md`, `docs/reference-reader.py`.

**Produit :** `KeyslotKind::Hello` (code 4), `Credentials::Hello { secret: &'a [u8] }`, dérivation `derive_from_recovery_key`-like par HKDF sur `secret` et le sel du slot ; `label_id` conservé pour `Machine` et `Hello` ; `remove_keyslot` inchangé (Hello ne compte pas comme secours).

- [ ] Tests : `un_slot_hello_s_ouvre_avec_son_secret`, `un_faux_secret_hello_est_refuse` (`IntegrityFailure`), `le_label_d_un_slot_hello_est_conserve` (aller-retour `to_record`/`from_record`), `un_coffre_ne_garde_pas_que_des_slots_hello` (`WouldStrandVault`), et le record d'un slot `Hello` à paramètres Argon2 non nuls est rejeté (`Malformed`).
- [ ] Implémenter ; mettre à jour la table des `kind` et la règle 8 de `format-svault.md`, et `reference-reader.py` (constante `KEYSLOT_KIND_HELLO = 4`, validation).
- [ ] `cargo test -p sidvault-core` vert ; commit `feat(core): keyslot Hello ouvert par un secret scellé`.

### Tâche 2 : protocole

**Fichiers :** `crates/sidvault-proto/src/{message.rs,policy.rs,response.rs}`, puis les `match` exhaustifs signalés par le compilateur (proxy, UI, agent).

**Produit :** `RequestKind::EnableHello`, `RequestKind::DisableHello` ajoutés en fin de `ALL` (19), `Request::EnableHello` / `Request::DisableHello` sans champ ; `KeyslotKindWire::Hello` ; politique : `matches!(class, Terminal | Renderer)`, `RequiredState::Unlocked`.

- [ ] Tests politique et aller-retour d'encodage des deux messages (corps vide).
- [ ] `cargo test -p sidvault-proto` vert ; commit `feat(proto): messages EnableHello et DisableHello`.

### Tâche 3 : module `hello` de l'agent

**Fichiers :** créer `crates/sidvault-agent/src/hello.rs` (règles, format de fichier) et `crates/sidvault-agent/src/win32/hello.rs` (NCrypt, BCrypt) ; `store.rs` gagne `VaultPaths::hello() -> PathBuf` (`hello.bin`) ; features `Win32_Security_Cryptography` dans `Cargo.toml` de l'agent.

**Produit :**
- `pub struct FichierScelle { label_id: u64, expire_ms: i64, cle_publique: Vec<u8>, chiffre: Vec<u8> }` avec `encoder(&self) -> Vec<u8>` et `decoder(&[u8]) -> Option<Self>` (magie `SVHELLO1`, longueurs `u32` LE).
- `lire(paths) -> Option<FichierScelle>`, `ecrire(paths, &FichierScelle) -> io::Result<()>` (écriture atomique, même schéma que `store`), `supprimer(paths)`.
- `pub fn clair(secret: &[u8; 32], expire_ms: i64) -> Zeroizing<Vec<u8>>` et `pub fn decouper(clair: &[u8]) -> Option<(Zeroizing<[u8; 32]>, i64)>`.
- `pub trait CoffreHello: Send + Sync + 'static { fn creer_cle(&self, label_id: u64, fenetre: isize) -> Result<Vec<u8>, ErreurHello>; fn dechiffrer(&self, label_id: u64, fenetre: isize, chiffre: &[u8]) -> Result<Zeroizing<Vec<u8>>, ErreurHello>; fn supprimer_cle(&self, label_id: u64); }`
- `pub enum ErreurHello { Annule, CleAbsente, Indisponible }`.
- `pub fn sceller(cle_publique: &[u8], clair: &[u8]) -> Result<Vec<u8>, ErreurHello>` : BCrypt, RSA PKCS#1 v1.5, jamais d'invite.
- `win32::hello::HelloWindows` (fournisseur `Microsoft Passport Key Storage Provider`, nom `<SID>//SidVault//<label_id hex>`, `NgcCacheType` = 1, `NCRYPT_WINDOW_HANDLE_PROPERTY`, `NCRYPT_USE_CONTEXT_PROPERTY`).
- Faux pour les tests, `hello::HelloLogiciel` : paire RSA BCrypt en mémoire par `label_id`, mêmes formats que le vrai, plus un interrupteur « clé disparue » et « annulé ».

- [ ] Tests : aller-retour `FichierScelle`, rejet d'une magie fausse ou d'une longueur tronquée, `sceller` puis `HelloLogiciel::dechiffrer` rend le clair.
- [ ] Commit `feat(agent): scellement Windows Hello du secret de déverrouillage`.

### Tâche 4 : acteur

**Fichier :** `crates/sidvault-agent/src/actor.rs`, `convert.rs` (`KeyslotKind::Hello` vers `KeyslotKindWire::Hello`).

**Produit, messages internes (jamais du protocole) et méthodes de `ActorHandle` :**
- `activer_hello(label_id: u64, secret: Zeroizing<[u8; 32]>, remplace: Option<u64>) -> Result<(), ErrorKind>` : retire les slots `Hello` de `remplace`, ajoute celui de `label_id`, `persist`.
- `desactiver_hello(label_id: Option<u64>) -> Result<(), ErrorKind>` : `None` retire tous les slots `Hello`.
- `deverrouiller_hello(secret: Zeroizing<[u8; 32]>, expire_ms: i64) -> IssueHello` avec `pub enum IssueHello { Deverrouille, Expire, Refuse }` ; expiration comparée à `self.clock`.
- Dans `handle_unlock`, après succès : si `hello::lire(&self.paths)` rend un fichier, rescellement (nouveau secret, `expire = now + DUREE_VALIDITE_MS`, `sceller` avec sa clé publique, slot remplacé, `persist`, `hello::ecrire`) ; tout échec est journalisé, jamais remonté.

- [ ] Tests : déverrouillage Hello, expiré refusé, rescellement après mot de passe (l'ancien secret est refusé, le nouveau ouvre), désactivation sans label retire tout, déverrouillage Hello réussi remet la temporisation à zéro.
- [ ] Commit `feat(agent): déverrouillage et rescellement Hello dans l'acteur`.

### Tâche 5 : service `EnableHello` / `DisableHello`

**Fichiers :** `hello.rs` (`pub struct ServiceHello { coffre: Arc<dyn CoffreHello>, paths: VaultPaths }`, `async fn activer(&self, actor, class, corr) -> Response`, `async fn desactiver(...) -> Response`), `dispatch.rs` (interception comme `RequestUnlockWindow`), `run.rs` (câblage de `HelloWindows`).

Activation : état `Unlocked` vérifié par `Status` + `policy::state_verdict` ; `creer_cle` dans `spawn_blocking` avec `GetForegroundWindow` ; secret aléatoire ; `sceller` ; `actor.activer_hello` ; `hello::ecrire`, et en cas d'échec `actor.desactiver_hello(Some(label))` + `supprimer_cle`. Réponses : `Ok`, `VaultLocked`, `Internal` (Hello indisponible ou annulé, détail au journal).

- [ ] Tests avec `HelloLogiciel` : activer puis la fenêtre feinte déverrouille ; désactiver supprime fichier et slot ; `Browser` refusé (test de politique déjà en tâche 2, test de bout en bout dans `tests/wire.rs` si l'infrastructure le permet).
- [ ] Commit `feat(agent): activation et désactivation de Windows Hello`.

### Tâche 6 : fenêtre native

**Fichiers :** `unlock_prompt.rs`, `win32/unlock_window.rs`.

**Produit :** `UnlockAttempt` gagne `fn hello_propose(&self) -> PropositionHello` (`Aucune`, `Disponible`, `Expiree`, défaut `Aucune`) et `fn try_hello(&self, fenetre: isize) -> IssueTentativeHello` (`Deverrouille`, `Annule`, `Expire`, `Indisponible`) ; `ActorUnlockAttempt` les implémente avec `CoffreHello` et `VaultPaths`. La fenêtre : bouton « Windows Hello », lancement automatique à l'ouverture si `Disponible`, ligne « Mot de passe requis : 7 jours depuis le dernier » si `Expiree`, messages de la spec §4.5.

- [ ] Test unitaire `ActorUnlockAttempt` + `HelloLogiciel` : `try_hello` déverrouille, puis `Annule` et `CleAbsente` laissent le coffre verrouillé.
- [ ] Commit `feat(agent): Windows Hello dans la fenêtre de déverrouillage`.

### Tâche 7 : application

**Fichiers :** `crates/sidvault-ui/src/agent/liaison.rs` (`activer_hello`, `desactiver_hello`), `commands.rs` (`etat_hello -> Result<bool, UiError>` lu par `list_keyslots`, `activer_hello`, `desactiver_hello`), `lib.rs` (enregistrement), `ui/index.html` + `ui/app.js` (bloc « Windows Hello » du panneau Paramètres).

- [ ] Test : `etat_hello` vrai seulement si un slot `Hello` est listé (fonction pure de projection).
- [ ] Commit `feat(ui): option Windows Hello dans les paramètres`.

### Tâche 8 : documentation et rapport

- [ ] `docs/design.md` : §4.2 (slot Hello), §4.3 (fournisseur Passport à la place de `MS_PLATFORM_CRYPTO_PROVIDER`, mot de passe non exigé si l'option est active, conséquences), §7.2 (fichier `hello.bin`).
- [ ] Vérification complète (contraintes globales), puis rapport `docs/conception/rapports/2026-11-27-deverrouillage-windows-hello.md` avec la procédure de validation manuelle.
