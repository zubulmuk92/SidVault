# Jalon J2a — `sidvault-agent`, `sidvault-proto`, `sidvault` : plan d'implémentation

**Goal:** Construire la moitié non interactive du jalon J2 : `sidvault-proto` (types de messages IPC, codec de trame), `sidvault-agent` (processus résident détenant seul le coffre déverrouillé et toute l'entrée-sortie fichier), le client en ligne de commande `sidvault`, et le client de test `sidvault-testclient` qui rend l'ensemble vérifiable sans session de bureau interactive.

**Architecture:** `sidvault-core` (J1) est pur et n'a aucune I/O. J2a lui ajoute les quatre portes d'entrée non déterministes que la spécification impose d'abstraire derrière des traits — l'horloge, la source d'inactivité, le canal d'événements de verrouillage, l'écriture atomique — pour que la machine à états et le cycle de vie du fichier restent déterministes sous test. La machine à états est une **fonction pure** `transition(state, event, policy) -> Transition`. Le serveur de pipe est exprimé en `AsyncRead + AsyncWrite`, jamais en type de pipe concret, ce qui permet d'exercer tout le dispatch sur un flux en mémoire.

**Tech Stack:** Rust 2021, `tokio` (rt-multi-thread, net, sync, time, io-util, macros), `windows-sys`, `serde` + `ciborium` + `serde_bytes`, `sha2`, `data-encoding`, `zeroize`, `thiserror`, `clap`. Tests : `proptest`, `tempfile`, `cargo-fuzz`.

**Spec:** [`docs/j2a-spec.md`](j2a-spec.md) — document liant : [`docs/design.md`](design.md), format : [`docs/format-svault.md`](format-svault.md).

---

## Global Constraints

Ces règles s'appliquent à **toutes** les tâches. Elles viennent des spécifications et ne se renégocient pas tâche par tâche.

- **Aucune primitive cryptographique écrite à la main.** Uniquement les crates RustCrypto déjà liées par `sidvault-core` (`docs/design.md` §4.4). Aucune tâche de ce plan n'écrit de code cryptographique : J2a *appelle* `sidvault-core`, il ne le double jamais.
- **`sidvault-core` n'est pas touché par ce jalon.** Aucune tâche ne modifie un fichier sous `crates/sidvault-core/`. Si une tâche semble l'exiger, c'est un manque à consigner, pas un correctif à faire ici (voir « Limites consignées » ci-dessous).
- **`sidvault-proto` ne dépend jamais de `sidvault-core`.** Frontière appliquée par le compilateur, pas par convention (`docs/design.md` §3). `sidvault-ui`, `sidvault-proxy`, `sidvault` et `sidvault-testclient` ne le lient jamais non plus.
- **Aucune dépendance ajoutée sans justification** écrite dans la tâche qui l'ajoute (`docs/design.md` §9). `Cargo.lock` versionné. Toute nouvelle dépendance cryptographique est un signal d'alerte en revue.
- **Messages d'erreur en français, destinés à un lecteur humain** (`docs/design.md` §8) ; **commentaires de documentation en français**, adressés à un humain qui lira le code sans avoir lu la spécification.
- **Tout élément public est documenté.** Chaque crate porte `#![warn(missing_docs)]` et la CI compile avec `RUSTFLAGS: -D warnings` : un élément public non documenté fait échouer la CI.
- **`panic = "abort"` en profil release, et un codec total plutôt que des paniques interceptées.** `panic = "abort"` supprime le déroulement de pile pour tout le binaire : il n'existe **aucun isolement par connexion**, une panique en servant un client termine le processus entier (`docs/j2a-spec.md` §5.5). La discipline qui remplace l'isolation est que le codec soit total sur toute suite d'octets, prouvé par fuzzing. **Aucune tâche n'écrit de `catch_unwind`.**
- **Aucun secret dans un journal ni dans un `Debug`.** Garanti par les types : tout type portant un secret rend `[REDACTED]`. Le journal de l'agent n'écrit jamais un mot de passe, un fichier-clé, une clé de récupération, une clé de coffre ni un corps d'entrée déchiffré — il n'écrit que des catégories d'erreur et l'identifiant de corrélation.
- **Zéro appel réseau**, y compris dans les tests et l'outillage (`docs/design.md` §12).
- **`unsafe` confiné et justifié.** `sidvault-proto` porte `#![forbid(unsafe_code)]`. `sidvault-agent` et `sidvault` autorisent `unsafe` **uniquement** dans les modules nommés dans la table de structure ci-dessous (`win32/*`, `console.rs`) ; chaque bloc porte un commentaire `// SAFETY:` disant quelle précondition Win32 il honore.
- **`rust-version = "1.97"`, `edition = "2021"`**, chaîne d'outils épinglée par `rust-toolchain.toml`, licence `GPL-3.0-or-later`.
- **Discipline de commit** : un commit par tâche, message en **anglais**, préfixe conventionnel (`feat:`, `fix:`, `test:`, `build:`, `docs:`, `refactor:`), sujet à l'impératif de **moins de 72 caractères**, corps expliquant **pourquoi** et non ce que le diff montre déjà. **Jamais de ligne `Co-Authored-By`.**

---

## Décisions prises par ce plan

La spécification laisse explicitement certains points au plan d'implémentation (`docs/j2a-spec.md` §10), et deux endroits du texte se contredisent. Les décisions sont prises ici, une fois, plutôt que réinventées dans chaque tâche.

1. **Base et plafond de la temporisation exponentielle** (§10 point 2) : `base = 1 000 ms`, `plafond = 60 000 ms`. `d(n) = min(1000 × 2^(n-1), 60000)`, `d(0) = 0`. Le plafond est atteint à `n = 7`.
2. **Déconnexion d'un client en `Création en attente` : seule la classe `Terminal` détruit.** Le §3.2 et T0'' donnent la déconnexion comme destructrice sans condition, tandis que le §3 fait porter une classe à `ClientDisconnected { classe }` — un champ qui n'aurait aucun usage si la décision n'en dépendait pas — et que le §5.2 interdit à `Renderer`/`Browser` de détruire un coffre en attente par un `Lock`, au motif que ce serait « un déni de service pire qu'un verrouillage ordinaire, puisqu'irréversible ». Traiter la déconnexion comme inconditionnelle laisserait à ces deux classes exactement le contournement que le §5.2 ferme : se connecter, puis se déconnecter. **Ce plan retient la règle de sécurité** : `ClientDisconnected { class: Terminal }` détruit, `Renderer` et `Browser` sont une auto-boucle sans effet et sans `StateChanged`. La divergence est signalée ici plutôt que résolue en silence.
3. **La ré-authentification avant `ChangeMasterPassword` et `RemoveKeyslot` est câblée** (§10 point 1). La spécification décrit ce point comme un manque de l'API de J1 — « `sidvault-core` n'expose aucune méthode publique permettant de revérifier les identifiants courants ». Ce n'est plus vrai : `UnlockedVault::verify_credentials(&self, credentials: &Credentials) -> Result<()>` existe dans `crates/sidvault-core/src/vault/mod.rs`. Les deux messages portent donc les facteurs courants et l'agent les revérifie avant d'appliquer l'opération. C'est strictement plus sûr et cela ne coûte que deux champs de message.
4. **`VirtualLock` sur la clé de coffre est hors de portée de ce jalon**, et c'est consigné plutôt que simulé — voir « Limites consignées ».
5. **Lecteur TOML restreint, écrit à la main** (tâche 10), plutôt qu'une dépendance de parsing complète. Le schéma de `config.toml` ne contient que des entiers bornés et des booléens, et le §2.6 fait de cette pauvreté une propriété de sécurité : « aucun champ `String` ni `Vec<u8>` n'existe ». Un lecteur qui ne sait **structurellement pas** lire une chaîne rend cette propriété vérifiable en cinquante lignes lisibles, là où un analyseur généraliste la rendrait dépendante d'une revue de schéma. Coût assumé : un fichier TOML valide mais exotique (table en ligne, entier hexadécimal) est rejeté — il retombe alors sur les valeurs par défaut avec un avertissement, jamais sur un blocage.
6. **Étiquette d'instance pour les tests.** Le binaire de l'agent accepte `--instance-tag <tag>` (défaut : vide), suffixé au nom du pipe **et** au nom du mutex d'instance unique. Sans lui, deux agents de test ne peuvent pas coexister sur un exécuteur d'intégration continue, et le nom du pipe du §4.1 est une constante par SID. Avec l'étiquette vide, les noms sont **exactement** ceux des §2.7 et §4.1.
7. **Profil Argon2 injecté.** La calibration du §4.4 du document liant vise ~1,5 s et coûte une trentaine de secondes à mesurer : la faire tourner dans chaque test rendrait la suite inutilisable. Un trait `KdfProfile` fournit les paramètres ; l'implémentation de production calibre une fois et met en cache, l'implémentation de test rend des paramètres fixes. Le binaire accepte `--argon2-fixed <m_kib>,<t>,<p>`, documenté comme réservé aux tests.
8. **Cible de fuzzing des séquences : la couche pure, pas le binaire Windows.** Le §8.4 demande deux cibles. La première — le décodeur de trame — est pure et portable. La seconde vise « des séquences de messages métier … rejouées contre un agent de test sur flux en mémoire » ; or `cargo-fuzz` ne prend en charge que Linux et macOS, et l'agent est Windows uniquement. Ce plan fuzze donc la **décision** de traitement de requête, qui est pure et vit dans `sidvault-proto` (décodage de charge utile + table d'autorisation + état requis), et fait rejouer les **séquences** contre un vrai agent sur flux en mémoire par un test `proptest` du côté Windows (tâches 30 et 31). La propriété P11 est ainsi couverte deux fois plutôt qu'à moitié.

---

## Limites consignées

À écrire dans le corps du commit de la tâche concernée, et à ne pas maquiller.

- **`VirtualLock` ne couvre pas la clé de coffre en J2a.** `docs/design.md` §4.7 et `docs/j2a-spec.md` §3.1 promettent `VirtualLock` sur les pages portant la clé de coffre. Cette clé vit dans un champ privé de `UnlockedVault`, dans `sidvault-core`, dont ce jalon a interdiction de modifier une ligne : aucune adresse n'est accessible depuis l'agent, et `VirtualLock` prend une adresse. Ce que la tâche 15 livre est le maximum atteignable sans toucher au noyau — un tampon verrouillé pour les secrets que l'agent alloue lui-même : mot de passe maître reçu du pipe, octets du fichier-clé, clé de récupération en attente. La clé de coffre elle-même reste dans une allocation ordinaire. **Ne jamais présenter J2a comme satisfaisant l'exigence `VirtualLock` du document liant.** Combler ce manque exige un accesseur public dans `sidvault-core` — à demander au jalon qui aura le droit d'y toucher.
- **`suspend.inflight` n'est pas dans la table du §2.1.** Le §3.4 exige « un drapeau écrit en tout début de traitement et effacé à la toute fin », mais la table des fichiers du §2.1 ne le nomme pas. Ce plan le crée à `%LOCALAPPDATA%\SidVault\suspend.inflight`, fichier vide, exclu du balayage des orphelins (qui ne retient que `vault.svault.tmp.*`) et de la rotation.
- **Aucune mesure de latence n'est promise** (§8.2, dernier paragraphe). Aucun test de ce plan n'affirme une invariance de temps de réponse.
- **Le gestionnaire de suspension attend l'écriture déjà en cours, et rien d'autre.** Le §3.4 exige que « le gestionnaire de suspension n'attende jamais un verrou détenu par une opération d'entrée-sortie », tandis que le §4.4 exige qu'un **seul** acteur possède l'état mutable et le traite en FIFO. Les deux ne peuvent pas être vrais ensemble : sortir la suspension de l'acteur exigerait de partager la propriété de la clé de coffre, ce que le §3.6 interdit. Ce plan retient l'acteur unique et réduit l'attente au strict minimum atteignable : le `select!` de l'acteur est **biaisé** en faveur du canal d'événements de verrouillage (tâche 22), si bien qu'un événement de suspension passe devant **toutes** les requêtes en file et n'attend que l'unique opération déjà commencée — une écriture de coffre, soit un `WriteFile` et un vidage. Ce que cela ne couvre pas : un disque bloqué, où cette unique opération peut dépasser le budget. La marge est mesurée par le test de la tâche 24, qui n'éprouve pas le budget réel mais donne un chiffre et un signal de régression.
- **Une sauvegarde tronquée par une coupure reste dans le répertoire et compte dans le quota.** La copie de rotation passe par `CopyFileW`, qui n'est pas atomique : une coupure en son milieu laisse un fichier au nom conforme mais illisible. Il est ignoré par toute lecture — la restauration relit toujours l'en-tête — et ne remplace jamais une bonne copie, mais il occupe une place du quota et sera à terme purgé comme les autres. Rendre la copie atomique exigerait un temporaire et un renommage de plus dans un chemin explicitement non bloquant (§2.3) ; le coût est signalé plutôt que payé.

---

## Structure de fichiers

| Fichier | Responsabilité |
|---|---|
| `Cargo.toml` (racine) | Workspace : ajout des quatre nouvelles crates, dépendances partagées |
| `crates/sidvault-proto/src/lib.rs` | Surface publique, réexports, `#![forbid(unsafe_code)]` |
| `crates/sidvault-proto/src/error.rs` | `CodecError` |
| `crates/sidvault-proto/src/secret.rs` | `SecretText`, `SecretBlob` — enveloppes de secrets du protocole |
| `crates/sidvault-proto/src/vocabulary.rs` | `PROTOCOL_VERSION`, `TrustClass`, `VaultState`, `ManifestMode` |
| `crates/sidvault-proto/src/message.rs` | `RequestKind`, `Request`, `RequestEnvelope`, charges utiles |
| `crates/sidvault-proto/src/response.rs` | `Response`, `ErrorKind`, `Event`, projections non secrètes |
| `crates/sidvault-proto/src/policy.rs` | Table d'autorisation : `is_allowed`, `required_state` |
| `crates/sidvault-proto/src/codec.rs` | Trame : `encode_frame`, `FrameDecoder`, bornes |
| `crates/sidvault-proto/src/reference.rs` | Jeu de messages de référence, un par variante |
| `crates/sidvault-proto/tests/message_corpus.rs` | Corpus de messages de référence, un par variante |
| `crates/sidvault-proto/tests/fixtures/v1/` | Encodages CBOR versionnés |
| `crates/sidvault-agent/src/lib.rs` | Surface publique de la bibliothèque de l'agent |
| `crates/sidvault-agent/src/journal.rs` | Journal minimal vers stderr, sans secret |
| `crates/sidvault-agent/src/clock.rs` | Trait `Clock`, `SystemClock`, `TestClock` |
| `crates/sidvault-agent/src/idle.rs` | Trait `IdleSource`, `SystemIdleSource`, `TestIdleSource` |
| `crates/sidvault-agent/src/fs/mod.rs` | Traits `VaultFs` / `VaultFile`, `FaultPoint` |
| `crates/sidvault-agent/src/fs/win32.rs` | `Win32Fs` — **`unsafe` autorisé** |
| `crates/sidvault-agent/src/fs/faulty.rs` | `FaultyFs` — double de test enveloppant `Win32Fs` |
| `crates/sidvault-agent/src/paths.rs` | `VaultPaths`, balayage des orphelins, horodatage UTC |
| `crates/sidvault-agent/src/config.rs` | `AgentConfig` et son lecteur TOML restreint |
| `crates/sidvault-agent/src/persisted.rs` | `PersistedState`, temporisation exponentielle |
| `crates/sidvault-agent/src/backup.rs` | Rotation et énumération des sauvegardes |
| `crates/sidvault-agent/src/store.rs` | Pipeline d'écriture atomique, conflit de génération, diagnostic |
| `crates/sidvault-agent/src/memlock.rs` | `LockedBuffer` — **`unsafe` autorisé** |
| `crates/sidvault-agent/src/lock/machine.rs` | `transition` — fonction pure |
| `crates/sidvault-agent/src/lock/timer.rs` | Contrôle périodique d'inactivité, deux seuils |
| `crates/sidvault-agent/src/lock/mod.rs` | Regroupement |
| `crates/sidvault-agent/src/manifest.rs` | `clients.manifest.toml` : format, mode installé, mode développement |
| `crates/sidvault-agent/src/win32/mod.rs` | Regroupement des liaisons Win32 |
| `crates/sidvault-agent/src/win32/security.rs` | SID courant, descripteur de sécurité du pipe — **`unsafe`** |
| `crates/sidvault-agent/src/win32/process.rs` | Vérification du binaire client — **`unsafe`** |
| `crates/sidvault-agent/src/win32/instance.rs` | Mutex d'instance unique — **`unsafe`** |
| `crates/sidvault-agent/src/win32/idle.rs` | Lecture de la dernière entrée utilisateur — **`unsafe`** |
| `crates/sidvault-agent/src/verify.rs` | Identité et classe d'une connexion acceptée |
| `crates/sidvault-agent/src/kdf.rs` | `KdfProfile`, calibration mise en cache |
| `crates/sidvault-agent/src/convert.rs` | Conversions entre types du protocole et types du noyau |
| `crates/sidvault-agent/src/pipe.rs` | Création du pipe, boucle d'acceptation |
| `crates/sidvault-agent/src/dispatch.rs` | Boucle par connexion, autorisation, requêtes en vol |
| `crates/sidvault-agent/src/actor.rs` | Acteur détenant l'état mutable, exécution des effets |
| `crates/sidvault-agent/src/run.rs` | Arguments du binaire, assemblage, boucle d'acceptation |
| `crates/sidvault-agent/src/bin/sidvault-agent.rs` | Binaire de l'agent |
| `crates/sidvault-agent/tests/harness/mod.rs` | Lancement d'un agent réel, script du client de test, appel du CLI |
| `crates/sidvault-agent/tests/wire/mod.rs` | Connexion de test sur flux en mémoire |
| `crates/sidvault-agent/tests/end_to_end.rs` | Scénario complet à travers les quatre binaires |
| `crates/sidvault-agent/tests/impostor.rs` | Les quatre combinaisons chemin × empreinte (P14) |
| `crates/sidvault-agent/tests/properties_wire.rs` | P3, P11, P17, P18, P20 observées sur le fil |
| `crates/sidvault-agent/tests/crash_harness.rs` | Terminaison brutale réelle, en boucle (§8.3 niveau 2) |
| `crates/sidvault/src/lib.rs` | Bibliothèque partagée par les deux binaires clients |
| `crates/sidvault/src/win32.rs` | SID de l'utilisateur courant, côté client — **`unsafe` autorisé** |
| `crates/sidvault/src/pipe.rs` | Transport bloquant vers le pipe |
| `crates/sidvault/src/console.rs` | Invite masquée — **`unsafe` autorisé** |
| `crates/sidvault/src/render.rs` | Rendu texte et JSON, politique de visibilité des secrets |
| `crates/sidvault/src/selector.rs` | Résolution d'un sélecteur d'entrée |
| `crates/sidvault/src/exit.rs` | Codes de sortie du §6.4 |
| `crates/sidvault/src/bin/sidvault.rs` | Binaire CLI |
| `crates/sidvault/tests/init_sans_terminal.rs` | `init` échoue proprement sans terminal |
| `crates/sidvault-testclient/src/main.rs` | Client de test, classe `Terminal`, mode développement seul |
| `fuzz/fuzz_targets/decode_frame.rs` | Cible de fuzzing du décodeur de trame (P10) |
| `fuzz/fuzz_targets/dispatch_decision.rs` | Cible de fuzzing du décodage de charge utile et de l'autorisation (P11) |
| `docs/j2a-manual-validation.md` | Procédure de validation manuelle de l'invite du CLI (§9.1) |

**Principe de découpage :** `sidvault-proto` ne connaît que des octets et des types de messages ; il ignore l'existence d'un coffre. `sidvault-agent` est le seul à lier `sidvault-core` et le seul à faire de l'entrée-sortie. Les clients ne connaissent que `sidvault-proto`.

---

## Tâches

Trente-deux tâches, chacune terminée par un commit. L'ordre est contraint : chaque tâche ne consomme que des interfaces produites par les précédentes.

---

### Task 1: Workspace, quatre crates et intégration continue

**Files:**
- Modify: `Cargo.toml` (racine)
- Create: `crates/sidvault-proto/Cargo.toml`, `crates/sidvault-proto/src/lib.rs`
- Create: `crates/sidvault-agent/Cargo.toml`, `crates/sidvault-agent/src/lib.rs`
- Create: `crates/sidvault/Cargo.toml`, `crates/sidvault/src/lib.rs`, `crates/sidvault/src/bin/sidvault.rs`
- Create: `crates/sidvault-testclient/Cargo.toml`, `crates/sidvault-testclient/src/main.rs`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: le workspace J1 existant.
- Produces: quatre crates qui compilent ; `cargo test --workspace` s'exécute.

**Ce que cette tâche ne fait pas :** elle n'écrit aucune logique. Les quatre binaires ne font rien. Elle ne touche pas `crates/sidvault-core/`.

**Justification des dépendances ajoutées** — à recopier dans le corps du commit :

| Dépendance | Où | Pourquoi celle-là, et pourquoi pas rien |
|---|---|---|
| `tokio` (`rt-multi-thread`, `net`, `sync`, `time`, `io-util`, `macros`) | agent | Seule implémentation asynchrone éprouvée des named pipes Windows avec une instance de serveur par connexion (`tokio::net::windows::named_pipe`). L'alternative est d'écrire soi-même de l'I/O chevauchée avec `IOCP`, soit exactement le genre de code où une erreur produit un blocage ou une corruption silencieuse. |
| `windows-sys` | agent, cli | Liaisons brutes vers Win32, sans logique. Préférée à `windows` (crate de haut niveau) : moins de code généré, aucune abstraction à auditer entre nous et l'appel système. |
| `serde_bytes` | proto | Fait encoder un `Vec<u8>` en **chaîne d'octets CBOR** plutôt qu'en tableau d'entiers. C'est la raison même du choix de CBOR (`docs/design.md` §5.3) : les secrets binaires n'ont pas à être gonflés d'un facteur deux à cinq. |
| `clap` (`derive`) | cli | Exigée nommément par `docs/j2a-spec.md` §6.1 : les arguments de ligne de commande sont publics par nature, et réécrire à la main un analyseur pour une dizaine de sous-commandes imbriquées serait la façon la plus sûre d'introduire un vrai bug. |
| `tempfile` (dev) | agent | Répertoires temporaires des tests du cycle de vie du fichier. Dépendance de développement uniquement : elle n'entre dans aucun binaire livré. |
| `proptest` (dev) | proto, agent | Déjà au workspace depuis J1. |

`serde`, `ciborium`, `sha2`, `data-encoding`, `zeroize`, `thiserror` sont déjà au workspace depuis J1 et ne sont pas de nouvelles dépendances.

- [ ] **Step 1: Étendre le manifeste de workspace**

Dans `Cargo.toml` à la racine, remplacer `members` et ajouter les dépendances partagées :

```toml
[workspace]
resolver = "2"
members = [
    "crates/sidvault-core",
    "crates/sidvault-proto",
    "crates/sidvault-agent",
    "crates/sidvault",
    "crates/sidvault-testclient",
]
exclude = ["fuzz"]
```

Et, dans `[workspace.dependencies]`, à la suite des lignes existantes :

```toml
clap = { version = "4", features = ["derive"] }
serde_bytes = "0.11"
tempfile = "3"
tokio = { version = "1", features = ["rt-multi-thread", "net", "sync", "time", "io-util", "macros"] }
windows-sys = { version = "0.59", features = [
    "Win32_Foundation",
    "Win32_Security",
    "Win32_Security_Authorization",
    "Win32_Storage_FileSystem",
    "Win32_System_Console",
    "Win32_System_Memory",
    "Win32_System_Pipes",
    "Win32_System_ProcessStatus",
    "Win32_System_SystemInformation",
    "Win32_System_Threading",
    "Win32_System_Time",
] }
sidvault-core = { path = "crates/sidvault-core" }
sidvault-proto = { path = "crates/sidvault-proto" }
```

Ne pas ajouter `panic = "abort"` à `[profile.dev]` ni à `[profile.test]` : le harnais de test de cargo exige le déroulement de pile, et `panic = "abort"` sur ces profils empêche `cargo test` de tourner. Le profil release, seul concerné par le binaire livré, le porte déjà depuis J1.

- [ ] **Step 2: Créer `sidvault-proto`**

`crates/sidvault-proto/Cargo.toml` :

```toml
[package]
name = "sidvault-proto"
version = "0.1.0"
description = "Types de messages IPC de SidVault"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true

[dependencies]
ciborium.workspace = true
serde.workspace = true
serde_bytes.workspace = true
thiserror.workspace = true
zeroize.workspace = true

[dev-dependencies]
proptest.workspace = true
```

`crates/sidvault-proto/src/lib.rs` :

```rust
//! Types de messages du protocole IPC de SidVault.
//!
//! Cette crate est liée par **tous** les composants : l'agent, l'interface,
//! le proxy et le client en ligne de commande. Elle ne dépend jamais de
//! `sidvault-core` — c'est une frontière appliquée par le compilateur
//! (`docs/design.md` §3) : un client ne fait aucune cryptographie, il reçoit
//! des secrets, les affiche ou les retransmet, jamais ne les manipule bit à
//! bit.
//!
//! Elle ne fait aucune entrée-sortie : le codec transforme des octets en
//! messages et réciproquement, le transport appartient à l'appelant.

#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(missing_docs)]

#[cfg(test)]
mod tests {
    #[test]
    fn la_crate_compile() {
        assert_eq!(2 + 2, 4);
    }
}
```

- [ ] **Step 3: Créer `sidvault-agent`**

`crates/sidvault-agent/Cargo.toml` :

```toml
[package]
name = "sidvault-agent"
version = "0.1.0"
description = "Processus résident de SidVault : coffre déverrouillé, verrouillage, serveur de pipe"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true

[dependencies]
ciborium.workspace = true
data-encoding.workspace = true
serde.workspace = true
sha2.workspace = true
sidvault-core.workspace = true
sidvault-proto.workspace = true
thiserror.workspace = true
tokio.workspace = true
windows-sys.workspace = true
zeroize.workspace = true

[dev-dependencies]
proptest.workspace = true
tempfile.workspace = true

[[bin]]
name = "sidvault-agent"
path = "src/bin/sidvault-agent.rs"
```

`crates/sidvault-agent/src/lib.rs` :

```rust
//! Processus résident de SidVault.
//!
//! L'agent détient seul la clé de coffre et **toute** l'entrée-sortie
//! fichier : `sidvault-core` n'en fait aucune, par construction. Il porte le
//! cycle de vie du fichier coffre, la machine à états de verrouillage et un
//! serveur de named pipe servant des clients sans secret.
//!
//! Quatre portes d'entrée non déterministes sont abstraites derrière des
//! traits — l'horloge, la source d'inactivité, les événements de
//! verrouillage et l'écriture atomique — pour que le comportement reste
//! déterministe sous test (`docs/j2a-spec.md` §1.2).

#![deny(clippy::all)]
#![warn(missing_docs)]

#[cfg(test)]
mod tests {
    #[test]
    fn la_crate_compile() {
        assert_eq!(2 + 2, 4);
    }
}
```

`crates/sidvault-agent/src/bin/sidvault-agent.rs` :

```rust
//! Point d'entrée du processus résident.

fn main() {
    eprintln!("sidvault-agent : non implémenté");
}
```

- [ ] **Step 4: Créer `sidvault` (CLI) et `sidvault-testclient`**

`crates/sidvault/Cargo.toml` :

```toml
[package]
name = "sidvault"
version = "0.1.0"
description = "Client en ligne de commande de SidVault"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true

[dependencies]
ciborium.workspace = true
clap.workspace = true
data-encoding.workspace = true
serde.workspace = true
sidvault-proto.workspace = true
thiserror.workspace = true
windows-sys.workspace = true
zeroize.workspace = true

[[bin]]
name = "sidvault"
path = "src/bin/sidvault.rs"
```

`crates/sidvault/src/lib.rs` :

```rust
//! Bibliothèque du client en ligne de commande.
//!
//! Elle porte le transport bloquant vers le pipe, l'invite masquée, le rendu
//! et les codes de sortie. Elle est partagée par le binaire `sidvault` et par
//! le client de test `sidvault-testclient`, pour qu'aucune des deux
//! implémentations du transport ne puisse diverger de l'autre.
//!
//! **Elle ne lie jamais `sidvault-core`** : le CLI ne fait aucune
//! cryptographie et ne détient jamais la clé de coffre (`docs/j2a-spec.md`
//! §6).

#![deny(clippy::all)]
#![warn(missing_docs)]
```

`crates/sidvault/src/bin/sidvault.rs` :

```rust
//! Binaire `sidvault`.

fn main() {
    eprintln!("sidvault : non implémenté");
}
```

`crates/sidvault-testclient/Cargo.toml` — le nom de binaire est une **contrainte technique** et non une convention : l'agent n'attribue de classe qu'à des noms de fichier connus et codés en dur (`docs/j2a-spec.md` §4.2.1, §9.1), ce qui interdit d'en faire un test d'intégration cargo, dont le binaire porterait un nom suffixé d'un hachage changeant à chaque compilation.

```toml
[package]
name = "sidvault-testclient"
version = "0.1.0"
description = "Client de test de SidVault — jamais livré, mode développement seulement"
publish = false
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true

[dependencies]
sidvault = { path = "../sidvault" }
sidvault-proto.workspace = true
zeroize.workspace = true

[[bin]]
name = "sidvault-testclient"
path = "src/main.rs"
```

`crates/sidvault-testclient/src/main.rs` :

```rust
//! Client de test de SidVault.
//!
//! Client de classe `Terminal` comme le CLI, et rien de plus : il ne linke
//! aucun moteur de rendu web, n'affiche rien, ne conserve rien, et transmet
//! directement à l'agent par le pipe. La seule chose qui le distingue du CLI
//! est **d'où lui vient le mot de passe maître** : du cas de test qui
//! l'invoque, plutôt que d'une invite masquée (`docs/j2a-spec.md` §9.1).
//!
//! **Il n'appartient pas au produit.** Il n'est jamais installé et n'a
//! jamais d'entrée dans le manifeste écrit par l'installeur de J5.

fn main() {
    eprintln!("sidvault-testclient : non implémenté");
}
```

- [ ] **Step 5: Étendre l'intégration continue**

Dans `.github/workflows/ci.yml`, remplacer la ligne `- run: cargo test --all-features` du job `test` par :

```yaml
      - run: cargo test --workspace --all-features
```

`cargo clippy --all-targets --all-features` couvre déjà le workspace entier. Le job `fuzz-smoke` reste inchangé pour l'instant ; la tâche 4 y ajoutera la cible de trame et la tâche 31 la seconde.

- [ ] **Step 6: Vérifier**

Run: `cargo test --workspace --all-features`
Expected: PASS. Les tests de J1 passent toujours, deux tests `la_crate_compile` s'ajoutent.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

Run: `cargo fmt --all --check`
Expected: aucune différence.

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml Cargo.lock crates/ .github/
git commit -m "build: add the proto, agent and client crates to the workspace

J2a needs four new crates: sidvault-proto (message types, linked by
everyone and never depending on sidvault-core), sidvault-agent (the
resident process that owns all file I/O), the sidvault CLI, and the
test client that makes the whole thing verifiable without a human.

sidvault-testclient is a named binary target rather than a cargo
integration test on purpose: the agent only grants a trust class to
hard-coded file names, and cargo suffixes test binaries with a build
hash that changes on every compilation.

panic = \"abort\" stays on the release profile only; the test harness
needs unwinding, so putting it on dev or test would stop cargo test
from running at all."
```

---

### Task 2: `sidvault-proto` — enveloppes de secrets et vocabulaire partagé

**Files:**
- Create: `crates/sidvault-proto/src/secret.rs`
- Create: `crates/sidvault-proto/src/vocabulary.rs`
- Create: `crates/sidvault-proto/src/error.rs`
- Modify: `crates/sidvault-proto/src/lib.rs`
- Modify: `crates/sidvault-proto/Cargo.toml` (ajout de `subtle`)

**Interfaces:**
- Consumes: rien.
- Produces :
  - `SecretText` : `new(String)`, `expose(&self) -> &str`, `len()`, `is_empty()`, `Debug` masqué, `PartialEq` en temps constant, effacement à la destruction.
  - `SecretBlob` : `new(Vec<u8>)`, `expose(&self) -> &[u8]`, `len()`, `is_empty()`, mêmes garanties, encodé en **chaîne d'octets CBOR**.
  - `pub const PROTOCOL_VERSION: u32 = 1;`
  - `TrustClass { Terminal, Renderer, Browser }` avec `ALL`, `as_manifest_str`, `from_manifest_str`.
  - `VaultState { NoVault, PendingCreation, Locked, SessionLocked, Unlocked }` avec `ALL`, `is_locked_family()`, `Display` en français.
  - `ManifestMode { Installed, Development }`
  - `CodecError { FrameOutOfBounds, Malformed }`

**Ce que cette tâche ne fait pas :** elle ne définit aucun message. Elle n'implémente **pas** `Deref`, `From<String>` ni `AsRef<str>` sur les enveloppes de secrets : ces conversions implicites font qu'un secret finit dans un `format!` sans que personne ne l'ait décidé. L'accès passe par `expose()`, nommé pour être visible en revue.

**Dépendance ajoutée :** `subtle` (déjà au workspace depuis J1). Justification : le CLI compare deux saisies du mot de passe maître à la création (§6.5, « saisie deux fois ») ; une comparaison à court-circuit trahirait progressivement le contenu par le temps de réponse. C'est la même règle que celle appliquée par `sidvault-core` à ses propres conteneurs.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-proto/src/secret.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_ne_revele_jamais_le_texte() {
        let s = SecretText::new("correct-cheval-batterie-agrafe".to_owned());
        let rendu = format!("{s:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("cheval"), "le contenu a fuité : {rendu}");
    }

    #[test]
    fn debug_ne_revele_jamais_les_octets() {
        let b = SecretBlob::new(vec![0xAB; 32]);
        let rendu = format!("{b:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("ab"), "le contenu a fuité : {rendu}");
        assert!(rendu.contains("32"), "la longueur doit rester lisible : {rendu}");
    }

    #[test]
    fn expose_rend_ce_qui_a_ete_confie() {
        assert_eq!(SecretText::new("abc".to_owned()).expose(), "abc");
        assert_eq!(SecretBlob::new(vec![1, 2, 3]).expose(), &[1, 2, 3]);
    }

    #[test]
    fn egalite_correcte_en_temps_constant() {
        let a = SecretText::new("meme".to_owned());
        let b = SecretText::new("meme".to_owned());
        let c = SecretText::new("autre".to_owned());
        assert!(a == b);
        assert!(a != c);

        let x = SecretBlob::new(vec![7; 8]);
        let y = SecretBlob::new(vec![7; 8]);
        let z = SecretBlob::new(vec![8; 8]);
        assert!(x == y);
        assert!(x != z);
        assert!(x != SecretBlob::new(vec![7; 9]));
    }

    #[test]
    fn le_blob_est_encode_en_chaine_d_octets_cbor() {
        // Une chaîne d'octets CBOR de 3 octets commence par 0x43 ; un
        // tableau de 3 entiers commencerait par 0x83. C'est toute la raison
        // du choix de CBOR (`docs/design.md` §5.3).
        let mut octets = Vec::new();
        ciborium::into_writer(&SecretBlob::new(vec![1, 2, 3]), &mut octets).unwrap();
        assert_eq!(octets, vec![0x43, 0x01, 0x02, 0x03], "encodage : {octets:02x?}");
    }

    #[test]
    fn les_secrets_font_un_aller_retour_cbor() {
        let s = SecretText::new("clé de récupération".to_owned());
        let mut octets = Vec::new();
        ciborium::into_writer(&s, &mut octets).unwrap();
        let relu: SecretText = ciborium::from_reader(&octets[..]).unwrap();
        assert!(relu == s);
    }
}
```

`crates/sidvault-proto/src/vocabulary.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_famille_verrouillee_compte_exactement_deux_membres() {
        // `docs/j2a-spec.md` §3.1 : ni `Aucun coffre` ni `Création en
        // attente` n'en font partie — le premier ne porte aucun coffre, le
        // second porte au contraire une clé de coffre bien résidente.
        let membres: Vec<VaultState> = VaultState::ALL
            .iter()
            .copied()
            .filter(|e| e.is_locked_family())
            .collect();
        assert_eq!(membres, vec![VaultState::Locked, VaultState::SessionLocked]);
    }

    #[test]
    fn les_cinq_etats_sont_enumeres() {
        assert_eq!(VaultState::ALL.len(), 5);
    }

    #[test]
    fn les_trois_classes_sont_enumerees() {
        assert_eq!(TrustClass::ALL.len(), 3);
    }

    #[test]
    fn les_classes_font_un_aller_retour_par_le_manifeste() {
        for classe in TrustClass::ALL {
            assert_eq!(
                TrustClass::from_manifest_str(classe.as_manifest_str()),
                Some(classe)
            );
        }
        assert_eq!(TrustClass::from_manifest_str("Terminal"), None);
        assert_eq!(TrustClass::from_manifest_str(""), None);
    }

    #[test]
    fn les_etats_s_affichent_en_francais() {
        assert_eq!(VaultState::SessionLocked.to_string(), "verrouillé-session");
        assert_eq!(VaultState::NoVault.to_string(), "aucun coffre");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-proto`
Expected: FAIL à la compilation — modules `secret` et `vocabulary` introuvables.

- [ ] **Step 3: Écrire `error.rs`**

```rust
//! Erreurs de codage et de décodage du protocole.

/// Échec de lecture d'une trame ou d'un corps de message.
///
/// Deux variantes, et pas une de plus, parce que le §5.1 de
/// `docs/j2a-spec.md` n'en distingue que deux au niveau du transport : une
/// longueur hors bornes ferme la connexion **sans réponse**, un corps
/// indécodable reçoit une réponse `MalformedFrame` corrélée avant la
/// fermeture. Toute autre cause est une erreur métier, qui ne passe pas par
/// ce type et laisse la connexion ouverte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// Longueur de trame hors bornes : inférieure à 8 octets, ou supérieure
    /// à la taille maximale admise. On ne se fie jamais à une longueur
    /// contrôlée par l'attaquant pour décider combien lire.
    #[error("longueur de trame hors bornes")]
    FrameOutOfBounds,

    /// Le corps ne se décode pas en message valide.
    #[error("message malformé")]
    Malformed,
}
```

- [ ] **Step 4: Écrire `secret.rs`**

```rust
//! Enveloppes de secrets du protocole.
//!
//! `sidvault-proto` ne dépend jamais de `sidvault-core` : il définit donc ses
//! propres enveloppes, plus sommaires que celles du noyau, puisqu'un client
//! ne fait aucune cryptographie dessus — il les reçoit, les affiche ou les
//! retransmet, jamais ne les manipule bit à bit (`docs/j2a-spec.md` §5).
//!
//! Ces enveloppes n'affichent jamais leur contenu dans un `Debug` et
//! s'effacent à la destruction.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret textuel : mot de passe maître, mot de passe d'entrée, note, clé de
/// récupération en Base32 groupée.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretText(String);

impl SecretText {
    /// Prend possession du texte fourni.
    pub fn new(texte: String) -> Self {
        Self(texte)
    }

    /// Emprunte le texte. À n'appeler qu'au plus près de l'usage.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Longueur en octets UTF-8.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Indique si le secret est vide.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretText([REDACTED])")
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SecretText {}

/// Secret binaire : octets du fichier-clé, secret TOTP décodé.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretBlob(#[serde(with = "serde_bytes")] Vec<u8>);

impl SecretBlob {
    /// Prend possession des octets fournis.
    pub fn new(octets: Vec<u8>) -> Self {
        Self(octets)
    }

    /// Emprunte les octets. À n'appeler qu'au plus près de l'usage.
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

impl core::fmt::Debug for SecretBlob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretBlob({} octets, [REDACTED])", self.0.len())
    }
}

impl PartialEq for SecretBlob {
    fn eq(&self, other: &Self) -> bool {
        // `ct_eq` exige des longueurs égales ; les comparer d'abord ne
        // divulgue rien qu'un attaquant ne mesure déjà sur la taille de la
        // trame.
        self.0.len() == other.0.len() && self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretBlob {}
```

**Deux pièges à ne pas reproduire ailleurs dans ce plan.** `#[derive(ZeroizeOnDrop)]` **génère** une implémentation de `Drop` : n'écrivez jamais un `impl Drop` à la main sur ces types, les deux entrent en conflit à la compilation. Et un type qui implémente `Drop` interdit la syntaxe de mise à jour de structure `Foo { champ: x, ..autre }` : toute construction de ces types, et de tout type qui les contient, doit nommer chaque champ.

- [ ] **Step 5: Écrire `vocabulary.rs`**

```rust
//! Vocabulaire partagé par l'agent et ses clients.

use serde::{Deserialize, Serialize};

/// Version du protocole. `Hello` exige une **correspondance exacte** : un
/// client d'une autre version est refusé net plutôt que servi partiellement
/// (`docs/j2a-spec.md` §5.4).
pub const PROTOCOL_VERSION: u32 = 1;

/// Classe de confiance d'une connexion.
///
/// Elle est déterminée par le fait que le client linke ou non un moteur de
/// rendu web, et par l'endroit d'où proviennent ses requêtes — **jamais** par
/// le fait qu'il s'exécute ou non sur la même machine (`docs/design.md` §5.2
/// point 3).
///
/// Elle n'est **jamais** auto-déclarée : aucun champ du protocole ne la
/// porte. L'agent l'établit à l'acceptation de la connexion, par le manifeste
/// et l'empreinte du binaire client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustClass {
    /// Ne linke aucun moteur de rendu web, et ne s'exécute que sur
    /// invocation délibérée de l'utilisateur. Seule classe autorisée à
    /// transporter le mot de passe maître, les octets du fichier-clé et la
    /// clé de récupération.
    Terminal,
    /// Linke un moteur de rendu web.
    Renderer,
    /// Provient d'une page web, par le proxy. Classe la plus restreinte.
    Browser,
}

impl TrustClass {
    /// Les trois classes, pour les tests exhaustifs du §8.2.
    pub const ALL: [TrustClass; 3] = [Self::Terminal, Self::Renderer, Self::Browser];

    /// Nom porté par le manifeste d'empreintes (`docs/j2a-spec.md` §4.2.1).
    pub fn as_manifest_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Renderer => "renderer",
            Self::Browser => "browser",
        }
    }

    /// Décode un nom de classe du manifeste. Énumération fermée : toute
    /// autre valeur rend le manifeste invalide, jamais une classe par
    /// défaut.
    pub fn from_manifest_str(valeur: &str) -> Option<Self> {
        match valeur {
            "terminal" => Some(Self::Terminal),
            "renderer" => Some(Self::Renderer),
            "browser" => Some(Self::Browser),
            _ => None,
        }
    }
}

/// État de verrouillage observable par un client.
///
/// Les cinq états de `docs/j2a-spec.md` §3.1. L'agent utilise ce même type
/// comme état de sa machine à états : un type unique plutôt que deux types
/// jumeaux reliés par une conversion, précisément pour qu'ils ne puissent
/// jamais diverger d'une variante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VaultState {
    /// Aucun fichier coffre n'existe. Sortie : création d'un coffre.
    NoVault,
    /// Coffre construit en mémoire, **rien écrit sur disque**. Clé de coffre
    /// et clé de récupération résidentes.
    PendingCreation,
    /// Verrouillage complet : rien en mémoire.
    Locked,
    /// Verrouillé par un déclencheur automatique. En J2a, la clé est
    /// détruite comme en `Locked` : la distinction porte sur le déclencheur,
    /// conservée pour que J2b sache dans quels cas proposer Windows Hello
    /// seul.
    SessionLocked,
    /// Clé de coffre résidente, métadonnées en clair, corps encore chiffrés.
    Unlocked,
}

impl VaultState {
    /// Les cinq états, pour les tests exhaustifs du §8.1.
    pub const ALL: [VaultState; 5] = [
        Self::NoVault,
        Self::PendingCreation,
        Self::Locked,
        Self::SessionLocked,
        Self::Unlocked,
    ];

    /// Appartenance à la **famille verrouillée** au sens strict du §3.1 :
    /// exactement `Locked` et `SessionLocked`, les deux seuls états atteints
    /// par un déclencheur de verrouillage et les deux seuls où aucune clé de
    /// coffre ne réside sous une forme utilisable sans authentification
    /// fraîche.
    ///
    /// `NoVault` n'en fait pas partie — il n'y a rien à y verrouiller — et
    /// `PendingCreation` non plus : il porte au contraire une clé de coffre
    /// bel et bien résidente, et l'y ranger ferait mentir la définition sur
    /// le seul point qui l'intéresse.
    pub fn is_locked_family(self) -> bool {
        matches!(self, Self::Locked | Self::SessionLocked)
    }
}

impl core::fmt::Display for VaultState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let texte = match self {
            Self::NoVault => "aucun coffre",
            Self::PendingCreation => "création en attente",
            Self::Locked => "verrouillé",
            Self::SessionLocked => "verrouillé-session",
            Self::Unlocked => "déverrouillé",
        };
        f.write_str(texte)
    }
}

/// Origine du manifeste d'empreintes contre lequel l'agent tourne.
///
/// Portée par la réponse `Status` afin qu'un client puisse la relayer plutôt
/// que de laisser croire à une protection qu'il n'a pas (`docs/j2a-spec.md`
/// §4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManifestMode {
    /// Manifeste écrit par l'installeur, dans une racine inscriptible par
    /// les seuls administrateurs.
    Installed,
    /// Manifeste reconstruit à chaque démarrage par balayage du répertoire
    /// de l'agent. **Aucune garantie** contre un attaquant capable d'écrire
    /// à côté de l'agent.
    Development,
}
```

- [ ] **Step 6: Déclarer les modules**

Dans `crates/sidvault-proto/src/lib.rs`, remplacer le module `tests` par :

```rust
pub mod error;
pub mod secret;
pub mod vocabulary;

pub use error::CodecError;
pub use secret::{SecretBlob, SecretText};
pub use vocabulary::{ManifestMode, TrustClass, VaultState, PROTOCOL_VERSION};
```

Et ajouter à `crates/sidvault-proto/Cargo.toml`, sous `[dependencies]` : `subtle.workspace = true`.

- [ ] **Step 7: Vérifier**

Run: `cargo test -p sidvault-proto`
Expected: PASS, 11 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault-proto/ Cargo.lock
git commit -m "feat(proto): add secret envelopes and the shared vocabulary

sidvault-proto never depends on sidvault-core, so it carries its own,
simpler secret envelopes: a client receives and forwards secrets, it
never operates on them bit by bit. They redact their Debug output,
compare in constant time and zero themselves on drop.

Constant-time comparison is not decoration here: the CLI compares two
typed master passwords when creating a vault, and a short-circuiting
compare would leak the common prefix through response time.

The agent reuses VaultState as its own state-machine state rather than
mirroring it in a second enum, so the two can never drift apart by one
variant."
```

---

### Task 3: `sidvault-proto` — le catalogue de messages

**Files:**
- Create: `crates/sidvault-proto/src/message.rs`
- Create: `crates/sidvault-proto/src/response.rs`
- Create: `crates/sidvault-proto/src/policy.rs`
- Modify: `crates/sidvault-proto/src/lib.rs`

**Interfaces:**
- Consumes (tâche 2) : `SecretText`, `SecretBlob`, `TrustClass`, `VaultState`, `ManifestMode`, `CodecError`, `PROTOCOL_VERSION`.
- Produces :
  - `RequestKind` — **21 variantes unitaires**, `Copy`, `Eq`, `Hash`, `pub const ALL: [RequestKind; 21]`.
  - `Request` — 21 variantes portant leurs charges utiles, avec :
    - `pub fn kind(&self) -> RequestKind`
    - `pub fn encode(&self) -> Result<Vec<u8>, CodecError>` — corps de trame complet (enveloppe comprise)
    - `pub fn decode_envelope(corps: &[u8]) -> Result<RequestEnvelope, CodecError>`
    - `pub fn decode_payload(kind: RequestKind, payload: &[u8]) -> Result<Request, CodecError>`
  - `RequestEnvelope { pub kind: RequestKind, pub payload: Vec<u8> }`
  - `Response` — 12 variantes, `pub fn encode(&self)`, `pub fn decode(&[u8])`.
  - `Event { StateChanged { state: VaultState } }`, mêmes deux méthodes.
  - `ErrorKind` — **21 variantes**, `Display` en français.
  - `policy::is_allowed(kind, class) -> bool`, `policy::required_state(kind) -> RequiredState`, `policy::state_verdict(kind, state) -> StateVerdict`.

**Ce que cette tâche ne fait pas :**
- Elle ne définit **aucun** champ de chemin de fichier **entrant**. Aucun message n'accepte de chemin, dans aucun champ (`docs/j2a-spec.md` §5.2 point 4). La seule valeur ressemblant à un chemin est **sortante** : le nom du fichier de conflit dans `ErrorKind::WriteConflict`, un nom de fichier sans répertoire, que le client ne choisit pas et qu'aucun message n'accepte en retour.
- Elle ne définit **aucun** champ de classe de confiance dans une requête. La classe vient de la connexion, jamais du message.
- Elle ne définit **aucun** champ « domaine enregistrable déjà calculé » dans `BrowserOrigin` : le calcul par la Public Suffix List doit rester celui de l'agent (`docs/design.md` §6.1, §6.2), et il ne doit tout simplement pas exister de champ où écrire un verdict pré-calculé.
- Elle n'applique aucune règle : `policy` est une **table**, l'agent est le seul à en faire une décision.
- Elle n'ajoute **pas** de variante « inconnue » aux énumérations : `Hello` impose l'égalité stricte de version avant tout autre échange (§5.4), donc aucun enum du protocole n'a besoin de tolérer une variante inconnue à l'exécution.

**Pourquoi une enveloppe à deux étages, et non un simple `enum Request` sérialisé directement.** Le §4.3 exige que, pour les sept messages réservés à `Terminal`, « le refus soit prononcé **avant même le décodage des champs propres au message** », et P17 le vérifie sur le fil. Un `enum` sérialisé d'un bloc rend cette phrase invérifiable : décoder la variante, c'est déjà décoder ses champs. Le corps de trame est donc un couple CBOR `{ kind, payload }` où `payload` est une **chaîne d'octets opaque** — la lire ne l'interprète pas. L'agent décode l'enveloppe, applique la table d'autorisation sur `kind` seul, et n'appelle `decode_payload` que s'il a décidé de servir la requête. Coût : deux appels de décodage au lieu d'un, et quelques octets d'en-tête CBOR par message.

**Correspondance requête → cadre de la trame.** Une trame de requête porte un `RequestEnvelope`. Une trame de réponse porte un `Response`. Une trame d'événement porte un `Event` et son identifiant de corrélation vaut `0` (§5.1, §5.2.1) : un client sait donc qu'il lit un événement **avant** de décoder le corps.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-proto/src/message.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_catalogue_declare_vingt_et_une_requetes() {
        assert_eq!(RequestKind::ALL.len(), 21);
    }

    #[test]
    fn toutes_les_variantes_font_un_aller_retour() {
        for requete in exemples() {
            let kind = requete.kind();
            let corps = requete.encode().unwrap();
            let enveloppe = Request::decode_envelope(&corps).unwrap();
            assert_eq!(enveloppe.kind, kind, "type perdu pour {kind:?}");
            let relu = Request::decode_payload(enveloppe.kind, &enveloppe.payload).unwrap();
            assert_eq!(relu.kind(), kind, "variante perdue pour {kind:?}");
        }
    }

    #[test]
    fn chaque_type_de_requete_a_un_exemple() {
        let vus: Vec<RequestKind> = exemples().iter().map(|r| r.kind()).collect();
        for kind in RequestKind::ALL {
            assert!(vus.contains(&kind), "aucun exemple pour {kind:?}");
        }
    }

    #[test]
    fn l_enveloppe_se_decode_sans_interpreter_la_charge_utile() {
        // Une charge utile qui n'est pas un CBOR valide n'empêche pas de
        // lire le type : c'est ce qui permet de refuser les sept messages
        // réservés à `Terminal` avant tout décodage de leurs champs (§4.3).
        let mut corps = Vec::new();
        ciborium::into_writer(
            &RequestEnvelope { kind: RequestKind::Unlock, payload: vec![0xFF, 0xFF, 0xFF] },
            &mut corps,
        )
        .unwrap();
        let enveloppe = Request::decode_envelope(&corps).unwrap();
        assert_eq!(enveloppe.kind, RequestKind::Unlock);
        assert!(Request::decode_payload(enveloppe.kind, &enveloppe.payload).is_err());
    }

    #[test]
    fn un_corps_arbitraire_ne_panique_jamais() {
        for octets in [
            vec![],
            vec![0x00],
            vec![0xFF; 64],
            vec![0x9F, 0x9F, 0x9F, 0x9F],
        ] {
            let _ = Request::decode_envelope(&octets);
        }
    }

    /// Un exemple par variante, réutilisé par le corpus de la tâche 5.
    ///
    /// Le corps définitif est écrit au Step 4 de cette tâche, en entier. À
    /// cette étape, il rend un vecteur vide : c'est ce qui fait **échouer**
    /// les deux tests ci-dessus, ce qui est le but de l'étape.
    pub(crate) fn exemples() -> Vec<Request> {
        Vec::new()
    }
}
```

`crates/sidvault-proto/src/policy.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    /// Les sept messages qui portent, dans un sens ou dans l'autre, le mot
    /// de passe maître, les octets du fichier-clé ou la clé de récupération.
    /// C'est cette propriété, et elle seule, qui les réserve à `Terminal`
    /// (`docs/j2a-spec.md` §5.2).
    const RESERVES_TERMINAL: [RequestKind; 7] = [
        RequestKind::Unlock,
        RequestKind::CreateVault,
        RequestKind::ConfirmVaultCreation,
        RequestKind::AddKeyslot,
        RequestKind::RemoveKeyslot,
        RequestKind::ChangeMasterPassword,
        RequestKind::RenewRecoveryKey,
    ];

    #[test]
    fn les_sept_messages_reserves_sont_refuses_aux_deux_autres_classes() {
        for kind in RESERVES_TERMINAL {
            assert!(is_allowed(kind, TrustClass::Terminal), "{kind:?}");
            assert!(!is_allowed(kind, TrustClass::Renderer), "{kind:?}");
            assert!(!is_allowed(kind, TrustClass::Browser), "{kind:?}");
            assert!(is_terminal_only(kind), "{kind:?}");
        }
    }

    #[test]
    fn exactement_sept_messages_sont_reserves() {
        let compte = RequestKind::ALL.iter().filter(|k| is_terminal_only(**k)).count();
        assert_eq!(compte, 7);
    }

    #[test]
    fn la_table_couvre_les_vingt_et_un_messages_pour_les_trois_classes() {
        for kind in RequestKind::ALL {
            for classe in TrustClass::ALL {
                // Aucune panique, aucun trou : la table est totale.
                let _ = is_allowed(kind, classe);
            }
            let _ = required_state(kind);
        }
    }

    #[test]
    fn tout_message_exigeant_le_deverrouillage_repond_pareil_dans_les_quatre_autres_etats() {
        // P3 : jamais un message qui distinguerait « coffre absent » de
        // « coffre présent verrouillé » ni de « création non confirmée ».
        for kind in RequestKind::ALL {
            if required_state(kind) != RequiredState::Unlocked {
                continue;
            }
            for etat in VaultState::ALL {
                let verdict = state_verdict(kind, etat);
                if etat == VaultState::Unlocked {
                    assert_eq!(verdict, StateVerdict::Proceed, "{kind:?}");
                } else {
                    assert_eq!(
                        verdict,
                        StateVerdict::Refuse(ErrorKind::VaultLocked),
                        "{kind:?} en {etat:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn deverrouiller_un_coffre_deja_ouvert_est_idempotent() {
        assert_eq!(
            state_verdict(RequestKind::Unlock, VaultState::Unlocked),
            StateVerdict::AlreadySatisfied
        );
        assert_eq!(
            state_verdict(RequestKind::Unlock, VaultState::NoVault),
            StateVerdict::Refuse(ErrorKind::NoVault)
        );
        assert_eq!(
            state_verdict(RequestKind::CreateVault, VaultState::Locked),
            StateVerdict::Refuse(ErrorKind::VaultAlreadyExists)
        );
        assert_eq!(
            state_verdict(RequestKind::ConfirmVaultCreation, VaultState::NoVault),
            StateVerdict::Refuse(ErrorKind::NoPendingVault)
        );
    }
}
```

`crates/sidvault-proto/src/response.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_catalogue_declare_vingt_et_une_erreurs() {
        assert_eq!(ErrorKind::ALL.len(), 21);
    }

    #[test]
    fn toutes_les_erreurs_ont_un_message_francais_sans_secret() {
        for erreur in ErrorKind::ALL {
            let texte = erreur.to_string();
            assert!(!texte.is_empty(), "{erreur:?}");
            assert!(
                texte.chars().next().unwrap().is_lowercase(),
                "les messages commencent en minuscule : {texte}"
            );
        }
    }

    #[test]
    fn l_evenement_fait_un_aller_retour() {
        let ev = Event::StateChanged { state: VaultState::SessionLocked };
        let relu = Event::decode(&ev.encode().unwrap()).unwrap();
        assert_eq!(relu, ev);
    }

    #[test]
    fn le_conflit_porte_un_nom_de_fichier_sans_repertoire() {
        let e = ErrorKind::WriteConflict {
            conflict_file: "vault.svault.conflict-20260817T101530Z".to_owned(),
        };
        let texte = e.to_string();
        assert!(texte.contains("vault.svault.conflict-"), "{texte}");
        assert!(!texte.contains('\\'), "aucun chemin ne traverse le pipe : {texte}");
        assert!(!texte.contains('/'), "aucun chemin ne traverse le pipe : {texte}");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-proto`
Expected: FAIL à la compilation — modules `message`, `response`, `policy` introuvables.

- [ ] **Step 3: Écrire `response.rs`**

```rust
//! Réponses, erreurs et événement du protocole.

use serde::{Deserialize, Serialize};

use crate::error::CodecError;
use crate::secret::{SecretBlob, SecretText};
use crate::vocabulary::{ManifestMode, VaultState};

/// Nature d'une entrée, dupliquée ici parce que `sidvault-proto` ne dépend
/// jamais de `sidvault-core` : c'est une frontière appliquée par le
/// compilateur, pas une convention qu'un réemploi de type pourrait effacer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKindWire {
    /// Identifiant de connexion à un site ou service.
    Login,
    /// Note sécurisée libre.
    SecureNote,
}

/// Méthode de déverrouillage portée par un keyslot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyslotKindWire {
    /// Mot de passe maître combiné au fichier-clé.
    PasswordKeyfile,
    /// Clé de récupération du kit papier.
    Recovery,
    /// Mot de passe maître combiné au secret scellé par le TPM d'une machine.
    Machine,
}

/// Champ secret d'une entrée, nommé un par un : il n'existe aucun message
/// « donne-moi tout le corps » (`docs/design.md` §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretField {
    /// Mot de passe.
    Password,
    /// Note sécurisée.
    Note,
    /// Graine TOTP. Refusée à un client `Browser` quel qu'en soit le
    /// prétexte, avant même toute lecture du coffre.
    TotpSeed,
}

/// Réponse à `Hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloOk {
    /// Version du protocole servie par l'agent. Toujours égale à celle du
    /// client, sans quoi la connexion aurait été refusée.
    pub protocol_version: u32,
    /// Version du binaire de l'agent, pour le diagnostic. Non secrète.
    pub agent_version: String,
}

/// Réponse à `Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    /// État courant de la machine à états.
    pub state: VaultState,
    /// Version du protocole.
    pub protocol_version: u32,
    /// Origine du manifeste d'empreintes. `Development` signale que l'agent
    /// ne tourne **pas** contre un manifeste installé et que la
    /// vérification d'empreinte ne défend alors contre aucun attaquant
    /// (`docs/j2a-spec.md` §4.2.1).
    pub manifest_mode: ManifestMode,
    /// Un fichier coffre existe-t-il sur disque ?
    pub vault_present: bool,
    /// La dernière rotation de sauvegarde a-t-elle réussi ? C'est
    /// l'indicateur discret et persistant du §2.3 : un échec de sauvegarde
    /// ne bloque jamais l'enregistrement du coffre, mais il ne doit pas non
    /// plus rester invisible.
    pub last_backup_ok: bool,
    /// Nombre de sauvegardes présentes et conformes au motif de nommage.
    pub backup_count: u32,
}

/// Matériel rendu **une seule fois** par `CreateVault`.
///
/// Ni le fichier-clé ni la clé de récupération ne sont relisibles ensuite :
/// `sidvault-core` ne conserve la seconde que sous forme dérivée dans le
/// keyslot. C'est ce qui réserve `CreateVault` à la classe `Terminal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCreationMaterial {
    /// Octets du fichier-clé, tirés du CSPRNG système par l'agent.
    pub keyfile: SecretBlob,
    /// Clé de récupération en Base32 groupée, transcriptible à la main.
    pub recovery_key: SecretText,
}

/// Métadonnées d'une entrée. **Ne contient jamais de secret.**
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySummary {
    /// Identifiant en hexadécimal minuscule, 32 caractères.
    pub id: String,
    /// Nature de l'entrée.
    pub kind: EntryKindWire,
    /// Titre affiché.
    pub title: String,
    /// Nom d'utilisateur, pour départager plusieurs comptes sur un même
    /// site sans révéler de secret.
    pub username: Option<String>,
    /// URLs associées.
    pub urls: Vec<String>,
    /// Dossier de rangement.
    pub folder: Option<String>,
    /// Étiquettes libres.
    pub tags: Vec<String>,
    /// Date de création, en millisecondes Unix.
    pub created_at: i64,
    /// Date de dernière modification, en millisecondes Unix.
    pub updated_at: i64,
    /// L'entrée porte-t-elle un générateur TOTP ? Le booléen seul, jamais
    /// la graine.
    pub has_totp: bool,
}

/// Métadonnées d'un keyslot. Ne porte **jamais** `wrapped`, `salt` ni
/// `nonce` : trois champs qui suffisent, hors ligne, à attaquer ce keyslot
/// précis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyslotSummary {
    /// Position dans le fichier.
    pub index: u32,
    /// Méthode de déverrouillage.
    pub kind: KeyslotKindWire,
    /// Identifiant de machine pour un slot `Machine`, zéro sinon.
    pub label_id: u64,
}

/// Secret révélé nominativement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealedSecret {
    /// Champ demandé, recopié pour que le client n'ait pas à se souvenir de
    /// sa propre requête.
    pub field: SecretField,
    /// Valeur.
    pub value: SecretText,
}

/// Code TOTP et son délai d'expiration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpAnswer {
    /// Code à six ou huit chiffres.
    pub code: String,
    /// Secondes restant avant l'expiration du code courant.
    pub seconds_remaining: u32,
}

/// Réponse de l'agent.
///
/// Le §5.2 ne fixe **pas** le nombre de types de réponse : la correspondance
/// « une réponse par requête » est le cas général, pas une règle. Ce plan en
/// définit douze, plusieurs requêtes partageant `Ok`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// Succès sans donnée : `Lock`, `DeleteEntry`.
    Ok,
    /// Réponse à `Hello`.
    Hello(HelloOk),
    /// Réponse à `Status`.
    Status(StatusInfo),
    /// Le coffre est déverrouillé. Réponse à `Unlock`, y compris quand il
    /// l'était déjà.
    Unlocked,
    /// Réponse à `CreateVault`. Portée **une seule fois**.
    VaultCreated(VaultCreationMaterial),
    /// Réponse à `ListEntries`.
    Entries(Vec<EntrySummary>),
    /// Réponse à `ListKeyslots`.
    Keyslots(Vec<KeyslotSummary>),
    /// Réponse à `RevealSecret`.
    Secret(RevealedSecret),
    /// Réponse à `TotpCode`.
    Totp(TotpAnswer),
    /// Réponse à `GeneratePassword` / `GeneratePassphrase`.
    Generated(SecretText),
    /// Réponse à `CreateEntry` / `UpdateEntry` / `ConfirmVaultCreation`.
    EntrySaved {
        /// Identifiant de l'entrée écrite, en hexadécimal minuscule. Vide
        /// pour `ConfirmVaultCreation`.
        id: String,
    },
    /// Échec métier. **La connexion reste ouverte** : seule une violation
    /// de transport la ferme (§5.1 point 4).
    Error(ErrorKind),
}

impl Response {
    /// Encode le corps de trame.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut octets = Vec::new();
        ciborium::into_writer(self, &mut octets).map_err(|_| CodecError::Malformed)?;
        Ok(octets)
    }

    /// Décode un corps de trame.
    pub fn decode(corps: &[u8]) -> Result<Self, CodecError> {
        ciborium::from_reader(corps).map_err(|_| CodecError::Malformed)
    }
}

/// Événement non sollicité poussé par l'agent.
///
/// Seul type de trame que le catalogue ne sollicite jamais. Diffusé à
/// **tous** les clients connectés, sans message d'abonnement : être connecté
/// au pipe suffit. Son identifiant de corrélation vaut toujours `0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// La machine à états a atteint un état **différent** du précédent. Une
    /// transition qui laisse l'état inchangé n'émet rien : cet événement
    /// signale un changement observable, jamais un battement de vie.
    StateChanged {
        /// Nouvel état. Rien d'autre n'est porté : ni secret, ni identifiant
        /// d'entrée, ni déclencheur d'origine.
        state: VaultState,
    },
}

impl Event {
    /// Encode le corps de trame.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut octets = Vec::new();
        ciborium::into_writer(self, &mut octets).map_err(|_| CodecError::Malformed)?;
        Ok(octets)
    }

    /// Décode un corps de trame.
    pub fn decode(corps: &[u8]) -> Result<Self, CodecError> {
        ciborium::from_reader(corps).map_err(|_| CodecError::Malformed)
    }
}

/// Catégorie d'erreur renvoyée au client.
///
/// `sidvault-core` compte seize variantes ; les exposer telles quelles
/// violerait une propriété que le noyau construit avec soin. Ce tri regroupe
/// délibérément (`docs/j2a-spec.md` §5.3), et l'agent journalise en local
/// l'erreur complète du noyau avec l'identifiant de corrélation : la seule
/// personne qui voit le détail est celle qui peut déjà lire le journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ErrorKind {
    /// Versions de protocole différentes. La connexion est fermée juste
    /// après.
    #[error("version de protocole incompatible : redémarrez l'agent SidVault")]
    ProtocolVersionMismatch,

    /// Le corps d'une trame ne s'est pas décodé en requête valide. La
    /// connexion est fermée juste après.
    #[error("trame malformée")]
    MalformedFrame,

    /// Fonctionnalité prévue par le protocole mais pas encore implémentée.
    #[error("cette fonction n'est pas encore disponible dans cette version")]
    NotYetSupported,

    /// La classe de confiance de ce client ne l'autorise pas à envoyer ce
    /// message.
    #[error("ce client n'est pas autorisé à effectuer cette opération")]
    ClientNotAllowed,

    /// Mot de passe, fichier-clé ou clé de récupération incorrects, **ou**
    /// aucun keyslot de ce type. Indistingués à dessein : la distinction
    /// n'aiderait qu'un attaquant qui teste des hypothèses.
    #[error("identifiants refusés")]
    InvalidCredentials,

    /// Temporisation exponentielle en cours après des échecs consécutifs.
    #[error("trop de tentatives : réessayez dans quelques instants")]
    RateLimited {
        /// Délai restant avant la prochaine tentative admise, en
        /// millisecondes. Non secret : le client le connaît déjà par le
        /// nombre de ses propres échecs.
        retry_after_ms: u64,
    },

    /// Aucun fichier coffre n'existe.
    #[error("aucun coffre n'existe sur cette machine")]
    NoVault,

    /// Un coffre existe déjà : la création est refusée.
    #[error("un coffre existe déjà")]
    VaultAlreadyExists,

    /// Aucune création n'est en attente de confirmation.
    #[error("aucune création de coffre n'est en attente")]
    NoPendingVault,

    /// Le coffre est verrouillé. Rendu identiquement dans les quatre états
    /// autres que déverrouillé, y compris quand aucun coffre n'existe : la
    /// distinction n'apprendrait rien d'utile et distinguerait « coffre
    /// absent » de « coffre présent verrouillé ».
    #[error("le coffre est verrouillé")]
    VaultLocked,

    /// L'entrée demandée n'existe pas.
    #[error("entrée introuvable")]
    EntryNotFound,

    /// L'origine du navigateur n'autorise pas cette opération.
    #[error("cette origine n'est pas autorisée pour cette entrée")]
    OriginNotAuthorized,

    /// Paramètres de génération incohérents.
    #[error("paramètres de génération invalides")]
    InvalidGeneratorParams,

    /// Le coffre porte déjà un keyslot de ce type singulier.
    #[error("ce coffre porte déjà un keyslot de ce type")]
    DuplicateKeyslotKind,

    /// La révocation demandée laisserait le coffre inouvrable.
    #[error("cette révocation rendrait le coffre définitivement inouvrable")]
    WouldStrandVault,

    /// Le keyslot désigné n'existe pas.
    #[error("ce keyslot n'existe pas")]
    NoSuchKeyslot,

    /// Le nombre maximal de keyslots est atteint.
    #[error("le nombre maximal de keyslots est atteint")]
    TooManyKeyslots,

    /// Le compteur de génération a divergé entre la lecture et l'écriture :
    /// un autre écrivain est passé. Les changements demandés sont préservés
    /// chiffrés, jamais appliqués, jamais perdus.
    #[error("un autre programme a modifié le coffre entre-temps ; vos changements ont été conservés dans le fichier {conflict_file}")]
    WriteConflict {
        /// **Nom** du fichier de conflit, sans répertoire — celui-ci est
        /// fixe et connu. Seule valeur ressemblant à un chemin que le
        /// protocole transporte jamais : sortante, et jamais acceptée en
        /// retour.
        conflict_file: String,
    },

    /// Défaillance d'intégrité survenue **après** qu'un keyslot a validé les
    /// facteurs. Diagnostic de corruption fiable : quiconque l'observe
    /// détient déjà la clé de coffre.
    #[error("le fichier coffre a été modifié ou endommagé depuis la dernière ouverture")]
    CorruptVault,

    /// Coffre écrit par une version plus récente de SidVault. **Jamais une
    /// corruption**, et jamais une proposition de restauration : le fichier
    /// est intact et le restera.
    #[error("ce coffre a été écrit par une version plus récente de SidVault (format {version}) : mettez SidVault à jour")]
    UnsupportedVaultFormat {
        /// Numéro de version lu dans l'en-tête. Ce n'est pas un secret.
        version: u16,
    },

    /// Échec interne. **Jamais de détail** : le contenu réel reste dans le
    /// journal de l'agent, indexé par l'identifiant de corrélation de la
    /// requête fautive.
    #[error("erreur interne de l'agent")]
    Internal,
}

impl ErrorKind {
    /// Les vingt et une erreurs, pour les tests exhaustifs.
    pub const ALL: [ErrorKind; 21] = [
        Self::ProtocolVersionMismatch,
        Self::MalformedFrame,
        Self::NotYetSupported,
        Self::ClientNotAllowed,
        Self::InvalidCredentials,
        Self::RateLimited { retry_after_ms: 0 },
        Self::NoVault,
        Self::VaultAlreadyExists,
        Self::NoPendingVault,
        Self::VaultLocked,
        Self::EntryNotFound,
        Self::OriginNotAuthorized,
        Self::InvalidGeneratorParams,
        Self::DuplicateKeyslotKind,
        Self::WouldStrandVault,
        Self::NoSuchKeyslot,
        Self::TooManyKeyslots,
        Self::WriteConflict { conflict_file: String::new() },
        Self::CorruptVault,
        Self::UnsupportedVaultFormat { version: 0 },
        Self::Internal,
    ];
}
```

> `ErrorKind::ALL` est une constante contenant un `String::new()` : c'est légal, `String::new` étant `const`. Ne pas y écrire `String::from("")`, qui ne l'est pas.

- [ ] **Step 4: Écrire `message.rs`**

```rust
//! Catalogue des requêtes.

use serde::{Deserialize, Serialize};

use crate::error::CodecError;
use crate::response::{EntryKindWire, KeyslotKindWire, SecretField};
use crate::secret::{SecretBlob, SecretText};

/// Type d'une requête, indépendamment de ses champs.
///
/// C'est la seule chose que l'agent décode avant d'appliquer la table
/// d'autorisation du §4.3 : les champs propres au message restent une
/// chaîne d'octets opaque jusqu'à ce que la requête soit autorisée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RequestKind {
    /// Premier message obligatoire de toute connexion.
    Hello,
    /// État de l'agent.
    Status,
    /// Verrouillage manuel.
    Lock,
    /// Demande d'affichage de la fenêtre de déverrouillage native.
    RequestUnlockWindow,
    /// Déverrouillage par mot de passe maître et fichier-clé.
    Unlock,
    /// Construction d'un coffre en mémoire.
    CreateVault,
    /// Première écriture du coffre construit.
    ConfirmVaultCreation,
    /// Métadonnées des entrées.
    ListEntries,
    /// Métadonnées des keyslots.
    ListKeyslots,
    /// Révélation nominative d'un champ secret.
    RevealSecret,
    /// Calcul d'un code TOTP.
    TotpCode,
    /// Copie d'un secret dans le presse-papiers, par l'agent.
    CopyToClipboard,
    /// Génération d'un mot de passe.
    GeneratePassword,
    /// Génération d'une phrase de passe.
    GeneratePassphrase,
    /// Création d'une entrée.
    CreateEntry,
    /// Modification d'une entrée.
    UpdateEntry,
    /// Suppression d'une entrée.
    DeleteEntry,
    /// Ajout d'un keyslot.
    AddKeyslot,
    /// Révocation d'un keyslot.
    RemoveKeyslot,
    /// Changement du mot de passe maître.
    ChangeMasterPassword,
    /// Renouvellement de la clé de récupération.
    RenewRecoveryKey,
}

impl RequestKind {
    /// Les vingt et une requêtes du catalogue, pour les tests exhaustifs du
    /// §8.2.
    pub const ALL: [RequestKind; 21] = [
        Self::Hello,
        Self::Status,
        Self::Lock,
        Self::RequestUnlockWindow,
        Self::Unlock,
        Self::CreateVault,
        Self::ConfirmVaultCreation,
        Self::ListEntries,
        Self::ListKeyslots,
        Self::RevealSecret,
        Self::TotpCode,
        Self::CopyToClipboard,
        Self::GeneratePassword,
        Self::GeneratePassphrase,
        Self::CreateEntry,
        Self::UpdateEntry,
        Self::DeleteEntry,
        Self::AddKeyslot,
        Self::RemoveKeyslot,
        Self::ChangeMasterPassword,
        Self::RenewRecoveryKey,
    ];
}

/// Corps de trame d'une requête : un type et une charge utile **opaque**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Type de la requête.
    pub kind: RequestKind,
    /// Encodage CBOR des champs propres au message. Lire ces octets ne les
    /// interprète pas : c'est ce qui rend vérifiable la phrase du §4.3 sur
    /// le refus prononcé avant tout décodage.
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

/// Motif d'une révélation, valeur close plutôt que texte libre.
///
/// Le champ existe et transite dès ce jalon, pour que la piste d'audit
/// promise par `docs/design.md` §5.1 soit réalisable sans révision du
/// protocole. Son exploitation dans un journal est différée
/// (`docs/j2a-spec.md` §10 point 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevealReason {
    /// Repli manuel, l'utilisateur ayant demandé la valeur explicitement.
    ManualFallback,
    /// Remplissage automatique d'un formulaire.
    Autofill,
    /// Copie vers le presse-papiers.
    Copy,
    /// Affichage à l'écran.
    Display,
}

/// Origine d'une page, réduite à des **faits bruts**.
///
/// Aucun champ « domaine enregistrable déjà calculé » n'existe, précisément
/// pour que le calcul par la Public Suffix List reste celui de l'agent : il
/// n'y a tout simplement pas de champ où écrire un verdict pré-calculé.
///
/// Obligatoire pour un client `Browser` — son absence n'est jamais
/// interprétée comme « aucune restriction » — et **interdite** pour un client
/// `Terminal` ou `Renderer`, dont aucun n'a de notion de page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserOrigin {
    /// Schéma, tel que rapporté par le navigateur.
    pub scheme: String,
    /// Hôte sous sa forme **punycode**, jamais sous sa forme affichée.
    pub host: String,
    /// Port, s'il est explicite.
    pub port: Option<u16>,
    /// Le formulaire vit-il dans une iframe d'origine tierce ?
    pub third_party_iframe: bool,
}

/// Champs de `Hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloArgs {
    /// Version du protocole parlée par le client.
    pub protocol_version: u32,
}

/// Champs de `Unlock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockArgs {
    /// Mot de passe maître.
    pub master_password: SecretText,
    /// Octets du fichier-clé, requis sur machine non enrôlée. **Aucun
    /// chemin** : le client a lu ce fichier pour son propre compte, sur un
    /// chemin que l'agent ne voit jamais.
    pub keyfile: Option<SecretBlob>,
}

/// Champs de `CreateVault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateVaultArgs {
    /// Mot de passe maître choisi par l'utilisateur.
    pub master_password: SecretText,
}

/// Champs de `ListEntries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListArgs {
    /// Filtre sur le dossier.
    pub folder: Option<String>,
    /// Filtre sur une étiquette.
    pub tag: Option<String>,
    /// Recherche libre sur le titre, le nom d'utilisateur et les URLs.
    pub search: Option<String>,
}

/// Champs de `RevealSecret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealArgs {
    /// Identifiant complet de l'entrée, en hexadécimal minuscule.
    pub id: String,
    /// Champ réclamé, nommément.
    pub field: SecretField,
    /// Motif de la demande.
    pub reason: RevealReason,
    /// Origine, obligatoire pour `Browser`, interdite ailleurs.
    pub origin: Option<BrowserOrigin>,
}

/// Champs de `TotpCode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpArgs {
    /// Identifiant complet de l'entrée.
    pub id: String,
    /// Origine, obligatoire pour `Browser`, interdite ailleurs.
    pub origin: Option<BrowserOrigin>,
}

/// Champs de `CopyToClipboard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyArgs {
    /// Identifiant complet de l'entrée.
    pub id: String,
    /// Champ à copier.
    pub field: SecretField,
}

/// Champs de `GeneratePassword`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratePasswordArgs {
    /// Longueur demandée.
    pub length: u32,
    /// Inclure les minuscules.
    pub lowercase: bool,
    /// Inclure les majuscules.
    pub uppercase: bool,
    /// Inclure les chiffres.
    pub digits: bool,
    /// Inclure les symboles.
    pub symbols: bool,
    /// Exclure les caractères ambigus.
    pub exclude_ambiguous: bool,
}

/// Champs de `GeneratePassphrase`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratePassphraseArgs {
    /// Nombre de mots.
    pub word_count: u32,
    /// Séparateur entre les mots.
    pub separator: char,
    /// Mettre chaque mot en capitale initiale.
    pub capitalize: bool,
    /// Ajouter un chiffre final.
    pub append_digit: bool,
}

/// Générateur TOTP soumis par un client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpDraft {
    /// Graine, telle que saisie en Base32 par l'utilisateur. L'agent la
    /// décode : le client ne fait aucune cryptographie.
    pub secret_base32: SecretText,
    /// Nombre de chiffres, 6 ou 8.
    pub digits: u8,
    /// Durée d'un pas, en secondes.
    pub period_secs: u32,
    /// Nom de la fonction de condensation : `sha1`, `sha256` ou `sha512`.
    pub algorithm: String,
}

/// Corps secret soumis par un client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySecretDraft {
    /// Mot de passe.
    pub password: Option<SecretText>,
    /// Note.
    pub note: Option<SecretText>,
    /// Générateur TOTP.
    pub totp: Option<TotpDraft>,
}

/// Champs de `CreateEntry` et `UpdateEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryDraft {
    /// Identifiant à modifier. `None` pour une création : c'est l'agent qui
    /// tire l'identifiant, jamais le client.
    pub id: Option<String>,
    /// Nature de l'entrée.
    pub kind: EntryKindWire,
    /// Titre.
    pub title: String,
    /// Nom d'utilisateur.
    pub username: Option<String>,
    /// URLs.
    pub urls: Vec<String>,
    /// Dossier.
    pub folder: Option<String>,
    /// Étiquettes.
    pub tags: Vec<String>,
    /// Corps secret.
    pub secret: EntrySecretDraft,
}

/// Champs de `DeleteEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteArgs {
    /// Identifiant complet de l'entrée.
    pub id: String,
}

/// Champs de `AddKeyslot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddKeyslotArgs {
    /// Type de keyslot à ajouter.
    pub kind: KeyslotKindWire,
    /// Mot de passe maître courant, revérifié avant l'ajout.
    pub master_password: SecretText,
    /// Fichier-clé courant, requis sur machine non enrôlée.
    pub keyfile: Option<SecretBlob>,
    /// Identifiant de machine pour un slot `Machine`.
    pub label_id: u64,
}

/// Champs de `RemoveKeyslot`.
///
/// Porte les facteurs courants parce que l'agent **revérifie** avant de
/// révoquer : une session déverrouillée laissée sans surveillance ne doit
/// pas suffire à retirer un keyslot (`docs/j2a-spec.md` §10 point 1, comblé
/// par `UnlockedVault::verify_credentials`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveKeyslotArgs {
    /// Position du keyslot à retirer.
    pub index: u32,
    /// Mot de passe maître courant.
    pub master_password: SecretText,
    /// Fichier-clé courant.
    pub keyfile: Option<SecretBlob>,
}

/// Champs de `ChangeMasterPassword`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeMasterPasswordArgs {
    /// Mot de passe maître courant, revérifié avant le changement.
    pub current_password: SecretText,
    /// Fichier-clé courant.
    pub current_keyfile: SecretBlob,
    /// Nouveau mot de passe maître.
    pub new_password: SecretText,
    /// Fichier-clé à associer au nouveau keyslot. Le même que l'actuel dans
    /// le cas courant : le fichier-clé ne change pas avec le mot de passe.
    pub new_keyfile: SecretBlob,
}

/// Requête complète, une fois sa charge utile décodée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Poignée de main. Premier message obligatoire.
    Hello(HelloArgs),
    /// État de l'agent.
    Status,
    /// Verrouillage manuel.
    Lock,
    /// Demande d'affichage de la fenêtre native de déverrouillage.
    RequestUnlockWindow,
    /// Déverrouillage.
    Unlock(UnlockArgs),
    /// Construction d'un coffre en mémoire.
    CreateVault(CreateVaultArgs),
    /// Première écriture du coffre construit.
    ConfirmVaultCreation,
    /// Métadonnées des entrées.
    ListEntries(ListArgs),
    /// Métadonnées des keyslots.
    ListKeyslots,
    /// Révélation nominative.
    RevealSecret(RevealArgs),
    /// Code TOTP.
    TotpCode(TotpArgs),
    /// Copie dans le presse-papiers.
    CopyToClipboard(CopyArgs),
    /// Génération d'un mot de passe.
    GeneratePassword(GeneratePasswordArgs),
    /// Génération d'une phrase de passe.
    GeneratePassphrase(GeneratePassphraseArgs),
    /// Création d'une entrée.
    CreateEntry(EntryDraft),
    /// Modification d'une entrée.
    UpdateEntry(EntryDraft),
    /// Suppression d'une entrée.
    DeleteEntry(DeleteArgs),
    /// Ajout d'un keyslot.
    AddKeyslot(AddKeyslotArgs),
    /// Révocation d'un keyslot.
    RemoveKeyslot(RemoveKeyslotArgs),
    /// Changement du mot de passe maître.
    ChangeMasterPassword(ChangeMasterPasswordArgs),
    /// Renouvellement de la clé de récupération.
    RenewRecoveryKey,
}

fn encoder<T: Serialize>(valeur: &T) -> Result<Vec<u8>, CodecError> {
    let mut octets = Vec::new();
    ciborium::into_writer(valeur, &mut octets).map_err(|_| CodecError::Malformed)?;
    Ok(octets)
}

fn decoder<T: for<'de> Deserialize<'de>>(octets: &[u8]) -> Result<T, CodecError> {
    ciborium::from_reader(octets).map_err(|_| CodecError::Malformed)
}

impl Request {
    /// Type de cette requête.
    pub fn kind(&self) -> RequestKind {
        match self {
            Self::Hello(_) => RequestKind::Hello,
            Self::Status => RequestKind::Status,
            Self::Lock => RequestKind::Lock,
            Self::RequestUnlockWindow => RequestKind::RequestUnlockWindow,
            Self::Unlock(_) => RequestKind::Unlock,
            Self::CreateVault(_) => RequestKind::CreateVault,
            Self::ConfirmVaultCreation => RequestKind::ConfirmVaultCreation,
            Self::ListEntries(_) => RequestKind::ListEntries,
            Self::ListKeyslots => RequestKind::ListKeyslots,
            Self::RevealSecret(_) => RequestKind::RevealSecret,
            Self::TotpCode(_) => RequestKind::TotpCode,
            Self::CopyToClipboard(_) => RequestKind::CopyToClipboard,
            Self::GeneratePassword(_) => RequestKind::GeneratePassword,
            Self::GeneratePassphrase(_) => RequestKind::GeneratePassphrase,
            Self::CreateEntry(_) => RequestKind::CreateEntry,
            Self::UpdateEntry(_) => RequestKind::UpdateEntry,
            Self::DeleteEntry(_) => RequestKind::DeleteEntry,
            Self::AddKeyslot(_) => RequestKind::AddKeyslot,
            Self::RemoveKeyslot(_) => RequestKind::RemoveKeyslot,
            Self::ChangeMasterPassword(_) => RequestKind::ChangeMasterPassword,
            Self::RenewRecoveryKey => RequestKind::RenewRecoveryKey,
        }
    }

    /// Encode le corps de trame complet : l'enveloppe, charge utile
    /// comprise.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let payload = match self {
            Self::Hello(a) => encoder(a)?,
            Self::Unlock(a) => encoder(a)?,
            Self::CreateVault(a) => encoder(a)?,
            Self::ListEntries(a) => encoder(a)?,
            Self::RevealSecret(a) => encoder(a)?,
            Self::TotpCode(a) => encoder(a)?,
            Self::CopyToClipboard(a) => encoder(a)?,
            Self::GeneratePassword(a) => encoder(a)?,
            Self::GeneratePassphrase(a) => encoder(a)?,
            Self::CreateEntry(a) | Self::UpdateEntry(a) => encoder(a)?,
            Self::DeleteEntry(a) => encoder(a)?,
            Self::AddKeyslot(a) => encoder(a)?,
            Self::RemoveKeyslot(a) => encoder(a)?,
            Self::ChangeMasterPassword(a) => encoder(a)?,
            Self::Status
            | Self::Lock
            | Self::RequestUnlockWindow
            | Self::ConfirmVaultCreation
            | Self::ListKeyslots
            | Self::RenewRecoveryKey => Vec::new(),
        };
        encoder(&RequestEnvelope { kind: self.kind(), payload })
    }

    /// Décode l'enveloppe seule. **N'interprète pas** la charge utile.
    pub fn decode_envelope(corps: &[u8]) -> Result<RequestEnvelope, CodecError> {
        decoder(corps)
    }

    /// Décode la charge utile d'une requête dont le type est déjà connu et
    /// dont l'autorisation est déjà accordée.
    ///
    /// Les requêtes sans champ acceptent une charge utile **vide ou non** :
    /// l'ignorer plutôt que la refuser évite qu'une future version qui
    /// ajouterait un champ facultatif ne casse un client, alors que
    /// l'égalité stricte de version du §5.4 rend ce cas impossible à
    /// atteindre aujourd'hui.
    pub fn decode_payload(kind: RequestKind, payload: &[u8]) -> Result<Self, CodecError> {
        Ok(match kind {
            RequestKind::Hello => Self::Hello(decoder(payload)?),
            RequestKind::Status => Self::Status,
            RequestKind::Lock => Self::Lock,
            RequestKind::RequestUnlockWindow => Self::RequestUnlockWindow,
            RequestKind::Unlock => Self::Unlock(decoder(payload)?),
            RequestKind::CreateVault => Self::CreateVault(decoder(payload)?),
            RequestKind::ConfirmVaultCreation => Self::ConfirmVaultCreation,
            RequestKind::ListEntries => Self::ListEntries(decoder(payload)?),
            RequestKind::ListKeyslots => Self::ListKeyslots,
            RequestKind::RevealSecret => Self::RevealSecret(decoder(payload)?),
            RequestKind::TotpCode => Self::TotpCode(decoder(payload)?),
            RequestKind::CopyToClipboard => Self::CopyToClipboard(decoder(payload)?),
            RequestKind::GeneratePassword => Self::GeneratePassword(decoder(payload)?),
            RequestKind::GeneratePassphrase => Self::GeneratePassphrase(decoder(payload)?),
            RequestKind::CreateEntry => Self::CreateEntry(decoder(payload)?),
            RequestKind::UpdateEntry => Self::UpdateEntry(decoder(payload)?),
            RequestKind::DeleteEntry => Self::DeleteEntry(decoder(payload)?),
            RequestKind::AddKeyslot => Self::AddKeyslot(decoder(payload)?),
            RequestKind::RemoveKeyslot => Self::RemoveKeyslot(decoder(payload)?),
            RequestKind::ChangeMasterPassword => Self::ChangeMasterPassword(decoder(payload)?),
            RequestKind::RenewRecoveryKey => Self::RenewRecoveryKey,
        })
    }
}
```

Remplacer, dans le module de tests écrit au Step 1, le corps de `exemples()` par :

```rust
    pub(crate) fn exemples() -> Vec<Request> {
        use crate::response::{EntryKindWire, KeyslotKindWire, SecretField};
        vec![
            Request::Hello(HelloArgs { protocol_version: crate::PROTOCOL_VERSION }),
            Request::Status,
            Request::Lock,
            Request::RequestUnlockWindow,
            Request::Unlock(UnlockArgs {
                master_password: SecretText::new("mot de passe maitre".to_owned()),
                keyfile: Some(SecretBlob::new(vec![0x11; 32])),
            }),
            Request::CreateVault(CreateVaultArgs {
                master_password: SecretText::new("mot de passe maitre".to_owned()),
            }),
            Request::ConfirmVaultCreation,
            Request::ListEntries(ListArgs {
                folder: Some("Finance".to_owned()),
                tag: None,
                search: Some("banque".to_owned()),
            }),
            Request::ListKeyslots,
            Request::RevealSecret(RevealArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                field: SecretField::Password,
                reason: RevealReason::ManualFallback,
                origin: None,
            }),
            Request::TotpCode(TotpArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                origin: Some(BrowserOrigin {
                    scheme: "https".to_owned(),
                    host: "xn--pypal-4ve.com".to_owned(),
                    port: None,
                    third_party_iframe: false,
                }),
            }),
            Request::CopyToClipboard(CopyArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                field: SecretField::Password,
            }),
            Request::GeneratePassword(GeneratePasswordArgs {
                length: 24,
                lowercase: true,
                uppercase: true,
                digits: true,
                symbols: true,
                exclude_ambiguous: false,
            }),
            Request::GeneratePassphrase(GeneratePassphraseArgs {
                word_count: 6,
                separator: '-',
                capitalize: false,
                append_digit: false,
            }),
            Request::CreateEntry(exemple_entree(None)),
            Request::UpdateEntry(exemple_entree(Some(
                "0102030405060708090a0b0c0d0e0f10".to_owned(),
            ))),
            Request::DeleteEntry(DeleteArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            }),
            Request::AddKeyslot(AddKeyslotArgs {
                kind: KeyslotKindWire::Machine,
                master_password: SecretText::new("mot de passe maitre".to_owned()),
                keyfile: Some(SecretBlob::new(vec![0x11; 32])),
                label_id: 4242,
            }),
            Request::RemoveKeyslot(RemoveKeyslotArgs {
                index: 2,
                master_password: SecretText::new("mot de passe maitre".to_owned()),
                keyfile: Some(SecretBlob::new(vec![0x11; 32])),
            }),
            Request::ChangeMasterPassword(ChangeMasterPasswordArgs {
                current_password: SecretText::new("ancien mot de passe".to_owned()),
                current_keyfile: SecretBlob::new(vec![0x11; 32]),
                new_password: SecretText::new("nouveau mot de passe".to_owned()),
                new_keyfile: SecretBlob::new(vec![0x11; 32]),
            }),
            Request::RenewRecoveryKey,
        ]
    }

    fn exemple_entree(id: Option<String>) -> EntryDraft {
        EntryDraft {
            id,
            kind: EntryKindWire::Login,
            title: "Banque".to_owned(),
            username: Some("chris".to_owned()),
            urls: vec!["https://banque.example".to_owned()],
            folder: Some("Finance".to_owned()),
            tags: vec!["important".to_owned()],
            secret: EntrySecretDraft {
                password: Some(SecretText::new("correct-cheval-batterie-agrafe".to_owned())),
                note: None,
                totp: Some(TotpDraft {
                    secret_base32: SecretText::new("JBSWY3DPEHPK3PXP".to_owned()),
                    digits: 6,
                    period_secs: 30,
                    algorithm: "sha1".to_owned(),
                }),
            },
        }
    }
```

- [ ] **Step 5: Écrire `policy.rs`**

```rust
//! Table d'autorisation du §5.2, sous forme de données.
//!
//! Cette table **décrit**, elle ne décide pas : l'agent est le seul à en
//! faire une décision, et il est le seul à connaître la classe réelle d'une
//! connexion. Elle vit ici pour qu'un client puisse anticiper un refus, et
//! surtout pour qu'elle soit exhaustivement testable et fuzzable sans
//! démarrer d'agent.

use crate::message::RequestKind;
use crate::response::ErrorKind;
use crate::vocabulary::{TrustClass, VaultState};

/// État exigé par un message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredState {
    /// Aucun : le message est servi dans les cinq états.
    Any,
    /// Aucun coffre.
    NoVault,
    /// Création en attente.
    PendingCreation,
    /// Verrouillé ou verrouillé-session.
    LockedFamily,
    /// Déverrouillé.
    Unlocked,
}

/// Verdict de l'examen d'état, avant tout traitement métier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateVerdict {
    /// L'état convient : traiter la requête.
    Proceed,
    /// L'état est déjà celui que la requête cherchait à atteindre. Seul cas :
    /// `Unlock` sur un coffre déjà déverrouillé, servi de façon idempotente
    /// plutôt que par une vingt-deuxième erreur inventée pour l'occasion.
    AlreadySatisfied,
    /// Refuser, avec cette erreur.
    Refuse(ErrorKind),
}

/// Les sept messages qui portent, dans un sens ou dans l'autre, le mot de
/// passe maître, les octets du fichier-clé ou la clé de récupération.
///
/// Ils sont réservés à `Terminal` **par cette propriété et par elle seule**,
/// jamais parce que le CLI serait « plus proche » de l'agent.
pub fn is_terminal_only(kind: RequestKind) -> bool {
    matches!(
        kind,
        RequestKind::Unlock
            | RequestKind::CreateVault
            | RequestKind::ConfirmVaultCreation
            | RequestKind::AddKeyslot
            | RequestKind::RemoveKeyslot
            | RequestKind::ChangeMasterPassword
            | RequestKind::RenewRecoveryKey
    )
}

/// La classe donnée peut-elle envoyer ce message ?
pub fn is_allowed(kind: RequestKind, class: TrustClass) -> bool {
    use RequestKind as K;
    use TrustClass as C;
    match kind {
        // Les sept réservés.
        K::Unlock
        | K::CreateVault
        | K::ConfirmVaultCreation
        | K::AddKeyslot
        | K::RemoveKeyslot
        | K::ChangeMasterPassword
        | K::RenewRecoveryKey => class == C::Terminal,

        // Gestion et exposition dont `docs/design.md` §5.1 et §6.6 excluent
        // une page web, sans qu'un secret de classe supérieure soit en jeu.
        K::RevealSecret | K::CopyToClipboard | K::DeleteEntry => {
            matches!(class, C::Terminal | C::Renderer)
        }

        // Ouverts à toutes les classes.
        K::Hello
        | K::Status
        | K::Lock
        | K::RequestUnlockWindow
        | K::ListEntries
        | K::ListKeyslots
        | K::TotpCode
        | K::GeneratePassword
        | K::GeneratePassphrase
        | K::CreateEntry
        | K::UpdateEntry => true,
    }
}

/// État exigé par ce message.
pub fn required_state(kind: RequestKind) -> RequiredState {
    use RequestKind as K;
    match kind {
        K::Hello | K::Status | K::Lock | K::GeneratePassword | K::GeneratePassphrase => {
            RequiredState::Any
        }
        K::CreateVault => RequiredState::NoVault,
        K::ConfirmVaultCreation => RequiredState::PendingCreation,
        K::Unlock | K::RequestUnlockWindow => RequiredState::LockedFamily,
        K::ListEntries
        | K::ListKeyslots
        | K::RevealSecret
        | K::TotpCode
        | K::CopyToClipboard
        | K::CreateEntry
        | K::UpdateEntry
        | K::DeleteEntry
        | K::AddKeyslot
        | K::RemoveKeyslot
        | K::ChangeMasterPassword
        | K::RenewRecoveryKey => RequiredState::Unlocked,
    }
}

/// Confronte le message à l'état courant.
pub fn state_verdict(kind: RequestKind, state: VaultState) -> StateVerdict {
    match required_state(kind) {
        RequiredState::Any => StateVerdict::Proceed,

        RequiredState::NoVault => {
            if state == VaultState::NoVault {
                StateVerdict::Proceed
            } else {
                StateVerdict::Refuse(ErrorKind::VaultAlreadyExists)
            }
        }

        RequiredState::PendingCreation => {
            if state == VaultState::PendingCreation {
                StateVerdict::Proceed
            } else {
                StateVerdict::Refuse(ErrorKind::NoPendingVault)
            }
        }

        RequiredState::LockedFamily => match state {
            s if s.is_locked_family() => StateVerdict::Proceed,
            // Déverrouiller un coffre déjà ouvert n'est pas une erreur.
            VaultState::Unlocked => StateVerdict::AlreadySatisfied,
            // Ni en `Aucun coffre` ni en `Création en attente` il n'existe
            // de fichier coffre à ouvrir : c'est littéralement ce que dit
            // cette erreur, et elle ne trahit rien qu'un `Status` ne dise
            // déjà à tout client.
            _ => StateVerdict::Refuse(ErrorKind::NoVault),
        },

        // P3 : la **même** erreur dans les quatre états autres que
        // déverrouillé, y compris quand aucun coffre n'existe. C'est cette
        // uniformité qui rend vraie la clause d'indistinguabilité.
        RequiredState::Unlocked => {
            if state == VaultState::Unlocked {
                StateVerdict::Proceed
            } else {
                StateVerdict::Refuse(ErrorKind::VaultLocked)
            }
        }
    }
}
```

> **`RevealSecret` n'est pas ouvert à `Browser`, et il ne faut pas l'élargir ici.** La colonne « Clients autorisés » du §5.2 donne `Terminal, Renderer`, alors que la colonne « Erreurs principales » de la même ligne cite `OriginNotAuthorized` — une erreur qui n'a de sens que pour un client `Browser` — et que `docs/design.md` §5.1 décrit l'autofill comme passant par ce message. Les deux lectures ne peuvent pas être vraies ensemble. Ce plan suit la **colonne d'autorisation**, qui est la seule normative selon le §5.2 lui-même (« ce qui est normatif est le tableau d'autorisation ci-dessous »), et parce que ce choix est celui qui échoue fermé. Aucun client `Browser` n'existe en J2a (§7) ; c'est J4, qui apporte les règles d'origine, qui aura à trancher pour de bon.

- [ ] **Step 6: Déclarer les modules**

Dans `crates/sidvault-proto/src/lib.rs`, ajouter :

```rust
pub mod message;
pub mod policy;
pub mod response;

pub use message::{Request, RequestEnvelope, RequestKind};
pub use response::{ErrorKind, Event, Response};
```

- [ ] **Step 7: Vérifier**

Run: `cargo test -p sidvault-proto`
Expected: PASS, 22 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault-proto/
git commit -m "feat(proto): add the message catalogue and authorisation table

Twenty-one requests, twenty-one errors and one unsolicited event, plus
the authorisation table as data rather than as scattered checks.

A request frame carries an envelope: a kind and an opaque byte string.
That is what makes the specification's rule provable instead of merely
stated — the seven Terminal-only messages are refused before a single
field of their own payload has been decoded, because reading opaque
bytes does not interpret them.

BrowserOrigin deliberately has no pre-computed registrable-domain
field. There is simply nowhere to write a pre-computed verdict, so
inverting the security decision towards the most exposed component
cannot be committed by mistake later.

RemoveKeyslot and ChangeMasterPassword carry the current factors: core
now exposes verify_credentials, so an unattended unlocked session no
longer suffices to revoke a keyslot."
```

---

### Task 4: `sidvault-proto` — le codec de trame et sa cible de fuzzing

**Files:**
- Create: `crates/sidvault-proto/src/codec.rs`
- Modify: `crates/sidvault-proto/src/lib.rs`
- Create: `fuzz/fuzz_targets/decode_frame.rs`
- Modify: `fuzz/Cargo.toml`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes (tâches 2, 3) : `CodecError`, `Request::decode_envelope`.
- Produces :
  - `pub const MAX_FRAME_LEN: u32 = 64 * 1024 * 1024;`
  - `pub const MIN_FRAME_LEN: u32 = 8;`
  - `pub const EVENT_CORRELATION_ID: u64 = 0;`
  - `pub const MAX_IN_FLIGHT: usize = 64;`
  - `pub struct Frame { pub correlation_id: u64, pub body: Vec<u8> }`
  - `pub fn encode_frame(correlation_id: u64, body: &[u8]) -> Result<Vec<u8>, CodecError>`
  - `pub struct FrameDecoder` avec `new()`, `push(&mut self, &[u8])`, `next_frame(&mut self) -> Result<Option<Frame>, CodecError>`, `buffered_len(&self) -> usize`.

**Disposition de la trame** (`docs/j2a-spec.md` §5.1), normative :

```
[ u32 LE : N, longueur en octets de tout ce qui suit ]
[ u64 LE : identifiant de corrélation ]
[ (N - 8) octets : corps CBOR ]
```

L'identifiant de corrélation est **en dehors** du corps CBOR, dans les deux sens : si le corps est invalide, l'identifiant reste lisible et l'agent peut répondre une dernière fois à la bonne requête avant de couper, plutôt que de couper à l'aveugle.

**Ce que cette tâche ne fait pas :**
- Elle ne fait **aucune** entrée-sortie. `FrameDecoder` reçoit des octets, il ne les lit pas.
- Elle n'interprète pas le corps : une trame bien formée portant un corps absurde est un succès du point de vue du codec.
- Elle n'utilise **aucun** `unwrap`, `expect`, `panic!`, indexation par tranche non vérifiée, ni arithmétique non contrôlée. C'est la seule tâche du plan où cette contrainte est absolue plutôt que d'usage : `panic = "abort"` fait d'une panique ici l'arrêt du processus résident tout entier, donc un déni de service local dans un gestionnaire de mots de passe (§5.5).
- Elle ne tente pas de « récupérer » après une longueur hors bornes : cette erreur empoisonne le décodeur, l'appelant ferme la connexion.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-proto/src/codec.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn decoder_tout(octets: &[u8]) -> Result<Vec<Frame>, CodecError> {
        let mut d = FrameDecoder::new();
        d.push(octets);
        let mut trames = Vec::new();
        while let Some(t) = d.next_frame()? {
            trames.push(t);
        }
        Ok(trames)
    }

    #[test]
    fn une_trame_fait_un_aller_retour() {
        let octets = encode_frame(42, b"corps").unwrap();
        assert_eq!(octets.len(), 4 + 8 + 5);
        assert_eq!(&octets[0..4], &13u32.to_le_bytes());
        let trames = decoder_tout(&octets).unwrap();
        assert_eq!(trames.len(), 1);
        assert_eq!(trames[0].correlation_id, 42);
        assert_eq!(trames[0].body, b"corps");
    }

    #[test]
    fn un_corps_vide_est_une_trame_valide() {
        let octets = encode_frame(1, b"").unwrap();
        assert_eq!(&octets[0..4], &8u32.to_le_bytes());
        let trames = decoder_tout(&octets).unwrap();
        assert_eq!(trames[0].body, b"");
    }

    #[test]
    fn une_longueur_inferieure_a_huit_est_hors_bornes() {
        // Impossible d'y lire ne serait-ce que l'identifiant de
        // corrélation, donc impossible de répondre corrélé à quoi que ce
        // soit : fermeture immédiate, sans réponse (§5.1).
        for n in 0u32..8 {
            let mut octets = n.to_le_bytes().to_vec();
            octets.extend_from_slice(&[0u8; 16]);
            assert_eq!(decoder_tout(&octets), Err(CodecError::FrameOutOfBounds), "N = {n}");
        }
    }

    #[test]
    fn une_longueur_superieure_au_plafond_est_hors_bornes() {
        let octets = (MAX_FRAME_LEN + 1).to_le_bytes().to_vec();
        assert_eq!(decoder_tout(&octets), Err(CodecError::FrameOutOfBounds));
        // On ne se fie jamais à une longueur contrôlée par l'attaquant pour
        // décider combien lire : l'erreur tombe avant toute allocation.
        let mut d = FrameDecoder::new();
        d.push(&u32::MAX.to_le_bytes());
        assert_eq!(d.next_frame(), Err(CodecError::FrameOutOfBounds));
        assert_eq!(d.buffered_len(), 4);
    }

    #[test]
    fn le_decodeur_reprend_octet_par_octet() {
        let mut attendu = encode_frame(7, b"un").unwrap();
        attendu.extend(encode_frame(8, b"deux").unwrap());

        let mut d = FrameDecoder::new();
        let mut obtenues = Vec::new();
        for octet in &attendu {
            d.push(&[*octet]);
            while let Some(t) = d.next_frame().unwrap() {
                obtenues.push(t);
            }
        }
        assert_eq!(obtenues.len(), 2);
        assert_eq!(obtenues[0].body, b"un");
        assert_eq!(obtenues[1].correlation_id, 8);
        assert_eq!(d.buffered_len(), 0);
    }

    #[test]
    fn une_trame_incomplete_ne_rend_rien_et_ne_consomme_rien() {
        let complet = encode_frame(3, b"corps").unwrap();
        let mut d = FrameDecoder::new();
        d.push(&complet[..complet.len() - 1]);
        assert_eq!(d.next_frame(), Ok(None));
        assert_eq!(d.buffered_len(), complet.len() - 1);
        d.push(&complet[complet.len() - 1..]);
        assert_eq!(d.next_frame().unwrap().unwrap().body, b"corps");
    }

    #[test]
    fn encoder_refuse_un_corps_trop_grand() {
        // On ne construit pas 64 Mio : on vérifie la borne par le calcul.
        let corps = vec![0u8; 16];
        assert!(encode_frame(1, &corps).is_ok());
        assert_eq!(
            taille_de_trame(MAX_FRAME_LEN as usize - 7),
            Err(CodecError::FrameOutOfBounds)
        );
        assert_eq!(taille_de_trame(MAX_FRAME_LEN as usize - 8), Ok(MAX_FRAME_LEN));
    }

    #[test]
    fn zero_est_reserve_a_l_evenement() {
        assert_eq!(EVENT_CORRELATION_ID, 0);
        let octets = encode_frame(EVENT_CORRELATION_ID, b"ev").unwrap();
        assert_eq!(decoder_tout(&octets).unwrap()[0].correlation_id, 0);
    }
}

#[cfg(test)]
mod proprietes {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// P10 : pour toute suite d'octets arbitraire, le décodeur retourne
        /// une erreur ou une trame incomplète, jamais une panique ni un
        /// débordement.
        #[test]
        fn jamais_de_panique_sur_octets_arbitraires(octets in prop::collection::vec(any::<u8>(), 0..4096)) {
            let mut d = FrameDecoder::new();
            d.push(&octets);
            loop {
                match d.next_frame() {
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
        }

        /// L'aller-retour est exact pour tout corps de taille raisonnable.
        #[test]
        fn aller_retour_exact(
            id in any::<u64>(),
            corps in prop::collection::vec(any::<u8>(), 0..2048),
        ) {
            let octets = encode_frame(id, &corps).unwrap();
            let mut d = FrameDecoder::new();
            d.push(&octets);
            let trame = d.next_frame().unwrap().unwrap();
            prop_assert_eq!(trame.correlation_id, id);
            prop_assert_eq!(trame.body, corps);
            prop_assert_eq!(d.buffered_len(), 0);
        }

        /// Le découpage arbitraire du flux ne change jamais le résultat.
        #[test]
        fn le_decoupage_du_flux_est_sans_effet(
            corps in prop::collection::vec(any::<u8>(), 0..512),
            coupure in 0usize..600,
        ) {
            let octets = encode_frame(1, &corps).unwrap();
            let coupure = coupure.min(octets.len());
            let mut d = FrameDecoder::new();
            d.push(&octets[..coupure]);
            let _ = d.next_frame();
            d.push(&octets[coupure..]);
            let trame = d.next_frame().unwrap().unwrap();
            prop_assert_eq!(trame.body, corps);
        }
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-proto codec`
Expected: FAIL à la compilation — module `codec` introuvable.

- [ ] **Step 3: Écrire `codec.rs`**

```rust
//! Codec de trame.
//!
//! Ce module est le seul de tout le projet à lire des octets venant
//! directement d'un pair possiblement hostile. Il doit donc être **total** :
//! aucune suite d'octets, quelle qu'elle soit, ne doit provoquer de panique
//! ni de débordement (`docs/j2a-spec.md` §5.5, propriété P10).
//!
//! Cette exigence n'est pas décorative. `panic = "abort"` supprime le
//! déroulement de pile pour tout le binaire : une panique ici n'est pas
//! « le client fautif est déconnecté », c'est « l'agent entier s'arrête ».
//!
//! Aucun `unwrap`, aucune indexation non vérifiée, aucune arithmétique non
//! contrôlée n'a le droit d'entrer dans ce fichier.

use crate::error::CodecError;

/// Taille maximale d'une trame, identifiant de corrélation compris.
///
/// Égale au plafond déjà retenu par `sidvault-core` pour l'index chiffré
/// complet d'un coffre. **Réserve honnête** : l'encodage CBOR d'une
/// structure répète le nom de chaque champ par enregistrement, si bien
/// qu'une réponse `ListEntries` sur un coffre poussé à sa limite pathologique
/// de 100 000 entrées pourrait dépasser cette marge alors que le fichier
/// chiffré resterait en dessous. Aucun coffre personnel réel n'approche ce
/// volume ; le remède serait une pagination par curseur, ajout additif non
/// nécessaire pour J2a.
pub const MAX_FRAME_LEN: u32 = 64 * 1024 * 1024;

/// Longueur minimale annoncée par une trame valide.
///
/// L'identifiant de corrélation vit hors du corps CBOR mais **dans** ce que
/// `N` compte : aucune trame valide ne peut donc annoncer moins de 8, un
/// corps vide restant représentable au-delà.
pub const MIN_FRAME_LEN: u32 = 8;

/// Identifiant de corrélation réservé à l'événement non sollicité.
///
/// Un client ne doit jamais l'utiliser pour une de ses propres requêtes ;
/// une trame entrante portant `0` est toujours un événement, jamais la
/// réponse à une requête en vol.
pub const EVENT_CORRELATION_ID: u64 = 0;

/// Plafond de requêtes en vol simultanées sur une même connexion.
///
/// Le dépasser est traité comme une violation de transport : l'ambiguïté
/// qui en résulterait pour le client en est elle-même une (§5.1 point 3).
pub const MAX_IN_FLIGHT: usize = 64;

/// Trame décodée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Identifiant de corrélation, lisible même si le corps est invalide.
    pub correlation_id: u64,
    /// Corps CBOR, non interprété par ce module.
    pub body: Vec<u8>,
}

/// Calcule la valeur de `N` pour un corps de la taille donnée.
///
/// Séparé de [`encode_frame`] pour que la borne soit testable sans allouer
/// soixante-quatre mébioctets.
pub fn taille_de_trame(taille_du_corps: usize) -> Result<u32, CodecError> {
    let n = taille_du_corps
        .checked_add(8)
        .ok_or(CodecError::FrameOutOfBounds)?;
    let n = u32::try_from(n).map_err(|_| CodecError::FrameOutOfBounds)?;
    if n > MAX_FRAME_LEN {
        return Err(CodecError::FrameOutOfBounds);
    }
    Ok(n)
}

/// Encode une trame complète, prête à être écrite sur le transport.
pub fn encode_frame(correlation_id: u64, body: &[u8]) -> Result<Vec<u8>, CodecError> {
    let n = taille_de_trame(body.len())?;
    let mut sortie = Vec::with_capacity(4 + n as usize);
    sortie.extend_from_slice(&n.to_le_bytes());
    sortie.extend_from_slice(&correlation_id.to_le_bytes());
    sortie.extend_from_slice(body);
    Ok(sortie)
}

/// Décodeur incrémental : on lui pousse ce qui arrive, il rend les trames
/// complètes.
///
/// **Après une erreur, ce décodeur ne doit plus être utilisé** : une
/// longueur hors bornes ne permet pas de savoir où reprendre dans le flux,
/// et l'appelant doit fermer la connexion.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    tampon: Vec<u8>,
}

impl FrameDecoder {
    /// Crée un décodeur vide.
    pub fn new() -> Self {
        Self { tampon: Vec::new() }
    }

    /// Ajoute des octets reçus du transport.
    ///
    /// La croissance du tampon est bornée : dès que quatre octets sont
    /// disponibles, [`next_frame`](Self::next_frame) refuse une longueur
    /// supérieure à [`MAX_FRAME_LEN`], si bien qu'un pair ne peut jamais
    /// faire accumuler plus de `4 + MAX_FRAME_LEN` octets à condition que
    /// l'appelant appelle `next_frame` entre deux `push` — ce que fait la
    /// boucle de connexion.
    pub fn push(&mut self, octets: &[u8]) {
        self.tampon.extend_from_slice(octets);
    }

    /// Octets en attente, non encore consommés par une trame complète.
    pub fn buffered_len(&self) -> usize {
        self.tampon.len()
    }

    /// Rend la prochaine trame complète, s'il y en a une.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, CodecError> {
        if self.tampon.len() < 4 {
            return Ok(None);
        }

        // `copy_from_slice` sur deux tranches de longueur littéralement
        // égale : la borne est fixée par le tableau de destination, pas par
        // une donnée du pair.
        let mut longueur = [0u8; 4];
        longueur.copy_from_slice(&self.tampon[..4]);
        let n = u32::from_le_bytes(longueur);

        if n < MIN_FRAME_LEN || n > MAX_FRAME_LEN {
            return Err(CodecError::FrameOutOfBounds);
        }

        // `n` est borné par `MAX_FRAME_LEN`, donc cette conversion et cette
        // addition ne peuvent pas déborder, y compris sur une cible 32 bits.
        let total = 4usize + n as usize;
        if self.tampon.len() < total {
            return Ok(None);
        }

        let mut identifiant = [0u8; 8];
        identifiant.copy_from_slice(&self.tampon[4..12]);
        let correlation_id = u64::from_le_bytes(identifiant);

        let body = self.tampon[12..total].to_vec();
        self.tampon.drain(..total);

        Ok(Some(Frame { correlation_id, body }))
    }
}
```

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-proto/src/lib.rs`, ajouter :

```rust
pub mod codec;

pub use codec::{
    encode_frame, Frame, FrameDecoder, EVENT_CORRELATION_ID, MAX_FRAME_LEN, MAX_IN_FLIGHT,
    MIN_FRAME_LEN,
};
```

- [ ] **Step 5: Écrire la cible de fuzzing, en même temps que le codec**

La cible est écrite **maintenant**, pas plus tard : c'est elle qui prouve la propriété que ce module promet, exactement comme J1 fuzze le parseur de coffre au moment où il l'écrit.

`fuzz/fuzz_targets/decode_frame.rs` :

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use sidvault_proto::{FrameDecoder, Request};

// Le flux vient d'un pair possiblement hostile : le décodage doit se solder
// par une erreur ou une attente, jamais par une panique. Les octets sont
// poussés par tranches de taille variable, dérivée du flux lui-même, pour
// exercer la reprise sur trame coupée autant que la trame complète.
fuzz_target!(|data: &[u8]| {
    let mut decodeur = FrameDecoder::new();
    let mut reste = data;

    while !reste.is_empty() {
        let taille = (reste[0] as usize % 17) + 1;
        let taille = taille.min(reste.len());
        decodeur.push(&reste[..taille]);
        reste = &reste[taille..];

        loop {
            match decodeur.next_frame() {
                Ok(Some(trame)) => {
                    // Le décodage de l'enveloppe est lui aussi total : une
                    // charge utile absurde est une erreur, jamais une
                    // panique.
                    let _ = Request::decode_envelope(&trame.body);
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
});
```

Ajouter à `fuzz/Cargo.toml` :

```toml
sidvault-proto = { path = "../crates/sidvault-proto" }
```

sous `[dependencies]`, et :

```toml
[[bin]]
name = "decode_frame"
path = "fuzz_targets/decode_frame.rs"
test = false
doc = false
```

- [ ] **Step 6: Ajouter la cible à l'intégration continue**

Dans `.github/workflows/ci.yml`, job `fuzz-smoke`, après la ligne `cargo +nightly fuzz run parse_vault` :

```yaml
      - run: cargo +nightly fuzz run decode_frame -- -max_total_time=60
```

- [ ] **Step 7: Vérifier**

Run: `cargo test -p sidvault-proto`
Expected: PASS, 33 tests (22 des tâches précédentes, 8 unitaires et 3 de propriétés ici).

Run: `cargo +nightly fuzz run decode_frame -- -max_total_time=120`
Expected: aucun plantage. Toute panique découverte est un défaut réel : corriger `codec.rs`, ajouter le cas comme test unitaire, relancer.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault-proto/ fuzz/ .github/
git commit -m "feat(proto): add a total frame codec and its fuzz target

The codec is the only place in the project that reads bytes straight
from a possibly hostile peer. Because panic = \"abort\" removes stack
unwinding for the whole binary, a panic here is not a dropped client:
it is the resident agent terminating, which is a local denial of
service in a password manager. The module therefore contains no
unwrap, no unchecked slice indexing and no unchecked arithmetic.

The fuzz target lands with the codec rather than after it, the same
way J1 fuzzes the vault parser in the task that writes it. It pushes
bytes in stream-derived chunk sizes so that resumption across a split
frame is exercised as much as the whole-frame path.

The correlation id sits outside the CBOR body on purpose: when the
body is invalid the id is still readable, so the agent can answer the
right request once before closing instead of closing blind."
```

---

### Task 5: `sidvault-proto` — corpus de messages de référence

**Files:**
- Create: `crates/sidvault-proto/src/reference.rs`
- Create: `crates/sidvault-proto/tests/message_corpus.rs`
- Create: `crates/sidvault-proto/tests/fixtures/v1/` (généré)
- Modify: `crates/sidvault-proto/src/message.rs` (déplacement de `exemples()`)
- Modify: `crates/sidvault-proto/src/lib.rs`

**Interfaces:**
- Consumes (tâches 2 à 4) : `Request`, `Response`, `Event`, `encode_frame`.
- Produces : `pub fn reference::reference_requests() -> Vec<Request>`, `pub fn reference::reference_responses() -> Vec<Response>`, `pub fn reference::reference_events() -> Vec<Event>` et un corpus versionné.

**Pourquoi ce corpus, et ce qu'il ne prétend pas être.** Un message CBOR n'est jamais stocké : il ne vit que le temps d'un aller-retour entre deux processus de la même machine. Il n'existe donc pas de « corpus de compatibilité de protocole » au sens plein, contrairement au corpus de format de J1. Ce qui est retenu à la place est un **jeu de messages de référence, un par variante et par version de protocole**, versionné dans le dépôt (`docs/j2a-spec.md` §7) : non pour promettre une compatibilité illimitée, mais pour empêcher qu'un changement casse silencieusement le décodage d'une variante existante. Un changement volontaire du protocole régénère le corpus **et** incrémente `PROTOCOL_VERSION`.

**Ce que cette tâche ne fait pas :** elle n'écrit aucune logique nouvelle. Elle déplace le jeu d'exemples du module de tests de `message.rs` vers un module public, parce que trois consommateurs en ont besoin — le test unitaire d'aller-retour, ce corpus, et le semis de la cible de fuzzing de la tâche 31 — et que trois copies dériveraient.

- [ ] **Step 1: Écrire le test qui échoue**

`crates/sidvault-proto/tests/message_corpus.rs` :

```rust
//! Corpus de messages de référence (`docs/j2a-spec.md` §7).
//!
//! Un fichier par variante, contenant la **trame complète** — longueur,
//! identifiant de corrélation, corps. Ces fichiers sont générés une fois et
//! versionnés : ils doivent continuer à se décoder tant que
//! `PROTOCOL_VERSION` ne change pas.

use std::path::{Path, PathBuf};

use sidvault_proto::reference::{reference_events, reference_requests, reference_responses};
use sidvault_proto::{encode_frame, Event, FrameDecoder, Request, Response, PROTOCOL_VERSION};

fn dossier() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("v{PROTOCOL_VERSION}"))
}

fn nom_de_fichier(prefixe: &str, index: usize, etiquette: &str) -> String {
    format!("{prefixe}-{index:02}-{etiquette}.frame")
}

/// Régénère le corpus. À n'exécuter que lors d'une évolution **volontaire**
/// du protocole, accompagnée d'un incrément de `PROTOCOL_VERSION` :
///
/// ```text
/// cargo test -p sidvault-proto --test message_corpus -- --ignored regenerer
/// ```
#[test]
#[ignore = "réécrit le corpus de référence"]
fn regenerer_le_corpus() {
    std::fs::create_dir_all(dossier()).unwrap();
    for (i, requete) in reference_requests().iter().enumerate() {
        let trame = encode_frame(i as u64 + 1, &requete.encode().unwrap()).unwrap();
        let nom = nom_de_fichier("req", i, &format!("{:?}", requete.kind()));
        std::fs::write(dossier().join(nom), trame).unwrap();
    }
    for (i, reponse) in reference_responses().iter().enumerate() {
        let trame = encode_frame(i as u64 + 1, &reponse.encode().unwrap()).unwrap();
        let nom = nom_de_fichier("res", i, &etiquette_de_reponse(reponse));
        std::fs::write(dossier().join(nom), trame).unwrap();
    }
    for (i, evenement) in reference_events().iter().enumerate() {
        let trame = encode_frame(0, &evenement.encode().unwrap()).unwrap();
        std::fs::write(dossier().join(nom_de_fichier("evt", i, "StateChanged")), trame).unwrap();
    }
}

#[test]
fn chaque_variante_a_son_fichier_et_se_redecode() {
    let mut vus = 0usize;

    for (i, requete) in reference_requests().iter().enumerate() {
        let nom = nom_de_fichier("req", i, &format!("{:?}", requete.kind()));
        let octets = std::fs::read(dossier().join(&nom))
            .unwrap_or_else(|e| panic!("corpus {nom} absent : {e}"));
        let mut d = FrameDecoder::new();
        d.push(&octets);
        let trame = d.next_frame().unwrap().unwrap();
        let enveloppe = Request::decode_envelope(&trame.body).unwrap();
        assert_eq!(enveloppe.kind, requete.kind(), "corpus {nom}");
        let relu = Request::decode_payload(enveloppe.kind, &enveloppe.payload).unwrap();
        assert_eq!(&relu, requete, "corpus {nom}");
        vus += 1;
    }
    assert_eq!(vus, 21, "une variante de requête n'a pas de fichier");

    for (i, reponse) in reference_responses().iter().enumerate() {
        let nom = nom_de_fichier("res", i, &etiquette_de_reponse(reponse));
        let octets = std::fs::read(dossier().join(&nom))
            .unwrap_or_else(|e| panic!("corpus {nom} absent : {e}"));
        let mut d = FrameDecoder::new();
        d.push(&octets);
        let trame = d.next_frame().unwrap().unwrap();
        assert_eq!(&Response::decode(&trame.body).unwrap(), reponse, "corpus {nom}");
    }

    for (i, evenement) in reference_events().iter().enumerate() {
        let nom = nom_de_fichier("evt", i, "StateChanged");
        let octets = std::fs::read(dossier().join(&nom)).unwrap();
        let mut d = FrameDecoder::new();
        d.push(&octets);
        let trame = d.next_frame().unwrap().unwrap();
        assert_eq!(trame.correlation_id, 0, "un événement est toujours corrélé à 0");
        assert_eq!(&Event::decode(&trame.body).unwrap(), evenement, "corpus {nom}");
    }
}

#[test]
fn l_encodage_est_reproductible() {
    // Un changement silencieux d'encodage doit apparaître comme un échec,
    // pas comme un corpus qui se décode encore par chance.
    for (i, requete) in reference_requests().iter().enumerate() {
        let nom = nom_de_fichier("req", i, &format!("{:?}", requete.kind()));
        let attendu = std::fs::read(dossier().join(&nom)).unwrap();
        let obtenu = encode_frame(i as u64 + 1, &requete.encode().unwrap()).unwrap();
        assert_eq!(obtenu, attendu, "l'encodage a changé pour {nom}");
    }
}

fn etiquette_de_reponse(reponse: &Response) -> String {
    match reponse {
        Response::Ok => "Ok",
        Response::Hello(_) => "Hello",
        Response::Status(_) => "Status",
        Response::Unlocked => "Unlocked",
        Response::VaultCreated(_) => "VaultCreated",
        Response::Entries(_) => "Entries",
        Response::Keyslots(_) => "Keyslots",
        Response::Secret(_) => "Secret",
        Response::Totp(_) => "Totp",
        Response::Generated(_) => "Generated",
        Response::EntrySaved { .. } => "EntrySaved",
        Response::Error(_) => "Error",
    }
    .to_owned()
}
```

- [ ] **Step 2: Vérifier que le test échoue**

Run: `cargo test -p sidvault-proto --test message_corpus`
Expected: FAIL à la compilation — module `reference` introuvable.

- [ ] **Step 3: Écrire `reference.rs`**

Le contenu de `reference_requests()` est **exactement** le jeu d'exemples écrit au module de tests de `message.rs` à la tâche 3, déplacé ici sans changement de valeur : tout écart entre les deux ferait échouer le test d'aller-retour de la tâche 3, qui appelle désormais cette fonction.

```rust
//! Jeu de messages de référence, un par variante.
//!
//! Versionné dans le dépôt sous forme de trames encodées
//! (`crates/sidvault-proto/tests/fixtures/`), pour empêcher qu'un changement
//! casse silencieusement le décodage d'une variante existante
//! (`docs/j2a-spec.md` §7).
//!
//! Ces valeurs sont **fictives** : aucun secret réel n'y figure, et le
//! corpus est un artefact de test versionné en clair.

use crate::message::{
    AddKeyslotArgs, BrowserOrigin, ChangeMasterPasswordArgs, CopyArgs, CreateVaultArgs,
    DeleteArgs, EntryDraft, EntrySecretDraft, GeneratePassphraseArgs, GeneratePasswordArgs,
    HelloArgs, ListArgs, RemoveKeyslotArgs, Request, RevealArgs, RevealReason, TotpArgs,
    TotpDraft, UnlockArgs,
};
use crate::response::{
    EntryKindWire, EntrySummary, ErrorKind, Event, HelloOk, KeyslotKindWire, KeyslotSummary,
    Response, RevealedSecret, SecretField, StatusInfo, TotpAnswer, VaultCreationMaterial,
};
use crate::secret::{SecretBlob, SecretText};
use crate::vocabulary::{ManifestMode, VaultState, PROTOCOL_VERSION};

const ID: &str = "0102030405060708090a0b0c0d0e0f10";

fn entree(id: Option<String>) -> EntryDraft {
    EntryDraft {
        id,
        kind: EntryKindWire::Login,
        title: "Banque".to_owned(),
        username: Some("chris".to_owned()),
        urls: vec!["https://banque.example".to_owned()],
        folder: Some("Finance".to_owned()),
        tags: vec!["important".to_owned()],
        secret: EntrySecretDraft {
            password: Some(SecretText::new("correct-cheval-batterie-agrafe".to_owned())),
            note: None,
            totp: Some(TotpDraft {
                secret_base32: SecretText::new("JBSWY3DPEHPK3PXP".to_owned()),
                digits: 6,
                period_secs: 30,
                algorithm: "sha1".to_owned(),
            }),
        },
    }
}

/// Une requête par variante du catalogue, dans l'ordre de `RequestKind::ALL`.
pub fn reference_requests() -> Vec<Request> {
    vec![
        Request::Hello(HelloArgs { protocol_version: PROTOCOL_VERSION }),
        Request::Status,
        Request::Lock,
        Request::RequestUnlockWindow,
        Request::Unlock(UnlockArgs {
            master_password: SecretText::new("mot de passe maitre".to_owned()),
            keyfile: Some(SecretBlob::new(vec![0x11; 32])),
        }),
        Request::CreateVault(CreateVaultArgs {
            master_password: SecretText::new("mot de passe maitre".to_owned()),
        }),
        Request::ConfirmVaultCreation,
        Request::ListEntries(ListArgs {
            folder: Some("Finance".to_owned()),
            tag: None,
            search: Some("banque".to_owned()),
        }),
        Request::ListKeyslots,
        Request::RevealSecret(RevealArgs {
            id: ID.to_owned(),
            field: SecretField::Password,
            reason: RevealReason::ManualFallback,
            origin: None,
        }),
        Request::TotpCode(TotpArgs {
            id: ID.to_owned(),
            origin: Some(BrowserOrigin {
                scheme: "https".to_owned(),
                host: "xn--pypal-4ve.com".to_owned(),
                port: None,
                third_party_iframe: false,
            }),
        }),
        Request::CopyToClipboard(CopyArgs { id: ID.to_owned(), field: SecretField::Password }),
        Request::GeneratePassword(GeneratePasswordArgs {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }),
        Request::GeneratePassphrase(GeneratePassphraseArgs {
            word_count: 6,
            separator: '-',
            capitalize: false,
            append_digit: false,
        }),
        Request::CreateEntry(entree(None)),
        Request::UpdateEntry(entree(Some(ID.to_owned()))),
        Request::DeleteEntry(DeleteArgs { id: ID.to_owned() }),
        Request::AddKeyslot(AddKeyslotArgs {
            kind: KeyslotKindWire::Machine,
            master_password: SecretText::new("mot de passe maitre".to_owned()),
            keyfile: Some(SecretBlob::new(vec![0x11; 32])),
            label_id: 4242,
        }),
        Request::RemoveKeyslot(RemoveKeyslotArgs {
            index: 2,
            master_password: SecretText::new("mot de passe maitre".to_owned()),
            keyfile: Some(SecretBlob::new(vec![0x11; 32])),
        }),
        Request::ChangeMasterPassword(ChangeMasterPasswordArgs {
            current_password: SecretText::new("ancien mot de passe".to_owned()),
            current_keyfile: SecretBlob::new(vec![0x11; 32]),
            new_password: SecretText::new("nouveau mot de passe".to_owned()),
            new_keyfile: SecretBlob::new(vec![0x11; 32]),
        }),
        Request::RenewRecoveryKey,
    ]
}

/// Une réponse par variante.
pub fn reference_responses() -> Vec<Response> {
    vec![
        Response::Ok,
        Response::Hello(HelloOk {
            protocol_version: PROTOCOL_VERSION,
            agent_version: "0.1.0".to_owned(),
        }),
        Response::Status(StatusInfo {
            state: VaultState::Unlocked,
            protocol_version: PROTOCOL_VERSION,
            manifest_mode: ManifestMode::Development,
            vault_present: true,
            last_backup_ok: true,
            backup_count: 3,
        }),
        Response::Unlocked,
        Response::VaultCreated(VaultCreationMaterial {
            keyfile: SecretBlob::new(vec![0x22; 32]),
            recovery_key: SecretText::new("AAAA-BBBB-CCCC-DDDD".to_owned()),
        }),
        Response::Entries(vec![EntrySummary {
            id: ID.to_owned(),
            kind: EntryKindWire::Login,
            title: "Banque".to_owned(),
            username: Some("chris".to_owned()),
            urls: vec!["https://banque.example".to_owned()],
            folder: Some("Finance".to_owned()),
            tags: vec!["important".to_owned()],
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_005_000,
            has_totp: true,
        }]),
        Response::Keyslots(vec![KeyslotSummary {
            index: 0,
            kind: KeyslotKindWire::PasswordKeyfile,
            label_id: 0,
        }]),
        Response::Secret(RevealedSecret {
            field: SecretField::Password,
            value: SecretText::new("correct-cheval-batterie-agrafe".to_owned()),
        }),
        Response::Totp(TotpAnswer { code: "123456".to_owned(), seconds_remaining: 17 }),
        Response::Generated(SecretText::new("Xk7-2m!Qw9".to_owned())),
        Response::EntrySaved { id: ID.to_owned() },
        Response::Error(ErrorKind::WriteConflict {
            conflict_file: "vault.svault.conflict-20260817T101530Z".to_owned(),
        }),
    ]
}

/// L'unique événement.
pub fn reference_events() -> Vec<Event> {
    vec![Event::StateChanged { state: VaultState::SessionLocked }]
}
```

- [ ] **Step 4: Déplacer les exemples et déclarer le module**

Dans `crates/sidvault-proto/src/message.rs`, **supprimer** la fonction `exemples()` et la fonction `exemple_entree()` du module de tests, et remplacer leurs deux usages par `crate::reference::reference_requests()`.

Dans `crates/sidvault-proto/src/lib.rs`, ajouter :

```rust
pub mod reference;
```

- [ ] **Step 5: Générer et vérifier**

Run: `cargo test -p sidvault-proto --test message_corpus -- --ignored regenerer`
Expected: PASS, 34 fichiers écrits dans `crates/sidvault-proto/tests/fixtures/v1/`.

Run: `cargo test -p sidvault-proto`
Expected: PASS, 36 tests (`regenerer_le_corpus` est ignoré).

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-proto/
git commit -m "test(proto): version a reference message per catalogue variant

A CBOR message is never stored: it lives for one round trip between two
processes on the same machine, so there is no format compatibility
corpus to keep here in the sense J1 keeps one. What replaces it is a
reference message per variant per protocol version, committed as
encoded frames, so that a change cannot silently break the decoding of
an existing variant.

A third assertion checks the encoding is byte-reproducible, so a silent
drift shows up as a failure rather than as a corpus that happens to
still decode. Regenerating it is deliberately an ignored test: doing so
means the protocol changed on purpose, and PROTOCOL_VERSION has to move
with it.

The example set moves out of the unit test module because three
consumers need it — the round-trip test, this corpus and the sequence
fuzz target — and three copies would drift."
```

---

### Task 6: `sidvault-agent` — journal sans secret et horloge injectable

**Files:**
- Create: `crates/sidvault-agent/src/clock.rs`
- Create: `crates/sidvault-agent/src/journal.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes: rien.
- Produces :
  - `pub trait Clock: Send + Sync { fn monotonic_ms(&self) -> u64; fn unix_time_ms(&self) -> i64; }`
  - `pub struct SystemClock;` — implémente `Clock`, `Default`.
  - `pub struct TestClock;` — `new(unix_ms: i64)`, `set_unix_time_ms(i64)`, `set_monotonic_ms(u64)`, `advance_ms(u64)` (avance **les deux** échelles), implémente `Clock`.
  - `pub fn civil_from_unix_ms(unix_ms: i64) -> (i64, u32, u32, u32, u32, u32)` — année, mois, jour, heure, minute, seconde en UTC.
  - `pub fn format_compact_utc(unix_ms: i64) -> String` — `AAAAMMJJThhmmssZ`.
  - `pub enum Level { Info, Warn, Alert }`
  - `pub struct Journal` — `to_stderr(Arc<dyn Clock>)`, `captured(Arc<dyn Clock>) -> (Journal, Arc<Mutex<Vec<u8>>>)`, `info(&str)`, `warn(&str)`, `alert(&str)`, `error(correlation_id: u64, &str)`.

**Ce que cette tâche ne fait pas :**
- Le journal n'accepte **que** des `&str` déjà composés par l'appelant. Il n'expose aucune méthode générique sur `impl Debug` : c'est ce qui empêche qu'un type portant un secret y entre « parce qu'il implémentait `Debug` ». La règle « aucun secret dans un journal » se tient à cet endroit, une fois.
- Le journal n'écrit **aucun** fichier. Il n'y a pas de rotation de journal en J2a (`docs/j2a-spec.md` §10 point 7).
- `SystemClock` ne lit pas `GetTickCount64` : voir la note ci-dessous.

**Pourquoi deux échelles de temps, alors que le §1.2 n'en nomme qu'une.** Le tableau du §1.2 donne `Clock::now_ms()` adossé à `GetTickCount64`, c'est-à-dire une horloge **monotone**, ce qu'exige la mesure de durées. Mais l'agent a aussi besoin de l'heure **murale** : `UnlockedVault::upsert` et `UnlockedVault::create` prennent un `now_ms: i64` en millisecondes Unix, les noms de sauvegarde portent un horodatage UTC, et le compteur d'échecs persisté doit survivre à un redémarrage — ce qu'un compteur remis à zéro au démarrage de la machine ne permet pas. Une seule méthode obligerait à mentir sur l'une des deux ; le trait en porte donc deux, nommées sans ambiguïté.

**Pourquoi `SystemClock` utilise `std::time` plutôt que `GetTickCount64` directement.** `Instant` est, sur Windows, l'horloge monotone de la plateforme, et `SystemTime` l'horloge murale : les deux sont disponibles sans un seul bloc `unsafe`. Le seul endroit où l'**échelle de tick** compte réellement est le calcul d'inactivité, parce que `GetLastInputInfo` rend un tick 32 bits ; ce calcul est fait entièrement en espace de ticks 32 bits par la tâche 7, sans jamais passer par ce trait. Là où la spécification nomme une API, elle nomme la propriété qu'elle veut ; celle-ci est obtenue sans `unsafe`.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/clock.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l_epoque_unix_se_convertit() {
        assert_eq!(civil_from_unix_ms(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(format_compact_utc(0), "19700101T000000Z");
    }

    #[test]
    fn les_annees_bissextiles_se_convertissent() {
        // 2000-02-29T12:34:56Z — 2000 est bissextile (divisible par 400).
        assert_eq!(civil_from_unix_ms(951_827_696_000), (2000, 2, 29, 12, 34, 56));
        // 2100 ne l'est pas (divisible par 100, pas par 400) :
        // 2100-03-01T00:00:00Z.
        assert_eq!(civil_from_unix_ms(4_107_542_400_000), (2100, 3, 1, 0, 0, 0));
    }

    #[test]
    fn un_horodatage_recent_se_convertit() {
        // 2026-08-17T10:15:30Z
        assert_eq!(format_compact_utc(1_787_048_130_000), "20260817T101530Z");
    }

    #[test]
    fn les_horodatages_trient_dans_l_ordre_chronologique() {
        let a = format_compact_utc(1_787_048_130_000);
        let b = format_compact_utc(1_787_048_131_000);
        assert!(a < b, "{a} devrait précéder {b}");
    }

    #[test]
    fn les_millisecondes_negatives_ne_paniquent_pas() {
        // Une horloge système déréglée peut rendre une date antérieure à
        // 1970. Ce n'est pas un cas à traiter, c'est un cas à ne pas faire
        // paniquer : l'agent tourne avec `panic = "abort"`.
        let _ = civil_from_unix_ms(-1);
        let _ = civil_from_unix_ms(i64::MIN);
        let _ = format_compact_utc(i64::MIN);
    }

    #[test]
    fn l_horloge_de_test_avance_les_deux_echelles() {
        let h = TestClock::new(1_000);
        assert_eq!(h.unix_time_ms(), 1_000);
        assert_eq!(h.monotonic_ms(), 0);
        h.advance_ms(2_500);
        assert_eq!(h.unix_time_ms(), 3_500);
        assert_eq!(h.monotonic_ms(), 2_500);
    }

    #[test]
    fn l_horloge_systeme_avance() {
        let h = SystemClock::default();
        let a = h.monotonic_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(h.monotonic_ms() >= a);
        assert!(h.unix_time_ms() > 1_700_000_000_000);
    }
}
```

`crates/sidvault-agent/src/journal.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use std::sync::Arc;

    #[test]
    fn chaque_ligne_porte_un_horodatage_et_un_niveau() {
        let horloge = Arc::new(TestClock::new(1_787_048_130_000));
        let (journal, capture) = Journal::captured(horloge);
        journal.info("agent démarré");
        journal.warn("répertoire de sauvegarde inaccessible");
        journal.alert("manifeste de développement");
        journal.error(4242, "échec interne");

        let texte = String::from_utf8(capture.lock().unwrap().clone()).unwrap();
        let lignes: Vec<&str> = texte.lines().collect();
        assert_eq!(lignes.len(), 4);
        assert!(lignes[0].starts_with("20260817T101530Z [INFO] "), "{}", lignes[0]);
        assert!(lignes[1].contains("[AVERT]"), "{}", lignes[1]);
        assert!(lignes[2].contains("[ALERTE]"), "{}", lignes[2]);
        assert!(lignes[3].contains("corrélation=4242"), "{}", lignes[3]);
        assert!(lignes[3].contains("échec interne"), "{}", lignes[3]);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent`
Expected: FAIL à la compilation — modules `clock` et `journal` introuvables.

- [ ] **Step 3: Écrire `clock.rs`**

```rust
//! Horloge injectable.
//!
//! `sidvault-core` tient sa testabilité déterministe d'un principe simple :
//! rien n'est lu depuis l'environnement d'exécution. J2a étend cette
//! discipline à un composant qui, lui, a une vraie horloge : elle est
//! abstraite derrière ce trait plutôt que lue globalement
//! (`docs/j2a-spec.md` §1.2).

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Source de temps de l'agent.
///
/// Deux échelles, nommées sans ambiguïté :
/// - `monotonic_ms` ne recule jamais et sert à **mesurer des durées** —
///   période de contrôle d'inactivité, temporisation exponentielle en cours
///   de session ;
/// - `unix_time_ms` est l'heure murale et sert à **dater** — horodatage des
///   sauvegardes, `now_ms` passé à `sidvault-core`, compteur d'échecs
///   persisté qui doit survivre à un redémarrage.
///
/// Les confondre produirait, dans un sens, des noms de sauvegarde absurdes
/// et, dans l'autre, une temporisation contournable en reculant l'horloge du
/// système.
pub trait Clock: Send + Sync {
    /// Millisecondes écoulées depuis une origine arbitraire mais fixe pour
    /// la durée du processus. Ne recule jamais.
    fn monotonic_ms(&self) -> u64;

    /// Millisecondes Unix UTC. Peut reculer si l'utilisateur change l'heure.
    fn unix_time_ms(&self) -> i64;
}

/// Horloge de production.
pub struct SystemClock {
    origine: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self { origine: Instant::now() }
    }
}

impl Clock for SystemClock {
    fn monotonic_ms(&self) -> u64 {
        // `as u64` sur des millisecondes : la valeur ne peut pas dépasser
        // 2^64 ms avant plusieurs centaines de millions d'années.
        self.origine.elapsed().as_millis() as u64
    }

    fn unix_time_ms(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis() as i64,
            // Horloge système antérieure à 1970 : cas absurde, rendu par un
            // négatif plutôt que par une panique.
            Err(e) => -(e.duration().as_millis() as i64),
        }
    }
}

/// Horloge de test : un compteur manipulable.
#[derive(Debug)]
pub struct TestClock {
    monotone: AtomicU64,
    unix: AtomicI64,
}

impl TestClock {
    /// Crée une horloge à l'instant Unix donné, compteur monotone à zéro.
    pub fn new(unix_ms: i64) -> Self {
        Self { monotone: AtomicU64::new(0), unix: AtomicI64::new(unix_ms) }
    }

    /// Avance **les deux** échelles du même nombre de millisecondes.
    ///
    /// Les avancer ensemble par défaut évite le piège d'un test qui fait
    /// vieillir une temporisation sans faire avancer l'heure murale.
    pub fn advance_ms(&self, delta: u64) {
        self.monotone.fetch_add(delta, Ordering::SeqCst);
        self.unix.fetch_add(delta as i64, Ordering::SeqCst);
    }

    /// Impose l'heure murale, sans toucher au compteur monotone. Sert à
    /// simuler un utilisateur qui recule l'horloge du système.
    pub fn set_unix_time_ms(&self, valeur: i64) {
        self.unix.store(valeur, Ordering::SeqCst);
    }

    /// Impose le compteur monotone, sans toucher à l'heure murale.
    pub fn set_monotonic_ms(&self, valeur: u64) {
        self.monotone.store(valeur, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn monotonic_ms(&self) -> u64 {
        self.monotone.load(Ordering::SeqCst)
    }

    fn unix_time_ms(&self) -> i64 {
        self.unix.load(Ordering::SeqCst)
    }
}

/// Convertit un instant Unix en date et heure UTC.
///
/// Rend `(année, mois, jour, heure, minute, seconde)`. L'algorithme de
/// conversion jours → date civile est celui, classique, de Howard Hinnant :
/// il est exact pour toute date du calendrier grégorien proleptique, y
/// compris avant 1970, et n'utilise que de l'arithmétique entière.
///
/// Aucune dépendance n'est ajoutée pour cela : formater un horodatage UTC
/// est vingt lignes d'arithmétique, et un fichier de sauvegarde mal nommé
/// est un défaut visible en une exécution de test, pas une classe de bug
/// justifiant une bibliothèque de plus dans un gestionnaire de mots de
/// passe.
pub fn civil_from_unix_ms(unix_ms: i64) -> (i64, u32, u32, u32, u32, u32) {
    let secondes = unix_ms.div_euclid(1_000);
    let jours = secondes.div_euclid(86_400);
    let reste = secondes.rem_euclid(86_400);

    let heure = (reste / 3_600) as u32;
    let minute = ((reste % 3_600) / 60) as u32;
    let seconde = (reste % 60) as u32;

    // Décale l'origine au 1er mars 0000 pour que le jour bissextile tombe
    // en fin d'année et disparaisse du calcul.
    let z = jours + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let annee = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let jour = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let mois = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]

    (
        annee + i64::from(mois <= 2),
        mois,
        jour,
        heure,
        minute,
        seconde,
    )
}

/// Formate un instant Unix en `AAAAMMJJThhmmssZ`.
///
/// Forme UTC ISO 8601 compacte, qui **trie lexicographiquement dans l'ordre
/// chronologique** : c'est cette propriété qui rend la purge de la rotation
/// des sauvegardes correcte par un simple tri de chaînes.
pub fn format_compact_utc(unix_ms: i64) -> String {
    let (a, m, j, h, mi, s) = civil_from_unix_ms(unix_ms);
    format!("{a:04}{m:02}{j:02}T{h:02}{mi:02}{s:02}Z")
}
```

- [ ] **Step 4: Écrire `journal.rs`**

```rust
//! Journal de l'agent.
//!
//! **Aucun secret n'entre ici.** La règle est tenue par la forme de l'API :
//! ces méthodes n'acceptent qu'un `&str` déjà composé par l'appelant, et
//! aucune n'est générique sur `Debug`. Un type portant un secret ne peut
//! donc pas y entrer « parce qu'il implémentait `Debug` ».
//!
//! L'agent journalise en local l'erreur complète du noyau avec
//! l'identifiant de corrélation de la requête fautive ; le client, lui, ne
//! reçoit que la catégorie. La seule personne qui voit le détail est celle
//! qui peut déjà lire ce journal (`docs/j2a-spec.md` §5.3).

use std::io::Write;
use std::sync::{Arc, Mutex};

use crate::clock::{format_compact_utc, Clock};

/// Niveau d'une ligne de journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Marche normale.
    Info,
    /// Dégradation sans blocage : sauvegarde ratée, configuration illisible.
    Warn,
    /// Le niveau le plus visible. Réservé à ce qui distingue, pour qui lit
    /// un journal, un agent protégé d'un agent qui ne l'est pas.
    Alert,
}

impl Level {
    fn etiquette(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "AVERT",
            Self::Alert => "ALERTE",
        }
    }
}

/// Destination des lignes de journal.
struct Sink(Box<dyn Write + Send>);

/// Journal de l'agent.
pub struct Journal {
    sortie: Mutex<Sink>,
    horloge: Arc<dyn Clock>,
}

impl Journal {
    /// Journal écrivant sur la sortie d'erreur standard.
    pub fn to_stderr(horloge: Arc<dyn Clock>) -> Self {
        Self { sortie: Mutex::new(Sink(Box::new(std::io::stderr()))), horloge }
    }

    /// Journal écrivant dans un tampon partagé, pour les tests.
    pub fn captured(horloge: Arc<dyn Clock>) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let tampon = Arc::new(Mutex::new(Vec::new()));
        let journal = Self {
            sortie: Mutex::new(Sink(Box::new(SharedBuffer(Arc::clone(&tampon))))),
            horloge,
        };
        (journal, tampon)
    }

    fn ecrire(&self, niveau: Level, message: &str) {
        let horodatage = format_compact_utc(self.horloge.unix_time_ms());
        let ligne = format!("{horodatage} [{}] {message}\n", niveau.etiquette());
        if let Ok(mut sortie) = self.sortie.lock() {
            // Un journal qui n'arrive pas à écrire ne doit pas faire tomber
            // l'agent : l'écriture est un meilleur effort.
            let _ = sortie.0.write_all(ligne.as_bytes());
            let _ = sortie.0.flush();
        }
    }

    /// Marche normale.
    pub fn info(&self, message: &str) {
        self.ecrire(Level::Info, message);
    }

    /// Dégradation sans blocage.
    pub fn warn(&self, message: &str) {
        self.ecrire(Level::Warn, message);
    }

    /// Niveau le plus visible.
    pub fn alert(&self, message: &str) {
        self.ecrire(Level::Alert, message);
    }

    /// Échec rattaché à une requête, indexé par son identifiant de
    /// corrélation.
    pub fn error(&self, correlation_id: u64, message: &str) {
        self.ecrire(Level::Warn, &format!("corrélation={correlation_id} : {message}"));
    }
}

struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuffer {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut tampon) => {
                tampon.extend_from_slice(octets);
                Ok(octets.len())
            }
            Err(_) => Ok(octets.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
```

- [ ] **Step 5: Déclarer les modules**

Dans `crates/sidvault-agent/src/lib.rs`, remplacer le module `tests` par :

```rust
pub mod clock;
pub mod journal;

pub use clock::{Clock, SystemClock, TestClock};
pub use journal::{Journal, Level};
```

- [ ] **Step 6: Vérifier**

Run: `cargo test -p sidvault-agent`
Expected: PASS, 8 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): add an injectable clock and a secret-free journal

The clock carries two scales rather than one. Durations need a
monotonic counter, but the agent also needs wall time: core's upsert
takes Unix milliseconds, backup names carry a UTC timestamp, and the
persisted failure counter has to survive a restart, which a counter
reset at boot cannot express. One method would have meant lying about
one of the two.

The journal takes only pre-composed &str and is generic over nothing.
That is what keeps a secret out of it: a type cannot slip in because
it happened to implement Debug.

UTC formatting is twenty lines of integer arithmetic rather than a
dependency. The compact ISO 8601 form sorts lexicographically in
chronological order, which is what makes backup rotation correct with
a plain string sort."
```

---

### Task 7: `sidvault-agent` — source d'inactivité et le piège des ticks 32 bits

**Files:**
- Create: `crates/sidvault-agent/src/idle.rs`
- Create: `crates/sidvault-agent/src/win32/mod.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes: rien.
- Produces :
  - `pub trait IdleSource: Send + Sync { fn idle_ms(&self) -> u64; }`
  - `pub fn idle_ms_from_ticks(last_input_tick: u32, now_tick: u32) -> u64`
  - `pub struct SystemIdleSource;` — implémente `IdleSource` et `Default`, **`unsafe` autorisé**.
  - `pub struct TestIdleSource;` — `new(idle_ms: u64)`, `set_idle_ms(u64)`, implémente `IdleSource`.

**Ce que cette tâche ne fait pas :** elle ne décide rien. Elle ne connaît ni seuil, ni état, ni transition — le pilote de minuterie de la tâche 17 est le seul à comparer cette durée à quoi que ce soit. Elle ne mesure pas non plus l'inactivité *du processus* : `GetLastInputInfo` rend la dernière entrée clavier ou souris **à l'échelle de la session Windows entière**. C'est le comportement voulu et le seul possible : un gestionnaire qui ne resterait déverrouillé que pendant qu'on interagit avec lui serait inutilisable pour l'autofill silencieux, cas d'usage central.

**Le piège, dit une fois ici plutôt que redécouvert en implémentant.** `LASTINPUTINFO.dwTime`, que rend `GetLastInputInfo`, est un tick **32 bits** — la même échelle que `GetTickCount()`, pas celle de l'horloge du trait `Clock`. Un compteur 32 bits revient à zéro environ toutes les cinquante jours. Calculer une durée d'inactivité en soustrayant ce tick d'un « maintenant » 64 bits produirait, après le premier retour à zéro, une différence absurde plutôt qu'une erreur visible. Le calcul se fait donc **entièrement en espace 32 bits**, avec `wrapping_sub` : correct même à travers un passage par zéro, tant que l'intervalle mesuré — quelques dizaines de secondes — reste très inférieur à la période de retour à zéro elle-même.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/idle.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_cas_ordinaire_est_une_soustraction() {
        assert_eq!(idle_ms_from_ticks(1_000, 4_000), 3_000);
        assert_eq!(idle_ms_from_ticks(0, 0), 0);
    }

    #[test]
    fn le_retour_a_zero_du_compteur_32_bits_reste_correct() {
        // Dernière entrée juste avant le retour à zéro, mesure juste après.
        // Une soustraction signée naïve rendrait ici une valeur négative ou,
        // en 64 bits, environ 49,7 jours d'inactivité — de quoi verrouiller
        // le coffre sous les doigts de l'utilisateur.
        assert_eq!(idle_ms_from_ticks(0xFFFF_FF00, 0x0000_0100), 512);
        assert_eq!(idle_ms_from_ticks(u32::MAX, 0), 1);
    }

    #[test]
    fn le_resultat_reste_borne_par_la_periode_du_compteur() {
        // Aucun appel ne peut rendre plus de 2^32 - 1 millisecondes : c'est
        // la borne du domaine, pas une supposition sur l'usage.
        assert_eq!(idle_ms_from_ticks(1, 0), u32::MAX as u64);
    }

    #[test]
    fn la_source_de_test_rend_ce_qu_on_lui_impose() {
        let source = TestIdleSource::new(0);
        assert_eq!(source.idle_ms(), 0);
        source.set_idle_ms(600_001);
        assert_eq!(source.idle_ms(), 600_001);
    }

    #[test]
    fn la_source_systeme_rend_une_valeur_plausible() {
        // Aucun bureau interactif n'est requis : `GetLastInputInfo` réussit
        // aussi dans une session de service, elle rapporte simplement une
        // inactivité qui croît.
        let source = SystemIdleSource;
        let a = source.idle_ms();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = source.idle_ms();
        assert!(b >= a, "inactivité passée de {a} à {b}");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent idle`
Expected: FAIL à la compilation — module `idle` introuvable.

- [ ] **Step 3: Écrire `win32/mod.rs`**

```rust
//! Liaisons Win32 de l'agent.
//!
//! **Seuls les modules de cet arbre, et `sidvault/src/console.rs` côté
//! client, ont le droit d'écrire `unsafe`.** Chaque bloc porte un
//! commentaire `// SAFETY:` disant quelle précondition de l'appel Win32 il
//! honore.

pub mod idle;
```

Puis y placer le code de bas niveau, dans `crates/sidvault-agent/src/win32/idle.rs` :

```rust
//! Lecture de la dernière entrée utilisateur.

use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Rend `(tick de la dernière entrée, tick courant)`, tous deux à l'échelle
/// 32 bits de `GetTickCount`.
///
/// Rend `None` si `GetLastInputInfo` échoue — ce qui arrive dans une session
/// sans station d'entrée. L'appelant traite ce cas comme « aucune
/// inactivité mesurable », jamais comme « inactivité infinie » : verrouiller
/// un coffre parce qu'une API a échoué serait un déni de service.
pub fn derniere_entree() -> Option<(u32, u32)> {
    let mut info = LASTINPUTINFO {
        cbSize: core::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` est une structure locale entièrement initialisée dont
    // le champ `cbSize` vaut exactement sa taille, comme l'exige
    // `GetLastInputInfo`. Le pointeur est valide pour la durée de l'appel.
    let ok = unsafe { GetLastInputInfo(&mut info) };
    if ok == 0 {
        return None;
    }
    // SAFETY: `GetTickCount` ne prend aucun argument et n'a aucune
    // précondition.
    let maintenant = unsafe { GetTickCount() };
    Some((info.dwTime, maintenant))
}
```

Ajouter `"Win32_UI_Input_KeyboardAndMouse"` à la liste des `features` de `windows-sys` dans le `Cargo.toml` du workspace.

- [ ] **Step 4: Écrire `idle.rs`**

```rust
//! Source d'inactivité injectable.

use std::sync::atomic::{AtomicU64, Ordering};

/// Durée écoulée depuis la dernière entrée clavier ou souris de la session
/// Windows.
pub trait IdleSource: Send + Sync {
    /// Millisecondes depuis la dernière entrée utilisateur.
    fn idle_ms(&self) -> u64;
}

/// Calcule une durée d'inactivité à partir de deux ticks **32 bits**.
///
/// `GetLastInputInfo` rend son `dwTime` à l'échelle de `GetTickCount()`,
/// c'est-à-dire un compteur 32 bits qui revient à zéro environ toutes les
/// cinquante jours. La soustraction est donc faite en 32 bits enveloppants
/// et promue ensuite : c'est correct à travers un unique passage par zéro,
/// tant que l'intervalle réellement mesuré — quelques dizaines de secondes —
/// reste très inférieur à la période du compteur.
///
/// Soustraire ce tick d'un « maintenant » 64 bits produirait, après le
/// premier retour à zéro, une inactivité d'environ cinquante jours : le
/// coffre se verrouillerait sous les doigts de l'utilisateur, sans erreur ni
/// trace.
pub fn idle_ms_from_ticks(last_input_tick: u32, now_tick: u32) -> u64 {
    u64::from(now_tick.wrapping_sub(last_input_tick))
}

/// Source de production.
#[derive(Debug, Default)]
pub struct SystemIdleSource;

impl IdleSource for SystemIdleSource {
    fn idle_ms(&self) -> u64 {
        match crate::win32::idle::derniere_entree() {
            Some((derniere, maintenant)) => idle_ms_from_ticks(derniere, maintenant),
            // Échec de l'API : « aucune inactivité mesurable ». Jamais
            // « inactivité infinie », qui verrouillerait le coffre à cause
            // d'un appel système raté.
            None => 0,
        }
    }
}

/// Source de test : une valeur imposée.
#[derive(Debug)]
pub struct TestIdleSource(AtomicU64);

impl TestIdleSource {
    /// Crée une source rendant la valeur donnée.
    pub fn new(idle_ms: u64) -> Self {
        Self(AtomicU64::new(idle_ms))
    }

    /// Impose une nouvelle valeur.
    pub fn set_idle_ms(&self, valeur: u64) {
        self.0.store(valeur, Ordering::SeqCst);
    }
}

impl IdleSource for TestIdleSource {
    fn idle_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
```

- [ ] **Step 5: Déclarer les modules**

Dans `crates/sidvault-agent/src/lib.rs`, ajouter :

```rust
pub mod idle;
pub mod win32;

pub use idle::{idle_ms_from_ticks, IdleSource, SystemIdleSource, TestIdleSource};
```

- [ ] **Step 6: Vérifier**

Run: `cargo test -p sidvault-agent`
Expected: PASS, 13 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-agent/ Cargo.toml
git commit -m "feat(agent): add an injectable idle source in 32-bit tick space

GetLastInputInfo reports dwTime on the GetTickCount scale, a 32-bit
counter that wraps roughly every fifty days. Subtracting it from a
64-bit now would, after the first wrap, report about fifty days of
inactivity: the vault would lock under the user's fingers, with no
error and no trace. The whole computation therefore stays in 32-bit
space and uses wrapping_sub, which is correct across a single wrap.

The pure helper is what carries the trap, so it can be unit-tested at
the wrap boundary without a Windows session; the Win32 call is a thin
shell around it.

A failed API call reports no idle time rather than infinite idle time:
locking a vault because a system call failed would be a denial of
service, not a defence."
```

---

### Task 8: `sidvault-agent` — le seam d'écriture atomique

**Files:**
- Create: `crates/sidvault-agent/src/fs/mod.rs`
- Create: `crates/sidvault-agent/src/fs/win32.rs`
- Create: `crates/sidvault-agent/src/fs/faulty.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`
- Modify: `Cargo.toml` (feature `Win32_System_IO` de `windows-sys` si nécessaire à la compilation)

**Interfaces:**
- Consumes: rien.
- Produces :
  - ```rust
    pub trait VaultFile: Send {
        fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()>;
        fn flush_buffers(&mut self) -> std::io::Result<()>;
        fn close(self: Box<Self>) -> std::io::Result<()>;
    }
    pub trait VaultFs: Send + Sync {
        fn create_new(&self, path: &Path) -> std::io::Result<Box<dyn VaultFile>>;
        fn read(&self, path: &Path) -> std::io::Result<Vec<u8>>;
        fn exists(&self, path: &Path) -> bool;
        fn copy(&self, from: &Path, to: &Path) -> std::io::Result<()>;
        fn replace(&self, temp: &Path, target: &Path) -> std::io::Result<()>;
        fn move_new(&self, temp: &Path, target: &Path) -> std::io::Result<()>;
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()>;
        fn remove_file(&self, path: &Path) -> std::io::Result<()>;
        fn create_dir_all(&self, dir: &Path) -> std::io::Result<()>;
        fn list_dir(&self, dir: &Path) -> std::io::Result<Vec<String>>;
        fn flush_dir(&self, dir: &Path) -> std::io::Result<()>;
    }
    ```
  - `pub enum FaultPoint { CreateNew, Write, Flush, Close, Copy, Replace, MoveNew, Rename, RemoveFile, FlushDir, Read }`
  - `pub struct Win32Fs;` — implémente `VaultFs` et `Default`, **`unsafe` autorisé**.
  - `pub struct FaultyFs;` — `new()`, `fail_next(FaultPoint)`, `truncate_next_write(usize)`, `clear()`, implémente `VaultFs`.

**Correspondance entre les points de panne et les étapes du §2.2** — c'est la table que les tests du pipeline (tâche 13) consultent :

| Étape du §2.2 | Appel du trait | `FaultPoint` |
|---|---|---|
| 1 — `CreateFileW(..., CREATE_NEW)` | `create_new` | `CreateNew` |
| 2 — `WriteFile` | `VaultFile::write_all` | `Write` |
| 3 — `FlushFileBuffers(tmp)` | `VaultFile::flush_buffers` | `Flush` |
| 4 — `CloseHandle(tmp)` | `VaultFile::close` | `Close` |
| 5 — copie vers `backups\` | `copy` | `Copy` |
| 6 — relecture de la génération | `read` | `Read` |
| 7 — `ReplaceFileW` / `MoveFileExW` | `replace` / `move_new` | `Replace` / `MoveNew` |
| 8 — `FlushFileBuffers(répertoire)` | `flush_dir` | `FlushDir` |
| conflit — renommage du temporaire | `rename` | `Rename` |
| purge — suppression d'une sauvegarde | `remove_file` | `RemoveFile` |

**Ce que cette tâche ne fait pas :**
- Elle n'écrit **aucun** pipeline. Aucun de ces appels ne connaît le coffre, la génération ni les sauvegardes.
- `FaultyFs` **ne réimplémente pas** un système de fichiers : il enveloppe `Win32Fs` et se contente de faire échouer un appel nommé. Un double qui simulerait le système de fichiers ne prouverait rien de l'ordre réel des appels Win32, qui est précisément ce sur quoi repose toute la garantie (`docs/j2a-spec.md` §8.1).
- `create_new` échoue si le fichier existe. C'est `CREATE_NEW`, pas `CREATE_ALWAYS` : un temporaire dont le nom entrerait en collision doit faire échouer l'écriture, jamais écraser un fichier qu'on n'a pas nommé.
- `rename` **n'écrase jamais** : c'est `MOVEFILE_WRITE_THROUGH` sans `MOVEFILE_REPLACE_EXISTING`. Le fichier de conflit ne doit jamais en recouvrir un autre.
- Elle ne fait aucune écriture asynchrone : ces appels sont bloquants et seront invoqués depuis l'acteur ou depuis un fil dédié, jamais depuis une tâche asynchrone tenue par un verrou (§3.4).

**Pourquoi `ReplaceFileW` plutôt que `MoveFileExW` pour la mise à jour.** Les deux sont atomiques pour le renommage sur un même volume NTFS. Le choix se joue sur ce qui arrive si la destination est momentanément ouverte par un tiers — antivirus, indexeur, client de synchronisation. `MoveFileExW` exige que tout handle ouvert sur la destination autorise `FILE_SHARE_DELETE`, ce que beaucoup d'outils ne demandent pas ; `ReplaceFileW` est conçu par Microsoft exactement pour ce cas. `lpBackupFileName` vaut `NULL` : `ReplaceFileW` ne gère qu'une seule copie de secours par appel alors que la rotation peut en exiger jusqu'à dix, le code de rotation doit donc exister de toute façon, et l'y coupler lierait la réussite de l'écriture **critique** à la santé du répertoire `backups\`.

**L'exception assumée : la première écriture.** `ReplaceFileW` exige que le fichier remplacé existe. À la création il n'existe pas : ce seul cas utilise `MoveFileExW(tmp, vault.svault, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, exposé ici sous le nom `move_new`. C'est la seule branche à deux chemins de tout le pipeline, assumée explicitement plutôt que masquée par un chemin unique artificiel.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/fs/mod.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::faulty::FaultyFs;
    use super::win32::Win32Fs;
    use super::*;

    fn ecrire(fs: &dyn VaultFs, chemin: &Path, octets: &[u8]) -> std::io::Result<()> {
        let mut f = fs.create_new(chemin)?;
        f.write_all(octets)?;
        f.flush_buffers()?;
        f.close()
    }

    #[test]
    fn un_fichier_ecrit_se_relit() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let chemin = dir.path().join("a.bin");
        ecrire(&fs, &chemin, b"bonjour").unwrap();
        assert_eq!(fs.read(&chemin).unwrap(), b"bonjour");
        assert!(fs.exists(&chemin));
    }

    #[test]
    fn creer_un_fichier_existant_echoue() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let chemin = dir.path().join("a.bin");
        ecrire(&fs, &chemin, b"un").unwrap();
        // CREATE_NEW, jamais CREATE_ALWAYS : un temporaire dont le nom
        // entrerait en collision doit faire échouer l'écriture.
        assert!(fs.create_new(&chemin).is_err());
        assert_eq!(fs.read(&chemin).unwrap(), b"un");
    }

    #[test]
    fn replace_echange_le_contenu_et_consomme_le_temporaire() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let cible = dir.path().join("vault.svault");
        let temp = dir.path().join("vault.svault.tmp.0011");
        ecrire(&fs, &cible, b"ancien").unwrap();
        ecrire(&fs, &temp, b"nouveau").unwrap();
        fs.replace(&temp, &cible).unwrap();
        assert_eq!(fs.read(&cible).unwrap(), b"nouveau");
        assert!(!fs.exists(&temp));
    }

    #[test]
    fn replace_echoue_si_la_cible_n_existe_pas() {
        // C'est exactement pourquoi la première écriture passe par
        // `move_new` : `ReplaceFileW` exige que le remplacé existe.
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let temp = dir.path().join("t.tmp");
        ecrire(&fs, &temp, b"x").unwrap();
        assert!(fs.replace(&temp, &dir.path().join("absent")).is_err());
    }

    #[test]
    fn move_new_cree_la_cible() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let temp = dir.path().join("t.tmp");
        let cible = dir.path().join("vault.svault");
        ecrire(&fs, &temp, b"premier").unwrap();
        fs.move_new(&temp, &cible).unwrap();
        assert_eq!(fs.read(&cible).unwrap(), b"premier");
    }

    #[test]
    fn rename_n_ecrase_jamais() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let source = dir.path().join("s");
        let cible = dir.path().join("c");
        ecrire(&fs, &source, b"source").unwrap();
        ecrire(&fs, &cible, b"cible").unwrap();
        assert!(fs.rename(&source, &cible).is_err());
        assert_eq!(fs.read(&cible).unwrap(), b"cible");
    }

    #[test]
    fn list_dir_rend_les_noms_de_fichiers() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        ecrire(&fs, &dir.path().join("a"), b"").unwrap();
        ecrire(&fs, &dir.path().join("b"), b"").unwrap();
        let mut noms = fs.list_dir(dir.path()).unwrap();
        noms.sort();
        assert_eq!(noms, vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn la_panne_injectee_ne_touche_qu_un_appel() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FaultyFs::new();
        let chemin = dir.path().join("a.bin");

        fs.fail_next(FaultPoint::Flush);
        let mut f = fs.create_new(&chemin).unwrap();
        f.write_all(b"donnees").unwrap();
        assert!(f.flush_buffers().is_err(), "le vidage devait échouer");
        // L'appel suivant réussit : la panne est à un seul coup.
        f.flush_buffers().unwrap();
        f.close().unwrap();
        assert_eq!(fs.read(&chemin).unwrap(), b"donnees");
    }

    #[test]
    fn chaque_point_de_panne_est_atteignable() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FaultyFs::new();
        let a = dir.path().join("a");
        let b = dir.path().join("b");

        fs.fail_next(FaultPoint::CreateNew);
        assert!(fs.create_new(&a).is_err());

        let mut f = fs.create_new(&a).unwrap();
        fs.fail_next(FaultPoint::Write);
        assert!(f.write_all(b"x").is_err());
        f.write_all(b"x").unwrap();
        fs.fail_next(FaultPoint::Close);
        // `close` consomme le fichier : on en ouvre un autre pour la suite.
        assert!(Box::new(f).close().is_err());

        fs.fail_next(FaultPoint::Read);
        assert!(fs.read(&a).is_err());
        fs.fail_next(FaultPoint::Copy);
        assert!(fs.copy(&a, &b).is_err());
        fs.fail_next(FaultPoint::Replace);
        assert!(fs.replace(&a, &b).is_err());
        fs.fail_next(FaultPoint::MoveNew);
        assert!(fs.move_new(&a, &b).is_err());
        fs.fail_next(FaultPoint::Rename);
        assert!(fs.rename(&a, &b).is_err());
        fs.fail_next(FaultPoint::RemoveFile);
        assert!(fs.remove_file(&a).is_err());
        fs.fail_next(FaultPoint::FlushDir);
        assert!(fs.flush_dir(dir.path()).is_err());
    }

    #[test]
    fn une_ecriture_tronquee_produit_un_fichier_court() {
        // Modélise une coupure au milieu de l'étape 2 : le fichier existe,
        // son contenu est incomplet, et rien ne l'a signalé à l'appelant.
        let dir = tempfile::tempdir().unwrap();
        let fs = FaultyFs::new();
        let chemin = dir.path().join("a.bin");
        fs.truncate_next_write(3);
        let mut f = fs.create_new(&chemin).unwrap();
        f.write_all(b"0123456789").unwrap();
        f.flush_buffers().unwrap();
        f.close().unwrap();
        assert_eq!(fs.read(&chemin).unwrap(), b"012");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent fs::`
Expected: FAIL à la compilation — module `fs` introuvable.

- [ ] **Step 3: Écrire `fs/mod.rs`**

```rust
//! Abstraction de l'entrée-sortie fichier.
//!
//! Une écriture atomique correcte a **trois étapes de durabilité
//! distinctes**, et en confondre deux est l'erreur la plus commune
//! (`docs/j2a-spec.md` §2.2) : la durabilité du contenu
//! (`FlushFileBuffers` sur le temporaire, **avant** de le fermer et
//! **avant** tout renommage), celle du renommage
//! (`REPLACEFILE_WRITE_THROUGH`), et celle de l'entrée de répertoire
//! (`FlushFileBuffers` sur le répertoire parent). Ni `ReplaceFileW` ni
//! `MoveFileExW` ne font la première à la place de l'appelant.
//!
//! Ce trait existe pour que ces étapes soient des appels **nommés**, donc
//! individuellement défaillants sous test.

pub mod faulty;
pub mod win32;

use std::path::Path;

/// Fichier ouvert en écriture.
pub trait VaultFile: Send {
    /// Écrit tout le tampon.
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()>;

    /// Rend le contenu durable — étape 3 du §2.2, celle qu'aucun renommage
    /// ne fait à la place de l'appelant.
    fn flush_buffers(&mut self) -> std::io::Result<()>;

    /// Ferme le fichier. Consomme la valeur pour qu'aucune écriture ne
    /// puisse suivre.
    fn close(self: Box<Self>) -> std::io::Result<()>;
}

/// Système de fichiers vu par l'agent.
pub trait VaultFs: Send + Sync {
    /// Crée un fichier qui **ne doit pas déjà exister** (`CREATE_NEW`).
    fn create_new(&self, path: &Path) -> std::io::Result<Box<dyn VaultFile>>;

    /// Lit un fichier entier.
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>>;

    /// Le fichier existe-t-il ?
    fn exists(&self, path: &Path) -> bool;

    /// Copie un fichier, en écrasant la destination.
    fn copy(&self, from: &Path, to: &Path) -> std::io::Result<()>;

    /// Remplace atomiquement `target` par `temp`. **Exige que `target`
    /// existe** : c'est `ReplaceFileW`.
    fn replace(&self, temp: &Path, target: &Path) -> std::io::Result<()>;

    /// Déplace atomiquement `temp` vers `target`, que celui-ci existe ou
    /// non. Réservé à la **première** écriture, où `replace` ne peut pas
    /// s'appliquer.
    fn move_new(&self, temp: &Path, target: &Path) -> std::io::Result<()>;

    /// Renomme sans jamais écraser. Sert au fichier de conflit.
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()>;

    /// Supprime un fichier.
    fn remove_file(&self, path: &Path) -> std::io::Result<()>;

    /// Crée un répertoire et ses parents.
    fn create_dir_all(&self, dir: &Path) -> std::io::Result<()>;

    /// Noms de fichiers d'un répertoire, sans les sous-répertoires.
    fn list_dir(&self, dir: &Path) -> std::io::Result<Vec<String>>;

    /// Rend durable l'entrée de répertoire — étape 8 du §2.2, faite par
    /// prudence, sans qu'aucun raisonnement de la spécification n'en
    /// dépende.
    fn flush_dir(&self, dir: &Path) -> std::io::Result<()>;
}

/// Point d'injection de panne, nommé d'après l'appel qu'il fait échouer.
///
/// La correspondance avec les étapes numérotées du §2.2 est donnée dans le
/// plan d'implémentation ; elle est sans ambiguïté parce que chacun de ces
/// appels n'apparaît **qu'une fois** dans un enregistrement de coffre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    /// Création du temporaire.
    CreateNew,
    /// Écriture du contenu.
    Write,
    /// Vidage des tampons du fichier.
    Flush,
    /// Fermeture du fichier.
    Close,
    /// Copie vers la rotation des sauvegardes.
    Copy,
    /// Remplacement atomique.
    Replace,
    /// Déplacement de la première écriture.
    MoveNew,
    /// Renommage sans écrasement.
    Rename,
    /// Suppression d'un fichier.
    RemoveFile,
    /// Vidage de l'entrée de répertoire.
    FlushDir,
    /// Lecture d'un fichier.
    Read,
}
```

- [ ] **Step 4: Écrire `fs/win32.rs`**

```rust
//! Implémentation Win32 de [`VaultFs`](super::VaultFs).
//!
//! **`unsafe` est autorisé dans ce fichier**, et nulle part ailleurs sous
//! `fs/`. Chaque bloc porte une justification.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, MoveFileExW, ReplaceFileW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, REPLACEFILE_WRITE_THROUGH,
};

use super::{VaultFile, VaultFs};

/// Convertit un chemin en chaîne large terminée par un zéro.
///
/// Refuse un chemin contenant un caractère nul : Win32 le tronquerait
/// silencieusement, ce qui ferait agir l'appel sur un chemin différent de
/// celui demandé.
fn large(path: &Path) -> std::io::Result<Vec<u16>> {
    let mut octets: Vec<u16> = path.as_os_str().encode_wide().collect();
    if octets.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "chemin contenant un caractère nul",
        ));
    }
    octets.push(0);
    Ok(octets)
}

fn resultat(succes: i32) -> std::io::Result<()> {
    if succes == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Fichier ouvert par [`Win32Fs`].
pub struct Win32File(File);

impl VaultFile for Win32File {
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.write_all(bytes)
    }

    fn flush_buffers(&mut self) -> std::io::Result<()> {
        // `File::sync_all` est `FlushFileBuffers` sur ce handle. C'est
        // l'étape 3 du §2.2, celle que ni `ReplaceFileW` ni `MoveFileExW`
        // ne font à la place de l'appelant.
        self.0.sync_all()
    }

    fn close(self: Box<Self>) -> std::io::Result<()> {
        // La fermeture a lieu à la destruction. Elle est séparée du vidage
        // pour que l'ordre « vider **puis** fermer » soit visible dans le
        // pipeline plutôt que caché dans une portée.
        drop(self);
        Ok(())
    }
}

/// Système de fichiers de production.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32Fs;

impl VaultFs for Win32Fs {
    fn create_new(&self, path: &Path) -> std::io::Result<Box<dyn VaultFile>> {
        let fichier = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)?;
        Ok(Box::new(Win32File(fichier)))
    }

    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        let mut octets = Vec::new();
        File::open(path)?.read_to_end(&mut octets)?;
        Ok(octets)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn copy(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::copy(from, to).map(|_| ())
    }

    fn replace(&self, temp: &Path, target: &Path) -> std::io::Result<()> {
        let remplace = large(target)?;
        let remplacant = large(temp)?;
        // SAFETY: les deux pointeurs désignent des chaînes larges terminées
        // par un zéro, vivantes pour la durée de l'appel. Le nom de copie de
        // secours est délibérément nul : la rotation est faite séparément
        // (§2.2), pour ne pas lier la réussite de l'écriture critique à la
        // santé du répertoire de sauvegarde.
        let ok = unsafe {
            ReplaceFileW(
                remplace.as_ptr(),
                remplacant.as_ptr(),
                std::ptr::null(),
                REPLACEFILE_WRITE_THROUGH,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        resultat(ok)
    }

    fn move_new(&self, temp: &Path, target: &Path) -> std::io::Result<()> {
        let source = large(temp)?;
        let cible = large(target)?;
        // SAFETY: deux chaînes larges terminées par un zéro, vivantes pour
        // la durée de l'appel.
        let ok = unsafe {
            MoveFileExW(
                source.as_ptr(),
                cible.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        resultat(ok)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        let source = large(from)?;
        let cible = large(to)?;
        // SAFETY: idem. `MOVEFILE_REPLACE_EXISTING` est **absent** : ce
        // renommage ne doit jamais recouvrir un fichier existant.
        let ok = unsafe { MoveFileExW(source.as_ptr(), cible.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        resultat(ok)
    }

    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        std::fs::remove_file(path)
    }

    fn create_dir_all(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)
    }

    fn list_dir(&self, dir: &Path) -> std::io::Result<Vec<String>> {
        let mut noms = Vec::new();
        for entree in std::fs::read_dir(dir)? {
            let entree = entree?;
            if entree.file_type()?.is_file() {
                if let Some(nom) = entree.file_name().to_str() {
                    noms.push(nom.to_owned());
                }
            }
        }
        Ok(noms)
    }

    fn flush_dir(&self, dir: &Path) -> std::io::Result<()> {
        let chemin = large(dir)?;
        // SAFETY: chaîne large terminée par un zéro.
        // `FILE_FLAG_BACKUP_SEMANTICS` est requis pour obtenir un handle sur
        // un répertoire.
        let handle = unsafe {
            CreateFileW(
                chemin.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `handle` est valide et nous en sommes propriétaires
        // jusqu'à `CloseHandle`.
        let ok = unsafe { FlushFileBuffers(handle) };
        // SAFETY: même handle, fermé exactement une fois.
        unsafe { CloseHandle(handle) };
        resultat(ok)
    }
}
```

> **Point resté ouvert, à ne pas transformer en certitude.** La nécessité stricte du vidage du répertoire parent sous NTFS est donnée par `docs/j2a-spec.md` §10 point 10 comme « confiance moyenne dans la recherche préalable, non revérifiée ». Le pipeline de la tâche 13 appelle donc `flush_dir` en **meilleur effort** : son échec est journalisé et n'interrompt jamais un enregistrement.

- [ ] **Step 5: Écrire `fs/faulty.rs`**

```rust
//! Système de fichiers à panne injectée, pour les tests.
//!
//! **Ce type n'est jamais construit par le binaire de l'agent.** Il vit dans
//! la bibliothèque plutôt que dans un module de test parce que les tests
//! d'intégration, qui compilent contre la crate comme un consommateur
//! extérieur, en ont besoin.
//!
//! Il **enveloppe** [`Win32Fs`](super::win32::Win32Fs) : les fichiers sont
//! réellement créés, réellement écrits, réellement remplacés. La seule chose
//! qu'il ajoute est de faire échouer un appel nommé. Un double qui
//! simulerait le système de fichiers ne prouverait rien de l'ordre réel des
//! appels Win32, qui est exactement ce sur quoi repose la garantie
//! (`docs/j2a-spec.md` §8.1).

use std::path::Path;
use std::sync::{Arc, Mutex};

use super::win32::Win32Fs;
use super::{FaultPoint, VaultFile, VaultFs};

#[derive(Debug, Default)]
struct Pannes {
    prochaine: Option<FaultPoint>,
    tronquer: Option<usize>,
}

/// Système de fichiers réel, avec une panne injectable.
#[derive(Debug, Default)]
pub struct FaultyFs {
    reel: Win32Fs,
    pannes: Arc<Mutex<Pannes>>,
}

impl FaultyFs {
    /// Crée un système de fichiers sans panne armée.
    pub fn new() -> Self {
        Self::default()
    }

    /// Arme une panne : le **prochain** appel correspondant échouera, une
    /// seule fois.
    pub fn fail_next(&self, point: FaultPoint) {
        if let Ok(mut p) = self.pannes.lock() {
            p.prochaine = Some(point);
        }
    }

    /// Arme une troncature : la prochaine écriture n'écrira que les
    /// `octets` premiers octets, et rendra malgré tout un succès. Modélise
    /// une coupure au milieu de l'étape 2.
    pub fn truncate_next_write(&self, octets: usize) {
        if let Ok(mut p) = self.pannes.lock() {
            p.tronquer = Some(octets);
        }
    }

    /// Désarme tout.
    pub fn clear(&self) {
        if let Ok(mut p) = self.pannes.lock() {
            p.prochaine = None;
            p.tronquer = None;
        }
    }

    fn declenche(&self, point: FaultPoint) -> Option<std::io::Error> {
        let mut p = self.pannes.lock().ok()?;
        if p.prochaine == Some(point) {
            p.prochaine = None;
            return Some(std::io::Error::other(format!("panne injectée : {point:?}")));
        }
        None
    }
}

struct FaultyFile {
    reel: Box<dyn VaultFile>,
    pannes: Arc<Mutex<Pannes>>,
}

impl FaultyFile {
    fn declenche(&self, point: FaultPoint) -> Option<std::io::Error> {
        let mut p = self.pannes.lock().ok()?;
        if p.prochaine == Some(point) {
            p.prochaine = None;
            return Some(std::io::Error::other(format!("panne injectée : {point:?}")));
        }
        None
    }
}

impl VaultFile for FaultyFile {
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::Write) {
            return Err(e);
        }
        let tronquer = self.pannes.lock().ok().and_then(|mut p| p.tronquer.take());
        match tronquer {
            Some(n) => self.reel.write_all(&bytes[..n.min(bytes.len())]),
            None => self.reel.write_all(bytes),
        }
    }

    fn flush_buffers(&mut self) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::Flush) {
            return Err(e);
        }
        self.reel.flush_buffers()
    }

    fn close(self: Box<Self>) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::Close) {
            return Err(e);
        }
        self.reel.close()
    }
}

impl VaultFs for FaultyFs {
    fn create_new(&self, path: &Path) -> std::io::Result<Box<dyn VaultFile>> {
        if let Some(e) = self.declenche(FaultPoint::CreateNew) {
            return Err(e);
        }
        Ok(Box::new(FaultyFile {
            reel: self.reel.create_new(path)?,
            pannes: Arc::clone(&self.pannes),
        }))
    }

    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        if let Some(e) = self.declenche(FaultPoint::Read) {
            return Err(e);
        }
        self.reel.read(path)
    }

    fn exists(&self, path: &Path) -> bool {
        self.reel.exists(path)
    }

    fn copy(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::Copy) {
            return Err(e);
        }
        self.reel.copy(from, to)
    }

    fn replace(&self, temp: &Path, target: &Path) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::Replace) {
            return Err(e);
        }
        self.reel.replace(temp, target)
    }

    fn move_new(&self, temp: &Path, target: &Path) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::MoveNew) {
            return Err(e);
        }
        self.reel.move_new(temp, target)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::Rename) {
            return Err(e);
        }
        self.reel.rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::RemoveFile) {
            return Err(e);
        }
        self.reel.remove_file(path)
    }

    fn create_dir_all(&self, dir: &Path) -> std::io::Result<()> {
        self.reel.create_dir_all(dir)
    }

    fn list_dir(&self, dir: &Path) -> std::io::Result<Vec<String>> {
        self.reel.list_dir(dir)
    }

    fn flush_dir(&self, dir: &Path) -> std::io::Result<()> {
        if let Some(e) = self.declenche(FaultPoint::FlushDir) {
            return Err(e);
        }
        self.reel.flush_dir(dir)
    }
}
```

- [ ] **Step 6: Déclarer le module**

Dans `crates/sidvault-agent/src/lib.rs`, ajouter :

```rust
pub mod fs;

pub use fs::{FaultPoint, VaultFile, VaultFs};
```

- [ ] **Step 7: Vérifier**

Run: `cargo test -p sidvault-agent`
Expected: PASS, 23 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault-agent/ Cargo.toml
git commit -m "feat(agent): add the atomic-write seam with named fault points

A correct atomic write has three distinct durability steps, and
conflating two of them is the common mistake: flushing the temporary
file's own buffers, making the rename durable, and making the parent
directory entry durable. Neither ReplaceFileW nor MoveFileExW does the
first on the caller's behalf, so each step is a named trait call here
and can be failed individually under test.

ReplaceFileW is used for updates because it is designed for a
destination momentarily held by an antivirus or an indexer, where
MoveFileExW would need every open handle to allow FILE_SHARE_DELETE.
Its backup-file argument stays null so that a critical write never
depends on the health of the backups directory.

The faulty filesystem wraps the real Win32 one instead of simulating a
filesystem: a double that models nothing of the real call order would
prove nothing about the guarantee, which is entirely about that order."
```

---

### Task 9: `sidvault-agent` — arborescence, horodatage et balayage des orphelins

**Files:**
- Create: `crates/sidvault-agent/src/paths.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6, 8) : `clock::format_compact_utc`, `VaultFs`, `Journal`.
- Produces :
  - `pub struct VaultPaths` avec `new(root: PathBuf)`, `from_environment() -> std::io::Result<Self>`, `root()`, `vault()`, `backups_dir()`, `config()`, `state()`, `machine_sealed()`, `suspend_flag()`, `temp(suffixe: &str)`, `conflict(horodatage: &str)`, `backup(horodatage: &str, generation: u32)`.
  - `pub const TEMP_PREFIX: &str = "vault.svault.tmp.";`
  - `pub const CONFLICT_PREFIX: &str = "vault.svault.conflict-";`
  - `pub const BACKUP_PREFIX: &str = "vault-";`
  - `pub const BACKUP_SUFFIX: &str = ".svault";`
  - `pub fn is_orphan_temp(file_name: &str) -> bool`
  - `pub fn random_temp_suffix() -> String`
  - `pub fn sweep_orphan_temps(fs: &dyn VaultFs, paths: &VaultPaths, journal: &Journal) -> usize`

**Ce que cette tâche ne fait pas :**
- Elle ne supprime **jamais** un fichier de conflit. Le balayage des orphelins ne retient **que** le motif `vault.svault.tmp.*` ; un `vault.svault.conflict-*` n'est pas un orphelin mais un changement en attente, et l'agent ne détruit que ce qu'il a produit et qu'il sait pouvoir détruire sans perte.
- Elle ne supprime jamais un nom étranger, quel qu'il soit.
- Elle ne crée aucun répertoire : c'est le pipeline d'écriture qui crée `backups\` au moment d'y écrire.
- Elle ne lit pas `%APPDATA%`. Le choix de `%LOCALAPPDATA%` n'est pas cosmétique : `%APPDATA%` est répliqué par les profils itinérants Active Directory et par la redirection de dossiers en entreprise, ce qui ferait vivre chaque coffre professionnel dans un dossier synchronisé — exactement la situation à deux écrivains que le contrôle de concurrence optimiste du §2.4 existe pour rattraper après coup.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/paths.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::fs::win32::Win32Fs;
    use std::sync::Arc;

    fn chemins(racine: &std::path::Path) -> VaultPaths {
        VaultPaths::new(racine.to_path_buf())
    }

    #[test]
    fn les_noms_de_fichiers_sont_ceux_de_la_specification() {
        let p = chemins(std::path::Path::new("C:\\r"));
        assert!(p.vault().ends_with("vault.svault"));
        assert!(p.backups_dir().ends_with("backups"));
        assert!(p.config().ends_with("config.toml"));
        assert!(p.state().ends_with("state.toml"));
        assert!(p.machine_sealed().ends_with("machine.sealed"));
        assert!(p.suspend_flag().ends_with("suspend.inflight"));
        assert!(p.temp("00ff").ends_with("vault.svault.tmp.00ff"));
        assert!(p
            .conflict("20260817T101530Z")
            .ends_with("vault.svault.conflict-20260817T101530Z"));
        assert!(p
            .backup("20260817T101530Z", 12)
            .ends_with("vault-20260817T101530Z-g12.svault"));
    }

    #[test]
    fn le_balayage_ne_retient_que_le_motif_exact() {
        assert!(is_orphan_temp("vault.svault.tmp.a1b2c3d4e5f60718"));
        assert!(is_orphan_temp("vault.svault.tmp."));

        // Le fichier de conflit n'est **pas** un orphelin : c'est un
        // changement en attente, que rien ne doit nettoyer (§2.1, §2.4).
        assert!(!is_orphan_temp("vault.svault.conflict-20260817T101530Z"));
        assert!(!is_orphan_temp("vault.svault"));
        assert!(!is_orphan_temp("vault-20260817T101530Z-g1.svault"));
        assert!(!is_orphan_temp("config.toml"));
        assert!(!is_orphan_temp("state.toml"));
        assert!(!is_orphan_temp("machine.sealed"));
        assert!(!is_orphan_temp("suspend.inflight"));
        assert!(!is_orphan_temp("notes-de-l-utilisateur.txt"));
        assert!(!is_orphan_temp(""));
    }

    #[test]
    fn le_balayage_supprime_les_temporaires_et_rien_d_autre() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let p = chemins(dir.path());
        let horloge = Arc::new(TestClock::new(0));
        let (journal, _) = crate::journal::Journal::captured(horloge);

        for nom in [
            "vault.svault.tmp.0001",
            "vault.svault.tmp.0002",
            "vault.svault",
            "vault.svault.conflict-20260817T101530Z",
            "config.toml",
            "un-fichier-de-l-utilisateur.txt",
        ] {
            let mut f = fs.create_new(&dir.path().join(nom)).unwrap();
            f.write_all(b"x").unwrap();
            f.close().unwrap();
        }

        assert_eq!(sweep_orphan_temps(&fs, &p, &journal), 2);
        let mut restants = fs.list_dir(dir.path()).unwrap();
        restants.sort();
        assert_eq!(
            restants,
            vec![
                "config.toml".to_owned(),
                "un-fichier-de-l-utilisateur.txt".to_owned(),
                "vault.svault".to_owned(),
                "vault.svault.conflict-20260817T101530Z".to_owned(),
            ]
        );
    }

    #[test]
    fn le_balayage_sur_un_repertoire_absent_ne_supprime_rien_et_ne_panique_pas() {
        let dir = tempfile::tempdir().unwrap();
        let p = chemins(&dir.path().join("inexistant"));
        let horloge = Arc::new(TestClock::new(0));
        let (journal, _) = crate::journal::Journal::captured(horloge);
        assert_eq!(sweep_orphan_temps(&Win32Fs, &p, &journal), 0);
    }

    #[test]
    fn le_suffixe_temporaire_est_aleatoire_et_hexadecimal() {
        let a = random_temp_suffix();
        let b = random_temp_suffix();
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(a, b);
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent paths`
Expected: FAIL à la compilation — module `paths` introuvable.

- [ ] **Step 3: Écrire `paths.rs`**

```rust
//! Arborescence du coffre et balayage des orphelins.
//!
//! Racine : `%LOCALAPPDATA%\SidVault\`. Un coffre par profil Windows, à un
//! chemin **fixe** : aucun message du protocole ne porte de chemin entrant,
//! donc aucun client ne peut désigner à l'agent un fichier à ouvrir, à
//! écrire ou à restaurer (`docs/j2a-spec.md` §2.1).
//!
//! **Pourquoi `%LOCALAPPDATA%` et non `%APPDATA%`.** `%APPDATA%` est
//! répliqué par les profils itinérants Active Directory et par la
//! redirection de dossiers en entreprise. Y placer le coffre ferait vivre,
//! pour une catégorie entière d'utilisateurs professionnels, chaque coffre
//! dans un dossier synchronisé — non comme un cas limite choisi par
//! l'utilisateur, mais comme la conséquence mécanique du placement.
//!
//! **Conséquence à ne pas laisser implicite :** `%LOCALAPPDATA%` n'est
//! couvert par aucune synchronisation, ce qui écarte le scénario à deux
//! écrivains, mais signifie aussi que la perte de la machine perd le coffre.
//! La rotation des sauvegardes vit sur le même volume et disparaît avec lui.
//! Sauvegarder `vault.svault` hors de cette machine est une démarche que
//! l'utilisateur doit entreprendre lui-même ; l'outil ne le fait pas à sa
//! place, par construction.

use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use sidvault_core::rng::{random_array, OsRng};

use crate::fs::VaultFs;
use crate::journal::Journal;

/// Préfixe des temporaires d'écriture atomique.
pub const TEMP_PREFIX: &str = "vault.svault.tmp.";

/// Préfixe des fichiers de conflit. **Jamais un orphelin.**
pub const CONFLICT_PREFIX: &str = "vault.svault.conflict-";

/// Préfixe des sauvegardes.
pub const BACKUP_PREFIX: &str = "vault-";

/// Suffixe des sauvegardes.
pub const BACKUP_SUFFIX: &str = ".svault";

/// Chemins de l'arborescence du coffre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPaths {
    racine: PathBuf,
}

impl VaultPaths {
    /// Chemins sous la racine donnée. Les tests s'en servent avec un
    /// répertoire temporaire.
    pub fn new(racine: PathBuf) -> Self {
        Self { racine }
    }

    /// Chemins sous `%LOCALAPPDATA%\SidVault\`.
    pub fn from_environment() -> std::io::Result<Self> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "la variable d'environnement LOCALAPPDATA est absente",
            )
        })?;
        Ok(Self::new(PathBuf::from(base).join("SidVault")))
    }

    /// Racine.
    pub fn root(&self) -> &Path {
        &self.racine
    }

    /// Le coffre.
    pub fn vault(&self) -> PathBuf {
        self.racine.join("vault.svault")
    }

    /// Répertoire de rotation des sauvegardes.
    pub fn backups_dir(&self) -> PathBuf {
        self.racine.join("backups")
    }

    /// Réglages non secrets.
    pub fn config(&self) -> PathBuf {
        self.racine.join("config.toml")
    }

    /// Dernière génération vue et compteur d'échecs.
    pub fn state(&self) -> PathBuf {
        self.racine.join("state.toml")
    }

    /// Secret de machine scellé — artefact **J2b**. Nommé ici pour que le
    /// balayage sache qu'il existe et n'y touche jamais. Il ne passe jamais
    /// par le pipeline d'écriture du coffre et n'est jamais copié dans
    /// `backups\`.
    pub fn machine_sealed(&self) -> PathBuf {
        self.racine.join("machine.sealed")
    }

    /// Drapeau écrit au début du traitement d'une suspension et effacé à la
    /// toute fin. Sa présence au démarrage suivant signale que le traitement
    /// n'a pas fini — preuve indirecte, jamais définitive (§3.4).
    pub fn suspend_flag(&self) -> PathBuf {
        self.racine.join("suspend.inflight")
    }

    /// Temporaire d'écriture atomique.
    pub fn temp(&self, suffixe: &str) -> PathBuf {
        self.racine.join(format!("{TEMP_PREFIX}{suffixe}"))
    }

    /// Fichier de conflit, chiffré comme le coffre, jamais dans `backups\`.
    pub fn conflict(&self, horodatage: &str) -> PathBuf {
        self.racine.join(format!("{CONFLICT_PREFIX}{horodatage}"))
    }

    /// Copie de rotation. Le suffixe de génération est un confort de lecture
    /// et un index rapide, **jamais une source de vérité** : au moment de
    /// restaurer, la génération est relue dans l'en-tête du fichier.
    pub fn backup(&self, horodatage: &str, generation: u32) -> PathBuf {
        self.backups_dir()
            .join(format!("{BACKUP_PREFIX}{horodatage}-g{generation}{BACKUP_SUFFIX}"))
    }
}

/// Ce nom de fichier est-il un temporaire orphelin ?
///
/// La comparaison est un préfixe **exact**, et c'est ce qui garantit
/// qu'elle ne rencontre jamais `vault.svault.conflict-...` : les deux
/// préfixes diffèrent dès le caractère qui suit `vault.svault.`.
pub fn is_orphan_temp(file_name: &str) -> bool {
    file_name.starts_with(TEMP_PREFIX)
}

/// Suffixe aléatoire d'un temporaire : seize caractères hexadécimaux.
pub fn random_temp_suffix() -> String {
    let octets: [u8; 8] = random_array(&mut OsRng);
    HEXLOWER.encode(&octets)
}

/// Supprime les temporaires laissés par un arrêt brutal.
///
/// Rend le nombre de fichiers supprimés. **Meilleur effort** : un échec est
/// journalisé et n'empêche jamais le démarrage. Un répertoire absent n'est
/// pas une erreur — c'est le premier lancement.
pub fn sweep_orphan_temps(fs: &dyn VaultFs, paths: &VaultPaths, journal: &Journal) -> usize {
    let noms = match fs.list_dir(paths.root()) {
        Ok(noms) => noms,
        Err(_) => return 0,
    };

    let mut supprimes = 0usize;
    for nom in noms {
        if !is_orphan_temp(&nom) {
            continue;
        }
        match fs.remove_file(&paths.root().join(&nom)) {
            Ok(()) => supprimes += 1,
            Err(e) => journal.warn(&format!(
                "temporaire orphelin {nom} non supprimé : {e}"
            )),
        }
    }
    if supprimes > 0 {
        journal.info(&format!("{supprimes} temporaire(s) orphelin(s) supprimé(s)"));
    }
    supprimes
}
```

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-agent/src/lib.rs`, ajouter :

```rust
pub mod paths;

pub use paths::VaultPaths;
```

- [ ] **Step 5: Vérifier**

Run: `cargo test -p sidvault-agent`
Expected: PASS, 28 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): lay out the vault directory and sweep stale temps

The root is %LOCALAPPDATA%, not %APPDATA%: the latter is replicated by
roaming profiles and folder redirection, which would put every
corporate user's vault in a synchronised folder as a mechanical
consequence of the placement rather than as a choice. That is exactly
the two-writer situation the optimistic concurrency check exists to
catch after the fact.

The startup sweep matches vault.svault.tmp.* and nothing else. A
vault.svault.conflict-* file is not an orphan but a pending change,
and the agent destroys only what it produced and knows it can destroy
without loss. A file the user happens to keep in that directory is
never touched.

The layout also names suspend.inflight, which section 3.4 requires but
the file table in section 2.1 does not list."
```

---

### Task 10: `sidvault-agent` — `config.toml` et son lecteur restreint

**Files:**
- Create: `crates/sidvault-agent/src/config.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6, 8, 9) : `VaultFs`, `VaultPaths`, `Journal`.
- Produces :
  - `pub struct AgentConfig { pub idle_timeout_secs: u32, pub pending_creation_timeout_secs: u32, pub clipboard_clear_secs: u32, pub backup_count: u8, pub always_full_lock: bool }` — `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, `Default`.
  - `pub fn parse_config(texte: &str) -> Result<AgentConfig, ConfigError>`
  - `pub fn load_config(fs: &dyn VaultFs, paths: &VaultPaths, journal: &Journal) -> AgentConfig`
  - `pub enum ConfigError { LigneInvalide(usize), CleInconnue(usize), ValeurInvalide(usize), HorsBornes(usize) }`

**Bornes**, littéralement celles du §2.6 : `idle_timeout_secs` dans `[30, 3600]` (défaut 600), `pending_creation_timeout_secs` dans `[60, 900]` (défaut 300), `clipboard_clear_secs` dans `[5, 120]` (défaut 20), `backup_count` dans `[3, 50]` (défaut 10), `always_full_lock` défaut `false`.

**Ce que cette tâche ne fait pas :**
- Elle **ne réécrit jamais** `config.toml`. Un utilisateur qui l'a modifié à la main doit pouvoir le corriger plutôt que le voir disparaître.
- Elle ne **clampe** jamais une valeur hors bornes en silence : une valeur hors bornes rend le fichier invalide, et toute la session retombe sur les valeurs par défaut avec un avertissement. Clamper laisserait croire à un réglage qui n'est pas celui écrit.
- Elle ne bloque **jamais** le démarrage. La configuration est un confort, jamais une condition de démarrage.
- Le lecteur **ne sait pas lire une chaîne de caractères**, et c'est délibéré. Le §2.6 fait de la pauvreté du schéma une propriété de sécurité : « aucun champ `String` ni `Vec<u8>` n'existe », donc aucun secret ne peut y entrer. Un lecteur incapable d'en lire une rend cette propriété vérifiable en cinquante lignes lisibles, plutôt que dépendante d'une revue de schéma. Coût assumé : un TOML valide mais exotique — table en ligne, entier hexadécimal, valeur sur plusieurs lignes — est rejeté et retombe sur les valeurs par défaut avec un avertissement.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/config.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::fs::win32::Win32Fs;
    use std::sync::Arc;

    #[test]
    fn les_defauts_sont_ceux_de_la_specification() {
        let d = AgentConfig::default();
        assert_eq!(d.idle_timeout_secs, 600);
        assert_eq!(d.pending_creation_timeout_secs, 300);
        assert_eq!(d.clipboard_clear_secs, 20);
        assert_eq!(d.backup_count, 10);
        assert!(!d.always_full_lock);
    }

    #[test]
    fn un_fichier_complet_se_lit() {
        let texte = "\
# réglages de SidVault
idle_timeout_secs = 900

pending_creation_timeout_secs = 120
clipboard_clear_secs = 30   # avec commentaire de fin de ligne
backup_count = 5
always_full_lock = true
";
        let c = parse_config(texte).unwrap();
        assert_eq!(c.idle_timeout_secs, 900);
        assert_eq!(c.pending_creation_timeout_secs, 120);
        assert_eq!(c.clipboard_clear_secs, 30);
        assert_eq!(c.backup_count, 5);
        assert!(c.always_full_lock);
    }

    #[test]
    fn un_fichier_partiel_complete_avec_les_defauts() {
        let c = parse_config("backup_count = 3\n").unwrap();
        assert_eq!(c.backup_count, 3);
        assert_eq!(c.idle_timeout_secs, 600);
    }

    #[test]
    fn une_valeur_hors_bornes_invalide_le_fichier() {
        for texte in [
            "idle_timeout_secs = 29\n",
            "idle_timeout_secs = 3601\n",
            "pending_creation_timeout_secs = 59\n",
            "pending_creation_timeout_secs = 901\n",
            "clipboard_clear_secs = 4\n",
            "clipboard_clear_secs = 121\n",
            "backup_count = 2\n",
            "backup_count = 51\n",
        ] {
            assert!(
                matches!(parse_config(texte), Err(ConfigError::HorsBornes(_))),
                "aurait dû être hors bornes : {texte}"
            );
        }
    }

    #[test]
    fn le_lecteur_ne_sait_structurellement_pas_lire_une_chaine() {
        // C'est la propriété de sécurité du §2.6, rendue vérifiable.
        assert!(parse_config("idle_timeout_secs = \"600\"\n").is_err());
        assert!(parse_config("mot_de_passe = \"secret\"\n").is_err());
        assert!(parse_config("[section]\n").is_err());
        assert!(parse_config("a = { b = 1 }\n").is_err());
        assert!(parse_config("idle_timeout_secs = 0x258\n").is_err());
    }

    #[test]
    fn une_cle_inconnue_invalide_le_fichier() {
        assert!(matches!(
            parse_config("delai = 600\n"),
            Err(ConfigError::CleInconnue(1))
        ));
    }

    #[test]
    fn un_pending_superieur_au_delai_ordinaire_est_accepte() {
        // Explicitement autorisé par les bornes, même si cela n'a aucun
        // sens : le forcer exigerait une validation croisée entre deux
        // champs, exactement le genre de règle qu'un fichier édité à la
        // main gère mal (§2.6).
        let c = parse_config("idle_timeout_secs = 30\npending_creation_timeout_secs = 900\n").unwrap();
        assert_eq!(c.pending_creation_timeout_secs, 900);
    }

    #[test]
    fn un_fichier_absent_donne_les_defauts_sans_avertissement() {
        let dir = tempfile::tempdir().unwrap();
        let p = crate::paths::VaultPaths::new(dir.path().to_path_buf());
        let (journal, capture) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        assert_eq!(load_config(&Win32Fs, &p, &journal), AgentConfig::default());
        assert!(capture.lock().unwrap().is_empty());
    }

    #[test]
    fn un_fichier_malforme_avertit_et_ne_reecrit_rien() {
        let dir = tempfile::tempdir().unwrap();
        let p = crate::paths::VaultPaths::new(dir.path().to_path_buf());
        let fs = Win32Fs;
        let mut f = fs.create_new(&p.config()).unwrap();
        f.write_all(b"idle_timeout_secs = beaucoup\n").unwrap();
        f.close().unwrap();

        let (journal, capture) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        assert_eq!(load_config(&fs, &p, &journal), AgentConfig::default());
        let texte = String::from_utf8(capture.lock().unwrap().clone()).unwrap();
        assert!(texte.contains("[AVERT]"), "{texte}");
        // Le fichier de l'utilisateur est intact.
        assert_eq!(fs.read(&p.config()).unwrap(), b"idle_timeout_secs = beaucoup\n");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent config`
Expected: FAIL à la compilation — module `config` introuvable.

- [ ] **Step 3: Écrire `config.rs`**

```rust
//! Réglages non secrets de l'agent.
//!
//! Format TOML, cohérent avec l'engagement de sécurité par conception
//! publique : un utilisateur technique doit pouvoir lire et modifier ses
//! réglages sans outil dédié.
//!
//! **Ce qui empêche structurellement un secret d'y entrer** : le schéma ne
//! contient que des entiers bornés et des booléens, et le lecteur ci-dessous
//! ne sait pas lire autre chose. Toute extension future y introduisant une
//! chaîne doit être un signal d'alerte en revue de code, au même titre
//! qu'une nouvelle dépendance cryptographique (`docs/j2a-spec.md` §2.6).

use crate::fs::VaultFs;
use crate::journal::Journal;
use crate::paths::VaultPaths;

/// Réglages de l'agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentConfig {
    /// Délai d'inactivité en état déverrouillé, en secondes. `[30, 3600]`.
    pub idle_timeout_secs: u32,
    /// Délai d'inactivité propre à l'état `Création en attente`, en
    /// secondes. `[60, 900]`. Plus court que le délai ordinaire parce que
    /// l'utilisateur n'y travaille pas : il est debout devant une invite de
    /// confirmation, en train de transcrire une clé sur du papier.
    pub pending_creation_timeout_secs: u32,
    /// Délai d'effacement du presse-papiers, en secondes. `[5, 120]`.
    pub clipboard_clear_secs: u32,
    /// Nombre de sauvegardes conservées. `[3, 50]`.
    pub backup_count: u8,
    /// Force le verrouillage complet sur **tous** les déclencheurs. Aucun
    /// effet sur la sécurité, seulement sur le confort d'un profil
    /// particulièrement prudent.
    pub always_full_lock: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 600,
            pending_creation_timeout_secs: 300,
            clipboard_clear_secs: 20,
            backup_count: 10,
            always_full_lock: false,
        }
    }
}

/// Raison pour laquelle un fichier de configuration est refusé.
///
/// Chaque variante porte le numéro de ligne, à partir de 1 : c'est la seule
/// chose qui rend l'avertissement actionnable pour qui a édité le fichier à
/// la main.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// La ligne n'est ni vide, ni un commentaire, ni `clé = valeur`.
    #[error("ligne {0} : forme attendue « clé = valeur »")]
    LigneInvalide(usize),
    /// Clé absente du schéma.
    #[error("ligne {0} : clé inconnue")]
    CleInconnue(usize),
    /// Valeur qui n'est ni un entier décimal ni un booléen.
    #[error("ligne {0} : seuls un entier décimal ou true/false sont acceptés")]
    ValeurInvalide(usize),
    /// Valeur hors des bornes admises.
    #[error("ligne {0} : valeur hors des bornes admises")]
    HorsBornes(usize),
}

/// Analyse le contenu d'un `config.toml`.
///
/// Sous-ensemble strict de TOML : lignes vides, commentaires `#`, et
/// `clé = entier` ou `clé = true|false`. Tout le reste est refusé, y
/// compris ce qu'un analyseur TOML complet accepterait.
pub fn parse_config(texte: &str) -> Result<AgentConfig, ConfigError> {
    let mut config = AgentConfig::default();

    for (index, ligne_brute) in texte.lines().enumerate() {
        let numero = index + 1;

        // Le commentaire court jusqu'à la fin de ligne. Aucune chaîne
        // n'existant dans ce schéma, un `#` ne peut jamais être à
        // l'intérieur d'une valeur.
        let ligne = match ligne_brute.split_once('#') {
            Some((avant, _)) => avant,
            None => ligne_brute,
        }
        .trim();

        if ligne.is_empty() {
            continue;
        }

        let (cle, valeur) = ligne
            .split_once('=')
            .ok_or(ConfigError::LigneInvalide(numero))?;
        let cle = cle.trim();
        let valeur = valeur.trim();

        if valeur.is_empty() {
            return Err(ConfigError::ValeurInvalide(numero));
        }

        match cle {
            "idle_timeout_secs" => {
                let v = entier(valeur, numero)?;
                verifier(v, 30, 3600, numero)?;
                config.idle_timeout_secs = v;
            }
            "pending_creation_timeout_secs" => {
                let v = entier(valeur, numero)?;
                verifier(v, 60, 900, numero)?;
                config.pending_creation_timeout_secs = v;
            }
            "clipboard_clear_secs" => {
                let v = entier(valeur, numero)?;
                verifier(v, 5, 120, numero)?;
                config.clipboard_clear_secs = v;
            }
            "backup_count" => {
                let v = entier(valeur, numero)?;
                verifier(v, 3, 50, numero)?;
                config.backup_count = v as u8;
            }
            "always_full_lock" => {
                config.always_full_lock = match valeur {
                    "true" => true,
                    "false" => false,
                    _ => return Err(ConfigError::ValeurInvalide(numero)),
                };
            }
            _ => return Err(ConfigError::CleInconnue(numero)),
        }
    }

    Ok(config)
}

/// N'accepte qu'un entier **décimal**, sans signe, sans séparateur, sans
/// préfixe de base. `0x258` est refusé : c'est du TOML valide, ce n'est pas
/// ce que ce schéma accepte.
fn entier(valeur: &str, numero: usize) -> Result<u32, ConfigError> {
    if valeur.is_empty() || !valeur.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::ValeurInvalide(numero));
    }
    valeur.parse::<u32>().map_err(|_| ConfigError::ValeurInvalide(numero))
}

fn verifier(valeur: u32, min: u32, max: u32, numero: usize) -> Result<(), ConfigError> {
    if (min..=max).contains(&valeur) {
        Ok(())
    } else {
        Err(ConfigError::HorsBornes(numero))
    }
}

/// Charge la configuration, ou les valeurs par défaut.
///
/// Fichier absent → valeurs par défaut, **sans avertissement** : c'est le
/// cas normal du premier lancement. Fichier illisible ou malformé →
/// avertissement journalisé, valeurs par défaut pour la session, et **le
/// fichier n'est jamais réécrit**.
pub fn load_config(fs: &dyn VaultFs, paths: &VaultPaths, journal: &Journal) -> AgentConfig {
    let chemin = paths.config();
    if !fs.exists(&chemin) {
        return AgentConfig::default();
    }

    let octets = match fs.read(&chemin) {
        Ok(o) => o,
        Err(e) => {
            journal.warn(&format!("config.toml illisible ({e}) : valeurs par défaut"));
            return AgentConfig::default();
        }
    };

    let texte = match String::from_utf8(octets) {
        Ok(t) => t,
        Err(_) => {
            journal.warn("config.toml n'est pas de l'UTF-8 : valeurs par défaut");
            return AgentConfig::default();
        }
    };

    match parse_config(&texte) {
        Ok(c) => c,
        Err(e) => {
            journal.warn(&format!("config.toml refusé ({e}) : valeurs par défaut pour cette session ; le fichier n'est pas modifié"));
            AgentConfig::default()
        }
    }
}
```

- [ ] **Step 4: Déclarer le module et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod config;` et `pub use config::AgentConfig;`.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 37 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): read config.toml with a deliberately poor reader

The schema holds only bounded integers and booleans, and the
specification makes that poverty a security property: there is nowhere
for a secret to live. A reader that structurally cannot parse a string
turns that property into something a reviewer can check in fifty
readable lines instead of something that depends on schema review.

An out-of-range value invalidates the whole file rather than being
clamped: clamping would leave the user believing a setting is in
effect that is not the one written. The file is never rewritten, so
someone who edited it by hand can fix it instead of watching it
disappear, and a bad config never blocks startup."
```

---

### Task 11: `sidvault-agent` — `state.toml` et temporisation exponentielle

**Files:**
- Create: `crates/sidvault-agent/src/persisted.rs`
- Modify: `crates/sidvault-agent/src/paths.rs` (préfixe du temporaire d'état, balayage)
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6, 8, 9) : `Clock`, `VaultFs`, `VaultPaths`, `Journal`, `random_temp_suffix`.
- Produces :
  - `pub struct PersistedState { pub last_seen_generation: u32, pub consecutive_failures: u32, pub last_failure_unix_ms: i64 }` — `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, `Default`.
  - `pub const BACKOFF_BASE_MS: u64 = 1_000;`
  - `pub const BACKOFF_CAP_MS: u64 = 60_000;`
  - `pub fn backoff_delay_ms(consecutive_failures: u32) -> u64`
  - `pub fn remaining_backoff_ms(state: &PersistedState, now_unix_ms: i64) -> u64`
  - `pub fn load_state(fs: &dyn VaultFs, paths: &VaultPaths, journal: &Journal) -> PersistedState`
  - `pub fn save_state(fs: &dyn VaultFs, paths: &VaultPaths, state: &PersistedState) -> std::io::Result<()>`
  - dans `paths.rs` : `pub const STATE_TEMP_PREFIX: &str = "state.toml.tmp.";` et `is_orphan_temp` étendu.

**Ce que cette tâche ne fait pas :**
- Elle n'applique pas la temporisation : elle la **calcule**. C'est le traitement de `Unlock` (tâche 21) qui refuse avant toute dérivation Argon2id, jamais après un calcul inutile.
- Elle ne bloque **jamais** définitivement. Le plafond existe précisément parce qu'un blocage permanent est exclu : sans lui, une progression non bornée *devient* un blocage de fait après quelques dizaines de tentatives.
- Elle n'efface pas le compteur d'échecs au verrouillage : il doit survivre au verrouillage **et** au redémarrage.
- Elle ne prétend pas défendre contre un accès disque direct. Ce que gagne un attaquant capable de supprimer `state.toml` est exactement le retour à zéro du compteur, rien de plus, et c'est une conséquence acceptée : cette temporisation défend contre l'automatisation d'essais *via le canal légitime*, et c'est Argon2id qui est la vraie défense ailleurs.

**Base et plafond.** Le §10 point 2 les laisse au plan. Retenus : `base = 1 000 ms`, `plafond = 60 000 ms`, donc `d(n) = min(1000 × 2^(n-1), 60000)` et `d(0) = 0`. Le plafond est atteint dès le septième échec consécutif.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/persisted.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::fs::faulty::FaultyFs;
    use crate::fs::win32::Win32Fs;
    use crate::fs::FaultPoint;
    use std::sync::Arc;

    #[test]
    fn la_progression_est_exponentielle_puis_plafonne() {
        assert_eq!(backoff_delay_ms(0), 0);
        assert_eq!(backoff_delay_ms(1), 1_000);
        assert_eq!(backoff_delay_ms(2), 2_000);
        assert_eq!(backoff_delay_ms(3), 4_000);
        assert_eq!(backoff_delay_ms(7), 60_000);
        assert_eq!(backoff_delay_ms(8), 60_000);
        assert_eq!(backoff_delay_ms(u32::MAX), 60_000);
    }

    #[test]
    fn le_delai_restant_decroit_puis_s_annule() {
        let etat = PersistedState {
            last_seen_generation: 0,
            consecutive_failures: 3,
            last_failure_unix_ms: 1_000_000,
        };
        assert_eq!(remaining_backoff_ms(&etat, 1_000_000), 4_000);
        assert_eq!(remaining_backoff_ms(&etat, 1_001_000), 3_000);
        assert_eq!(remaining_backoff_ms(&etat, 1_004_000), 0);
        assert_eq!(remaining_backoff_ms(&etat, 1_999_999), 0);
    }

    #[test]
    fn reculer_l_horloge_ne_raccourcit_jamais_l_attente() {
        // Un `now` antérieur au dernier échec ne doit pas produire un délai
        // restant négatif — ni, une fois converti, un délai gigantesque.
        let etat = PersistedState {
            last_seen_generation: 0,
            consecutive_failures: 3,
            last_failure_unix_ms: 1_000_000,
        };
        assert_eq!(remaining_backoff_ms(&etat, 0), 4_000);
        assert_eq!(remaining_backoff_ms(&etat, i64::MIN), 4_000);
    }

    #[test]
    fn l_etat_fait_un_aller_retour_par_le_disque() {
        let dir = tempfile::tempdir().unwrap();
        let p = crate::paths::VaultPaths::new(dir.path().to_path_buf());
        let fs = Win32Fs;
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));

        let etat = PersistedState {
            last_seen_generation: 12,
            consecutive_failures: 4,
            last_failure_unix_ms: 1_787_048_130_000,
        };
        save_state(&fs, &p, &etat).unwrap();
        assert_eq!(load_state(&fs, &p, &journal), etat);
    }

    #[test]
    fn un_etat_absent_ou_corrompu_est_neutre_et_ne_bloque_jamais() {
        let dir = tempfile::tempdir().unwrap();
        let p = crate::paths::VaultPaths::new(dir.path().to_path_buf());
        let fs = Win32Fs;
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));

        assert_eq!(load_state(&fs, &p, &journal), PersistedState::default());

        let mut f = fs.create_new(&p.state()).unwrap();
        f.write_all(b"n'importe quoi = <<<\n").unwrap();
        f.close().unwrap();
        let relu = load_state(&fs, &p, &journal);
        assert_eq!(relu, PersistedState::default());
        assert_eq!(remaining_backoff_ms(&relu, 0), 0);
    }

    #[test]
    fn une_panne_pendant_l_ecriture_laisse_la_valeur_confirmee() {
        // P13 : jamais inférieur à la dernière valeur confirmée, jamais
        // supérieur à la valeur voulue.
        let dir = tempfile::tempdir().unwrap();
        let p = crate::paths::VaultPaths::new(dir.path().to_path_buf());
        let fs = FaultyFs::new();
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));

        let confirme = PersistedState {
            last_seen_generation: 7,
            consecutive_failures: 2,
            last_failure_unix_ms: 500,
        };
        save_state(&fs, &p, &confirme).unwrap();

        let voulu = PersistedState {
            last_seen_generation: 8,
            consecutive_failures: 3,
            last_failure_unix_ms: 900,
        };
        for point in [
            FaultPoint::CreateNew,
            FaultPoint::Write,
            FaultPoint::Flush,
            FaultPoint::Close,
            FaultPoint::MoveNew,
        ] {
            fs.fail_next(point);
            let _ = save_state(&fs, &p, &voulu);
            let relu = load_state(&fs, &p, &journal);
            assert!(
                relu == confirme || relu == voulu,
                "panne en {point:?} : état ni confirmé ni voulu : {relu:?}"
            );
        }
    }

    #[test]
    fn le_temporaire_d_etat_est_balaye_au_demarrage() {
        assert!(crate::paths::is_orphan_temp("state.toml.tmp.00ff"));
        assert!(!crate::paths::is_orphan_temp("state.toml"));
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent persisted`
Expected: FAIL à la compilation — module `persisted` introuvable.

- [ ] **Step 3: Étendre `paths.rs`**

Ajouter la constante et étendre la fonction, en gardant le commentaire existant :

```rust
/// Préfixe du temporaire d'écriture de `state.toml`.
pub const STATE_TEMP_PREFIX: &str = "state.toml.tmp.";
```

et remplacer le corps de `is_orphan_temp` par :

```rust
pub fn is_orphan_temp(file_name: &str) -> bool {
    file_name.starts_with(TEMP_PREFIX) || file_name.starts_with(STATE_TEMP_PREFIX)
}
```

Les deux préfixes restent des préfixes **exacts**, et ni l'un ni l'autre ne peut rencontrer `vault.svault.conflict-` ou `state.toml` lui-même.

- [ ] **Step 4: Écrire `persisted.rs`**

```rust
//! État persisté à côté du coffre, et temporisation exponentielle.
//!
//! Un seul fichier plutôt que deux : `last_seen_generation` et le compteur
//! d'échecs ont la même durée de vie, la même sensibilité — aucune — et le
//! même besoin d'écriture atomique. Multiplier les petits fichiers annexes
//! multiplierait les chemins d'écriture à faire juste (`docs/j2a-spec.md`
//! §2.6).
//!
//! **Ce fichier est aussi attaquable que le coffre qu'il est censé
//! contredire** : il est écrit par le même processus, avec les mêmes droits.
//! Il protège contre la restauration accidentelle et contre un malware qui
//! l'ignore, pas contre un attaquant qui le vise (`docs/design.md` §4.6).

use crate::fs::VaultFs;
use crate::journal::Journal;
use crate::paths::{VaultPaths, STATE_TEMP_PREFIX};

/// Base de la progression exponentielle, en millisecondes.
pub const BACKOFF_BASE_MS: u64 = 1_000;

/// Plafond de la progression, en millisecondes.
///
/// Il existe **parce qu'un blocage permanent est exclu** : sans lui, une
/// progression non bornée devient un blocage de fait après quelques dizaines
/// de tentatives, et un verrouillage permanent ne ferait que priver
/// l'utilisateur de ses propres mots de passe (`docs/design.md` §8).
pub const BACKOFF_CAP_MS: u64 = 60_000;

/// État persisté.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PersistedState {
    /// Dernière génération lue avec succès dans l'en-tête d'un coffre
    /// valide. Sert à avertir d'un retour en arrière.
    pub last_seen_generation: u32,
    /// Échecs de déverrouillage consécutifs depuis le dernier succès.
    pub consecutive_failures: u32,
    /// Instant Unix du dernier échec, en millisecondes.
    pub last_failure_unix_ms: i64,
}

/// Délai à respecter après `consecutive_failures` échecs consécutifs.
///
/// `d(n) = min(base × 2^(n-1), plafond)`, et `d(0) = 0`.
pub fn backoff_delay_ms(consecutive_failures: u32) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    // `checked_shl` puis saturation : 2^(n-1) déborde dès n = 65, et un
    // débordement silencieux ferait retomber le délai à zéro — exactement
    // l'inverse de ce que ce compteur existe pour produire.
    let facteur = 1u64.checked_shl(consecutive_failures - 1).unwrap_or(u64::MAX);
    BACKOFF_BASE_MS.saturating_mul(facteur).min(BACKOFF_CAP_MS)
}

/// Millisecondes restant à attendre, à l'instant donné.
///
/// Une horloge murale reculée ne raccourcit jamais l'attente : un `now`
/// antérieur au dernier échec est traité comme « aucun temps écoulé ».
pub fn remaining_backoff_ms(state: &PersistedState, now_unix_ms: i64) -> u64 {
    let du = backoff_delay_ms(state.consecutive_failures);
    if du == 0 {
        return 0;
    }
    let ecoule = now_unix_ms
        .checked_sub(state.last_failure_unix_ms)
        .unwrap_or(0)
        .max(0) as u64;
    du.saturating_sub(ecoule)
}

/// Lit `state.toml`.
///
/// Absent → « aucun historique connu ». Corrompu → réinitialisé à l'état
/// neutre. **Ne bloque jamais le déverrouillage**, dans aucun cas.
pub fn load_state(fs: &dyn VaultFs, paths: &VaultPaths, journal: &Journal) -> PersistedState {
    let chemin = paths.state();
    if !fs.exists(&chemin) {
        return PersistedState::default();
    }

    let texte = match fs.read(&chemin).ok().and_then(|o| String::from_utf8(o).ok()) {
        Some(t) => t,
        None => {
            journal.warn("state.toml illisible : historique réinitialisé");
            return PersistedState::default();
        }
    };

    let mut etat = PersistedState::default();
    for ligne in texte.lines() {
        let ligne = match ligne.split_once('#') {
            Some((avant, _)) => avant,
            None => ligne,
        }
        .trim();
        if ligne.is_empty() {
            continue;
        }
        let Some((cle, valeur)) = ligne.split_once('=') else {
            journal.warn("state.toml malformé : historique réinitialisé");
            return PersistedState::default();
        };
        let valeur = valeur.trim();
        match cle.trim() {
            "last_seen_generation" => match valeur.parse::<u32>() {
                Ok(v) => etat.last_seen_generation = v,
                Err(_) => return neutre(journal),
            },
            "consecutive_failures" => match valeur.parse::<u32>() {
                Ok(v) => etat.consecutive_failures = v,
                Err(_) => return neutre(journal),
            },
            "last_failure_unix_ms" => match valeur.parse::<i64>() {
                Ok(v) => etat.last_failure_unix_ms = v,
                Err(_) => return neutre(journal),
            },
            _ => return neutre(journal),
        }
    }
    etat
}

fn neutre(journal: &Journal) -> PersistedState {
    journal.warn("state.toml malformé : historique réinitialisé");
    PersistedState::default()
}

/// Écrit `state.toml` atomiquement.
///
/// Même discipline que le coffre — temporaire, vidage, renommage atomique —
/// parce qu'un `state.toml` tronqué par une coupure ferait perdre le
/// compteur d'échecs et l'avertissement de retour en arrière, silencieusement.
pub fn save_state(
    fs: &dyn VaultFs,
    paths: &VaultPaths,
    state: &PersistedState,
) -> std::io::Result<()> {
    let contenu = format!(
        "last_seen_generation = {}\nconsecutive_failures = {}\nlast_failure_unix_ms = {}\n",
        state.last_seen_generation, state.consecutive_failures, state.last_failure_unix_ms
    );

    fs.create_dir_all(paths.root())?;
    let temporaire = paths
        .root()
        .join(format!("{STATE_TEMP_PREFIX}{}", crate::paths::random_temp_suffix()));

    let mut fichier = fs.create_new(&temporaire)?;
    if let Err(e) = fichier.write_all(contenu.as_bytes()) {
        let _ = fs.remove_file(&temporaire);
        return Err(e);
    }
    if let Err(e) = fichier.flush_buffers() {
        let _ = fs.remove_file(&temporaire);
        return Err(e);
    }
    if let Err(e) = fichier.close() {
        let _ = fs.remove_file(&temporaire);
        return Err(e);
    }

    // `move_new` et non `replace` : `state.toml` peut ne pas exister encore,
    // et `ReplaceFileW` exige que le remplacé existe.
    if let Err(e) = fs.move_new(&temporaire, &paths.state()) {
        let _ = fs.remove_file(&temporaire);
        return Err(e);
    }
    Ok(())
}
```

- [ ] **Step 5: Déclarer le module et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod persisted;` et `pub use persisted::PersistedState;`.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 44 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): persist rollback state and failed-attempt backoff

One file rather than two: last_seen_generation and the failure counter
have the same lifetime, the same sensitivity — none — and the same
need for an atomic write. Extra little files beside the vault would
mean extra write paths to get right.

The cap exists because a permanent lockout is excluded: without it an
unbounded progression becomes a de facto lockout after a few dozen
attempts, and that would only deny the user their own passwords. Base
and cap were left to the implementation plan; they are one second and
sixty seconds.

Winding the wall clock back never shortens the wait, and the shift
that computes 2^(n-1) saturates: a silent overflow would drop the
delay to zero, the exact opposite of what the counter is for.

The state file is written by the same process with the same rights as
the vault it is meant to contradict, so it guards against an accidental
restore and against malware that ignores it, not against an attacker
who targets it."
```

---

### Task 12: `sidvault-agent` — rotation des sauvegardes

**Files:**
- Create: `crates/sidvault-agent/src/backup.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6, 8, 9) : `VaultFs`, `VaultPaths`, `Journal`, `BACKUP_PREFIX`, `BACKUP_SUFFIX`.
- Produces :
  - `pub struct BackupInfo { pub file_name: String, pub timestamp: String, pub generation_hint: u32 }`
  - `pub fn parse_backup_name(file_name: &str) -> Option<BackupInfo>`
  - `pub fn list_backups(fs: &dyn VaultFs, paths: &VaultPaths) -> Vec<BackupInfo>` — triées par nom croissant, donc par ordre chronologique.
  - `pub fn add_and_purge(fs: &dyn VaultFs, paths: &VaultPaths, journal: &Journal, source: &Path, horodatage: &str, generation: u32, backup_count: u8) -> bool` — rend `true` si la copie a été écrite.

**Ce que cette tâche ne fait pas :**
- Elle ne **re-sérialise** rien. La copie se fait par copie d'octets déjà chiffrés.
- Elle ne supprime **jamais** un nom étranger au motif attendu. Un nom qui ne correspond pas exactement au motif est ignoré, jamais purgé : l'agent ne détruit que ce qu'il a produit.
- Elle ne fait **jamais** échouer un enregistrement de coffre. C'est la seule étape non bloquante du pipeline : son échec est journalisé et signalé par un indicateur discret et persistant (`StatusInfo::last_backup_ok`), jamais par une boîte de dialogue bloquante.
- Elle ne traite **jamais** le suffixe de génération du nom comme une source de vérité : c'est un confort de lecture et un index rapide. Au moment de restaurer, la génération est relue dans l'en-tête du fichier. Un nom de fichier vaut ce que vaut un `label_id` de keyslot — un indice, jamais une garantie, puisque quiconque peut renommer un fichier dans ce répertoire.
- Elle ne copie **jamais** `machine.sealed`, qui a son propre chemin d'écriture, plus simple, précisément pour qu'il ne soit jamais tentant de fusionner les deux.

**Sauvegarder avant, jamais après.** Une coupure entre la copie et le remplacement laisse une entrée de rotation redondante — aucune perte. L'ordre inverse laisserait une fenêtre où le nouveau contenu est en place sans qu'aucune sauvegarde de l'état précédent n'existe. L'ordre retenu est strictement dominant : son pire cas est une copie superflue. Et la purge vient **après** l'ajout : à tout instant, la nouvelle sauvegarde existe avant qu'une ancienne ne soit supprimée (P8).

**Tension consignée, non tranchée.** Le document liant impose une rotation à *chaque écriture*. Tant qu'une écriture correspond à une action utilisateur, dix copies couvrent dix décisions réelles. Un import en masse (v1.1) consommerait tout le quota en quelques secondes ; le coût est signalé pour que le jalon qui ajoutera l'import en tienne compte.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/backup.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::fs::faulty::FaultyFs;
    use crate::fs::win32::Win32Fs;
    use crate::fs::FaultPoint;
    use std::sync::Arc;

    fn preparer() -> (tempfile::TempDir, VaultPaths) {
        let dir = tempfile::tempdir().unwrap();
        let p = VaultPaths::new(dir.path().to_path_buf());
        (dir, p)
    }

    fn ecrire(fs: &dyn VaultFs, chemin: &Path, octets: &[u8]) {
        let mut f = fs.create_new(chemin).unwrap();
        f.write_all(octets).unwrap();
        f.flush_buffers().unwrap();
        f.close().unwrap();
    }

    #[test]
    fn le_motif_de_nommage_est_reconnu_exactement() {
        let info = parse_backup_name("vault-20260817T101530Z-g12.svault").unwrap();
        assert_eq!(info.timestamp, "20260817T101530Z");
        assert_eq!(info.generation_hint, 12);

        for etranger in [
            "vault-20260817T101530Z-g12.svault.bak",
            "vault-20260817T101530Z.svault",
            "vault-20260817T101530Z-gXX.svault",
            "vault-.svault",
            "notes.txt",
            "vault.svault",
            "",
        ] {
            assert!(parse_backup_name(etranger).is_none(), "accepté à tort : {etranger}");
        }
    }

    #[test]
    fn les_sauvegardes_trient_dans_l_ordre_chronologique() {
        let (_dir, p) = preparer();
        let fs = Win32Fs;
        fs.create_dir_all(&p.backups_dir()).unwrap();
        for (ts, g) in [("20260817T101530Z", 3), ("20260101T000000Z", 1), ("20260817T101531Z", 4)] {
            ecrire(&fs, &p.backup(ts, g), b"x");
        }
        ecrire(&fs, &p.backups_dir().join("un-fichier-etranger.txt"), b"x");

        let liste = list_backups(&fs, &p);
        let gen: Vec<u32> = liste.iter().map(|b| b.generation_hint).collect();
        assert_eq!(gen, vec![1, 3, 4]);
    }

    #[test]
    fn la_purge_garde_les_plus_recentes_et_ne_touche_a_rien_d_autre() {
        let (_dir, p) = preparer();
        let fs = Win32Fs;
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        ecrire(&fs, &p.vault(), b"coffre");
        fs.create_dir_all(&p.backups_dir()).unwrap();
        ecrire(&fs, &p.backups_dir().join("a-garder-absolument.txt"), b"x");

        for i in 1..=6u32 {
            let ts = format!("2026081{i}T000000Z");
            assert!(add_and_purge(&fs, &p, &journal, &p.vault(), &ts, i, 3));
        }

        let liste = list_backups(&fs, &p);
        let gen: Vec<u32> = liste.iter().map(|b| b.generation_hint).collect();
        assert_eq!(gen, vec![4, 5, 6], "seules les trois plus récentes restent");
        assert!(fs.exists(&p.backups_dir().join("a-garder-absolument.txt")));
    }

    #[test]
    fn la_copie_contient_les_memes_octets_que_le_coffre() {
        // Vérifier qu'une fonction « a été appelée » sans jamais relire les
        // fichiers produits est du théâtre de sauvegarde (§8.1).
        let (_dir, p) = preparer();
        let fs = Win32Fs;
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        ecrire(&fs, &p.vault(), b"octets chiffres du coffre");
        assert!(add_and_purge(&fs, &p, &journal, &p.vault(), "20260817T101530Z", 1, 10));
        assert_eq!(
            fs.read(&p.backup("20260817T101530Z", 1)).unwrap(),
            b"octets chiffres du coffre"
        );
    }

    #[test]
    fn un_echec_de_copie_est_journalise_sans_jamais_faire_echouer() {
        let (_dir, p) = preparer();
        let fs = FaultyFs::new();
        let (journal, capture) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        ecrire(&fs, &p.vault(), b"coffre");

        fs.fail_next(FaultPoint::Copy);
        assert!(!add_and_purge(&fs, &p, &journal, &p.vault(), "20260817T101530Z", 1, 10));

        let texte = String::from_utf8(capture.lock().unwrap().clone()).unwrap();
        assert!(texte.contains("[AVERT]"), "{texte}");
    }

    #[test]
    fn p9_toute_sauvegarde_presente_se_dechiffre_et_le_quota_est_tenu() {
        // P9 : après N sauvegardes, le nombre de copies qui se **déchiffrent
        // effectivement** est toujours ≥ min(N, quota). On vérifie ici la
        // moitié qui ne dépend pas du chiffrement — chaque fichier présent est
        // un octet pour octet du coffre source — la moitié cryptographique
        // étant vérifiée par le test du pipeline de la tâche 13.
        let (_dir, p) = preparer();
        let fs = Win32Fs;
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        ecrire(&fs, &p.vault(), b"octets du coffre");

        let quota = 3u8;
        for i in 1..=5u32 {
            let ts = format!("2026081{i}T000000Z");
            assert!(add_and_purge(&fs, &p, &journal, &p.vault(), &ts, i, quota));
            let liste = list_backups(&fs, &p);
            assert!(
                liste.len() <= quota as usize,
                "quota dépassé après {i} sauvegardes : {}",
                liste.len()
            );
            assert_eq!(
                liste.len(),
                (i as usize).min(quota as usize),
                "après {i} sauvegardes"
            );
            for info in &liste {
                assert_eq!(
                    fs.read(&p.backups_dir().join(&info.file_name)).unwrap(),
                    b"octets du coffre",
                    "sauvegarde {} altérée",
                    info.file_name
                );
            }
        }
    }

    #[test]
    fn une_sauvegarde_tronquee_ne_fait_tomber_ni_l_enumeration_ni_la_purge() {
        // `CopyFileW` n'est pas atomique : une coupure en son milieu laisse un
        // fichier au nom conforme mais illisible. Il compte dans le quota et
        // sera purgé comme les autres — limite consignée — mais il ne doit
        // jamais faire échouer l'énumération ni la rotation suivante.
        let (_dir, p) = preparer();
        let fs = Win32Fs;
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        ecrire(&fs, &p.vault(), b"octets du coffre");
        fs.create_dir_all(&p.backups_dir()).unwrap();
        ecrire(&fs, &p.backup("20260810T000000Z", 1), b"tronq");

        assert_eq!(list_backups(&fs, &p).len(), 1);
        assert!(add_and_purge(&fs, &p, &journal, &p.vault(), "20260811T000000Z", 2, 10));
        assert_eq!(list_backups(&fs, &p).len(), 2);
    }

    #[test]
    fn un_echec_de_purge_ne_fait_pas_echouer_la_sauvegarde() {
        let (_dir, p) = preparer();
        let fs = FaultyFs::new();
        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        ecrire(&fs, &p.vault(), b"coffre");
        for i in 1..=4u32 {
            let ts = format!("2026081{i}T000000Z");
            add_and_purge(&fs, &p, &journal, &p.vault(), &ts, i, 3);
        }
        fs.fail_next(FaultPoint::RemoveFile);
        assert!(add_and_purge(&fs, &p, &journal, &p.vault(), "20260819T000000Z", 5, 3));
        // La copie neuve existe, même si une ancienne n'a pas pu partir.
        assert!(fs.exists(&p.backup("20260819T000000Z", 5)));
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent backup`
Expected: FAIL à la compilation — module `backup` introuvable.

- [ ] **Step 3: Écrire `backup.rs`**

```rust
//! Rotation des sauvegardes du coffre.

use std::path::Path;

use crate::fs::VaultFs;
use crate::journal::Journal;
use crate::paths::{VaultPaths, BACKUP_PREFIX, BACKUP_SUFFIX};

/// Une copie de rotation, telle que son **nom** la décrit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    /// Nom de fichier, sans répertoire.
    pub file_name: String,
    /// Horodatage UTC compact extrait du nom.
    pub timestamp: String,
    /// Génération **annoncée par le nom**. C'est un indice non vérifié :
    /// quiconque peut renommer un fichier dans ce répertoire. Au moment de
    /// restaurer, la génération est relue dans l'en-tête du fichier.
    pub generation_hint: u32,
}

/// Reconnaît `vault-<AAAAMMJJThhmmssZ>-g<génération>.svault`.
///
/// Rend `None` pour tout autre nom. C'est cette exactitude qui garantit
/// qu'un fichier étranger déposé dans ce répertoire n'est **jamais**
/// supprimé automatiquement.
pub fn parse_backup_name(file_name: &str) -> Option<BackupInfo> {
    let reste = file_name.strip_prefix(BACKUP_PREFIX)?;
    let reste = reste.strip_suffix(BACKUP_SUFFIX)?;
    let (horodatage, generation) = reste.rsplit_once("-g")?;

    // 16 caractères : AAAAMMJJThhmmssZ.
    if horodatage.len() != 16 {
        return None;
    }
    let octets = horodatage.as_bytes();
    let forme_valide = octets[..8].iter().all(u8::is_ascii_digit)
        && octets[8] == b'T'
        && octets[9..15].iter().all(u8::is_ascii_digit)
        && octets[15] == b'Z';
    if !forme_valide {
        return None;
    }

    let generation_hint = generation.parse::<u32>().ok()?;
    Some(BackupInfo {
        file_name: file_name.to_owned(),
        timestamp: horodatage.to_owned(),
        generation_hint,
    })
}

/// Énumère les sauvegardes conformes au motif, dans l'ordre chronologique.
///
/// L'horodatage UTC compact trie lexicographiquement dans l'ordre
/// chronologique : le tri par nom **est** le tri par date, sans lire aucun
/// horodatage de système de fichiers, qu'une copie ou une restauration
/// modifierait.
pub fn list_backups(fs: &dyn VaultFs, paths: &VaultPaths) -> Vec<BackupInfo> {
    let mut liste: Vec<BackupInfo> = match fs.list_dir(&paths.backups_dir()) {
        Ok(noms) => noms.iter().filter_map(|n| parse_backup_name(n)).collect(),
        Err(_) => Vec::new(),
    };
    liste.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    liste
}

/// Copie le coffre courant dans la rotation, puis purge.
///
/// Rend `true` si la copie a été écrite. **Meilleur effort de bout en
/// bout** : aucun échec de cette fonction ne doit jamais faire échouer
/// l'enregistrement du coffre, dont elle est appelée avant l'étape
/// critique.
pub fn add_and_purge(
    fs: &dyn VaultFs,
    paths: &VaultPaths,
    journal: &Journal,
    source: &Path,
    horodatage: &str,
    generation: u32,
    backup_count: u8,
) -> bool {
    if let Err(e) = fs.create_dir_all(&paths.backups_dir()) {
        journal.warn(&format!("répertoire de sauvegarde indisponible : {e}"));
        return false;
    }

    let destination = paths.backup(horodatage, generation);
    if let Err(e) = fs.copy(source, &destination) {
        journal.warn(&format!("sauvegarde non écrite : {e}"));
        return false;
    }

    // Purge **après** l'ajout : à tout instant, la copie neuve existe avant
    // qu'une ancienne ne soit supprimée (P8).
    let liste = list_backups(fs, paths);
    let quota = backup_count as usize;
    if liste.len() > quota {
        for vieille in &liste[..liste.len() - quota] {
            let chemin = paths.backups_dir().join(&vieille.file_name);
            if let Err(e) = fs.remove_file(&chemin) {
                journal.warn(&format!("purge de {} impossible : {e}", vieille.file_name));
            }
        }
    }

    true
}
```

- [ ] **Step 4: Déclarer le module et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod backup;`.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 52 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): rotate encrypted backups, purging only our own

The copy is taken before the atomic replace, never after. A crash
between copy and replace leaves a redundant rotation entry and loses
nothing; the reverse order would leave a window where the new content
is in place and no backup of the previous state exists. The worst case
of the chosen order is a superfluous copy.

Purging happens after the copy is written, so at every instant the new
backup exists before an old one is removed.

A name that does not match the pattern exactly is never deleted: the
agent destroys only what it produced. The generation suffix in the name
is a reading convenience and a fast index, never a source of truth —
anyone can rename a file in that directory, so the generation is re-read
from the file header when it matters.

The whole function is best effort. It is the one non-blocking step of
the write pipeline, and its failure surfaces as a quiet persistent flag
in Status rather than as a modal that stops the user working."
```

---

### Task 13: `sidvault-agent` — le pipeline d'écriture atomique et le conflit de génération

**Files:**
- Create: `crates/sidvault-agent/src/store.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6, 8, 9, 12) : `Clock`, `VaultFs`, `VaultPaths`, `Journal`, `backup::add_and_purge`, `paths::random_temp_suffix`, `clock::format_compact_utc`. De `sidvault-core` : `UnlockedVault::serialize`, `vault::header::Header::decode`, `rng::OsRng`.
- Produces :
  - `pub struct VaultStore` — `new(fs: Arc<dyn VaultFs>, paths: VaultPaths, clock: Arc<dyn Clock>, journal: Arc<Journal>)`, `paths(&self) -> &VaultPaths`, `fs(&self) -> &dyn VaultFs`.
  - `pub enum SaveOutcome { Written { generation: u32, backup_ok: bool }, Conflict { conflict_file: String } }`
  - `pub enum StoreError { Io(std::io::Error), Core(sidvault_core::Error) }`
  - `pub fn save(&self, vault: &mut UnlockedVault, expected_generation: u32, backup_count: u8) -> Result<SaveOutcome, StoreError>`

**Séquence, littéralement celle du §2.2**, avec le point de conflit du §2.4 en étape 6 :

```
1. CreateFileW(vault.svault.tmp.<aléa>, GENERIC_WRITE, FILE_SHARE_READ, CREATE_NEW)
2. WriteFile(octets de serialize())          — un seul appel
3. FlushFileBuffers(handle_tmp)
4. CloseHandle(handle_tmp)
5. copie de l'ancien vault.svault vers backups\  (meilleur effort)
6. relecture de la génération sur disque et comparaison
7. ReplaceFileW(vault.svault, tmp, NULL, REPLACEFILE_WRITE_THROUGH)
8. FlushFileBuffers sur le répertoire parent  (meilleur effort)
```

**Ce que cette tâche ne fait pas :**
- Elle ne **lit** jamais un fichier de conflit, ne le fusionne jamais, ne le propose jamais à la restauration, ne le supprime jamais et ne le compte jamais dans la rotation. J2a fait exactement trois choses de ce fichier : il l'écrit, il en nomme le fichier dans l'erreur, il l'y laisse.
- Elle ne **re-sérialise pas** les changements en attente au moment du conflit. À l'instant où le conflit est détecté, le temporaire des étapes 1 à 4 est déjà intégralement écrit et vidé : **ses octets sont** les changements en attente. Le pipeline les **renomme**, il ne les réencode pas.
- Elle n'appelle **jamais** `ReplaceFileW` sur une destination absente : la première écriture, et elle seule, passe par `move_new`. C'est la seule branche à deux chemins de tout le pipeline, assumée plutôt que masquée par un chemin unique artificiel.
- Elle ne fait **jamais** dépendre le succès de l'écriture critique de la santé du répertoire `backups\`.
- Elle ne ferme pas la fenêtre résiduelle entre la relecture de la génération et l'aboutissement de `ReplaceFileW` : une écriture strictement simultanée y passerait inaperçue. Elle ne peut pas être fermée sans un arbitre externe que la contrainte « zéro serveur » exclut.

**Le piège à ne surtout pas reproduire : ne jamais dériver l'attente de génération du coffre en mémoire.** `UnlockedVault::serialize` incrémente `generation` **avant** les opérations qui peuvent échouer. Une sérialisation ratée laisse donc le compteur en mémoire en avance d'un cran sur le disque. Si l'attente de génération était relue du coffre à chaque enregistrement, l'enregistrement suivant croirait qu'un autre écrivain est passé et produirait un fichier de conflit là où il n'y a aucun conflit. L'attente est donc un paramètre, suivi par l'appelant et mis à jour **seulement** après une écriture réussie. Une génération qui saute un cran est sans conséquence : seule sa monotonie compte.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/store.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::fs::faulty::FaultyFs;
    use crate::fs::FaultPoint;
    use crate::journal::Journal;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::keyslot::Credentials;
    use sidvault_core::rng::TestRng;
    use sidvault_core::{LockedVault, UnlockedVault};

    const MDP: &[u8] = b"mot de passe maitre de test";
    const KEYFILE: &[u8] = &[0x11; 32];
    const T0: i64 = 1_787_048_130_000;

    fn params() -> Argon2Params {
        Argon2Params { m_kib: 8192, t: 1, p: 1 }
    }

    fn creds() -> Credentials<'static> {
        Credentials::PasswordKeyfile { password: MDP, keyfile: KEYFILE }
    }

    fn coffre() -> UnlockedVault {
        let mut rng = TestRng::new(9);
        UnlockedVault::create(MDP, KEYFILE, params(), T0, &mut rng).unwrap().0
    }

    fn magasin(dir: &std::path::Path) -> (VaultStore, Arc<FaultyFs>) {
        let fs = Arc::new(FaultyFs::new());
        let horloge = Arc::new(TestClock::new(T0));
        let (journal, _) = Journal::captured(horloge.clone());
        let magasin = VaultStore::new(
            fs.clone(),
            VaultPaths::new(dir.to_path_buf()),
            horloge,
            Arc::new(journal),
        );
        (magasin, fs)
    }

    #[test]
    fn la_premiere_ecriture_cree_le_fichier_et_se_relit() {
        let dir = tempfile::tempdir().unwrap();
        let (magasin, _fs) = magasin(dir.path());
        let mut v = coffre();
        let issue = magasin.save(&mut v, 0, 10).unwrap();
        assert!(matches!(issue, SaveOutcome::Written { generation: 1, .. }));

        let octets = magasin.fs().read(&magasin.paths().vault()).unwrap();
        let relu = LockedVault::parse(&octets).unwrap();
        assert_eq!(relu.generation(), 1);
        relu.unlock(&creds()).unwrap();
    }

    #[test]
    fn une_mise_a_jour_sauvegarde_avant_de_remplacer() {
        let dir = tempfile::tempdir().unwrap();
        let (magasin, _fs) = magasin(dir.path());
        let mut v = coffre();
        magasin.save(&mut v, 0, 10).unwrap();
        let issue = magasin.save(&mut v, 1, 10).unwrap();
        assert!(matches!(issue, SaveOutcome::Written { generation: 2, .. }));

        let sauvegardes = crate::backup::list_backups(magasin.fs(), magasin.paths());
        assert_eq!(sauvegardes.len(), 1, "la génération 1 doit avoir été sauvegardée");
        assert_eq!(sauvegardes[0].generation_hint, 1);
        // Une sauvegarde qui existe mais ne se déchiffre pas n'est pas une
        // sauvegarde (§8.1).
        let octets = magasin
            .fs()
            .read(&magasin.paths().backups_dir().join(&sauvegardes[0].file_name))
            .unwrap();
        assert_eq!(LockedVault::parse(&octets).unwrap().generation(), 1);
    }

    #[test]
    fn une_generation_divergente_produit_un_conflit_et_ne_touche_pas_le_coffre() {
        // P16 : le fichier de conflit se déchiffre avec les identifiants de
        // la requête, `vault.svault` n'est jamais modifié.
        let dir = tempfile::tempdir().unwrap();
        let (magasin, _fs) = magasin(dir.path());
        let mut v = coffre();
        magasin.save(&mut v, 0, 10).unwrap();
        let avant = magasin.fs().read(&magasin.paths().vault()).unwrap();

        // L'agent croit encore la génération 0 sur disque, alors qu'elle
        // vaut 1 : c'est exactement ce que produit un second écrivain.
        let issue = magasin.save(&mut v, 0, 10).unwrap();
        let SaveOutcome::Conflict { conflict_file } = issue else {
            panic!("un conflit était attendu : {issue:?}");
        };
        assert!(conflict_file.starts_with("vault.svault.conflict-"));
        assert!(!conflict_file.contains('\\') && !conflict_file.contains('/'));

        assert_eq!(magasin.fs().read(&magasin.paths().vault()).unwrap(), avant);
        let octets = magasin.fs().read(&magasin.paths().root().join(&conflict_file)).unwrap();
        LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        // Le fichier de conflit n'entre pas dans la rotation.
        assert!(crate::backup::list_backups(magasin.fs(), magasin.paths())
            .iter()
            .all(|b| b.file_name != conflict_file));
    }

    #[test]
    fn une_panne_a_chaque_point_laisse_soit_l_ancien_soit_le_nouveau() {
        // P7, à chacun des points nommés du pipeline.
        for point in [
            FaultPoint::CreateNew,
            FaultPoint::Write,
            FaultPoint::Flush,
            FaultPoint::Close,
            FaultPoint::Copy,
            FaultPoint::Read,
            FaultPoint::Replace,
            FaultPoint::FlushDir,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (magasin, fs) = magasin(dir.path());
            let mut v = coffre();
            magasin.save(&mut v, 0, 10).unwrap();
            let ancien = magasin.fs().read(&magasin.paths().vault()).unwrap();

            fs.fail_next(point);
            let _ = magasin.save(&mut v, 1, 10);

            let apres = magasin.fs().read(&magasin.paths().vault()).unwrap();
            let coffre_relu = LockedVault::parse(&apres)
                .unwrap_or_else(|e| panic!("panne en {point:?} : coffre illisible : {e}"));
            coffre_relu
                .unlock(&creds())
                .unwrap_or_else(|e| panic!("panne en {point:?} : coffre indéverrouillable : {e}"));
            assert!(
                apres == ancien || coffre_relu.generation() == 2,
                "panne en {point:?} : ni l'ancien ni le nouveau"
            );

            // Aucun temporaire ne survit à un échec au-delà de l'étape 4.
            if !matches!(point, FaultPoint::CreateNew) {
                let restants: Vec<String> = magasin
                    .fs()
                    .list_dir(magasin.paths().root())
                    .unwrap()
                    .into_iter()
                    .filter(|n| crate::paths::is_orphan_temp(n))
                    .collect();
                assert!(
                    restants.is_empty() || matches!(point, FaultPoint::Replace | FaultPoint::FlushDir),
                    "panne en {point:?} : temporaires restants {restants:?}"
                );
            }
        }
    }

    #[test]
    fn un_echec_de_sauvegarde_n_empeche_pas_l_ecriture() {
        let dir = tempfile::tempdir().unwrap();
        let (magasin, fs) = magasin(dir.path());
        let mut v = coffre();
        magasin.save(&mut v, 0, 10).unwrap();

        fs.fail_next(FaultPoint::Copy);
        let issue = magasin.save(&mut v, 1, 10).unwrap();
        assert!(matches!(
            issue,
            SaveOutcome::Written { generation: 2, backup_ok: false }
        ));
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent store`
Expected: FAIL à la compilation — module `store` introuvable.

- [ ] **Step 3: Écrire `store.rs`**

```rust
//! Cycle de vie du fichier coffre.
//!
//! `sidvault-core` n'a aucune entrée-sortie : `LockedVault::parse` prend une
//! tranche d'octets, `UnlockedVault::serialize` en rend une. **Tout ce qui
//! se trouve entre les deux est ici.**
//!
//! Deux garanties du noyau fondent tout le reste : `serialize()` produit un
//! seul `Vec<u8>` **déjà entièrement chiffré** — aucun appelant ne peut
//! obtenir un état intermédiaire en clair — et `parse()` distingue déjà par
//! son type d'erreur un fichier structurellement malformé, un échec de
//! correspondance de facteurs et un échec d'authentification AEAD.

use std::path::Path;
use std::sync::Arc;

use sidvault_core::rng::OsRng;
use sidvault_core::UnlockedVault;

use crate::backup;
use crate::clock::{format_compact_utc, Clock};
use crate::fs::VaultFs;
use crate::journal::Journal;
use crate::paths::{random_temp_suffix, VaultPaths};

/// Issue d'un enregistrement.
#[derive(Debug)]
pub enum SaveOutcome {
    /// Le coffre a été écrit.
    Written {
        /// Génération désormais présente sur disque. L'appelant doit la
        /// retenir : c'est l'attente à passer au prochain enregistrement.
        generation: u32,
        /// La copie de rotation a-t-elle été écrite ? `false` n'est jamais
        /// un échec de l'enregistrement lui-même.
        backup_ok: bool,
    },
    /// Un autre écrivain est passé. Les changements demandés sont préservés
    /// chiffrés dans le fichier nommé, jamais appliqués, jamais perdus.
    Conflict {
        /// **Nom** du fichier, sans répertoire.
        conflict_file: String,
    },
}

/// Échec d'une opération de magasin.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Échec d'entrée-sortie.
    #[error("erreur d'entrée-sortie : {0}")]
    Io(#[from] std::io::Error),
    /// Échec rapporté par `sidvault-core`.
    #[error("erreur du noyau : {0}")]
    Core(#[from] sidvault_core::Error),
}

/// Accès au fichier coffre et à ses annexes.
pub struct VaultStore {
    fs: Arc<dyn VaultFs>,
    chemins: VaultPaths,
    horloge: Arc<dyn Clock>,
    journal: Arc<Journal>,
}

impl VaultStore {
    /// Construit un magasin.
    pub fn new(
        fs: Arc<dyn VaultFs>,
        chemins: VaultPaths,
        horloge: Arc<dyn Clock>,
        journal: Arc<Journal>,
    ) -> Self {
        Self { fs, chemins, horloge, journal }
    }

    /// Chemins servis par ce magasin.
    pub fn paths(&self) -> &VaultPaths {
        &self.chemins
    }

    /// Système de fichiers sous-jacent.
    pub fn fs(&self) -> &dyn VaultFs {
        self.fs.as_ref()
    }

    /// Journal de l'agent.
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// Écrit le coffre.
    ///
    /// `expected_generation` est la génération que l'appelant croit présente
    /// sur disque. Elle **ne doit jamais** être relue du coffre en mémoire :
    /// `serialize` incrémente son compteur avant les opérations qui peuvent
    /// échouer, si bien qu'une sérialisation ratée laisserait le coffre en
    /// avance d'un cran et ferait diagnostiquer un conflit là où il n'y en a
    /// aucun. L'appelant ne met cette valeur à jour qu'après un succès.
    pub fn save(
        &self,
        vault: &mut UnlockedVault,
        expected_generation: u32,
        backup_count: u8,
    ) -> Result<SaveOutcome, StoreError> {
        let octets = vault.serialize(&mut OsRng)?;
        let nouvelle_generation = vault.generation();

        self.fs.create_dir_all(self.chemins.root())?;

        // Étapes 1 à 4 : le temporaire est intégralement écrit et vidé avant
        // que quoi que ce soit d'autre ne bouge. Chaque échec repasse par
        // `nettoyer`, y compris celui de la fermeture : un temporaire laissé
        // derrière deviendrait un orphelin, et il n'y a pas de chemin
        // d'erreur qui ait le droit de sauter ce nettoyage.
        let temporaire = self.chemins.temp(&random_temp_suffix());
        let mut fichier = self.fs.create_new(&temporaire)?;
        if let Err(e) = fichier.write_all(&octets) {
            return Err(self.nettoyer(&temporaire, e));
        }
        if let Err(e) = fichier.flush_buffers() {
            return Err(self.nettoyer(&temporaire, e));
        }
        if let Err(e) = fichier.close() {
            return Err(self.nettoyer(&temporaire, e));
        }

        let cible = self.chemins.vault();
        let premiere_ecriture = !self.fs.exists(&cible);

        if premiere_ecriture {
            // `ReplaceFileW` exige que le remplacé existe : ce seul cas
            // passe par `MoveFileExW`.
            if let Err(e) = self.fs.move_new(&temporaire, &cible) {
                return Err(self.nettoyer(&temporaire, e));
            }
            self.vider_le_repertoire();
            return Ok(SaveOutcome::Written { generation: nouvelle_generation, backup_ok: true });
        }

        // Étape 5 : sauvegarder **avant**, jamais après. Meilleur effort.
        let horodatage = format_compact_utc(self.horloge.unix_time_ms());
        let backup_ok = backup::add_and_purge(
            self.fs.as_ref(),
            &self.chemins,
            &self.journal,
            &cible,
            &horodatage,
            expected_generation,
            backup_count,
        );

        // Étape 6 : contrôle de concurrence optimiste.
        let sur_disque = match self.read_generation_at(&cible) {
            Ok(g) => g,
            Err(e) => return Err(self.nettoyer(&temporaire, e)),
        };
        if sur_disque != expected_generation {
            let nom = self.renommer_en_conflit(&temporaire, &horodatage)?;
            self.journal.warn(&format!(
                "conflit d'écriture : génération {sur_disque} sur disque contre {expected_generation} attendue ; changements conservés dans {nom}"
            ));
            return Ok(SaveOutcome::Conflict { conflict_file: nom });
        }

        // Étape 7 : le remplacement atomique.
        if let Err(e) = self.fs.replace(&temporaire, &cible) {
            return Err(self.nettoyer(&temporaire, e));
        }

        // Étape 8 : meilleur effort, et rien de ce document n'en dépend.
        self.vider_le_repertoire();

        Ok(SaveOutcome::Written { generation: nouvelle_generation, backup_ok })
    }

    /// Lit la génération inscrite dans l'en-tête d'un fichier coffre.
    ///
    /// Seul l'en-tête est interprété : aucune clé n'est nécessaire, et le
    /// contenu chiffré n'est pas touché.
    pub fn read_generation_at(&self, chemin: &Path) -> std::io::Result<u32> {
        let octets = self.fs.read(chemin)?;
        sidvault_core::vault::header::Header::decode(&octets)
            .map(|en_tete| en_tete.generation)
            .map_err(|e| std::io::Error::other(format!("en-tête illisible : {e}")))
    }

    fn nettoyer(&self, temporaire: &Path, erreur: std::io::Error) -> StoreError {
        let _ = self.fs.remove_file(temporaire);
        StoreError::Io(erreur)
    }

    fn vider_le_repertoire(&self) {
        if let Err(e) = self.fs.flush_dir(self.chemins.root()) {
            self.journal
                .warn(&format!("vidage du répertoire impossible (sans conséquence) : {e}"));
        }
    }

    /// Renomme le temporaire déjà écrit en fichier de conflit.
    ///
    /// **Aucune re-sérialisation** : les octets du temporaire *sont* les
    /// changements en attente, et ce renommage est atomique sur le même
    /// volume, exactement comme l'aurait été l'étape 7.
    ///
    /// Le nom porte l'horodatage à la seconde. Deux conflits dans la même
    /// seconde entreraient en collision ; le second reçoit alors un suffixe
    /// aléatoire, plutôt que d'écraser le premier ou d'échouer.
    fn renommer_en_conflit(
        &self,
        temporaire: &Path,
        horodatage: &str,
    ) -> Result<String, StoreError> {
        let premier = self.chemins.conflict(horodatage);
        if self.fs.rename(temporaire, &premier).is_ok() {
            return Ok(nom_de_fichier(&premier));
        }
        let secours = self
            .chemins
            .conflict(&format!("{horodatage}-{}", random_temp_suffix()));
        match self.fs.rename(temporaire, &secours) {
            Ok(()) => Ok(nom_de_fichier(&secours)),
            Err(e) => Err(self.nettoyer(temporaire, e)),
        }
    }
}

fn nom_de_fichier(chemin: &Path) -> String {
    chemin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned()
}
```

- [ ] **Step 4: Déclarer le module et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod store;` et `pub use store::{SaveOutcome, StoreError, VaultStore};`.

Run: `cargo test -p sidvault-agent store`
Expected: PASS, 5 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 55 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): write the vault atomically with optimistic locking

The temporary file is fully written and flushed before anything else
moves, the previous vault is copied into rotation before the replace,
and the on-disk generation is re-read immediately before it. If another
writer got there first the pipeline refuses to overwrite and preserves
the pending change.

It preserves it by renaming the temporary file it already wrote. Those
bytes are the pending change, so there is no second serialisation and
no window where the content exists under two names at once.

The generation expectation is a parameter rather than a value read back
from the in-memory vault. core's serialize bumps the counter before the
operations that can fail, so a failed serialisation leaves memory one
step ahead of disk; deriving the expectation from it would diagnose a
conflict where there is none.

Every error path after the temporary exists removes it, including the
close path. A skipped cleanup would leave an orphan behind."
```

---

### Task 14: `sidvault-agent` — chargement et classification à quatre voies

**Files:**
- Modify: `crates/sidvault-agent/src/store.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâche 13) : `VaultStore`. De `sidvault-core` : `LockedVault::parse`, `Error`.
- Produces :
  - `pub enum VaultDiagnosis { FileCorrupted, UnsupportedFormat { version: u16 }, NoMatchingFactor, WrongFactors, ContentCorrupted }`
  - `pub fn diagnose(error: &sidvault_core::Error) -> VaultDiagnosis`
  - `pub fn to_error_kind(diagnosis: &VaultDiagnosis) -> sidvault_proto::ErrorKind`
  - `impl VaultStore { pub fn load_locked(&self) -> Result<Option<LockedVault>, VaultDiagnosis> }`
  - `impl VaultStore { pub fn note_generation(&self, state: &mut PersistedState, generation: u32) -> Option<String> }`

**La distinction est à quatre voies, et l'agent se branche sur chacune séparément** (`docs/j2a-spec.md` §2.5) :

| Erreur du noyau | Diagnostic | Erreur protocolaire | Ce que cela autorise à dire |
|---|---|---|---|
| `BadMagic`, `Malformed`, `ReservedFieldSet`, `InvalidKdfParams` | `FileCorrupted` | `CorruptVault` | Fichier corrompu ou étranger. Signaler l'existence de sauvegardes. |
| `UnsupportedVersion(v)` | `UnsupportedFormat { version }` | `UnsupportedVaultFormat { version }` | **Jamais une corruption, et jamais une proposition de restauration.** Le remède est de mettre SidVault à jour. |
| `NoMatchingKeyslot`, `MalformedRecoveryKey` | `NoMatchingFactor` | `InvalidCredentials` | Refondus à dessein avec le cas suivant : distinguer « transcription fautive » de « mauvais secret » n'aiderait qu'un attaquant. |
| `IntegrityFailure` | `WrongFactors` | `InvalidCredentials` | Facteurs incorrects. **Ne jamais annoncer une corruption ici.** |
| `VaultCorrupted` | `ContentCorrupted` | `CorruptVault` | Un keyslot s'est ouvert, l'index n'authentifie pas : diagnostic de corruption fiable, quiconque l'observe détient déjà la clé de coffre. |

**Ce que cette tâche ne fait pas :**
- Elle ne propose **aucune** restauration. Aucun message du catalogue ne liste une sauvegarde, n'en sélectionne une ni n'en déclenche la restauration : c'est un report délibéré vers J3.
- Elle ne propose **jamais** de sauvegarde sur `UnsupportedFormat`. Le regrouper avec les cas malformés proposerait de remplacer un fichier parfaitement sain par une sauvegarde plus ancienne, pour un diagnostic faux. Le scénario n'a rien d'hypothétique : chaque binaire se met à jour séparément.
- Elle ne **bloque** jamais le déverrouillage sur un avertissement de retour en arrière : `note_generation` rend un message, il ne refuse rien.
- Elle ne distingue **jamais**, sur le fil, `NoMatchingFactor` de `WrongFactors`.

- [ ] **Step 1: Écrire les tests qui échouent**

Ajouter au module de tests de `crates/sidvault-agent/src/store.rs` :

```rust
    #[test]
    fn les_cinq_diagnostics_sont_distincts_et_correctement_traduits() {
        use sidvault_core::Error as E;
        use sidvault_proto::ErrorKind as K;

        for erreur in [E::BadMagic, E::Malformed, E::ReservedFieldSet, E::InvalidKdfParams] {
            assert_eq!(diagnose(&erreur), VaultDiagnosis::FileCorrupted, "{erreur:?}");
            assert_eq!(to_error_kind(&diagnose(&erreur)), K::CorruptVault);
        }

        let d = diagnose(&E::UnsupportedVersion(7));
        assert_eq!(d, VaultDiagnosis::UnsupportedFormat { version: 7 });
        assert_eq!(to_error_kind(&d), K::UnsupportedVaultFormat { version: 7 });

        for erreur in [E::NoMatchingKeyslot, E::MalformedRecoveryKey] {
            assert_eq!(diagnose(&erreur), VaultDiagnosis::NoMatchingFactor, "{erreur:?}");
            assert_eq!(to_error_kind(&diagnose(&erreur)), K::InvalidCredentials);
        }

        assert_eq!(diagnose(&E::IntegrityFailure), VaultDiagnosis::WrongFactors);
        assert_eq!(to_error_kind(&VaultDiagnosis::WrongFactors), K::InvalidCredentials);

        assert_eq!(diagnose(&E::VaultCorrupted), VaultDiagnosis::ContentCorrupted);
        assert_eq!(to_error_kind(&VaultDiagnosis::ContentCorrupted), K::CorruptVault);
    }

    #[test]
    fn un_mauvais_mot_de_passe_ne_dit_jamais_que_le_coffre_est_corrompu() {
        let dir = tempfile::tempdir().unwrap();
        let (magasin, _fs) = magasin(dir.path());
        let mut v = coffre();
        magasin.save(&mut v, 0, 10).unwrap();

        let verrouille = magasin.load_locked().unwrap().unwrap();
        let mauvais = Credentials::PasswordKeyfile { password: b"faux", keyfile: KEYFILE };
        let erreur = verrouille.unlock(&mauvais).unwrap_err();
        assert_eq!(
            to_error_kind(&diagnose(&erreur)),
            sidvault_proto::ErrorKind::InvalidCredentials
        );
    }

    #[test]
    fn un_coffre_absent_n_est_pas_une_erreur() {
        let dir = tempfile::tempdir().unwrap();
        let (magasin, _fs) = magasin(dir.path());
        assert!(magasin.load_locked().unwrap().is_none());
    }

    #[test]
    fn un_fichier_etranger_est_diagnostique_corrompu() {
        let dir = tempfile::tempdir().unwrap();
        let (magasin, _fs) = magasin(dir.path());
        magasin.fs().create_dir_all(magasin.paths().root()).unwrap();
        let mut f = magasin.fs().create_new(&magasin.paths().vault()).unwrap();
        f.write_all(b"ceci n'est pas un coffre").unwrap();
        f.close().unwrap();
        assert_eq!(magasin.load_locked().unwrap_err(), VaultDiagnosis::FileCorrupted);
    }

    #[test]
    fn une_generation_en_recul_produit_un_avertissement_sans_bloquer() {
        let dir = tempfile::tempdir().unwrap();
        let (magasin, _fs) = magasin(dir.path());
        let mut etat = crate::persisted::PersistedState {
            last_seen_generation: 12,
            consecutive_failures: 0,
            last_failure_unix_ms: 0,
        };
        let message = magasin.note_generation(&mut etat, 9);
        assert!(message.is_some(), "un recul de 12 à 9 doit être signalé");
        assert_eq!(etat.last_seen_generation, 12, "la valeur haute est conservée");

        assert!(magasin.note_generation(&mut etat, 13).is_none());
        assert_eq!(etat.last_seen_generation, 13);
    }
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent store`
Expected: FAIL à la compilation — `diagnose` introuvable.

- [ ] **Step 3: Compléter `store.rs`**

Ajouter en tête du fichier `use crate::persisted::PersistedState;` et `use sidvault_core::LockedVault;`, puis :

```rust
/// Ce qu'un échec de lecture ou d'ouverture autorise à dire à
/// l'utilisateur.
///
/// Cinq variantes pour une distinction que le §2.5 qualifie de « quatre
/// voies » : la quatrième voie — « facteurs incorrects » — se subdivise
/// entre « aucun keyslot de ce type » et « un keyslot de ce type existe mais
/// aucun ne s'ouvre », que le noyau distingue et que le protocole refond
/// délibérément dans une seule erreur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultDiagnosis {
    /// Fichier corrompu ou étranger, avant toute tentative de mot de passe.
    FileCorrupted,
    /// Coffre écrit par une version plus récente. Le fichier est intact et
    /// le restera.
    UnsupportedFormat {
        /// Version lue dans l'en-tête. Ce n'est pas un secret.
        version: u16,
    },
    /// Le coffre ne porte structurellement aucun keyslot du type fourni.
    NoMatchingFactor,
    /// Un keyslot du bon type existe, mais aucun ne s'ouvre avec les
    /// facteurs fournis.
    WrongFactors,
    /// Un keyslot s'est ouvert et le contenu n'authentifie pas. Diagnostic
    /// de corruption fiable.
    ContentCorrupted,
}

/// Classe une erreur du noyau.
pub fn diagnose(error: &sidvault_core::Error) -> VaultDiagnosis {
    use sidvault_core::Error as E;
    match error {
        E::BadMagic | E::Malformed | E::ReservedFieldSet | E::InvalidKdfParams => {
            VaultDiagnosis::FileCorrupted
        }
        E::UnsupportedVersion(v) => VaultDiagnosis::UnsupportedFormat { version: *v },
        // `MalformedRecoveryKey` est rangé ici et non à part : un
        // utilisateur qui a mal recopié sa clé de récupération n'apprend
        // rien de plus, par le pipe, en distinguant « transcription
        // fautive » de « mauvais secret » — il doit de toute façon retenter
        // la transcription complète — et la distinction n'aiderait qu'un
        // attaquant qui teste des hypothèses.
        E::NoMatchingKeyslot | E::MalformedRecoveryKey => VaultDiagnosis::NoMatchingFactor,
        E::IntegrityFailure => VaultDiagnosis::WrongFactors,
        E::VaultCorrupted => VaultDiagnosis::ContentCorrupted,
        // Tout le reste est une défaillance survenue sur un coffre déjà
        // ouvert : c'est de la corruption de contenu, jamais un problème de
        // facteurs.
        _ => VaultDiagnosis::ContentCorrupted,
    }
}

/// Traduit un diagnostic en erreur protocolaire.
pub fn to_error_kind(diagnosis: &VaultDiagnosis) -> sidvault_proto::ErrorKind {
    use sidvault_proto::ErrorKind as K;
    match diagnosis {
        VaultDiagnosis::FileCorrupted | VaultDiagnosis::ContentCorrupted => K::CorruptVault,
        VaultDiagnosis::UnsupportedFormat { version } => {
            K::UnsupportedVaultFormat { version: *version }
        }
        VaultDiagnosis::NoMatchingFactor | VaultDiagnosis::WrongFactors => K::InvalidCredentials,
    }
}

impl VaultStore {
    /// Lit et analyse le fichier coffre.
    ///
    /// `Ok(None)` signifie qu'aucun coffre n'existe : c'est l'état `Aucun
    /// coffre`, pas une erreur.
    pub fn load_locked(&self) -> Result<Option<LockedVault>, VaultDiagnosis> {
        let chemin = self.chemins.vault();
        if !self.fs.exists(&chemin) {
            return Ok(None);
        }
        let octets = match self.fs.read(&chemin) {
            Ok(o) => o,
            Err(e) => {
                self.journal.warn(&format!("coffre illisible : {e}"));
                return Err(VaultDiagnosis::FileCorrupted);
            }
        };
        match LockedVault::parse(&octets) {
            Ok(coffre) => Ok(Some(coffre)),
            Err(e) => {
                self.journal.warn(&format!("analyse du coffre refusée : {e}"));
                Err(diagnose(&e))
            }
        }
    }

    /// Confronte une génération lue à la dernière connue.
    ///
    /// Rend un message d'avertissement si la génération observée est
    /// **inférieure** à la dernière vue : c'est le symptôme d'une
    /// restauration accidentelle de la mauvaise sauvegarde. La dernière
    /// valeur connue n'est jamais abaissée.
    ///
    /// Ce mécanisme protège contre la restauration accidentelle et contre un
    /// malware qui l'ignore, **pas** contre un attaquant qui le vise : le
    /// fichier d'état est écrit par le même processus, avec les mêmes
    /// droits, que le coffre qu'il est censé contredire.
    pub fn note_generation(
        &self,
        state: &mut PersistedState,
        generation: u32,
    ) -> Option<String> {
        if generation < state.last_seen_generation {
            return Some(format!(
                "la génération lue ({generation}) est inférieure à la dernière connue ({}) : ce coffre pourrait être une version plus ancienne restaurée par erreur",
                state.last_seen_generation
            ));
        }
        state.last_seen_generation = generation;
        None
    }
}
```

- [ ] **Step 4: Vérifier**

Run: `cargo test -p sidvault-agent`
Expected: PASS, 60 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): branch on the four-way vault failure diagnosis

A newer format version gets its own branch and never offers a backup.
Grouping it with the malformed cases would offer to replace a perfectly
healthy file with an older backup, losing whatever a newer version
wrote, for a diagnosis that is simply wrong. Nothing is hypothetical
about it: every binary updates separately, so a vault opened by a newer
version and later read by an older one is a normal path.

A wrong password never claims the vault is damaged, and a real
corruption is no longer hidden behind a credentials error: core now
returns VaultCorrupted only after a keyslot has opened, so whoever sees
it already holds the vault key and nothing leaks by saying so.

A rollback warning is a message, never a refusal, and the last known
generation is never lowered."
```

---

### Task 15: `sidvault-agent` — mémoire verrouillée, et la limite qui subsiste

**Files:**
- Create: `crates/sidvault-agent/src/memlock.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes: rien.
- Produces :
  - `pub struct LockedBuffer` — `from_slice(&[u8]) -> std::io::Result<Self>`, `expose(&self) -> &[u8]`, `len()`, `is_empty()`, `Debug` masqué. Pas de `Clone`, pas de `Deref`.

**Ce que cette tâche ne fait pas, et il faut le dire en toutes lettres.** `docs/design.md` §4.7 et `docs/j2a-spec.md` §3.1 promettent `VirtualLock` sur les pages portant **la clé de coffre**. Cette clé vit dans un champ privé de `UnlockedVault`, dans `sidvault-core`, dont ce jalon a interdiction de modifier une ligne : aucune adresse n'en est accessible depuis l'agent, et `VirtualLock` prend une adresse. Ce que cette tâche livre est le maximum atteignable sans toucher au noyau — un tampon verrouillé pour les secrets que l'agent alloue **lui-même** : le mot de passe maître reçu du pipe, les octets du fichier-clé, la clé de récupération en attente de confirmation. **La clé de coffre reste dans une allocation ordinaire.**

Ne jamais présenter J2a comme satisfaisant l'exigence `VirtualLock` du document liant. Combler ce manque exige un accesseur public dans `sidvault-core`, à demander au jalon qui aura le droit d'y toucher.

Rien de tout cela ne constitue une garantie d'absence de copie résiduelle : Rust ne garantit pas l'absence de copies laissées par les déplacements et les réallocations. La vraie défense reste le confinement dans un processus unique et le déchiffrement à la demande.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/memlock.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_tampon_rend_les_octets_confies() {
        let b = LockedBuffer::from_slice(b"mot de passe maitre").unwrap();
        assert_eq!(b.expose(), b"mot de passe maitre");
        assert_eq!(b.len(), 19);
        assert!(!b.is_empty());
    }

    #[test]
    fn un_tampon_vide_est_accepte() {
        let b = LockedBuffer::from_slice(b"").unwrap();
        assert!(b.is_empty());
        assert_eq!(b.expose(), b"");
    }

    #[test]
    fn un_tampon_plus_grand_qu_une_page_fonctionne() {
        let grand = vec![0xAB; 9_000];
        let b = LockedBuffer::from_slice(&grand).unwrap();
        assert_eq!(b.expose(), &grand[..]);
    }

    #[test]
    fn debug_ne_revele_jamais_le_contenu() {
        let b = LockedBuffer::from_slice(b"secret").unwrap();
        let rendu = format!("{b:?}");
        assert!(rendu.contains("REDACTED"), "{rendu}");
        assert!(!rendu.contains("secret"), "{rendu}");
        assert!(rendu.contains('6'), "la longueur reste lisible : {rendu}");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent memlock`
Expected: FAIL à la compilation — module `memlock` introuvable.

- [ ] **Step 3: Écrire `memlock.rs`**

```rust
//! Tampon de secret tenu hors du fichier d'échange.
//!
//! **Portée exacte de ce module, à ne pas surestimer.** Il couvre les
//! secrets que l'agent alloue lui-même : le mot de passe maître reçu du
//! pipe, les octets du fichier-clé, la clé de récupération en attente de
//! confirmation. Il **ne couvre pas** la clé de coffre, qui vit dans un
//! champ privé de `UnlockedVault` : `VirtualLock` prend une adresse, et
//! aucune adresse de ce champ n'est accessible depuis l'agent sans modifier
//! `sidvault-core`, ce que ce jalon s'interdit.
//!
//! `VirtualLock` réduit la fenêtre d'exposition, il ne l'annule pas : Rust
//! ne garantit pas l'absence de copies résiduelles laissées par les
//! déplacements et les réallocations. La vraie défense reste le confinement
//! dans un processus unique et le déchiffrement à la demande
//! (`docs/design.md` §4.7).
//!
//! **`unsafe` est autorisé dans ce fichier.**

use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_READWRITE,
};

/// Tampon d'octets secrets, verrouillé en mémoire.
pub struct LockedBuffer {
    base: *mut u8,
    capacite: usize,
    longueur: usize,
}

// SAFETY: `LockedBuffer` possède exclusivement son allocation, qu'il libère
// dans son `Drop` et qu'il ne partage jamais : aucun autre objet ne détient
// ce pointeur. Le transférer d'un fil à l'autre est donc sûr. `Sync` n'est
// **pas** implémenté : rien n'exige d'y accéder depuis deux fils à la fois,
// et ne pas le déclarer coûte moins qu'un raisonnement de plus à tenir.
unsafe impl Send for LockedBuffer {}

impl LockedBuffer {
    /// Copie les octets fournis dans une allocation verrouillée.
    ///
    /// Échoue si l'allocation ou le verrouillage échouent. Le verrouillage
    /// peut échouer légitimement — le quota de pages verrouillables d'un
    /// processus est borné — auquel cas l'appelant doit renoncer au tampon
    /// plutôt que continuer avec un secret paginable en croyant le
    /// contraire.
    pub fn from_slice(octets: &[u8]) -> std::io::Result<Self> {
        // Une allocation de zéro octet n'est pas valide pour `VirtualAlloc` :
        // on réserve toujours au moins un octet, la longueur utile restant
        // celle demandée.
        let capacite = octets.len().max(1);

        // SAFETY: `VirtualAlloc` avec une adresse nulle choisit lui-même
        // l'emplacement ; `capacite` est non nul. Le retour est vérifié
        // ci-dessous.
        let base = unsafe {
            VirtualAlloc(std::ptr::null(), capacite, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        } as *mut u8;
        if base.is_null() {
            return Err(std::io::Error::last_os_error());
        }

        // SAFETY: `base` est une allocation valide d'au moins `capacite`
        // octets, dont nous sommes seuls propriétaires.
        let verrouille = unsafe { VirtualLock(base as *mut core::ffi::c_void, capacite) };
        if verrouille == 0 {
            let erreur = std::io::Error::last_os_error();
            // SAFETY: `base` provient de `VirtualAlloc` ; `MEM_RELEASE`
            // exige une taille nulle. L'allocation n'est jamais réutilisée
            // après cet appel.
            unsafe { VirtualFree(base as *mut core::ffi::c_void, 0, MEM_RELEASE) };
            return Err(erreur);
        }

        // SAFETY: destination valide pour `octets.len()` octets, source
        // valide, régions disjointes puisque la destination vient d'être
        // allouée.
        unsafe { std::ptr::copy_nonoverlapping(octets.as_ptr(), base, octets.len()) };

        Ok(Self { base, capacite, longueur: octets.len() })
    }

    /// Emprunte les octets. À n'appeler qu'au plus près de l'usage.
    pub fn expose(&self) -> &[u8] {
        // SAFETY: `base` pointe une allocation vivante d'au moins
        // `longueur` octets initialisés, et l'emprunt ne survit pas à
        // `self`.
        unsafe { std::slice::from_raw_parts(self.base, self.longueur) }
    }

    /// Longueur utile.
    pub fn len(&self) -> usize {
        self.longueur
    }

    /// Le tampon est-il vide ?
    pub fn is_empty(&self) -> bool {
        self.longueur == 0
    }
}

impl core::fmt::Debug for LockedBuffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LockedBuffer({} octets, [REDACTED])", self.longueur)
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        // SAFETY: `base` est vivant jusqu'ici et n'est libéré qu'une fois.
        // `write_volatile` empêche le compilateur d'élider l'effacement,
        // qu'il pourrait sinon considérer comme mort puisque la mémoire est
        // libérée juste après.
        unsafe {
            for i in 0..self.capacite {
                std::ptr::write_volatile(self.base.add(i), 0);
            }
            VirtualUnlock(self.base as *mut core::ffi::c_void, self.capacite);
            VirtualFree(self.base as *mut core::ffi::c_void, 0, MEM_RELEASE);
        }
    }
}
```

> **Piège à ne pas reproduire.** Ce type implémente `Drop` à la main : il ne doit donc **jamais** porter un `#[derive(ZeroizeOnDrop)]`, qui génère un second `Drop` et ne compilerait pas. Pour la même raison, aucune structure le contenant ne peut être construite avec la syntaxe de mise à jour `Foo { champ: x, ..autre }`.

- [ ] **Step 4: Déclarer le module et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod memlock;` et `pub use memlock::LockedBuffer;`.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 64 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): keep agent-allocated secrets out of the page file

LockedBuffer VirtualLocks its allocation, wipes it volatile on drop and
redacts its Debug output. It covers the secrets the agent allocates
itself: the master password arriving from the pipe, the key file bytes,
the recovery key awaiting confirmation.

It does not cover the vault key, and that has to be said plainly. The
vault key lives in a private field of core's UnlockedVault; VirtualLock
takes an address, and this milestone may not modify core to expose one.
J2a therefore does not satisfy the design document's VirtualLock
requirement, and pretending otherwise would be worse than the gap.
Closing it needs a public accessor in core, from the milestone allowed
to touch it.

A failed lock is an error rather than a silent fallback: continuing
with a pageable secret while believing otherwise is the failure mode
worth avoiding."
```

---

### Task 16: `sidvault-agent` — la machine à états, fonction pure

**Files:**
- Create: `crates/sidvault-agent/src/lock/mod.rs`
- Create: `crates/sidvault-agent/src/lock/machine.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâche 2 de `sidvault-proto`) : `TrustClass`, `VaultState`.
- Produces :
  - `pub enum LockEvent { VaultCreated, CreationConfirmed, Lock { class: TrustClass }, ClientDisconnected { class: TrustClass }, IdleTimeout, WorkstationLocked, SessionEnding, Suspending, UnlockSucceeded, UnlockFailed }` — `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, plus `pub fn all() -> Vec<LockEvent>` (**14** événements concrets : les deux variantes à classe comptent pour trois chacune).
  - `pub enum Effect { SealVaultKeyIfAvailable, DestroyUnlockedVault, DestroyPendingVault, ClearClipboard, CancelInFlightRequests, ResetFailureCounter, RecordFailedAttempt, EmitStateChanged(VaultState) }` — `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`.
  - `pub struct LockPolicy { pub always_full_lock: bool }` — `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, `Default`.
  - `pub struct Transition { pub next: VaultState, pub effects: Vec<Effect> }` — `Debug`, `Clone`, `PartialEq`, `Eq`.
  - `pub fn transition(state: VaultState, event: LockEvent, policy: LockPolicy) -> Transition`
  - `pub fn initial_state(vault_present: bool) -> VaultState`

**Ce que cette tâche ne fait pas :**
- Elle ne **fait** rien. Elle ne touche aucun fichier, ne détruit aucun coffre, n'écrit sur aucun pipe : elle rend une liste d'effets que l'acteur de la tâche 22 exécute. C'est ce qui rend le produit état × déclencheur énumérable exhaustivement.
- Elle n'est **pas** une paire de méthodes « lire l'état » / « poser l'état », qui pourrait diverger.
- Elle ne lit **aucune** horloge et ne planifie aucun minuteur. Toute la temporisation vit chez l'appelant.
- Elle ne déduit **jamais** la classe de confiance du contenu d'un message : la classe arrive dans l'événement, attachée par le serveur à partir de la connexion elle-même.
- Elle n'émet `EmitStateChanged` que si l'état de destination **diffère** de l'état de départ. Une transition qui laisse l'état inchangé n'émet rien : l'événement signale un changement observable, jamais un battement de vie.
- Elle ne prétend **pas** que `SessionLocked` offre une sortie allégée. La clé est détruite là comme en `Locked` ; `SealVaultKeyIfAvailable` est un effet que l'exécuteur de J2a traite comme sans effet, et la sortie de `SessionLocked` est identique à celle de `Locked`. Aucun drapeau ne fait semblant du contraire.

**Pourquoi un troisième paramètre, alors que le §3 écrit `transition(state, event)`.** `always_full_lock` (§2.6, §3.2) change l'état d'arrivée des déclencheurs automatiques. Si cette option était lue d'une variable globale ou d'un champ d'objet, la fonction cesserait d'être pure et la propriété du §8.1 — un produit fini, énumérable — cesserait d'être vraie. Passée en paramètre `Copy`, la fonction reste pure et le domaine reste fini : cinq états × quatorze événements × deux politiques, soit **140 cas**, tous énumérés par le test ci-dessous.

**Pourquoi `ClientDisconnected` dépend de la classe, alors que le §3.2 et T0'' donnent la déconnexion pour destructrice sans condition.** Le §3 fait porter une classe à cet événement — un champ qui n'aurait aucun usage si la décision n'en dépendait pas — et le §5.2 interdit à `Renderer` et `Browser` de détruire un coffre en attente par un `Lock`, au motif que ce serait « un déni de service pire qu'un verrouillage ordinaire, puisqu'irréversible ». Traiter la déconnexion comme inconditionnelle laisserait à ces deux classes exactement le contournement que le §5.2 ferme : se connecter, puis se déconnecter. Ce plan retient donc la règle de sécurité, et la divergence est signalée plutôt que résolue en silence.

**Table des transitions**, reprise de §3.3 et complétée pour les paires que ce tableau ne nomme pas :

| État de départ | Événement | Vers | Effets |
|---|---|---|---|
| `NoVault` | `VaultCreated` | `PendingCreation` | `EmitStateChanged` |
| `NoVault` | tout autre | `NoVault` | aucun |
| `PendingCreation` | `CreationConfirmed` | `Unlocked` | `EmitStateChanged` |
| `PendingCreation` | `Lock { Terminal }`, `ClientDisconnected { Terminal }`, `IdleTimeout`, `WorkstationLocked`, `SessionEnding` | `NoVault` | `DestroyPendingVault`, `EmitStateChanged` |
| `PendingCreation` | `Suspending` | `NoVault` | `DestroyPendingVault`, `ClearClipboard`, `CancelInFlightRequests`, `EmitStateChanged` |
| `PendingCreation` | `Lock`/`ClientDisconnected` de `Renderer` ou `Browser`, et tout autre | `PendingCreation` | aucun |
| `Locked`, `SessionLocked` | `UnlockSucceeded` | `Unlocked` | `ResetFailureCounter`, `EmitStateChanged` |
| `Locked`, `SessionLocked` | `UnlockFailed` | inchangé | `RecordFailedAttempt` (**aucun** `EmitStateChanged`) |
| `Locked`, `SessionLocked` | tout autre | inchangé | aucun |
| `Unlocked` | `IdleTimeout`, `WorkstationLocked`, `Suspending` | `SessionLocked`, ou `Locked` si `always_full_lock` | `SealVaultKeyIfAvailable` (seulement vers `SessionLocked`), `DestroyUnlockedVault`, `ClearClipboard`, `CancelInFlightRequests`, `EmitStateChanged` |
| `Unlocked` | `Lock { _ }`, `SessionEnding` | `Locked` | `DestroyUnlockedVault`, `ClearClipboard`, `CancelInFlightRequests`, `EmitStateChanged` |
| `Unlocked` | tout autre | `Unlocked` | aucun |

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/lock/machine.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    const POLITIQUES: [LockPolicy; 2] = [
        LockPolicy { always_full_lock: false },
        LockPolicy { always_full_lock: true },
    ];

    /// Les cinq déclencheurs de verrouillage du §3.2, hors `Lock`, qui a sa
    /// propre ligne parce que son effet dépend de la classe émettrice.
    const DECLENCHEURS: [LockEvent; 4] = [
        LockEvent::IdleTimeout,
        LockEvent::WorkstationLocked,
        LockEvent::SessionEnding,
        LockEvent::Suspending,
    ];

    #[test]
    fn le_domaine_est_fini_et_entierement_couvert() {
        // 5 états × 14 événements × 2 politiques = 140 cas. Les échantillonner
        // serait accepter une couverture partielle sans raison (§8.1).
        assert_eq!(LockEvent::all().len(), 14);
        let mut cas = 0usize;
        for etat in VaultState::ALL {
            for evenement in LockEvent::all() {
                for politique in POLITIQUES {
                    let t = transition(etat, evenement, politique);

                    // `EmitStateChanged` est présent si et seulement si
                    // l'état change, et porte toujours l'état d'arrivée.
                    let emis: Vec<VaultState> = t
                        .effects
                        .iter()
                        .filter_map(|e| match e {
                            Effect::EmitStateChanged(s) => Some(*s),
                            _ => None,
                        })
                        .collect();
                    if t.next == etat {
                        assert!(emis.is_empty(), "{etat:?} + {evenement:?} : émission sur auto-boucle");
                    } else {
                        assert_eq!(emis, vec![t.next], "{etat:?} + {evenement:?}");
                    }

                    // Le scellement, quand il est demandé, précède
                    // immédiatement la destruction : c'est un couple
                    // indissociable (§3.4).
                    if let Some(i) = t.effects.iter().position(|e| *e == Effect::SealVaultKeyIfAvailable) {
                        assert_eq!(
                            t.effects.get(i + 1),
                            Some(&Effect::DestroyUnlockedVault),
                            "{etat:?} + {evenement:?} : sceller et détruire séparés"
                        );
                        assert_eq!(t.next, VaultState::SessionLocked);
                    }
                    cas += 1;
                }
            }
        }
        assert_eq!(cas, 140);
    }

    #[test]
    fn p4_tout_declencheur_recu_en_deverrouille_mene_dans_la_famille() {
        for politique in POLITIQUES {
            for evenement in DECLENCHEURS {
                let t = transition(VaultState::Unlocked, evenement, politique);
                assert!(
                    t.next.is_locked_family(),
                    "{evenement:?} mène à {:?}, hors de la famille verrouillée",
                    t.next
                );
                assert!(t.effects.contains(&Effect::DestroyUnlockedVault));
            }
            for classe in TrustClass::ALL {
                let t = transition(VaultState::Unlocked, LockEvent::Lock { class: classe }, politique);
                assert_eq!(t.next, VaultState::Locked, "verrouillage manuel depuis {classe:?}");
            }
        }
    }

    #[test]
    fn le_routage_distingue_automatique_et_delibere() {
        let ordinaire = LockPolicy { always_full_lock: false };
        for evenement in [LockEvent::IdleTimeout, LockEvent::WorkstationLocked, LockEvent::Suspending] {
            assert_eq!(
                transition(VaultState::Unlocked, evenement, ordinaire).next,
                VaultState::SessionLocked,
                "{evenement:?} est automatique"
            );
        }
        assert_eq!(
            transition(VaultState::Unlocked, LockEvent::SessionEnding, ordinaire).next,
            VaultState::Locked,
            "la fermeture de session est délibérée : le processus se termine"
        );
    }

    #[test]
    fn always_full_lock_force_le_verrouillage_complet_partout() {
        let strict = LockPolicy { always_full_lock: true };
        for evenement in DECLENCHEURS {
            assert_eq!(
                transition(VaultState::Unlocked, evenement, strict).next,
                VaultState::Locked,
                "{evenement:?}"
            );
        }
    }

    #[test]
    fn p20_seule_la_classe_terminal_detruit_un_coffre_en_attente() {
        for politique in POLITIQUES {
            let t = transition(
                VaultState::PendingCreation,
                LockEvent::Lock { class: TrustClass::Terminal },
                politique,
            );
            assert_eq!(t.next, VaultState::NoVault);
            assert!(t.effects.contains(&Effect::DestroyPendingVault));

            for classe in [TrustClass::Renderer, TrustClass::Browser] {
                let t = transition(
                    VaultState::PendingCreation,
                    LockEvent::Lock { class: classe },
                    politique,
                );
                assert_eq!(t.next, VaultState::PendingCreation, "{classe:?}");
                assert!(t.effects.is_empty(), "{classe:?} : {:?}", t.effects);
            }
        }
    }

    #[test]
    fn une_deconnexion_suit_la_meme_regle_de_classe_qu_un_verrouillage() {
        let p = LockPolicy::default();
        let t = transition(
            VaultState::PendingCreation,
            LockEvent::ClientDisconnected { class: TrustClass::Terminal },
            p,
        );
        assert_eq!(t.next, VaultState::NoVault);
        assert!(t.effects.contains(&Effect::DestroyPendingVault));

        for classe in [TrustClass::Renderer, TrustClass::Browser] {
            let t = transition(
                VaultState::PendingCreation,
                LockEvent::ClientDisconnected { class: classe },
                p,
            );
            assert_eq!(t.next, VaultState::PendingCreation, "{classe:?}");
            assert!(t.effects.is_empty());
        }
    }

    #[test]
    fn tout_declencheur_detruit_un_coffre_en_attente() {
        let p = LockPolicy::default();
        for evenement in DECLENCHEURS {
            let t = transition(VaultState::PendingCreation, evenement, p);
            assert_eq!(t.next, VaultState::NoVault, "{evenement:?}");
            assert!(t.effects.contains(&Effect::DestroyPendingVault), "{evenement:?}");
        }
        // Une déconnexion en `Unlocked` n'a aucun effet : le coffre ne
        // dépend pas de la présence d'un client.
        for classe in TrustClass::ALL {
            let t = transition(
                VaultState::Unlocked,
                LockEvent::ClientDisconnected { class: classe },
                p,
            );
            assert_eq!(t.next, VaultState::Unlocked);
            assert!(t.effects.is_empty());
        }
    }

    #[test]
    fn t8_un_echec_d_authentification_est_une_auto_boucle_muette() {
        let p = LockPolicy::default();
        for etat in [VaultState::Locked, VaultState::SessionLocked] {
            let t = transition(etat, LockEvent::UnlockFailed, p);
            assert_eq!(t.next, etat);
            assert_eq!(t.effects, vec![Effect::RecordFailedAttempt]);
        }
    }

    #[test]
    fn un_deverrouillage_reussi_remet_le_compteur_a_zero() {
        let p = LockPolicy::default();
        for etat in [VaultState::Locked, VaultState::SessionLocked] {
            let t = transition(etat, LockEvent::UnlockSucceeded, p);
            assert_eq!(t.next, VaultState::Unlocked);
            assert!(t.effects.contains(&Effect::ResetFailureCounter));
        }
    }

    #[test]
    fn p5_un_second_declencheur_laisse_l_etat_verrouille_ou_il_est() {
        let p = LockPolicy::default();
        for etat in [VaultState::Locked, VaultState::SessionLocked] {
            for evenement in DECLENCHEURS {
                let t = transition(etat, evenement, p);
                assert_eq!(t.next, etat, "{etat:?} + {evenement:?}");
                assert!(t.effects.is_empty());
            }
            for classe in TrustClass::ALL {
                let t = transition(etat, LockEvent::Lock { class: classe }, p);
                assert_eq!(t.next, etat, "verrouillage idempotent depuis {classe:?}");
                assert!(t.effects.is_empty());
            }
        }
    }

    #[test]
    fn t11_aucun_chemin_de_demarrage_ne_restaure_un_etat_deverrouille() {
        assert_eq!(initial_state(true), VaultState::Locked);
        assert_eq!(initial_state(false), VaultState::NoVault);
    }

    #[test]
    fn la_creation_ne_part_que_de_aucun_coffre() {
        let p = LockPolicy::default();
        assert_eq!(
            transition(VaultState::NoVault, LockEvent::VaultCreated, p).next,
            VaultState::PendingCreation
        );
        for etat in [VaultState::Locked, VaultState::SessionLocked, VaultState::Unlocked] {
            let t = transition(etat, LockEvent::VaultCreated, p);
            assert_eq!(t.next, etat, "{etat:?}");
            assert!(t.effects.is_empty());
        }
    }

    #[test]
    fn la_confirmation_ne_part_que_de_creation_en_attente() {
        let p = LockPolicy::default();
        assert_eq!(
            transition(VaultState::PendingCreation, LockEvent::CreationConfirmed, p).next,
            VaultState::Unlocked
        );
        for etat in [VaultState::NoVault, VaultState::Locked, VaultState::Unlocked] {
            assert_eq!(transition(etat, LockEvent::CreationConfirmed, p).next, etat, "{etat:?}");
        }
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent lock::`
Expected: FAIL à la compilation — module `lock` introuvable.

- [ ] **Step 3: Écrire `lock/machine.rs`**

```rust
//! Machine à états de verrouillage, **fonction pure**.
//!
//! `transition` ne voit rien d'autre que l'état, l'événement et la politique.
//! Tout ce dont la décision dépend se trouve donc dans l'un des trois — c'est
//! pour cela que l'événement `Lock` porte la **classe de confiance** de la
//! connexion émettrice : la règle du §5.2 devient vraie *de la fonction
//! elle-même*, donc énumérable exhaustivement par les tests, plutôt que
//! d'être une politique appliquée quelque part en amont et invérifiable au
//! niveau où la propriété est énoncée.
//!
//! Elle ne **fait** rien : elle rend une liste d'effets, exécutée par
//! l'acteur.

use sidvault_proto::{TrustClass, VaultState};

/// Ce qui peut arriver à la machine à états.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockEvent {
    /// `CreateVault` a construit un coffre en mémoire.
    VaultCreated,
    /// `ConfirmVaultCreation` a réussi la première écriture.
    CreationConfirmed,
    /// Verrouillage manuel demandé par un client.
    ///
    /// La classe **n'est jamais auto-déclarée** : aucun champ du protocole
    /// ne la porte, le serveur l'attache à partir de la connexion elle-même.
    Lock {
        /// Classe de confiance de la connexion émettrice.
        class: TrustClass,
    },
    /// Un client s'est déconnecté. Même provenance non falsifiable.
    ClientDisconnected {
        /// Classe de confiance de la connexion qui s'est fermée.
        class: TrustClass,
    },
    /// Le seuil d'inactivité de l'état courant est dépassé.
    IdleTimeout,
    /// La station de travail a été verrouillée. Produit par la couche Win32
    /// (J2b) ; injecté directement en J2a.
    WorkstationLocked,
    /// La session Windows se ferme.
    SessionEnding,
    /// La machine va être suspendue.
    Suspending,
    /// Des facteurs corrects ont ouvert le coffre.
    UnlockSucceeded,
    /// Des facteurs incorrects ont été présentés.
    UnlockFailed,
}

impl LockEvent {
    /// Les **quatorze** événements concrets : les deux variantes portant une
    /// classe comptent pour trois chacune. Sert aux tests exhaustifs du
    /// §8.1.
    pub fn all() -> Vec<LockEvent> {
        let mut tous = vec![
            Self::VaultCreated,
            Self::CreationConfirmed,
            Self::IdleTimeout,
            Self::WorkstationLocked,
            Self::SessionEnding,
            Self::Suspending,
            Self::UnlockSucceeded,
            Self::UnlockFailed,
        ];
        for classe in TrustClass::ALL {
            tous.push(Self::Lock { class: classe });
            tous.push(Self::ClientDisconnected { class: classe });
        }
        tous
    }
}

/// Ce que l'acteur doit faire à la suite d'une transition, **dans cet
/// ordre**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Sceller la clé de coffre, si le scellement est disponible.
    ///
    /// **Sans effet en J2a** : il n'existe nulle part où sceller tant que
    /// J2b n'existe pas, et la sortie de `SessionLocked` reste identique à
    /// celle de `Locked`. L'effet existe déjà pour que son ordre relatif à
    /// la destruction soit fixé et testé dès maintenant : sceller **puis**
    /// détruire n'est pas un ordre de préférence — sceller après destruction
    /// est impossible, et détruire sans sceller est un verrouillage complet
    /// déguisé.
    SealVaultKeyIfAvailable,
    /// Détruire le `UnlockedVault` déverrouillé : un `Option` remplacé par
    /// `None` au bon instant, pas une sortie de portée différée.
    DestroyUnlockedVault,
    /// Détruire le `UnlockedVault` en attente de confirmation, la clé de
    /// coffre, la clé de récupération et les octets du fichier-clé.
    DestroyPendingVault,
    /// Effacer le presse-papiers si l'agent y a déposé un secret.
    ClearClipboard,
    /// Annuler les requêtes en vol.
    CancelInFlightRequests,
    /// Remettre à zéro le compteur d'échecs consécutifs.
    ResetFailureCounter,
    /// Incrémenter le compteur d'échecs et horodater l'échec.
    RecordFailedAttempt,
    /// Pousser `StateChanged` à tous les clients connectés.
    EmitStateChanged(VaultState),
}

/// Options de verrouillage influant sur l'état d'arrivée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LockPolicy {
    /// Force le verrouillage complet sur **tous** les déclencheurs.
    pub always_full_lock: bool,
}

/// Résultat d'une transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    /// État d'arrivée.
    pub next: VaultState,
    /// Effets à exécuter dans l'ordre.
    pub effects: Vec<Effect>,
}

impl Transition {
    fn immobile(state: VaultState) -> Self {
        Self { next: state, effects: Vec::new() }
    }
}

/// État au démarrage du processus.
///
/// Il n'existe **aucun** chemin de démarrage restaurant un état déverrouillé
/// (T11) : l'agent démarre verrouillé si un coffre existe, sans coffre
/// sinon.
pub fn initial_state(vault_present: bool) -> VaultState {
    if vault_present {
        VaultState::Locked
    } else {
        VaultState::NoVault
    }
}

/// La transition.
pub fn transition(state: VaultState, event: LockEvent, policy: LockPolicy) -> Transition {
    match state {
        VaultState::NoVault => match event {
            LockEvent::VaultCreated => Transition {
                next: VaultState::PendingCreation,
                effects: vec![Effect::EmitStateChanged(VaultState::PendingCreation)],
            },
            _ => Transition::immobile(state),
        },

        VaultState::PendingCreation => match event {
            LockEvent::CreationConfirmed => Transition {
                next: VaultState::Unlocked,
                effects: vec![Effect::EmitStateChanged(VaultState::Unlocked)],
            },

            // Seule la classe qui a pu déclencher `CreateVault` a un intérêt
            // légitime à y mettre fin. La clé de récupération n'existe sous
            // forme récupérable qu'à cet instant précis de la vie d'un
            // coffre ; laisser la classe la moins privilégiée du système la
            // faire disparaître par un seul message, sans confirmation ni
            // geste, serait un déni de service irréversible.
            LockEvent::Lock { class } | LockEvent::ClientDisconnected { class } => {
                if class == TrustClass::Terminal {
                    detruire_en_attente(false)
                } else {
                    Transition::immobile(state)
                }
            }

            LockEvent::IdleTimeout | LockEvent::WorkstationLocked | LockEvent::SessionEnding => {
                detruire_en_attente(false)
            }

            LockEvent::Suspending => detruire_en_attente(true),

            LockEvent::VaultCreated | LockEvent::UnlockSucceeded | LockEvent::UnlockFailed => {
                Transition::immobile(state)
            }
        },

        VaultState::Locked | VaultState::SessionLocked => match event {
            LockEvent::UnlockSucceeded => Transition {
                next: VaultState::Unlocked,
                effects: vec![
                    Effect::ResetFailureCounter,
                    Effect::EmitStateChanged(VaultState::Unlocked),
                ],
            },
            // Auto-boucle : aucun `StateChanged`, y compris au deuxième
            // échec et aux suivants (§5.2.1).
            LockEvent::UnlockFailed => Transition {
                next: state,
                effects: vec![Effect::RecordFailedAttempt],
            },
            _ => Transition::immobile(state),
        },

        VaultState::Unlocked => match event {
            // Déclencheurs automatiques.
            LockEvent::IdleTimeout | LockEvent::WorkstationLocked | LockEvent::Suspending => {
                let cible = if policy.always_full_lock {
                    VaultState::Locked
                } else {
                    VaultState::SessionLocked
                };
                verrouiller(cible)
            }

            // Déclencheurs délibérés. La fermeture de session mène au
            // verrouillage complet non pour une raison de sécurité
            // différente, mais parce que le processus se termine : il n'y a
            // plus de mémoire où faire survivre un blob scellé.
            LockEvent::Lock { .. } | LockEvent::SessionEnding => verrouiller(VaultState::Locked),

            LockEvent::ClientDisconnected { .. }
            | LockEvent::VaultCreated
            | LockEvent::CreationConfirmed
            | LockEvent::UnlockSucceeded
            | LockEvent::UnlockFailed => Transition::immobile(state),
        },
    }
}

fn detruire_en_attente(suspension: bool) -> Transition {
    let mut effets = vec![Effect::DestroyPendingVault];
    if suspension {
        effets.push(Effect::ClearClipboard);
        effets.push(Effect::CancelInFlightRequests);
    }
    effets.push(Effect::EmitStateChanged(VaultState::NoVault));
    Transition { next: VaultState::NoVault, effects: effets }
}

fn verrouiller(cible: VaultState) -> Transition {
    let mut effets = Vec::new();
    // Le couple indissociable du §3.4, dans cet ordre et seulement quand il
    // y a quelque chose à sceller.
    if cible == VaultState::SessionLocked {
        effets.push(Effect::SealVaultKeyIfAvailable);
    }
    effets.push(Effect::DestroyUnlockedVault);
    effets.push(Effect::ClearClipboard);
    effets.push(Effect::CancelInFlightRequests);
    effets.push(Effect::EmitStateChanged(cible));
    Transition { next: cible, effects: effets }
}
```

- [ ] **Step 4: Écrire `lock/mod.rs` et déclarer**

`crates/sidvault-agent/src/lock/mod.rs` :

```rust
//! Verrouillage : machine à états et minuterie.

pub mod machine;

pub use machine::{initial_state, transition, Effect, LockEvent, LockPolicy, Transition};
```

Dans `crates/sidvault-agent/src/lib.rs` :

```rust
pub mod lock;

pub use lock::{initial_state, transition, Effect, LockEvent, LockPolicy, Transition};
```

- [ ] **Step 5: Vérifier**

Run: `cargo test -p sidvault-agent lock`
Expected: PASS, 12 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 76 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): add the lock state machine as a pure function

transition sees the state, the event and the policy, and nothing else.
That is what lets the 5 x 14 x 2 product be enumerated exhaustively
instead of sampled, and it is why the Lock event carries the trust
class of the connection that sent it: the section 5.2 rule becomes true
of the function itself rather than being a policy applied upstream and
unverifiable where the property is stated.

always_full_lock is a parameter rather than a field read from
configuration, so purity survives the option.

A disconnection follows the same class rule as a manual lock. The
specification gives disconnection as unconditionally destructive in one
place while giving the event a class in another, and treating it as
unconditional would leave Renderer and Browser exactly the bypass the
class rule closes: connect, then disconnect. The plan records the
divergence rather than resolving it silently.

Sealing and destroying are emitted as an adjacent pair and tested as
one: sealing after destruction is impossible, and destroying without
sealing is a full lock in disguise."
```

---

### Task 17: `sidvault-agent` — un seul contrôle périodique, deux seuils

**Files:**
- Create: `crates/sidvault-agent/src/lock/timer.rs`
- Modify: `crates/sidvault-agent/src/lock/mod.rs`

**Interfaces:**
- Consumes (tâches 6, 7, 10, 16) : `Clock`, `IdleSource`, `AgentConfig`, `LockEvent`. De `sidvault-proto` : `VaultState`.
- Produces :
  - `pub const CHECK_PERIOD_MS: u64 = 20_000;`
  - `pub fn idle_threshold_ms(state: VaultState, config: &AgentConfig) -> Option<u64>`
  - `pub fn should_fire(state: VaultState, config: &AgentConfig, idle_ms: u64) -> bool`
  - `pub async fn run_idle_checker(clock: Arc<dyn Clock>, idle: Arc<dyn IdleSource>, config: AgentConfig, state_rx: tokio::sync::watch::Receiver<VaultState>, events: tokio::sync::mpsc::Sender<LockEvent>)`

**Ce que cette tâche ne fait pas :**
- Elle ne crée **jamais** deux boucles. Les deux seuils — `idle_timeout_secs` en `Unlocked`, `pending_creation_timeout_secs` en `PendingCreation` — partagent le même contrôle périodique et la même horloge injectée. Deux minuteurs concurrents introduiraient exactement la classe de divergence que ce mécanisme existe pour empêcher.
- Elle ne laisse **jamais** courir un minuteur unique posé au démarrage : l'attente est replanifiée à chaque tour à partir de l'horloge injectée, pour qu'une divergence entre l'horloge de minuterie et l'horloge murale soit rattrapée au contrôle suivant plutôt que de s'accumuler.
- Elle n'**accumule** rien. La décision ne dépend que de la valeur d'inactivité relue à chaque tour, jamais d'un compteur tenu entre deux tours : c'est ce qui rend impossible de manquer silencieusement un cycle après un saut d'horloge (P6).
- Elle ne verrouille rien elle-même : elle envoie `LockEvent::IdleTimeout`, l'acteur décide.
- Elle ne se tait pas si l'état n'a pas encore changé au tour suivant : un second `IdleTimeout` est le cas normal, et la machine à états le traite comme une auto-boucle (P5).

**Latence assumée.** L'API est un instantané, pas un flux : la détection est en retard d'au plus une période, soit vingt secondes. Acceptable pour un seuil réglé en minutes, inacceptable si un futur besoin exigeait la seconde près.

**Conséquence à ne pas masquer.** Le seuil de `PendingCreation` se compare à la **même** mesure d'inactivité, qui est celle de la session Windows entière. Un utilisateur qui tape dans une autre application maintient donc en vie un écran de confirmation abandonné. C'est ce que la spécification demande — le §3.1 parle bien du minuteur d'inactivité, avec son propre délai — et c'est le comportement voulu : ce que ce minuteur vise est un poste laissé sans surveillance, pas un utilisateur occupé ailleurs.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/lock/timer.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::idle::TestIdleSource;

    #[test]
    fn seuls_deux_etats_portent_un_seuil() {
        let c = AgentConfig::default();
        assert_eq!(idle_threshold_ms(VaultState::Unlocked, &c), Some(600_000));
        assert_eq!(idle_threshold_ms(VaultState::PendingCreation, &c), Some(300_000));
        for etat in [VaultState::NoVault, VaultState::Locked, VaultState::SessionLocked] {
            assert_eq!(idle_threshold_ms(etat, &c), None, "{etat:?}");
        }
    }

    #[test]
    fn le_seuil_est_atteint_a_l_egalite_et_jamais_avant() {
        let c = AgentConfig::default();
        assert!(!should_fire(VaultState::Unlocked, &c, 599_999));
        assert!(should_fire(VaultState::Unlocked, &c, 600_000));
        assert!(!should_fire(VaultState::PendingCreation, &c, 299_999));
        assert!(should_fire(VaultState::PendingCreation, &c, 300_000));
        // Un état sans seuil ne déclenche jamais, quelle que soit
        // l'inactivité.
        assert!(!should_fire(VaultState::Locked, &c, u64::MAX));
    }

    #[test]
    fn p6_aucun_cycle_n_est_manque_apres_un_saut_d_horloge() {
        // La décision ne dépend que de la valeur relue : une suite
        // irrégulière, y compris un saut brusque simulant une veille, ne
        // peut pas faire manquer le franchissement.
        let c = AgentConfig::default();
        let mut declenchements = 0usize;
        for inactivite in [0u64, 1_000, 500, 19_000, 4_000_000, 0, 600_000] {
            if should_fire(VaultState::Unlocked, &c, inactivite) {
                declenchements += 1;
            }
        }
        assert_eq!(declenchements, 2, "4 000 000 ms et 600 000 ms franchissent le seuil");
    }

    #[tokio::test(start_paused = true)]
    async fn la_boucle_declenche_au_plus_une_periode_apres_le_seuil() {
        let horloge = Arc::new(TestClock::new(0));
        let inactivite = Arc::new(TestIdleSource::new(0));
        let (state_tx, state_rx) = tokio::sync::watch::channel(VaultState::Unlocked);
        let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(8);

        let tache = tokio::spawn(run_idle_checker(
            horloge.clone(),
            inactivite.clone(),
            AgentConfig::default(),
            state_rx,
            events_tx,
        ));

        // Sous le seuil : rien, même après plusieurs périodes.
        tokio::time::advance(std::time::Duration::from_millis(CHECK_PERIOD_MS * 3)).await;
        assert!(events_rx.try_recv().is_err());

        inactivite.set_idle_ms(600_000);
        tokio::time::advance(std::time::Duration::from_millis(CHECK_PERIOD_MS + 1)).await;
        assert_eq!(events_rx.recv().await, Some(LockEvent::IdleTimeout));

        drop(state_tx);
        tache.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn p21_creation_en_attente_expire_a_son_propre_seuil() {
        let horloge = Arc::new(TestClock::new(0));
        let inactivite = Arc::new(TestIdleSource::new(0));
        let (state_tx, state_rx) = tokio::sync::watch::channel(VaultState::PendingCreation);
        let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(8);

        let tache = tokio::spawn(run_idle_checker(
            horloge.clone(),
            inactivite.clone(),
            AgentConfig::default(),
            state_rx,
            events_tx,
        ));

        // 299 999 ms : juste sous le seuil propre à cet état. Ce test
        // vérifie que c'est bien le seuil court — 300 s — qui s'applique
        // ici, et qu'il ne déclenche **jamais avant** son échéance.
        inactivite.set_idle_ms(299_999);
        tokio::time::advance(std::time::Duration::from_millis(CHECK_PERIOD_MS * 2)).await;
        assert!(events_rx.try_recv().is_err(), "déclenché avant le seuil");

        inactivite.set_idle_ms(300_000);
        tokio::time::advance(std::time::Duration::from_millis(CHECK_PERIOD_MS + 1)).await;
        assert_eq!(events_rx.recv().await, Some(LockEvent::IdleTimeout));

        drop(state_tx);
        tache.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn la_boucle_s_arrete_quand_le_canal_se_ferme() {
        let horloge = Arc::new(TestClock::new(0));
        let inactivite = Arc::new(TestIdleSource::new(u64::MAX));
        let (_state_tx, state_rx) = tokio::sync::watch::channel(VaultState::Unlocked);
        let (events_tx, events_rx) = tokio::sync::mpsc::channel(1);
        drop(events_rx);

        let tache = tokio::spawn(run_idle_checker(
            horloge,
            inactivite,
            AgentConfig::default(),
            state_rx,
            events_tx,
        ));
        tokio::time::advance(std::time::Duration::from_millis(CHECK_PERIOD_MS + 1)).await;
        assert!(tache.await.is_ok(), "la boucle doit se terminer proprement");
    }
}
```

Ajouter `tokio` avec la feature `macros` aux `dev-dependencies` de l'agent — elle est déjà dans les `dependencies`, donc `#[tokio::test]` est disponible sans ajout, mais la feature `test-util` (que `start_paused` exige) doit être ajoutée aux `dev-dependencies` :

```toml
[dev-dependencies]
proptest.workspace = true
tempfile.workspace = true
tokio = { workspace = true, features = ["test-util"] }
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent timer`
Expected: FAIL à la compilation — module `timer` introuvable.

- [ ] **Step 3: Écrire `lock/timer.rs`**

```rust
//! Contrôle périodique d'inactivité.
//!
//! `GetLastInputInfo` est un instantané, pas un flux : un contrôle
//! périodique l'interroge, **replanifié à chaque exécution à partir de
//! l'horloge injectée**, jamais laissé courir sur un minuteur unique posé au
//! démarrage — pour qu'une divergence entre l'horloge de minuterie et
//! l'horloge murale soit rattrapée au contrôle suivant plutôt que de
//! s'accumuler.
//!
//! **Ce même contrôle sert les deux seuils, sans second minuteur.** Le seuil
//! comparé dépend de l'état courant. C'est une lecture de plus dans une
//! boucle qui existe déjà : deux minuteurs concurrents introduiraient
//! exactement la classe de divergence que ce module existe pour empêcher.

use std::sync::Arc;
use std::time::Duration;

use sidvault_proto::VaultState;

use crate::clock::Clock;
use crate::config::AgentConfig;
use crate::idle::IdleSource;
use crate::lock::machine::LockEvent;

/// Période du contrôle, en millisecondes.
///
/// Coût assumé : une latence de détection égale à la période, acceptable
/// pour un seuil réglé en minutes, inacceptable si un futur besoin exigeait
/// la seconde près.
pub const CHECK_PERIOD_MS: u64 = 20_000;

/// Seuil d'inactivité applicable dans cet état, s'il y en a un.
///
/// Les deux minuteurs sont **distincts et ne coexistent jamais** : le
/// premier ne concerne que `Unlocked`, le second que `PendingCreation`. Les
/// trois autres états n'ont aucun seuil — il n'y a rien à y verrouiller.
pub fn idle_threshold_ms(state: VaultState, config: &AgentConfig) -> Option<u64> {
    match state {
        VaultState::Unlocked => Some(u64::from(config.idle_timeout_secs) * 1_000),
        VaultState::PendingCreation => {
            Some(u64::from(config.pending_creation_timeout_secs) * 1_000)
        }
        VaultState::NoVault | VaultState::Locked | VaultState::SessionLocked => None,
    }
}

/// Faut-il déclencher, avec cette inactivité mesurée ?
///
/// Fonction pure, et c'est délibéré : c'est elle qui porte la décision, la
/// boucle ne fait que l'interroger. Elle ne dépend **que** de la valeur
/// relue, jamais d'un compteur tenu entre deux tours — c'est ce qui rend
/// impossible de manquer silencieusement un cycle après un saut d'horloge.
pub fn should_fire(state: VaultState, config: &AgentConfig, idle_ms: u64) -> bool {
    match idle_threshold_ms(state, config) {
        Some(seuil) => idle_ms >= seuil,
        None => false,
    }
}

/// Boucle de contrôle.
///
/// Se termine quand le canal d'événements se ferme, c'est-à-dire quand
/// l'acteur s'arrête.
pub async fn run_idle_checker(
    clock: Arc<dyn Clock>,
    idle: Arc<dyn IdleSource>,
    config: AgentConfig,
    mut state_rx: tokio::sync::watch::Receiver<VaultState>,
    events: tokio::sync::mpsc::Sender<LockEvent>,
) {
    loop {
        let debut = clock.monotonic_ms();

        // L'emprunt sur le `watch` est relâché à la fin de cette
        // instruction : le tenir à travers un `await` bloquerait l'acteur.
        let etat = *state_rx.borrow_and_update();

        if should_fire(etat, &config, idle.idle_ms()) && events.send(LockEvent::IdleTimeout).await.is_err() {
            return;
        }

        // Replanification à partir de l'horloge injectée : le temps déjà
        // consommé par ce tour est retiré de l'attente, plutôt qu'ajouté à
        // une échéance posée une fois pour toutes.
        let ecoule = clock.monotonic_ms().saturating_sub(debut);
        let attente = CHECK_PERIOD_MS.saturating_sub(ecoule).max(1);
        tokio::time::sleep(Duration::from_millis(attente)).await;
    }
}
```

- [ ] **Step 4: Déclarer le module**

Dans `crates/sidvault-agent/src/lock/mod.rs`, ajouter :

```rust
pub mod timer;

pub use timer::{idle_threshold_ms, run_idle_checker, should_fire, CHECK_PERIOD_MS};
```

- [ ] **Step 5: Vérifier**

Run: `cargo test -p sidvault-agent timer`
Expected: PASS, 6 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 82 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): drive both idle thresholds from one periodic check

The pending-creation timeout and the ordinary idle timeout are two
thresholds read from one loop, never two loops. Two concurrent timers
would introduce exactly the drift this mechanism exists to prevent.

The wait is recomputed from the injected clock on every pass rather
than armed once at startup, so a divergence between the timer clock and
wall time is caught on the next check instead of accumulating. And the
decision depends only on the idle value re-read each pass, never on a
counter kept between passes, which is what makes it impossible to miss
a cycle silently after a clock jump.

Detection therefore lags by at most one period. That is acceptable for
a threshold set in minutes and would not be if anything ever needed
second precision."
```

---

### Task 18: `sidvault-agent` — le manifeste d'empreintes et son mode développement

**Files:**
- Create: `crates/sidvault-agent/src/manifest.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6, 8) : `VaultFs`, `Journal`. De `sidvault-proto` : `TrustClass`, `ManifestMode`.
- Produces :
  - `pub const MANIFEST_FILE_NAME: &str = "clients.manifest.toml";`
  - `pub struct ManifestEntry { pub file: String, pub sha256: [u8; 32], pub class: TrustClass }`
  - `pub struct ClientManifest` — `parse(&str) -> Result<Self, ManifestError>`, `from_entries(Vec<ManifestEntry>) -> Result<Self, ManifestError>`, `class_for(&self, &[u8; 32]) -> Option<TrustClass>`, `entries(&self) -> &[ManifestEntry]`, `len()`, `is_empty()`.
  - `pub enum ManifestError { Malformed { line: usize }, UnknownKey { line: usize }, UnknownClass { line: usize }, PathInFileName { line: usize }, IncompleteEntry, ContradictoryClass { file_a: String, file_b: String } }`
  - `pub fn dev_class_for_file_name(file_name: &str) -> Option<TrustClass>`
  - `pub fn fingerprint(bytes: &[u8]) -> [u8; 32]`
  - `pub struct ManifestResolution { pub manifest: ClientManifest, pub mode: ManifestMode, pub trust_root: PathBuf }`
  - `pub fn resolve(fs: &dyn VaultFs, agent_exe: &Path, installed_root: &Path, journal: &Journal) -> Result<ManifestResolution, ManifestError>`

**Format**, littéralement celui du §4.2.1 : un fichier TOML `clients.manifest.toml`, dans la racine de confiance, à côté des binaires qu'il décrit. Une entrée par binaire client, portant **trois champs et rien d'autre** — le nom de fichier attendu **sans chemin**, l'empreinte SHA-256 en hexadécimal minuscule, et la classe de confiance parmi `terminal`, `renderer`, `browser`.

```toml
[[client]]
file = "sidvault.exe"
sha256 = "9f2c...b1"
class = "terminal"
```

Le format est le même dans les deux modes, pour qu'il n'existe qu'un seul analyseur et un seul chemin de décision : ce que J5 remplace est le *producteur* du fichier, jamais son interprétation.

**Choix du mode** : mode installé si et seulement si un manifeste existe dans la racine installée **et** que l'agent lui-même se trouve sous cette racine. Tout autre cas est le mode développement.

**Correspondance nom → classe en mode développement**, codée en dur :

| Nom de fichier attendu | Classe attribuée | Existe aussi en mode installé ? |
|---|---|---|
| `sidvault.exe` | `terminal` | oui |
| `sidvault-ui.exe` | `renderer` | oui |
| `sidvault-proxy.exe` | `browser` | oui |
| `sidvault-testclient.exe` | `terminal` | **non — jamais** |

**Ce que cette tâche ne fait pas :**
- Elle n'attribue **aucune classe par défaut**, et n'a **aucun repli**. Une empreinte absente de la table est un rejet ; le refus est l'état de départ, pas une exception.
- Elle ne fait **jamais** correspondre un nom par préfixe. Un préfixe `sidvault-` classerait `sidvault_core-3f2a91c4e0b7d5a8.exe` — un exécutable de test que cargo dépose dans ce même répertoire à chaque compilation — parmi les clients de confiance. La correspondance est une **égalité de chaîne** sur le nom de fichier, comparée en minuscules ASCII parce que le système de fichiers Windows est insensible à la casse : `SIDVAULT.EXE` et `sidvault.exe` désignent le même fichier, et une comparaison sensible à la casse en classerait un et pas l'autre pour les mêmes octets sur disque.
- Elle n'**écrit jamais** le manifeste de développement sur disque. L'écrire créerait un artefact que l'agent relirait au démarrage suivant et qui survivrait à sa propre disparition, exactement le genre d'état résiduel que le §2.7 refuse par ailleurs. Il est reconstruit à chaque démarrage, ce qui rend un client recompilé utilisable par un simple redémarrage de l'agent.
- Elle ne **tranche jamais** une contradiction : deux entrées portant la même empreinte et des classes différentes rendent le manifeste invalide, et l'agent refuse de démarrer plutôt que d'en choisir une. C'est une contradiction dans le seul document qui fonde ses décisions d'autorisation.
- Elle ne lit **jamais** de chemin depuis le fichier : le champ `file` est un nom seul, et un nom contenant un séparateur de chemin invalide le manifeste.

**Ce à quoi la garantie se réduit en mode développement, et ce n'est pas une note de bas de page.** En mode installé, `%ProgramFiles%` n'étant inscriptible que par un administrateur, un malware de niveau utilisateur ne peut ni y déposer un faux client ni altérer le manifeste. **En mode développement, cette garantie n'existe pas** : le répertoire de l'agent est inscriptible par le compte qui exécute l'agent, donc tout ce que l'utilisateur peut écrire à côté de l'agent est de facto de confiance, pourvu que le nom soit l'un des quatre ci-dessus. La vérification d'empreinte ne défend alors plus contre un attaquant : elle ne fait que garantir la cohérence entre les binaires présents et les connexions acceptées. C'est acceptable **strictement** parce qu'en J2a il n'existe aucun produit installé à protéger, et cette acceptabilité disparaît au moment exact où un utilisateur réel installe SidVault.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/manifest.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use crate::fs::win32::Win32Fs;
    use std::sync::Arc;

    fn hex32(octet: u8) -> String {
        data_encoding::HEXLOWER.encode(&[octet; 32])
    }

    #[test]
    fn un_manifeste_valide_se_lit() {
        let texte = format!(
            "# manifeste\n[[client]]\nfile = \"sidvault.exe\"\nsha256 = \"{}\"\nclass = \"terminal\"\n\n[[client]]\nfile = \"sidvault-ui.exe\"\nsha256 = \"{}\"\nclass = \"renderer\"\n",
            hex32(0x11),
            hex32(0x22)
        );
        let m = ClientManifest::parse(&texte).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m.class_for(&[0x11; 32]), Some(TrustClass::Terminal));
        assert_eq!(m.class_for(&[0x22; 32]), Some(TrustClass::Renderer));
        assert_eq!(m.class_for(&[0x33; 32]), None, "aucune classe par défaut");
    }

    #[test]
    fn un_manifeste_contradictoire_est_refuse() {
        // P19 : la même empreinte pour deux classes fait échouer, jamais
        // choisir.
        let texte = format!(
            "[[client]]\nfile = \"a.exe\"\nsha256 = \"{h}\"\nclass = \"terminal\"\n[[client]]\nfile = \"b.exe\"\nsha256 = \"{h}\"\nclass = \"browser\"\n",
            h = hex32(0x44)
        );
        assert!(matches!(
            ClientManifest::parse(&texte),
            Err(ManifestError::ContradictoryClass { .. })
        ));
    }

    #[test]
    fn la_meme_empreinte_avec_la_meme_classe_est_tolere() {
        // Deux noms, mêmes octets, même classe : sans conséquence sur les
        // décisions d'autorisation.
        let texte = format!(
            "[[client]]\nfile = \"a.exe\"\nsha256 = \"{h}\"\nclass = \"terminal\"\n[[client]]\nfile = \"b.exe\"\nsha256 = \"{h}\"\nclass = \"terminal\"\n",
            h = hex32(0x55)
        );
        let m = ClientManifest::parse(&texte).unwrap();
        assert_eq!(m.class_for(&[0x55; 32]), Some(TrustClass::Terminal));
    }

    #[test]
    fn tout_ecart_de_format_est_refuse() {
        let bon = hex32(0x66);
        for (mauvais, quoi) in [
            (format!("file = \"a.exe\"\nsha256 = \"{bon}\"\nclass = \"terminal\"\n"), "clé hors bloc"),
            (format!("[[client]]\nfile = \"a.exe\"\nsha256 = \"{bon}\"\n"), "classe absente"),
            (format!("[[client]]\nfile = \"a.exe\"\nclass = \"terminal\"\n"), "empreinte absente"),
            (format!("[[client]]\nsha256 = \"{bon}\"\nclass = \"terminal\"\n"), "nom absent"),
            (format!("[[client]]\nfile = \"a.exe\"\nsha256 = \"{bon}\"\nclass = \"Terminal\"\n"), "classe hors énumération"),
            (format!("[[client]]\nfile = \"a.exe\"\nsha256 = \"{bon}\"\nclass = \"admin\"\n"), "classe inventée"),
            (format!("[[client]]\nfile = \"a.exe\"\nsha256 = \"ABCD\"\nclass = \"terminal\"\n"), "empreinte trop courte"),
            (format!("[[client]]\nfile = \"a.exe\"\nsha256 = \"{}\"\nclass = \"terminal\"\n", bon.to_uppercase()), "empreinte en majuscules"),
            (format!("[[client]]\nfile = \"sous\\\\a.exe\"\nsha256 = \"{bon}\"\nclass = \"terminal\"\n"), "chemin dans le nom"),
            (format!("[[client]]\nfile = \"a.exe\"\nsha256 = \"{bon}\"\nclass = \"terminal\"\nextra = \"x\"\n"), "clé inconnue"),
            (format!("[[client]]\nfile = a.exe\nsha256 = \"{bon}\"\nclass = \"terminal\"\n"), "valeur sans guillemets"),
            ("[[autre]]\n".to_owned(), "table inconnue"),
        ] {
            assert!(
                ClientManifest::parse(&mauvais).is_err(),
                "accepté à tort ({quoi}) : {mauvais}"
            );
        }
    }

    #[test]
    fn seuls_quatre_noms_recoivent_une_classe_en_developpement() {
        assert_eq!(dev_class_for_file_name("sidvault.exe"), Some(TrustClass::Terminal));
        assert_eq!(dev_class_for_file_name("sidvault-ui.exe"), Some(TrustClass::Renderer));
        assert_eq!(dev_class_for_file_name("sidvault-proxy.exe"), Some(TrustClass::Browser));
        assert_eq!(
            dev_class_for_file_name("sidvault-testclient.exe"),
            Some(TrustClass::Terminal)
        );
        // La casse ne départage pas : Windows désigne le même fichier.
        assert_eq!(dev_class_for_file_name("SIDVAULT.EXE"), Some(TrustClass::Terminal));
    }

    #[test]
    fn les_binaires_de_test_de_cargo_ne_recoivent_rien() {
        // Ce répertoire *est* celui de sortie de cargo : ces noms y sont
        // déposés à chaque compilation, en nombre variable (§4.2.1).
        for nom in [
            "sidvault_core-3f2a91c4e0b7d5a8.exe",
            "sidvault_agent-9c31f0a7b4d2e615.exe",
            "e2e-9c31f0a7b4d2e615.exe",
            "sidvault-agent.exe",
            "sidvault-autre.exe",
            "sidvault.dll",
            "build-script-build.exe",
        ] {
            assert_eq!(dev_class_for_file_name(nom), None, "classé à tort : {nom}");
        }
    }

    #[test]
    fn le_mode_developpement_balaye_le_repertoire_et_alerte() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        for (nom, contenu) in [
            ("sidvault.exe", b"cli".as_slice()),
            ("sidvault-ui.exe", b"ui".as_slice()),
            ("sidvault-testclient.exe", b"tc".as_slice()),
            ("sidvault_core-3f2a91c4e0b7d5a8.exe", b"test".as_slice()),
            ("notes.txt", b"rien".as_slice()),
        ] {
            let mut f = fs.create_new(&dir.path().join(nom)).unwrap();
            f.write_all(contenu).unwrap();
            f.close().unwrap();
        }
        let agent_exe = dir.path().join("sidvault-agent.exe");
        let mut f = fs.create_new(&agent_exe).unwrap();
        f.write_all(b"agent").unwrap();
        f.close().unwrap();

        let (journal, capture) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        let resolution = resolve(
            &fs,
            &agent_exe,
            std::path::Path::new("C:\\Program Files\\SidVault"),
            &journal,
        )
        .unwrap();

        assert_eq!(resolution.mode, sidvault_proto::ManifestMode::Development);
        assert_eq!(resolution.manifest.len(), 3, "trois noms connus sur cinq fichiers");
        assert_eq!(
            resolution.manifest.class_for(&fingerprint(b"cli")),
            Some(TrustClass::Terminal)
        );
        assert_eq!(
            resolution.manifest.class_for(&fingerprint(b"ui")),
            Some(TrustClass::Renderer)
        );
        assert_eq!(resolution.manifest.class_for(&fingerprint(b"test")), None);
        assert_eq!(resolution.manifest.class_for(&fingerprint(b"agent")), None);

        // Journalisation obligatoire, au niveau le plus visible, nommant la
        // racine retenue et le nombre de binaires acceptés.
        let texte = String::from_utf8(capture.lock().unwrap().clone()).unwrap();
        assert!(texte.contains("[ALERTE]"), "{texte}");
        assert!(texte.contains('3'), "{texte}");
        assert!(
            texte.to_lowercase().contains(&dir.path().to_string_lossy().to_lowercase()),
            "la racine retenue doit être nommée : {texte}"
        );
    }

    #[test]
    fn le_manifeste_de_developpement_n_est_jamais_ecrit_sur_disque() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let agent_exe = dir.path().join("sidvault-agent.exe");
        let mut f = fs.create_new(&agent_exe).unwrap();
        f.write_all(b"agent").unwrap();
        f.close().unwrap();

        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        resolve(&fs, &agent_exe, std::path::Path::new("C:\\absent"), &journal).unwrap();
        assert!(!fs.exists(&dir.path().join(MANIFEST_FILE_NAME)));
    }

    #[test]
    fn le_mode_installe_l_emporte_quand_l_agent_est_sous_la_racine() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let racine = dir.path().join("SidVault");
        fs.create_dir_all(&racine).unwrap();

        let agent_exe = racine.join("sidvault-agent.exe");
        let mut f = fs.create_new(&agent_exe).unwrap();
        f.write_all(b"agent").unwrap();
        f.close().unwrap();

        let texte = format!(
            "[[client]]\nfile = \"sidvault.exe\"\nsha256 = \"{}\"\nclass = \"terminal\"\n",
            hex32(0x77)
        );
        let mut f = fs.create_new(&racine.join(MANIFEST_FILE_NAME)).unwrap();
        f.write_all(texte.as_bytes()).unwrap();
        f.close().unwrap();

        let (journal, capture) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        let resolution = resolve(&fs, &agent_exe, &racine, &journal).unwrap();
        assert_eq!(resolution.mode, sidvault_proto::ManifestMode::Installed);
        assert_eq!(resolution.manifest.class_for(&[0x77; 32]), Some(TrustClass::Terminal));
        let journalise = String::from_utf8(capture.lock().unwrap().clone()).unwrap();
        assert!(!journalise.contains("[ALERTE]"), "pas d'alerte en mode installé : {journalise}");
    }

    #[test]
    fn un_manifeste_installe_hors_racine_ne_l_emporte_pas() {
        // Un agent situé hors de la racine installée ne doit jamais pouvoir
        // se substituer au manifeste installé.
        let dir = tempfile::tempdir().unwrap();
        let fs = Win32Fs;
        let racine = dir.path().join("SidVault");
        fs.create_dir_all(&racine).unwrap();
        let mut f = fs.create_new(&racine.join(MANIFEST_FILE_NAME)).unwrap();
        f.write_all(b"[[client]]\n").unwrap();
        f.close().unwrap();

        let ailleurs = dir.path().join("ailleurs");
        fs.create_dir_all(&ailleurs).unwrap();
        let agent_exe = ailleurs.join("sidvault-agent.exe");
        let mut f = fs.create_new(&agent_exe).unwrap();
        f.write_all(b"agent").unwrap();
        f.close().unwrap();

        let (journal, _) = crate::journal::Journal::captured(Arc::new(TestClock::new(0)));
        let resolution = resolve(&fs, &agent_exe, &racine, &journal).unwrap();
        assert_eq!(resolution.mode, sidvault_proto::ManifestMode::Development);
        assert_eq!(resolution.trust_root, std::fs::canonicalize(&ailleurs).unwrap());
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent manifest`
Expected: FAIL à la compilation — module `manifest` introuvable.

- [ ] **Step 3: Écrire `manifest.rs`**

```rust
//! Manifeste d'empreintes des binaires clients.
//!
//! Le document liant fait comparer l'empreinte du client au « manifeste
//! écrit à l'installation ». Or l'installeur est J5 : pris à la lettre en
//! J2a, l'agent n'aurait aucun manifeste à consulter et rejetterait tous ses
//! clients, y compris son propre CLI. Le mécanisme n'est pas en cause, c'est
//! son unique source d'alimentation qui n'existe pas encore.
//!
//! **Deux modes, un seul format, un seul chemin de vérification** : ce que
//! J5 remplace est le *producteur* du fichier, jamais son interprétation
//! (`docs/j2a-spec.md` §4.2.1).

use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use sidvault_proto::{ManifestMode, TrustClass};

use crate::fs::VaultFs;
use crate::journal::Journal;

/// Nom du fichier de manifeste, dans la racine de confiance.
pub const MANIFEST_FILE_NAME: &str = "clients.manifest.toml";

/// Une entrée du manifeste : trois champs, et rien d'autre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Nom de fichier attendu, **sans chemin** : la racine est implicite et
    /// n'est jamais lue depuis le fichier.
    pub file: String,
    /// Empreinte SHA-256 du binaire.
    pub sha256: [u8; 32],
    /// Classe de confiance. Énumération fermée.
    pub class: TrustClass,
}

/// Refus de manifeste.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// Ligne dont la forme n'est pas reconnue.
    #[error("manifeste : ligne {line} malformée")]
    Malformed {
        /// Numéro de ligne, à partir de 1.
        line: usize,
    },
    /// Clé absente du format.
    #[error("manifeste : ligne {line}, clé inconnue")]
    UnknownKey {
        /// Numéro de ligne.
        line: usize,
    },
    /// Classe hors de l'énumération fermée.
    #[error("manifeste : ligne {line}, classe de confiance inconnue")]
    UnknownClass {
        /// Numéro de ligne.
        line: usize,
    },
    /// Le champ `file` porte un séparateur de chemin.
    #[error("manifeste : ligne {line}, le nom de fichier ne doit porter aucun chemin")]
    PathInFileName {
        /// Numéro de ligne.
        line: usize,
    },
    /// Une entrée ne porte pas les trois champs.
    #[error("manifeste : une entrée est incomplète")]
    IncompleteEntry,
    /// Deux entrées associent des classes différentes à la même empreinte.
    #[error("manifeste : {file_a} et {file_b} ont la même empreinte et des classes différentes ; l'agent refuse de démarrer plutôt que d'en choisir une")]
    ContradictoryClass {
        /// Premier nom concerné.
        file_a: String,
        /// Second nom concerné.
        file_b: String,
    },
}

/// Correspondance empreinte → classe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientManifest {
    entrees: Vec<ManifestEntry>,
}

impl ClientManifest {
    /// Construit un manifeste, en refusant toute contradiction.
    pub fn from_entries(entrees: Vec<ManifestEntry>) -> Result<Self, ManifestError> {
        for (i, a) in entrees.iter().enumerate() {
            for b in &entrees[i + 1..] {
                if a.sha256 == b.sha256 && a.class != b.class {
                    return Err(ManifestError::ContradictoryClass {
                        file_a: a.file.clone(),
                        file_b: b.file.clone(),
                    });
                }
            }
        }
        Ok(Self { entrees })
    }

    /// Analyse un `clients.manifest.toml`.
    ///
    /// Sous-ensemble strict de TOML : commentaires `#`, tables `[[client]]`,
    /// et trois clés à valeur entre guillemets droits. Tout le reste est
    /// refusé, y compris ce qu'un analyseur TOML complet accepterait : le
    /// fichier qui fonde les décisions d'autorisation de l'agent n'est pas
    /// l'endroit où être tolérant.
    pub fn parse(texte: &str) -> Result<Self, ManifestError> {
        let mut entrees = Vec::new();
        let mut courant: Option<(Option<String>, Option<[u8; 32]>, Option<TrustClass>)> = None;

        for (index, brute) in texte.lines().enumerate() {
            let ligne = index + 1;
            let contenu = brute.split_once('#').map_or(brute, |(avant, _)| avant).trim();
            if contenu.is_empty() {
                continue;
            }

            if contenu == "[[client]]" {
                if let Some(bloc) = courant.take() {
                    entrees.push(finaliser(bloc)?);
                }
                courant = Some((None, None, None));
                continue;
            }
            if contenu.starts_with('[') {
                return Err(ManifestError::Malformed { line: ligne });
            }

            let (cle, valeur) = contenu
                .split_once('=')
                .ok_or(ManifestError::Malformed { line: ligne })?;
            let bloc = courant
                .as_mut()
                .ok_or(ManifestError::Malformed { line: ligne })?;
            let valeur = chaine(valeur.trim(), ligne)?;

            match cle.trim() {
                "file" => {
                    // La contre-oblique a déjà été refusée par `chaine` ;
                    // restent la barre oblique et la remontée de répertoire.
                    if valeur.contains('/') || valeur.contains("..") {
                        return Err(ManifestError::PathInFileName { line: ligne });
                    }
                    bloc.0 = Some(valeur);
                }
                "sha256" => bloc.1 = Some(empreinte_hex(&valeur, ligne)?),
                "class" => {
                    bloc.2 = Some(
                        TrustClass::from_manifest_str(&valeur)
                            .ok_or(ManifestError::UnknownClass { line: ligne })?,
                    )
                }
                _ => return Err(ManifestError::UnknownKey { line: ligne }),
            }
        }

        if let Some(bloc) = courant.take() {
            entrees.push(finaliser(bloc)?);
        }
        Self::from_entries(entrees)
    }

    /// Classe associée à cette empreinte.
    ///
    /// **Aucun repli** : une empreinte absente rend `None`, ce qui est un
    /// rejet, jamais une classe par défaut. La classe est la seule chose qui
    /// autorise quoi que ce soit, et le refus est l'état de départ.
    pub fn class_for(&self, fingerprint: &[u8; 32]) -> Option<TrustClass> {
        self.entrees
            .iter()
            .find(|e| &e.sha256 == fingerprint)
            .map(|e| e.class)
    }

    /// Entrées, dans l'ordre de lecture.
    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entrees
    }

    /// Nombre d'entrées.
    pub fn len(&self) -> usize {
        self.entrees.len()
    }

    /// Le manifeste est-il vide ?
    pub fn is_empty(&self) -> bool {
        self.entrees.is_empty()
    }
}

fn finaliser(
    bloc: (Option<String>, Option<[u8; 32]>, Option<TrustClass>),
) -> Result<ManifestEntry, ManifestError> {
    match bloc {
        (Some(file), Some(sha256), Some(class)) => Ok(ManifestEntry { file, sha256, class }),
        _ => Err(ManifestError::IncompleteEntry),
    }
}

/// Exige des guillemets droits autour de la valeur, et rend son contenu.
fn chaine(valeur: &str, ligne: usize) -> Result<String, ManifestError> {
    let sans = valeur
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or(ManifestError::Malformed { line: ligne })?;
    // **Aucune séquence d'échappement n'est interprétée**, et une valeur
    // portant un guillemet ou une contre-oblique est refusée sèchement : ni
    // un nom de binaire client, ni une empreinte hexadécimale, ni un nom de
    // classe n'en a jamais besoin. En accepter ouvrirait une question de
    // plus sur le seul fichier qui fonde les décisions d'autorisation. C'est
    // aussi ce qui intercepte un séparateur de chemin Windows avant même le
    // contrôle propre au champ `file`, lequel reste nécessaire pour `/` et
    // pour `..`.
    if sans.contains('"') || sans.contains('\\') {
        return Err(ManifestError::Malformed { line: ligne });
    }
    Ok(sans.to_owned())
}

fn empreinte_hex(valeur: &str, ligne: usize) -> Result<[u8; 32], ManifestError> {
    if valeur.len() != 64 || !valeur.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ManifestError::Malformed { line: ligne });
    }
    // Hexadécimal **minuscule** exigé : une seule forme canonique, pour que
    // deux manifestes décrivant les mêmes binaires soient identiques octet
    // pour octet.
    if valeur.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ManifestError::Malformed { line: ligne });
    }
    let octets = HEXLOWER
        .decode(valeur.as_bytes())
        .map_err(|_| ManifestError::Malformed { line: ligne })?;
    let mut sortie = [0u8; 32];
    sortie.copy_from_slice(&octets);
    Ok(sortie)
}

/// Empreinte SHA-256 d'un contenu.
pub fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    let mut hacheur = Sha256::new();
    hacheur.update(bytes);
    hacheur.finalize().into()
}

/// Classe attribuée en mode développement à un nom de fichier.
///
/// **Égalité de chaîne, jamais un préfixe.** Un préfixe `sidvault-`
/// classerait les exécutables de test que cargo dépose dans ce même
/// répertoire, à nom suffixé d'un hachage changeant à chaque compilation :
/// cela donnerait une classe à un binaire dont personne n'a décidé qu'il
/// devait en avoir une.
///
/// La comparaison se fait en minuscules ASCII parce que le système de
/// fichiers Windows est insensible à la casse : `SIDVAULT.EXE` et
/// `sidvault.exe` désignent le même fichier, et une comparaison sensible à
/// la casse en classerait un et pas l'autre pour les mêmes octets sur
/// disque.
pub fn dev_class_for_file_name(file_name: &str) -> Option<TrustClass> {
    match file_name.to_ascii_lowercase().as_str() {
        "sidvault.exe" => Some(TrustClass::Terminal),
        "sidvault-ui.exe" => Some(TrustClass::Renderer),
        "sidvault-proxy.exe" => Some(TrustClass::Browser),
        // Client de test du §9.1. **N'apparaît jamais dans un manifeste
        // écrit par l'installeur de J5** : il n'est pas livré, n'est jamais
        // installé, et n'a rien à faire dans une racine de production.
        "sidvault-testclient.exe" => Some(TrustClass::Terminal),
        _ => None,
    }
}

/// Manifeste retenu au démarrage, avec son mode et sa racine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestResolution {
    /// Correspondance empreinte → classe.
    pub manifest: ClientManifest,
    /// Origine du manifeste, relayée par `Status`.
    pub mode: ManifestMode,
    /// Racine de confiance **canonisée**, à laquelle tout chemin de client
    /// sera comparé.
    pub trust_root: PathBuf,
}

/// Choisit le mode et construit le manifeste.
///
/// Mode installé si et seulement si un manifeste existe dans
/// `installed_root` **et** que l'agent lui-même se trouve sous cette racine.
/// Tout autre cas est le mode développement.
pub fn resolve(
    fs: &dyn VaultFs,
    agent_exe: &Path,
    installed_root: &Path,
    journal: &Journal,
) -> Result<ManifestResolution, ManifestError> {
    let agent_canonique = std::fs::canonicalize(agent_exe).unwrap_or_else(|_| agent_exe.to_owned());
    let repertoire_agent = agent_canonique
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| agent_canonique.clone());

    let racine_installee = std::fs::canonicalize(installed_root).ok();
    let manifeste_installe = racine_installee
        .as_ref()
        .map(|r| r.join(MANIFEST_FILE_NAME))
        .filter(|c| fs.exists(c));

    if let (Some(racine), Some(chemin)) = (racine_installee.as_ref(), manifeste_installe) {
        if repertoire_agent.starts_with(racine) {
            let texte = fs
                .read(&chemin)
                .ok()
                .and_then(|o| String::from_utf8(o).ok())
                .ok_or(ManifestError::IncompleteEntry)?;
            let manifest = ClientManifest::parse(&texte)?;
            journal.info(&format!(
                "manifeste installé retenu : {} entrée(s), racine {}",
                manifest.len(),
                racine.display()
            ));
            return Ok(ManifestResolution {
                manifest,
                mode: ManifestMode::Installed,
                trust_root: racine.clone(),
            });
        }
    }

    // Mode développement : balayage du répertoire de l'agent.
    let mut entrees = Vec::new();
    if let Ok(noms) = fs.list_dir(&repertoire_agent) {
        for nom in noms {
            let Some(class) = dev_class_for_file_name(&nom) else {
                continue;
            };
            match fs.read(&repertoire_agent.join(&nom)) {
                Ok(octets) => entrees.push(ManifestEntry {
                    file: nom,
                    sha256: fingerprint(&octets),
                    class,
                }),
                Err(e) => journal.warn(&format!("empreinte de {nom} non calculée : {e}")),
            }
        }
    }
    let manifest = ClientManifest::from_entries(entrees)?;

    // Journalisation obligatoire, et pas en petits caractères : c'est la
    // seule chose qui distingue, pour qui lit un journal, un agent protégé
    // d'un agent qui ne l'est pas.
    journal.alert(&format!(
        "l'agent NE tourne PAS contre un manifeste installé : racine de confiance {}, {} binaire(s) client accepté(s). Tout ce qui est écrit à côté de l'agent sous l'un des noms connus est de facto de confiance.",
        repertoire_agent.display(),
        manifest.len()
    ));

    Ok(ManifestResolution {
        manifest,
        mode: ManifestMode::Development,
        trust_root: repertoire_agent,
    })
}
```

- [ ] **Step 4: Déclarer le module et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod manifest;` et `pub use manifest::{ClientManifest, ManifestResolution};`.

Run: `cargo test -p sidvault-agent manifest`
Expected: PASS, 9 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 91 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): build a development fingerprint manifest at startup

The design document compares a client's fingerprint against the
manifest written at install time, but the installer is J5. Taken
literally, J2a would reject every client including its own CLI. One
format and one verification path serve both modes, so what J5 replaces
is the producer of the file, never its interpretation.

Name matching is string equality, never a prefix. This directory is
cargo's output directory: a sidvault- prefix would classify
sidvault_core-3f2a91c4e0b7d5a8.exe and every future hash-suffixed test
binary as a trusted client. An unknown name gets no class at all, not
even the most restricted one, because the class is the only thing that
authorises anything and refusal is the starting state.

Two entries giving the same fingerprint different classes make the
agent refuse to start rather than pick one: that is a contradiction in
the only document its authorisation decisions rest on.

The generated manifest stays in memory. Writing it would create an
artefact the agent would re-read next startup and that would outlive
its own disappearance.

Development mode logs at the loudest level every single startup,
naming the root and the count. That log line is the only thing that
tells a reader of the journal a protected agent from an unprotected
one."
```

---

### Task 19: `sidvault-agent` — vérification du binaire client

**Files:**
- Create: `crates/sidvault-agent/src/win32/process.rs`
- Create: `crates/sidvault-agent/src/verify.rs`
- Modify: `crates/sidvault-agent/src/win32/mod.rs`, `crates/sidvault-agent/src/lib.rs`
- Modify: `Cargo.toml` (features `Win32_System_Pipes`, `Win32_System_Threading` de `windows-sys`)

**Interfaces:**
- Consumes (tâche 18) : `ClientManifest`, `fingerprint`. De `sidvault-proto` : `TrustClass`.
- Produces :
  - `pub struct ClientProcess` — `open(pid: u32) -> std::io::Result<Self>`, `image_path(&self) -> std::io::Result<PathBuf>`, ferme son handle à la destruction.
  - `pub fn client_pid(pipe: std::os::windows::io::RawHandle) -> std::io::Result<u32>`
  - `pub struct ClientIdentity { pub pid: u32, pub exe: PathBuf, pub fingerprint: [u8; 32], pub class: TrustClass }`
  - `pub enum VerifyError { NoClientPid, ProcessGone, PathUnresolved, OutsideTrustRoot { exe: PathBuf }, UnknownFingerprint { exe: PathBuf } }`
  - `pub fn is_under(canonical_exe: &Path, canonical_root: &Path) -> bool`
  - `pub fn verify_client(pipe: std::os::windows::io::RawHandle, trust_root: &Path, manifest: &ClientManifest) -> Result<ClientIdentity, VerifyError>`

**Séquence, littéralement celle du §4.2 :**

1. PID du client par `GetNamedPipeClientProcessId` sur le handle du pipe.
2. `OpenProcess` **immédiatement**, et **toutes** les vérifications ultérieures passent par ce même `HANDLE`, conservé ouvert pendant toute la durée de la connexion, jamais par une nouvelle résolution par PID. Un PID est recyclable ; un `HANDLE` pointant vers un processus terminé devient un objet inerte, jamais un processus différent.
3. `QueryFullProcessImageNameW` sur ce handle.
4. **Canonisation** du chemin obtenu avant toute comparaison.
5. Comparaison de préfixe avec la racine de confiance canonisée.
6. Empreinte SHA-256 du binaire, comparée au manifeste.

**Ce que cette tâche ne fait pas :**
- Elle ne compare **jamais** par simple préfixe de chaîne sans canonisation. Le chemin rendu par `QueryFullProcessImageNameW` peut traverser une jonction NTFS ou un lien symbolique pointant hors de la racine attendue vers un emplacement inscriptible par l'utilisateur. Sans canonisation, la garantie du mécanisme reposerait sur une hypothèse implicite que l'agent ne contrôle pas.
- Elle ne **rouvre jamais** le processus par son PID après l'acceptation.
- Elle ne **ferme pas** la fenêtre résiduelle, de l'ordre de quelques appels système, entre l'acceptation de la connexion et l'ouverture du handle : elle est signalée, non fermée (§10 point 13).
- Elle n'abstrait **rien** derrière un trait. Cette résolution est testée avec les vraies API Win32 : elle ne coûte rien à exécuter en intégration continue, et l'abstraire retirerait exactement ce que le test doit vérifier (§1.2). Simuler la vérification d'empreinte reviendrait à asserter contre soi-même.
- Elle ne confond **pas** un échec d'empreinte avec une attaque : sur un chemin correct, c'est le symptôme normal d'une mise à jour manuelle du client pendant que l'agent tourne, et le message le dit.

**Pourquoi `std::fs::canonicalize` et non un appel direct à `GetFinalPathNameByHandleW`.** `canonicalize` est, sur Windows, exactement cet appel : il ouvre le fichier et résout jonctions et liens symboliques vers leur cible réelle, en rendant une forme `\\?\C:\...`. L'utiliser évite un bloc `unsafe` de plus sans rien changer à la propriété obtenue. La racine de confiance est canonisée **une fois au démarrage** (tâche 18) et comparée telle quelle, pour que les deux côtés de la comparaison soient dans la même forme.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/verify.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{fingerprint, ClientManifest, ManifestEntry};

    #[test]
    fn la_comparaison_de_prefixe_se_fait_sur_des_chemins_canoniques() {
        let dir = tempfile::tempdir().unwrap();
        let racine = std::fs::canonicalize(dir.path()).unwrap();
        let sous = racine.join("sous").join("a.exe");
        assert!(is_under(&sous, &racine));
        assert!(!is_under(&racine, &sous));
        assert!(!is_under(std::path::Path::new("C:\\ailleurs\\a.exe"), &racine));
        // Un préfixe de composant, non de chaîne : un répertoire frère dont
        // le nom commence par celui de la racine ne doit pas passer.
        let frere = racine.with_file_name(format!(
            "{}-autre",
            racine.file_name().unwrap().to_string_lossy()
        ));
        assert!(!is_under(&frere.join("a.exe"), &racine));
    }

    #[test]
    fn le_processus_courant_se_resout_et_s_empreinte() {
        // Vraies API Win32, sans bureau interactif, sans pipe : le processus
        // de test se vérifie lui-même de bout en bout.
        let pid = std::process::id();
        let processus = ClientProcess::open(pid).expect("OpenProcess sur soi-même");
        let chemin = processus.image_path().expect("QueryFullProcessImageNameW");
        let canonique = std::fs::canonicalize(&chemin).expect("canonisation");
        assert!(canonique.exists());

        let octets = std::fs::read(&canonique).unwrap();
        let empreinte = fingerprint(&octets);
        let racine = canonique.parent().unwrap().to_path_buf();
        assert!(is_under(&canonique, &racine));

        let manifeste = ClientManifest::from_entries(vec![ManifestEntry {
            file: canonique.file_name().unwrap().to_string_lossy().into_owned(),
            sha256: empreinte,
            class: TrustClass::Terminal,
        }])
        .unwrap();
        assert_eq!(manifeste.class_for(&empreinte), Some(TrustClass::Terminal));
    }

    #[test]
    fn un_pid_inexistant_echoue_sans_paniquer() {
        // 0xFFFF_FFF0 n'est jamais un PID valide ; l'échec doit être une
        // erreur, pas une panique, puisque `panic = "abort"` arrêterait
        // l'agent entier.
        assert!(ClientProcess::open(0xFFFF_FFF0).is_err());
    }

    #[test]
    fn le_message_d_empreinte_inattendue_suggere_un_redemarrage_du_client() {
        // Un échec d'empreinte sur un chemin correct n'est pas
        // nécessairement une attaque : c'est le symptôme normal d'une mise à
        // jour manuelle du client pendant que l'agent tourne (§4.2).
        let e = VerifyError::UnknownFingerprint { exe: std::path::PathBuf::from("C:\\x\\sidvault.exe") };
        let texte = e.to_string();
        assert!(texte.contains("relancez"), "{texte}");
        let hors = VerifyError::OutsideTrustRoot { exe: std::path::PathBuf::from("C:\\y\\faux.exe") };
        assert!(!hors.to_string().contains("relancez"), "{hors}");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent verify`
Expected: FAIL à la compilation — module `verify` introuvable.

- [ ] **Step 3: Écrire `win32/process.rs`**

```rust
//! Résolution du processus client d'une connexion de pipe.
//!
//! **`unsafe` est autorisé dans ce fichier.**

use std::os::windows::io::RawHandle;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, MAX_PATH};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Identifiant du processus à l'autre bout d'une instance de pipe connectée.
pub fn client_pid(pipe: RawHandle) -> std::io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: `pipe` est un handle d'instance de pipe serveur valide et
    // connecté, fourni par l'appelant ; `pid` est une variable locale
    // valide pour l'écriture d'un `u32`.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe as HANDLE, &mut pid) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(pid)
}

/// Handle de processus client, conservé ouvert pour toute la durée de la
/// connexion.
///
/// **Toutes** les vérifications passent par ce handle, jamais par une
/// nouvelle résolution par PID : un PID est recyclable, un handle pointant
/// vers un processus terminé devient un objet inerte, jamais un processus
/// différent.
pub struct ClientProcess {
    handle: HANDLE,
}

impl ClientProcess {
    /// Ouvre le processus, avec le droit minimal permettant d'en lire le
    /// chemin d'image.
    pub fn open(pid: u32) -> std::io::Result<Self> {
        // SAFETY: aucun pointeur n'est déréférencé. Le retour est vérifié.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { handle })
    }

    /// Chemin d'image du processus, **non canonisé**.
    pub fn image_path(&self) -> std::io::Result<PathBuf> {
        // Le chemin peut dépasser MAX_PATH : on part de MAX_PATH et on
        // double jusqu'à une limite raisonnable, plutôt que de tronquer.
        let mut capacite = MAX_PATH as usize;
        loop {
            let mut tampon = vec![0u16; capacite];
            let mut taille = capacite as u32;
            // SAFETY: `self.handle` est ouvert et valide ; `tampon` est
            // valide pour `capacite` `u16` et `taille` en décrit la
            // capacité, comme l'exige l'appel.
            let ok = unsafe {
                QueryFullProcessImageNameW(self.handle, 0, tampon.as_mut_ptr(), &mut taille)
            };
            if ok != 0 {
                tampon.truncate(taille as usize);
                return Ok(PathBuf::from(String::from_utf16_lossy(&tampon)));
            }
            let erreur = std::io::Error::last_os_error();
            if capacite >= 32_768 {
                return Err(erreur);
            }
            capacite *= 2;
        }
    }
}

impl Drop for ClientProcess {
    fn drop(&mut self) {
        // SAFETY: `handle` provient d'`OpenProcess`, nous en sommes seuls
        // propriétaires, et il n'est fermé qu'ici, une seule fois.
        unsafe { CloseHandle(self.handle) };
    }
}
```

Ajouter `"Win32_System_Pipes"` et `"Win32_System_Threading"` aux `features` de `windows-sys` si elles n'y sont pas déjà, et dans `crates/sidvault-agent/src/win32/mod.rs` : `pub mod process;`.

- [ ] **Step 4: Écrire `verify.rs`**

```rust
//! Vérification du binaire client à l'acceptation d'une connexion.

use std::os::windows::io::RawHandle;
use std::path::{Path, PathBuf};

use sidvault_proto::TrustClass;

use crate::manifest::{fingerprint, ClientManifest};
use crate::win32::process::{client_pid, ClientProcess};

/// Ce que l'agent sait, de façon non falsifiable, d'une connexion acceptée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Identifiant du processus client. Diagnostic seulement : la décision
    /// ne repose jamais sur lui.
    pub pid: u32,
    /// Chemin d'image **canonisé**.
    pub exe: PathBuf,
    /// Empreinte SHA-256 du binaire.
    pub fingerprint: [u8; 32],
    /// Classe attribuée par le manifeste. **Jamais** auto-déclarée.
    pub class: TrustClass,
}

/// Refus d'une connexion.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// Le PID du client n'a pas pu être obtenu.
    #[error("impossible d'identifier le processus client")]
    NoClientPid,
    /// Le processus n'existe plus, ou n'a pas pu être ouvert.
    #[error("le processus client n'est plus accessible")]
    ProcessGone,
    /// Le chemin d'image n'a pas pu être résolu ou canonisé.
    #[error("le chemin du binaire client n'a pas pu être résolu")]
    PathUnresolved,
    /// Le binaire ne se trouve pas sous la racine de confiance.
    #[error("le binaire client {exe} ne se trouve pas dans le répertoire de confiance de SidVault")]
    OutsideTrustRoot {
        /// Chemin canonisé refusé.
        exe: PathBuf,
    },
    /// L'empreinte ne figure pas au manifeste.
    #[error("empreinte inattendue pour {exe} : le client a peut-être été mis à jour, relancez-le")]
    UnknownFingerprint {
        /// Chemin canonisé refusé.
        exe: PathBuf,
    },
}

/// Ce chemin est-il sous cette racine ?
///
/// Comparaison **par composants de chemin**, pas par préfixe de chaîne :
/// `C:\Program Files\SidVault-autre\a.exe` n'est pas sous
/// `C:\Program Files\SidVault`, alors qu'une comparaison de chaîne le
/// laisserait passer. Les deux chemins doivent déjà être canoniques.
pub fn is_under(canonical_exe: &Path, canonical_root: &Path) -> bool {
    canonical_exe.starts_with(canonical_root)
}

/// Établit l'identité et la classe d'une connexion acceptée.
///
/// `trust_root` est la racine **déjà canonisée** retenue au démarrage
/// (`ManifestResolution::trust_root`), jamais une constante recalculée ici :
/// le test du §8.2 doit pouvoir exercer la racine réellement retenue.
///
/// **Fenêtre résiduelle assumée** : il subsiste, de l'ordre de quelques
/// appels système, un intervalle entre l'acceptation de la connexion et
/// l'ouverture du handle de processus. Elle est signalée, non fermée.
pub fn verify_client(
    pipe: RawHandle,
    trust_root: &Path,
    manifest: &ClientManifest,
) -> Result<ClientIdentity, VerifyError> {
    let pid = client_pid(pipe).map_err(|_| VerifyError::NoClientPid)?;

    // `OpenProcess` immédiatement : à partir d'ici, plus aucune résolution
    // par PID.
    let processus = ClientProcess::open(pid).map_err(|_| VerifyError::ProcessGone)?;
    let brut = processus.image_path().map_err(|_| VerifyError::PathUnresolved)?;

    // Canonisation avant toute comparaison : sans elle, une jonction NTFS
    // suffirait à faire passer un binaire inscriptible par l'utilisateur
    // sous une apparence de chemin de confiance.
    let exe = std::fs::canonicalize(&brut).map_err(|_| VerifyError::PathUnresolved)?;

    if !is_under(&exe, trust_root) {
        return Err(VerifyError::OutsideTrustRoot { exe });
    }

    let octets = std::fs::read(&exe).map_err(|_| VerifyError::PathUnresolved)?;
    let empreinte = fingerprint(&octets);

    match manifest.class_for(&empreinte) {
        Some(class) => Ok(ClientIdentity { pid, exe, fingerprint: empreinte, class }),
        None => Err(VerifyError::UnknownFingerprint { exe }),
    }
}
```

- [ ] **Step 5: Déclarer et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod verify;` et `pub use verify::{verify_client, ClientIdentity, VerifyError};`.

Run: `cargo test -p sidvault-agent verify`
Expected: PASS, 4 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 95 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault-agent/ Cargo.toml
git commit -m "feat(agent): verify the client binary behind every connection

The PID is resolved once and a process handle is opened immediately;
every later check goes through that handle. A PID is recyclable, while
a handle to a dead process becomes an inert object rather than a
different process.

The image path is canonicalised before any comparison. Without it, an
NTFS junction pointing out of the trusted root towards a user-writable
location would be enough to defeat a string-prefix check, and the
guarantee would rest on an assumption the agent does not control. The
prefix test compares path components, so a sibling directory whose name
merely starts with the root's name does not pass.

Nothing here hides behind a trait. Simulating fingerprint verification
would be asserting against ourselves; these calls cost nothing in CI
and abstracting them would remove exactly what the test must check.

A fingerprint mismatch on a correct path is not necessarily an attack —
it is what a manually updated client looks like while the agent runs —
so the message says to restart the client rather than reading as a flat
rejection."
```

---

### Task 20: `sidvault-agent` — le serveur de pipe et l'instance unique

**Files:**
- Create: `crates/sidvault-agent/src/win32/security.rs`
- Create: `crates/sidvault-agent/src/win32/instance.rs`
- Create: `crates/sidvault-agent/src/pipe.rs`
- Modify: `crates/sidvault-agent/src/win32/mod.rs`, `crates/sidvault-agent/src/lib.rs`
- Modify: `Cargo.toml` (features `windows-sys`)

**Interfaces:**
- Consumes: rien des tâches précédentes.
- Produces :
  - `pub fn current_user_sid() -> std::io::Result<String>` — forme `S-1-5-21-…`.
  - `pub struct PipeSecurity` — `for_current_user() -> std::io::Result<Self>`, `as_attributes(&self) -> SECURITY_ATTRIBUTES`, libère son descripteur à la destruction.
  - `pub fn mutex_name(sid: &str, instance_tag: &str) -> String`
  - `pub struct SingleInstance` — `acquire(name: &str) -> Result<Self, InstanceError>`, relâche à la destruction.
  - `pub enum InstanceError { AlreadyRunning, Io(std::io::Error) }`
  - `pub fn pipe_name(sid: &str, instance_tag: &str) -> String`
  - `pub struct PipeListener` — `bind(name: String) -> std::io::Result<Self>`, `accept(&mut self) -> std::io::Result<NamedPipeServer>`, `name(&self) -> &str`.

**Noms**, avec l'étiquette d'instance vide en production :

| Objet | Nom |
|---|---|
| Pipe | `\\.\pipe\sidvault-<SID>` |
| Mutex | `Local\SidVault-Agent-<SID>` |

Les deux ne partagent que d'être scopés par le même SID utilisateur, ce qui suffit à l'objectif d'unicité par session sans exiger une identité de chaîne. L'étiquette d'instance, non vide en test seulement, est suffixée aux deux : sans elle, deux agents de test ne peuvent pas coexister sur un exécuteur d'intégration continue.

**Ce que cette tâche ne fait pas :**
- Elle ne dispatche aucun message. Elle rend un flux connecté ; c'est la tâche 21 qui le sert.
- Elle ne laisse **aucun** niveau d'usurpation au défaut : `security_qos_flags` est fixé explicitement du côté client, à `SECURITY_IDENTIFICATION` — l'agent peut identifier l'appelant, il ne peut jamais l'usurper.
- Elle ne pose **pas** d'ACL par une API de haut niveau, parce qu'il n'en existe pas de sûre pour un pipe : le passage par un descripteur de sécurité brut est un bloc `unsafe` assumé, **isolé en un seul point du code**.
- Elle n'utilise **pas** de fichier verrou porteur d'un PID. Un fichier verrou laissé par un plantage — y compris par le `panic = "abort"` du document liant — survit et bloquerait à tort un redémarrage légitime, exigeant une suppression manuelle. Un mutex nommé est libéré par le noyau quelle que soit la façon dont son propriétaire se termine : aucun code de nettoyage, aucun état résiduel possible.
- Elle n'accepte **aucun** client distant : `reject_remote_clients` est explicite.
- Le second processus, s'il détecte un mutex déjà pris, **quitte immédiatement** : sans ouvrir le pipe, sans toucher au coffre, sans rien écrire.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/pipe.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn nom_de_test(etiquette: &str) -> String {
        let sid = crate::win32::security::current_user_sid().expect("SID courant");
        pipe_name(&sid, etiquette)
    }

    #[test]
    fn le_sid_courant_a_la_forme_attendue() {
        let sid = crate::win32::security::current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "SID obtenu : {sid}");
        assert!(sid.len() > 8, "SID obtenu : {sid}");
    }

    #[test]
    fn les_noms_sont_ceux_de_la_specification() {
        assert_eq!(pipe_name("S-1-5-21-7", ""), r"\\.\pipe\sidvault-S-1-5-21-7");
        assert_eq!(
            crate::win32::instance::mutex_name("S-1-5-21-7", ""),
            r"Local\SidVault-Agent-S-1-5-21-7"
        );
        // L'étiquette de test se suffixe, sans jamais changer la forme.
        assert_eq!(pipe_name("S-1-5-21-7", "t1"), r"\\.\pipe\sidvault-S-1-5-21-7-t1");
        assert_eq!(
            crate::win32::instance::mutex_name("S-1-5-21-7", "t1"),
            r"Local\SidVault-Agent-S-1-5-21-7-t1"
        );
        // Les deux noms diffèrent par le stem et par la casse, pas seulement
        // par le préfixe de chemin.
        assert!(!pipe_name("S", "").contains("SidVault-Agent"));
    }

    #[tokio::test]
    async fn un_client_se_connecte_et_les_octets_font_l_aller_retour() {
        let nom = nom_de_test("aller-retour");
        let mut ecouteur = PipeListener::bind(nom.clone()).unwrap();

        let cote_client = tokio::spawn({
            let nom = nom.clone();
            async move {
                // Le niveau d'usurpation est fixé explicitement, jamais
                // laissé au défaut.
                let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
                    .security_qos_flags(CLIENT_SQOS_FLAGS)
                    .open(&nom)
                    .unwrap();
                client.write_all(b"ping").await.unwrap();
                let mut reponse = [0u8; 4];
                client.read_exact(&mut reponse).await.unwrap();
                reponse
            }
        });

        let mut serveur = ecouteur.accept().await.unwrap();
        let mut recu = [0u8; 4];
        serveur.read_exact(&mut recu).await.unwrap();
        assert_eq!(&recu, b"ping");
        serveur.write_all(b"pong").await.unwrap();

        assert_eq!(&cote_client.await.unwrap(), b"pong");
    }

    #[tokio::test]
    async fn le_pid_du_client_est_lisible_sur_la_connexion_acceptee() {
        use std::os::windows::io::AsRawHandle;

        let nom = nom_de_test("pid");
        let mut ecouteur = PipeListener::bind(nom.clone()).unwrap();
        let cote_client = tokio::spawn({
            let nom = nom.clone();
            async move {
                let _client = tokio::net::windows::named_pipe::ClientOptions::new()
                    .security_qos_flags(CLIENT_SQOS_FLAGS)
                    .open(&nom)
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        });

        let serveur = ecouteur.accept().await.unwrap();
        let pid = crate::win32::process::client_pid(serveur.as_raw_handle()).unwrap();
        // Le client de ce test est le processus de test lui-même.
        assert_eq!(pid, std::process::id());
        cote_client.await.unwrap();
    }

    #[tokio::test]
    async fn deux_ecouteurs_ne_peuvent_pas_partager_un_nom() {
        // `first_pipe_instance` empêche un autre processus de squatter le
        // nom sous lequel les clients cherchent l'agent.
        let nom = nom_de_test("exclusif");
        let _premier = PipeListener::bind(nom.clone()).unwrap();
        assert!(PipeListener::bind(nom).is_err());
    }

    #[tokio::test]
    async fn plusieurs_clients_sont_servis_de_facon_concurrente() {
        let nom = nom_de_test("concurrent");
        let mut ecouteur = PipeListener::bind(nom.clone()).unwrap();

        let clients = tokio::spawn({
            let nom = nom.clone();
            async move {
                let mut ouverts = Vec::new();
                for _ in 0..3 {
                    ouverts.push(
                        tokio::net::windows::named_pipe::ClientOptions::new()
                            .security_qos_flags(CLIENT_SQOS_FLAGS)
                            .open(&nom)
                            .unwrap(),
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                ouverts.len()
            }
        });

        let mut acceptes = Vec::new();
        for _ in 0..3 {
            acceptes.push(ecouteur.accept().await.unwrap());
        }
        assert_eq!(acceptes.len(), 3);
        assert_eq!(clients.await.unwrap(), 3);
    }

    #[test]
    fn une_seule_instance_de_l_agent_peut_tenir_le_mutex() {
        use crate::win32::instance::{mutex_name, InstanceError, SingleInstance};
        let nom = mutex_name("S-1-5-21-test", "instance-unique");
        let premiere = SingleInstance::acquire(&nom).unwrap();
        assert!(matches!(
            SingleInstance::acquire(&nom),
            Err(InstanceError::AlreadyRunning)
        ));
        drop(premiere);
        // Le noyau relâche le mutex quelle que soit la façon dont son
        // propriétaire se termine : aucun nettoyage manuel.
        SingleInstance::acquire(&nom).unwrap();
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent pipe`
Expected: FAIL à la compilation — module `pipe` introuvable.

- [ ] **Step 3: Écrire `win32/security.rs`**

```rust
//! SID de l'utilisateur courant et descripteur de sécurité du pipe.
//!
//! Il n'existe **pas** d'API sûre de haut niveau pour poser une ACL
//! personnalisée sur un named pipe : le passage par un descripteur de
//! sécurité brut est un bloc `unsafe` assumé et documenté, isolé en ce seul
//! point du code (`docs/j2a-spec.md` §4.1).
//!
//! **`unsafe` est autorisé dans ce fichier.**

use std::os::windows::ffi::OsStringExt;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// SID de l'utilisateur courant, résolu à l'exécution et **jamais codé en
/// dur**.
pub fn current_user_sid() -> std::io::Result<String> {
    let mut jeton: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess` rend un pseudo-handle valide ; `jeton` est
    // une variable locale valide pour l'écriture d'un handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut jeton) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let _fermeture = FermetureAutomatique(jeton);

    // Première passe : obtenir la taille nécessaire.
    let mut taille = 0u32;
    // SAFETY: appel de mesure, avec un tampon nul et une taille nulle : c'est
    // le protocole documenté de `GetTokenInformation`, qui échoue alors avec
    // `ERROR_INSUFFICIENT_BUFFER` en renseignant `taille`.
    unsafe { GetTokenInformation(jeton, TokenUser, std::ptr::null_mut(), 0, &mut taille) };
    if taille == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut tampon = vec![0u8; taille as usize];
    // SAFETY: `tampon` est valide pour `taille` octets, exactement la taille
    // que l'appel de mesure a demandée.
    let ok = unsafe {
        GetTokenInformation(
            jeton,
            TokenUser,
            tampon.as_mut_ptr().cast(),
            taille,
            &mut taille,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: le tampon contient un `TOKEN_USER` valide, produit par l'appel
    // ci-dessus, correctement aligné puisque `Vec<u8>` est aligné au moins
    // sur la taille d'un pointeur pour cette taille d'allocation ; on ne lit
    // que le champ `User.Sid`, dont la durée de vie est celle du tampon.
    let sid = unsafe { (*tampon.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut chaine: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` pointe un SID valide dans `tampon`, encore vivant.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut chaine) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `chaine` est une chaîne large terminée par un zéro, allouée
    // par Win32 ; on la mesure puis on la libère avec `LocalFree`, comme
    // l'exige la documentation de `ConvertSidToStringSidW`.
    let texte = unsafe {
        let mut longueur = 0usize;
        while *chaine.add(longueur) != 0 {
            longueur += 1;
        }
        let tranche = std::slice::from_raw_parts(chaine, longueur);
        let sortie = std::ffi::OsString::from_wide(tranche)
            .to_string_lossy()
            .into_owned();
        LocalFree(chaine.cast());
        sortie
    };
    Ok(texte)
}

struct FermetureAutomatique(HANDLE);

impl Drop for FermetureAutomatique {
    fn drop(&mut self) {
        // SAFETY: handle obtenu d'`OpenProcessToken`, fermé une seule fois.
        unsafe { CloseHandle(self.0) };
    }
}

/// Descripteur de sécurité restreignant le pipe au SID de l'utilisateur
/// courant.
///
/// SDDL retenu : `D:P(A;;GA;;;<SID>)` — une DACL **protégée** (`P`, aucune
/// héritance), une seule entrée d'autorisation, accès complet, pour ce SID
/// et lui seul. Aucun autre compte de la machine ne peut ouvrir le pipe.
pub struct PipeSecurity {
    descripteur: *mut core::ffi::c_void,
}

impl PipeSecurity {
    /// Construit le descripteur pour l'utilisateur courant.
    pub fn for_current_user() -> std::io::Result<Self> {
        let sid = current_user_sid()?;
        let sddl = format!("D:P(A;;GA;;;{sid})");
        let mut large: Vec<u16> = sddl.encode_utf16().collect();
        large.push(0);

        let mut descripteur: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `large` est une chaîne large terminée par un zéro, vivante
        // pour la durée de l'appel ; `descripteur` reçoit une allocation
        // Win32 que `Drop` libère avec `LocalFree`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                large.as_ptr(),
                SDDL_REVISION_1 as u32,
                &mut descripteur,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { descripteur })
    }

    /// Attributs de sécurité à passer à la création d'une instance de pipe.
    ///
    /// La valeur rendue emprunte le descripteur détenu par `self` : elle ne
    /// doit pas survivre à ce `PipeSecurity`.
    pub fn as_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descripteur,
            bInheritHandle: 0,
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: allocation rendue par
        // `ConvertStringSecurityDescriptorToSecurityDescriptorW`, libérée une
        // seule fois, comme sa documentation l'exige.
        unsafe { LocalFree(self.descripteur) };
    }
}

// SAFETY: le descripteur est immuable après construction et n'est lu que
// pour être passé à la création d'une instance de pipe. Le partager entre
// fils est sûr ; sa libération est exclusive au `Drop`.
unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}
```

- [ ] **Step 4: Écrire `win32/instance.rs`**

```rust
//! Mutex d'instance unique.
//!
//! Un mutex noyau plutôt qu'un fichier verrou porteur d'un PID : un fichier
//! verrou laissé par un plantage — y compris par le `panic = "abort"` du
//! document liant — survit et bloquerait à tort un redémarrage légitime,
//! exigeant une suppression manuelle. Un mutex nommé est libéré par le noyau
//! quelle que soit la façon dont son propriétaire se termine : aucun code de
//! nettoyage, aucun état résiduel possible (`docs/j2a-spec.md` §2.7).
//!
//! **`unsafe` est autorisé dans ce fichier.**

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;

/// Nom du mutex d'instance unique.
///
/// Un nom **distinct** de celui du pipe tant par le stem (`SidVault-Agent`
/// contre `sidvault`) que par la casse ; les deux ne partagent que d'être
/// scopés par le même SID utilisateur.
pub fn mutex_name(sid: &str, instance_tag: &str) -> String {
    if instance_tag.is_empty() {
        format!(r"Local\SidVault-Agent-{sid}")
    } else {
        format!(r"Local\SidVault-Agent-{sid}-{instance_tag}")
    }
}

/// Échec d'acquisition.
#[derive(Debug, thiserror::Error)]
pub enum InstanceError {
    /// Un agent tourne déjà pour cette session.
    #[error("un agent SidVault est déjà en cours d'exécution pour cette session")]
    AlreadyRunning,
    /// Échec système.
    #[error("mutex d'instance unique indisponible : {0}")]
    Io(#[from] std::io::Error),
}

/// Jeton d'unicité, relâché à la destruction.
pub struct SingleInstance {
    handle: HANDLE,
}

impl SingleInstance {
    /// Acquiert le mutex, ou signale qu'un agent tourne déjà.
    pub fn acquire(name: &str) -> Result<Self, InstanceError> {
        let mut large: Vec<u16> = name.encode_utf16().collect();
        large.push(0);

        // SAFETY: `large` est une chaîne large terminée par un zéro, vivante
        // pour la durée de l'appel. Un descripteur de sécurité nul demande
        // le descripteur par défaut, qui restreint déjà l'objet à la session
        // et au compte courants — c'est suffisant, l'unicité visée étant par
        // session utilisateur.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, large.as_ptr()) };
        if handle.is_null() {
            return Err(InstanceError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: aucun pointeur déréférencé.
        let deja = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if deja {
            // SAFETY: handle valide, fermé une seule fois. Le mutex reste
            // détenu par l'autre processus.
            unsafe { CloseHandle(handle) };
            return Err(InstanceError::AlreadyRunning);
        }

        Ok(Self { handle })
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        // SAFETY: handle obtenu de `CreateMutexW`, fermé une seule fois. Le
        // noyau relâche le mutex même si le processus meurt sans passer ici.
        unsafe { CloseHandle(self.handle) };
    }
}
```

- [ ] **Step 5: Écrire `pipe.rs`**

```rust
//! Serveur de named pipe.
//!
//! Une tâche asynchrone par connexion, une nouvelle instance de pipe créée
//! dès qu'une connexion est acceptée : l'agent sert ses clients de façon
//! concurrente, et le proxy ne doit jamais attendre la fin d'une interaction
//! dans l'interface (`docs/design.md` §5.3).

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

use crate::win32::security::PipeSecurity;

/// Niveau d'usurpation exigé des clients.
///
/// `SECURITY_IDENTIFICATION` : l'agent peut **identifier** l'appelant, il ne
/// peut jamais l'usurper. Fixé explicitement plutôt que laissé au défaut
/// (`docs/j2a-spec.md` §4.1). Les clients de ce projet utilisent cette même
/// constante.
pub const CLIENT_SQOS_FLAGS: u32 = windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION
    | windows_sys::Win32::Storage::FileSystem::SECURITY_SQOS_PRESENT;

/// Nom du pipe.
///
/// `\\.\pipe\sidvault-<SID>`, le SID étant résolu à l'exécution et jamais
/// codé en dur. `instance_tag` est vide en production ; il n'existe que pour
/// que deux agents de test puissent coexister sur un exécuteur
/// d'intégration continue.
pub fn pipe_name(sid: &str, instance_tag: &str) -> String {
    if instance_tag.is_empty() {
        format!(r"\\.\pipe\sidvault-{sid}")
    } else {
        format!(r"\\.\pipe\sidvault-{sid}-{instance_tag}")
    }
}

/// Écouteur de pipe.
///
/// Détient toujours une instance libre, prête à recevoir la prochaine
/// connexion : c'est ce qui évite la fenêtre pendant laquelle un client
/// trouverait le nom absent entre deux acceptations.
pub struct PipeListener {
    nom: String,
    securite: PipeSecurity,
    libre: NamedPipeServer,
}

impl PipeListener {
    /// Crée la première instance du pipe.
    ///
    /// `first_pipe_instance(true)` échoue si le nom est déjà servi : un autre
    /// processus ne peut pas squatter le nom sous lequel les clients
    /// cherchent l'agent.
    pub fn bind(nom: String) -> std::io::Result<Self> {
        let securite = PipeSecurity::for_current_user()?;
        let libre = creer_instance(&nom, &securite, true)?;
        Ok(Self { nom, securite, libre })
    }

    /// Nom servi.
    pub fn name(&self) -> &str {
        &self.nom
    }

    /// Attend la prochaine connexion et rend l'instance connectée.
    ///
    /// Une nouvelle instance libre est créée **avant** que celle-ci ne soit
    /// rendue à l'appelant.
    pub async fn accept(&mut self) -> std::io::Result<NamedPipeServer> {
        self.libre.connect().await?;
        let suivante = creer_instance(&self.nom, &self.securite, false)?;
        Ok(std::mem::replace(&mut self.libre, suivante))
    }
}

fn creer_instance(
    nom: &str,
    securite: &PipeSecurity,
    premiere: bool,
) -> std::io::Result<NamedPipeServer> {
    let mut attributs = securite.as_attributes();
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(premiere)
        // Aucun client distant, jamais : l'agent est un service local.
        .reject_remote_clients(true);
    // SAFETY: `attributs` vit jusqu'à la fin de cette fonction, ce qui
    // couvre l'appel ; son `lpSecurityDescriptor` pointe le descripteur
    // détenu par `securite`, vivant plus longtemps que cet appel.
    unsafe {
        options.create_with_security_attributes_ptr(
            nom,
            (&mut attributs as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast(),
        )
    }
}
```

Ajouter les features `windows-sys` nécessaires au `Cargo.toml` du workspace si elles manquent : `"Win32_Security"`, `"Win32_Security_Authorization"`.

- [ ] **Step 6: Déclarer et vérifier**

Dans `crates/sidvault-agent/src/win32/mod.rs` : `pub mod instance;` et `pub mod security;`.
Dans `crates/sidvault-agent/src/lib.rs` : `pub mod pipe;` et `pub use pipe::{pipe_name, PipeListener, CLIENT_SQOS_FLAGS};`.

Run: `cargo test -p sidvault-agent pipe`
Expected: PASS, 7 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 102 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-agent/ Cargo.toml
git commit -m "feat(agent): serve a named pipe restricted to the current user

The ACL is built from a raw security descriptor because there is no
safe high-level API for putting one on a named pipe. That unsafe block
is isolated in a single module, and the SDDL grants access to the
current user's SID and to nothing else.

The impersonation level is set explicitly to SECURITY_IDENTIFICATION
rather than left at the default: the agent can identify a caller and
can never impersonate one. Remote clients are rejected outright.

first_pipe_instance stops another process from squatting the name
clients look for, and a free instance always exists before a connected
one is handed to the caller, so there is no window in which the name
appears absent.

Single-instance uses a kernel mutex, not a PID lock file. A lock file
left behind by a crash — including by the design document's panic=abort
— survives and would wrongly block a legitimate restart, needing manual
deletion. The kernel releases a named mutex however its owner dies."
```

---

### Task 21: `sidvault-agent` — dispatch et autorisation sur flux en mémoire

**Files:**
- Create: `crates/sidvault-agent/src/dispatch.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 3, 4, 16 et `sidvault-proto`) : `Request`, `RequestKind`, `Response`, `ErrorKind`, `Event`, `policy::{is_allowed, state_verdict, StateVerdict}`, `codec::{encode_frame, FrameDecoder, EVENT_CORRELATION_ID, MAX_IN_FLIGHT}`, `TrustClass`, `VaultState`, `LockEvent`.
- Produces :
  - `pub struct Command { pub request: Request, pub class: TrustClass, pub correlation_id: u64, pub reply: tokio::sync::oneshot::Sender<Response> }`
  - `pub struct ConnectionContext { pub class: TrustClass, pub commands: tokio::sync::mpsc::Sender<Command>, pub events: tokio::sync::broadcast::Sender<VaultState>, pub lock_events: tokio::sync::mpsc::Sender<LockEvent>, pub journal: std::sync::Arc<Journal> }`
  - `pub async fn serve_connection<S>(stream: S, ctx: ConnectionContext) where S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static`
  - `pub fn origin_verdict(kind: RequestKind, class: TrustClass, request: &Request) -> Option<ErrorKind>`

**Ordre de traitement d'une requête, normatif** — chaque étape ne s'exécute que si la précédente a laissé passer :

1. **Poignée de main.** Toute requête reçue avant un `Hello` réussi reçoit `ProtocolVersionMismatch`, puis la connexion se ferme. Un `Hello` dont la version diffère reçoit la même erreur et la même fermeture.
2. **Autorisation de classe**, sur le seul `kind` de l'enveloppe. **Aucun champ propre au message n'a été décodé à ce stade** : la charge utile est encore une chaîne d'octets opaque. C'est ce qui rend vraie la phrase du §4.3 et vérifiable la propriété P17.
3. **Fonctions non disponibles en J2a** — `RequestUnlockWindow`, `CopyToClipboard`, `RenewRecoveryKey` — répondent `NotYetSupported`, avant tout examen d'état, pour que la réponse ne dépende pas d'un état que J2a ne peut de toute façon pas servir.
4. **Décodage de la charge utile.** Un échec reçoit `MalformedFrame` corrélé, puis la connexion se ferme.
5. **Règle d'origine** : obligatoire pour `Browser`, interdite pour `Terminal` et `Renderer`.
6. **Examen d'état** (`state_verdict`), puis remise à l'acteur.

**Ce que cette tâche ne fait pas :**
- Elle ne touche **aucun** coffre, n'ouvre **aucun** fichier et ne connaît **pas** `sidvault-core`. Elle transmet des `Command` à l'acteur et écrit ce qu'il rend. C'est ce qui permet de l'exercer entièrement sur un flux en mémoire.
- Elle n'utilise **aucun** `catch_unwind`. Une panique ici arrête le processus, et c'est le comportement correct.
- Elle ne fait **jamais** survivre la connexion à une violation de transport, et ne la ferme **jamais** sur une erreur métier.
- Elle n'accepte **jamais** l'identifiant de corrélation `0` d'un client : il est réservé aux événements. Une trame entrante le portant est une violation de transport — impossible de répondre corrélé sans ambiguïté — donc fermeture sans réponse.
- Elle ne réutilise **jamais** un identifiant déjà en vol, et ne dépasse jamais `MAX_IN_FLIGHT` requêtes simultanées : les deux cas sont des violations de transport.
- Elle n'attend **pas** la fin d'une requête pour lire la suivante : chaque requête est servie dans sa propre tâche, et les réponses passent par un unique écrivain.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/dispatch.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_proto::message::{
        BrowserOrigin, CopyArgs, HelloArgs, RevealArgs, RevealReason, TotpArgs,
    };
    use sidvault_proto::response::{HelloOk, SecretField};
    use sidvault_proto::{RequestEnvelope, PROTOCOL_VERSION};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Acteur de test : répond `Ok` à tout, et enregistre ce qu'il a reçu.
    fn acteur_permissif() -> (
        tokio::sync::mpsc::Sender<Command>,
        std::sync::Arc<std::sync::Mutex<Vec<RequestKind>>>,
    ) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Command>(32);
        let vus = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let copie = std::sync::Arc::clone(&vus);
        tokio::spawn(async move {
            while let Some(commande) = rx.recv().await {
                copie.lock().unwrap().push(commande.request.kind());
                let reponse = match commande.request.kind() {
                    RequestKind::Hello => Response::Hello(HelloOk {
                        protocol_version: PROTOCOL_VERSION,
                        agent_version: "test".to_owned(),
                    }),
                    _ => Response::Ok,
                };
                let _ = commande.reply.send(reponse);
            }
        });
        (tx, vus)
    }

    struct Harnais {
        client: tokio::io::DuplexStream,
        decodeur: FrameDecoder,
        suivant: u64,
        /// Récepteur des événements de verrouillage, conservé vivant pour que
        /// l'envoi de `ClientDisconnected` ne rate pas sur un canal fermé.
        _lock_events: tokio::sync::mpsc::Receiver<LockEvent>,
    }

    impl Harnais {
        fn nouveau(class: TrustClass, commands: tokio::sync::mpsc::Sender<Command>) -> Self {
            let (client, serveur) = tokio::io::duplex(1 << 16);
            let (events, _) = tokio::sync::broadcast::channel(16);
            let (lock_events, lock_events_rx) = tokio::sync::mpsc::channel(16);
            let horloge = std::sync::Arc::new(crate::clock::TestClock::new(0));
            let (journal, _) = crate::journal::Journal::captured(horloge);
            let ctx = ConnectionContext {
                class,
                commands,
                events,
                lock_events,
                journal: std::sync::Arc::new(journal),
            };
            tokio::spawn(serve_connection(serveur, ctx));
            Self {
                client,
                decodeur: FrameDecoder::new(),
                suivant: 1,
                _lock_events: lock_events_rx,
            }
        }

        async fn envoyer(&mut self, requete: &Request) -> u64 {
            let id = self.suivant;
            self.suivant += 1;
            let trame = encode_frame(id, &requete.encode().unwrap()).unwrap();
            self.client.write_all(&trame).await.unwrap();
            id
        }

        async fn envoyer_brut(&mut self, octets: &[u8]) {
            self.client.write_all(octets).await.unwrap();
        }

        /// Rend la prochaine trame, ou `None` si la connexion s'est fermée.
        async fn recevoir(&mut self) -> Option<Frame> {
            loop {
                if let Ok(Some(trame)) = self.decodeur.next_frame() {
                    return Some(trame);
                }
                let mut tampon = [0u8; 4096];
                match self.client.read(&mut tampon).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => self.decodeur.push(&tampon[..n]),
                }
            }
        }

        async fn reponse(&mut self) -> Option<Response> {
            let trame = self.recevoir().await?;
            Some(Response::decode(&trame.body).unwrap())
        }

        async fn poignee_de_main(&mut self) {
            self.envoyer(&Request::Hello(HelloArgs { protocol_version: PROTOCOL_VERSION }))
                .await;
            assert!(matches!(self.reponse().await, Some(Response::Hello(_))));
        }
    }

    #[tokio::test]
    async fn la_poignee_de_main_precede_tout() {
        let (commands, vus) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        h.envoyer(&Request::Status).await;
        assert_eq!(
            h.reponse().await,
            Some(Response::Error(ErrorKind::ProtocolVersionMismatch))
        );
        assert!(h.recevoir().await.is_none(), "la connexion doit se fermer");
        assert!(vus.lock().unwrap().is_empty(), "l'acteur n'a rien vu");
    }

    #[tokio::test]
    async fn une_version_differente_est_refusee_puis_la_connexion_ferme() {
        let (commands, _) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        h.envoyer(&Request::Hello(HelloArgs { protocol_version: PROTOCOL_VERSION + 1 }))
            .await;
        assert_eq!(
            h.reponse().await,
            Some(Response::Error(ErrorKind::ProtocolVersionMismatch))
        );
        assert!(h.recevoir().await.is_none());
    }

    #[tokio::test]
    async fn un_message_reserve_est_refuse_sans_decoder_sa_charge_utile() {
        // P17 : le refus survient sans qu'aucun champ propre au message n'ait
        // été décodé. La charge utile est ici volontairement indécodable.
        let (commands, vus) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Renderer, commands);
        h.poignee_de_main().await;

        let mut corps = Vec::new();
        ciborium::into_writer(
            &RequestEnvelope { kind: RequestKind::Unlock, payload: vec![0xFF, 0xFF, 0xFF] },
            &mut corps,
        )
        .unwrap();
        let trame = encode_frame(7, &corps).unwrap();
        h.envoyer_brut(&trame).await;

        assert_eq!(h.reponse().await, Some(Response::Error(ErrorKind::ClientNotAllowed)));
        // La connexion survit : c'est une erreur métier, pas de transport.
        h.envoyer(&Request::Status).await;
        assert_eq!(h.reponse().await, Some(Response::Ok));
        assert_eq!(vus.lock().unwrap().as_slice(), &[RequestKind::Hello, RequestKind::Status]);
    }

    #[tokio::test]
    async fn les_fonctions_de_j2b_repondent_pas_encore_disponible() {
        let (commands, _) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        h.poignee_de_main().await;
        for requete in [
            Request::RequestUnlockWindow,
            Request::CopyToClipboard(sidvault_proto::message::CopyArgs {
                id: "00".repeat(16),
                field: SecretField::Password,
            }),
            Request::RenewRecoveryKey,
        ] {
            h.envoyer(&requete).await;
            assert_eq!(
                h.reponse().await,
                Some(Response::Error(ErrorKind::NotYetSupported)),
                "{:?}",
                requete.kind()
            );
        }
    }

    #[tokio::test]
    async fn une_charge_utile_indecodable_ferme_apres_une_reponse_correlee() {
        let (commands, _) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        h.poignee_de_main().await;

        let mut corps = Vec::new();
        ciborium::into_writer(
            &RequestEnvelope { kind: RequestKind::ListEntries, payload: vec![0xFF; 4] },
            &mut corps,
        )
        .unwrap();
        h.envoyer_brut(&encode_frame(99, &corps).unwrap()).await;

        let trame = h.recevoir().await.expect("réponse corrélée attendue");
        assert_eq!(trame.correlation_id, 99, "l'identifiant reste lisible");
        assert_eq!(
            Response::decode(&trame.body).unwrap(),
            Response::Error(ErrorKind::MalformedFrame)
        );
        assert!(h.recevoir().await.is_none(), "puis fermeture");
    }

    #[tokio::test]
    async fn une_longueur_hors_bornes_ferme_sans_reponse() {
        let (commands, _) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        h.poignee_de_main().await;
        h.envoyer_brut(&3u32.to_le_bytes()).await;
        h.envoyer_brut(&[0u8; 8]).await;
        assert!(h.recevoir().await.is_none());
    }

    #[tokio::test]
    async fn l_identifiant_reserve_zero_ferme_sans_reponse() {
        let (commands, _) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        h.poignee_de_main().await;
        let trame = encode_frame(EVENT_CORRELATION_ID, &Request::Status.encode().unwrap()).unwrap();
        h.envoyer_brut(&trame).await;
        assert!(h.recevoir().await.is_none());
    }

    #[tokio::test]
    async fn un_identifiant_deja_en_vol_ferme_sans_reponse() {
        // Un acteur qui ne répond jamais : les requêtes restent en vol.
        let (commands, mut rx) = tokio::sync::mpsc::channel::<Command>(8);
        let garde = tokio::spawn(async move {
            let mut retenues = Vec::new();
            while let Some(c) = rx.recv().await {
                retenues.push(c);
            }
        });
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        // Poignée de main impossible avec cet acteur muet : on l'envoie et on
        // enchaîne, le contrôle d'identifiant précède l'attente de réponse.
        let trame = encode_frame(5, &Request::Hello(HelloArgs { protocol_version: PROTOCOL_VERSION }).encode().unwrap()).unwrap();
        h.envoyer_brut(&trame).await;
        h.envoyer_brut(&trame).await;
        assert!(h.recevoir().await.is_none());
        garde.abort();
    }

    #[tokio::test]
    async fn une_origine_est_obligatoire_pour_browser_et_interdite_ailleurs() {
        let sans = RevealArgs {
            id: "00".repeat(16),
            field: SecretField::Password,
            reason: sidvault_proto::message::RevealReason::Autofill,
            origin: None,
        };
        let avec = RevealArgs {
            id: "00".repeat(16),
            field: SecretField::Password,
            reason: sidvault_proto::message::RevealReason::Autofill,
            origin: Some(sidvault_proto::message::BrowserOrigin {
                scheme: "https".to_owned(),
                host: "exemple.test".to_owned(),
                port: None,
                third_party_iframe: false,
            }),
        };

        // `Terminal` avec origine : refusé.
        let (commands, _) = acteur_permissif();
        let mut h = Harnais::nouveau(TrustClass::Terminal, commands);
        h.poignee_de_main().await;
        h.envoyer(&Request::RevealSecret(avec.clone())).await;
        assert_eq!(
            h.reponse().await,
            Some(Response::Error(ErrorKind::OriginNotAuthorized))
        );

        // `Terminal` sans origine : passe jusqu'à l'acteur.
        h.envoyer(&Request::RevealSecret(sans.clone())).await;
        assert_eq!(h.reponse().await, Some(Response::Ok));

        // `Browser` sans origine sur un message qui lui est ouvert : refusé.
        let (commands, _) = acteur_permissif();
        let mut b = Harnais::nouveau(TrustClass::Browser, commands);
        b.poignee_de_main().await;
        b.envoyer(&Request::TotpCode(sidvault_proto::message::TotpArgs {
            id: "00".repeat(16),
            origin: None,
        }))
        .await;
        assert_eq!(
            b.reponse().await,
            Some(Response::Error(ErrorKind::OriginNotAuthorized))
        );
    }

    #[tokio::test]
    async fn l_evenement_est_diffuse_a_tout_client_connecte() {
        let (commands, _) = acteur_permissif();
        let (client, serveur) = tokio::io::duplex(1 << 16);
        let (events, _) = tokio::sync::broadcast::channel(16);
        let (lock_events, lock_events_rx) = tokio::sync::mpsc::channel(16);
        let horloge = std::sync::Arc::new(crate::clock::TestClock::new(0));
        let (journal, _) = crate::journal::Journal::captured(horloge);
        let diffuseur = events.clone();
        tokio::spawn(serve_connection(
            serveur,
            ConnectionContext {
                class: TrustClass::Renderer,
                commands,
                events,
                lock_events,
                journal: std::sync::Arc::new(journal),
            },
        ));

        let mut h = Harnais {
            client,
            decodeur: FrameDecoder::new(),
            suivant: 1,
            _lock_events: lock_events_rx,
        };
        h.poignee_de_main().await;
        diffuseur.send(VaultState::SessionLocked).unwrap();

        let trame = h.recevoir().await.expect("événement attendu");
        assert_eq!(trame.correlation_id, EVENT_CORRELATION_ID);
        assert_eq!(
            Event::decode(&trame.body).unwrap(),
            Event::StateChanged { state: VaultState::SessionLocked }
        );
    }

    #[tokio::test]
    async fn une_deconnexion_annonce_sa_classe() {
        let (commands, _) = acteur_permissif();
        let (client, serveur) = tokio::io::duplex(1 << 16);
        let (events, _) = tokio::sync::broadcast::channel(16);
        let (lock_events, mut recepteur) = tokio::sync::mpsc::channel(16);
        let horloge = std::sync::Arc::new(crate::clock::TestClock::new(0));
        let (journal, _) = crate::journal::Journal::captured(horloge);
        tokio::spawn(serve_connection(
            serveur,
            ConnectionContext {
                class: TrustClass::Terminal,
                commands,
                events,
                lock_events,
                journal: std::sync::Arc::new(journal),
            },
        ));

        drop(client);
        assert_eq!(
            recepteur.recv().await,
            Some(LockEvent::ClientDisconnected { class: TrustClass::Terminal })
        );
    }

    #[tokio::test]
    async fn p15_une_fermeture_au_milieu_d_une_trame_ne_laisse_rien_de_bloque() {
        let (commands, _) = acteur_permissif();
        let (client, serveur) = tokio::io::duplex(1 << 16);
        let (events, _) = tokio::sync::broadcast::channel(16);
        let (lock_events, _r) = tokio::sync::mpsc::channel(16);
        let horloge = std::sync::Arc::new(crate::clock::TestClock::new(0));
        let (journal, _) = crate::journal::Journal::captured(horloge);
        let tache = tokio::spawn(serve_connection(
            serveur,
            ConnectionContext {
                class: TrustClass::Terminal,
                commands,
                events,
                lock_events,
                journal: std::sync::Arc::new(journal),
            },
        ));

        let mut client = client;
        let complet = encode_frame(1, &Request::Status.encode().unwrap()).unwrap();
        // Une trame coupée à chaque position possible, puis fermeture.
        client.write_all(&complet[..complet.len() - 1]).await.unwrap();
        drop(client);
        // La tâche se termine d'elle-même, sans panique et sans attente
        // infinie.
        tokio::time::timeout(std::time::Duration::from_secs(5), tache)
            .await
            .expect("la tâche de connexion doit se terminer")
            .expect("sans panique");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent dispatch`
Expected: FAIL à la compilation — module `dispatch` introuvable.

- [ ] **Step 3: Écrire `dispatch.rs`**

```rust
//! Boucle de service d'une connexion.
//!
//! Exprimée sur `AsyncRead + AsyncWrite` plutôt que sur un type de pipe
//! concret : toute la logique de dispatch et le rejeu de séquences
//! s'exercent alors sur un flux en mémoire (`docs/j2a-spec.md` §1.2, §8.1).
//!
//! Ce module ne connaît **pas** `sidvault-core` et ne touche aucun fichier :
//! il transmet des [`Command`] à l'acteur et écrit ce que celui-ci rend.

use std::collections::HashSet;
use std::sync::Arc;

use sidvault_proto::codec::{encode_frame, Frame, FrameDecoder, EVENT_CORRELATION_ID, MAX_IN_FLIGHT};
use sidvault_proto::policy::is_allowed;
use sidvault_proto::{
    ErrorKind, Event, Request, RequestKind, Response, TrustClass, VaultState, PROTOCOL_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};

use crate::journal::Journal;
use crate::lock::machine::LockEvent;

/// Requête remise à l'acteur, avec de quoi répondre.
pub struct Command {
    /// Requête décodée et autorisée.
    pub request: Request,
    /// Classe de la connexion émettrice, attachée par le serveur.
    pub class: TrustClass,
    /// Identifiant de corrélation, pour le journal.
    pub correlation_id: u64,
    /// Canal de réponse.
    pub reply: oneshot::Sender<Response>,
}

/// Ce dont une connexion a besoin pour être servie.
pub struct ConnectionContext {
    /// Classe établie à l'acceptation. **Jamais** auto-déclarée.
    pub class: TrustClass,
    /// Vers l'acteur.
    pub commands: mpsc::Sender<Command>,
    /// Diffusion des changements d'état.
    pub events: broadcast::Sender<VaultState>,
    /// Vers la machine à états, pour la déconnexion.
    pub lock_events: mpsc::Sender<LockEvent>,
    /// Journal de l'agent.
    pub journal: Arc<Journal>,
}

/// Sert une connexion jusqu'à sa fermeture.
///
/// Rend la main quand le pair se ferme, quand une violation de transport
/// impose la fermeture, ou quand l'acteur s'arrête. Émet toujours
/// `ClientDisconnected` en sortant.
pub async fn serve_connection<S>(stream: S, ctx: ConnectionContext)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut lecture, ecriture) = tokio::io::split(stream);

    // Un unique écrivain : réponses et événements passent par lui, ce qui
    // évite d'entrelacer deux trames sur le fil.
    let (sortie_tx, mut sortie_rx) = mpsc::channel::<Vec<u8>>(64);
    let ecrivain = tokio::spawn(async move {
        let mut ecriture = ecriture;
        while let Some(octets) = sortie_rx.recv().await {
            if ecriture.write_all(&octets).await.is_err() {
                return;
            }
        }
    });

    // Diffusion des événements vers ce client. Être connecté suffit : aucun
    // message d'abonnement, aucun désabonnement possible (§5.2.1).
    let mut abonnement = ctx.events.subscribe();
    let diffusion = {
        let sortie = sortie_tx.clone();
        tokio::spawn(async move {
            loop {
                match abonnement.recv().await {
                    Ok(etat) => {
                        let corps = match (Event::StateChanged { state: etat }).encode() {
                            Ok(c) => c,
                            Err(_) => return,
                        };
                        let Ok(trame) = encode_frame(EVENT_CORRELATION_ID, &corps) else {
                            return;
                        };
                        if sortie.send(trame).await.is_err() {
                            return;
                        }
                    }
                    // Un client lent qui a manqué des événements reçoit le
                    // suivant : l'état courant est de toute façon interrogeable
                    // par `Status`, et rattraper l'historique n'apporterait
                    // rien.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        })
    };

    let mut decodeur = FrameDecoder::new();
    let en_vol: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::new()));
    let mut poignee_faite = false;
    let mut tampon = [0u8; 8192];

    'connexion: loop {
        // Vider ce qui est déjà décodable avant de relire le flux.
        loop {
            let trame = match decodeur.next_frame() {
                Ok(Some(t)) => t,
                Ok(None) => break,
                Err(_) => {
                    // Longueur hors bornes : fermeture immédiate, sans
                    // réponse. On ne se fie pas à une longueur contrôlée par
                    // l'attaquant pour décider où reprendre.
                    ctx.journal.warn("trame de longueur hors bornes : connexion fermée");
                    break 'connexion;
                }
            };

            match traiter(&ctx, &en_vol, &sortie_tx, &mut poignee_faite, trame).await {
                Suite::Continuer => {}
                Suite::Fermer => break 'connexion,
            }
        }

        match lecture.read(&mut tampon).await {
            Ok(0) | Err(_) => break 'connexion,
            Ok(n) => decodeur.push(&tampon[..n]),
        }
    }

    // La déconnexion porte sa classe, non falsifiable, exactement comme un
    // `Lock` (§3).
    let _ = ctx
        .lock_events
        .send(LockEvent::ClientDisconnected { class: ctx.class })
        .await;

    drop(sortie_tx);
    diffusion.abort();
    let _ = ecrivain.await;
}

enum Suite {
    Continuer,
    Fermer,
}

async fn traiter(
    ctx: &ConnectionContext,
    en_vol: &Arc<Mutex<HashSet<u64>>>,
    sortie: &mpsc::Sender<Vec<u8>>,
    poignee_faite: &mut bool,
    trame: Frame,
) -> Suite {
    let id = trame.correlation_id;

    // `0` est réservé à l'événement non sollicité : un client qui l'emploie
    // rend toute corrélation ambiguë, ce qui est une violation de transport.
    if id == EVENT_CORRELATION_ID {
        ctx.journal
            .warn("identifiant de corrélation réservé employé par un client : connexion fermée");
        return Suite::Fermer;
    }

    {
        let mut set = en_vol.lock().await;
        if set.contains(&id) || set.len() >= MAX_IN_FLIGHT {
            ctx.journal.warn(
                "identifiant de corrélation réutilisé ou plafond de requêtes en vol dépassé : connexion fermée",
            );
            return Suite::Fermer;
        }
        set.insert(id);
    }

    let enveloppe = match Request::decode_envelope(&trame.body) {
        Ok(e) => e,
        Err(_) => {
            en_vol.lock().await.remove(&id);
            repondre(sortie, id, Response::Error(ErrorKind::MalformedFrame)).await;
            return Suite::Fermer;
        }
    };
    let kind = enveloppe.kind;

    // Étape 1 : la poignée de main précède tout autre échange.
    if !*poignee_faite {
        if kind != RequestKind::Hello {
            en_vol.lock().await.remove(&id);
            repondre(sortie, id, Response::Error(ErrorKind::ProtocolVersionMismatch)).await;
            return Suite::Fermer;
        }
        let Ok(Request::Hello(args)) = Request::decode_payload(kind, &enveloppe.payload) else {
            en_vol.lock().await.remove(&id);
            repondre(sortie, id, Response::Error(ErrorKind::MalformedFrame)).await;
            return Suite::Fermer;
        };
        if args.protocol_version != PROTOCOL_VERSION {
            en_vol.lock().await.remove(&id);
            repondre(sortie, id, Response::Error(ErrorKind::ProtocolVersionMismatch)).await;
            return Suite::Fermer;
        }
        *poignee_faite = true;
    }

    // Étape 2 : autorisation de classe, sur le seul `kind`. **Aucun champ
    // propre au message n'a été décodé** — la charge utile est encore une
    // chaîne d'octets opaque.
    if !is_allowed(kind, ctx.class) {
        en_vol.lock().await.remove(&id);
        repondre(sortie, id, Response::Error(ErrorKind::ClientNotAllowed)).await;
        return Suite::Continuer;
    }

    // Étape 3 : ce que J2a ne sert pas, quel que soit l'état.
    if matches!(
        kind,
        RequestKind::RequestUnlockWindow
            | RequestKind::CopyToClipboard
            | RequestKind::RenewRecoveryKey
    ) {
        en_vol.lock().await.remove(&id);
        repondre(sortie, id, Response::Error(ErrorKind::NotYetSupported)).await;
        return Suite::Continuer;
    }

    // Étape 4 : décodage de la charge utile.
    let requete = match Request::decode_payload(kind, &enveloppe.payload) {
        Ok(r) => r,
        Err(_) => {
            en_vol.lock().await.remove(&id);
            repondre(sortie, id, Response::Error(ErrorKind::MalformedFrame)).await;
            return Suite::Fermer;
        }
    };

    // Étape 5 : règle d'origine.
    if let Some(erreur) = origin_verdict(ctx.class, &requete) {
        en_vol.lock().await.remove(&id);
        repondre(sortie, id, Response::Error(erreur)).await;
        return Suite::Continuer;
    }

    // Étape 6 : remise à l'acteur, dans sa propre tâche pour qu'une requête
    // longue — une dérivation Argon2id — n'empêche pas de lire la suivante.
    let (reply_tx, reply_rx) = oneshot::channel();
    let commande = Command { request: requete, class: ctx.class, correlation_id: id, reply: reply_tx };
    if ctx.commands.send(commande).await.is_err() {
        return Suite::Fermer;
    }

    let sortie = sortie.clone();
    let en_vol = Arc::clone(en_vol);
    tokio::spawn(async move {
        let reponse = match reply_rx.await {
            Ok(r) => r,
            // L'acteur s'est arrêté sans répondre : le client reçoit une
            // erreur plutôt que d'attendre indéfiniment.
            Err(_) => Response::Error(ErrorKind::Internal),
        };
        en_vol.lock().await.remove(&id);
        repondre(&sortie, id, reponse).await;
    });

    Suite::Continuer
}

async fn repondre(sortie: &mpsc::Sender<Vec<u8>>, id: u64, reponse: Response) {
    let Ok(corps) = reponse.encode() else {
        return;
    };
    let Ok(trame) = encode_frame(id, &corps) else {
        return;
    };
    let _ = sortie.send(trame).await;
}

/// Confronte l'origine portée par la requête à la classe de la connexion.
///
/// L'origine est **obligatoire** pour un client `Browser` — son absence n'est
/// jamais interprétée comme « aucune restriction » — et **interdite** pour
/// `Terminal` et `Renderer`, dont aucun n'a de notion de page. Que `Renderer`
/// linke un moteur de rendu web ne lui donne pas d'origine à déclarer : sa
/// fenêtre est celle de SidVault, pas celle d'un site, et lui laisser porter
/// une origine reviendrait à lui offrir un champ où mentir sur un contexte
/// qu'il n'a pas.
pub fn origin_verdict(class: TrustClass, request: &Request) -> Option<ErrorKind> {
    let porte_une_origine = match request {
        Request::RevealSecret(a) => a.origin.is_some(),
        Request::TotpCode(a) => a.origin.is_some(),
        // Aucun autre message ne porte d'origine : il n'y a pas de champ où
        // en loger une, donc rien à vérifier.
        _ => return None,
    };
    match class {
        TrustClass::Browser if !porte_une_origine => Some(ErrorKind::OriginNotAuthorized),
        TrustClass::Terminal | TrustClass::Renderer if porte_une_origine => {
            Some(ErrorKind::OriginNotAuthorized)
        }
        _ => None,
    }
}
```

> **L'examen d'état — l'étape 6 — n'est pas fait dans ce module**, et c'est
> délibéré : `sidvault_proto::policy::state_verdict` est appelé par l'acteur
> (tâche 22), seul détenteur de l'état courant. Si le dispatch le lisait de
> son côté, il lirait un état qu'il ne possède pas, et les deux lectures
> pourraient diverger entre l'examen et l'application.

- [ ] **Step 4: Déclarer et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod dispatch;` et `pub use dispatch::{serve_connection, Command, ConnectionContext};`.

Run: `cargo test -p sidvault-agent dispatch`
Expected: PASS, 12 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 114 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): dispatch requests over an in-memory-testable stream

The loop is written against AsyncRead + AsyncWrite rather than a
concrete pipe type, so the whole authorisation path is exercised on a
duplex stream with no pipe, no vault and no filesystem in sight.

Class authorisation happens on the envelope's kind alone, while the
payload is still an opaque byte string. That is what makes the
specification's claim testable rather than merely asserted: the test
sends an undecodable payload on a reserved message and still gets
ClientNotAllowed.

A transport violation closes the connection and a business error never
does. An out-of-bounds length closes without a reply, since trusting an
attacker-controlled length to decide where to resume is the mistake
being avoided; an undecodable body gets a correlated MalformedFrame
first, which is exactly why the correlation id lives outside the CBOR.

Each request is served in its own task so a 1.5 s derivation cannot
stop the next request being read, and one writer task owns the write
half so two frames can never interleave on the wire."
```

---

### Task 22: `sidvault-agent` — l'acteur : état mutable, effets, lectures

**Files:**
- Create: `crates/sidvault-agent/src/kdf.rs`
- Create: `crates/sidvault-agent/src/convert.rs`
- Create: `crates/sidvault-agent/src/actor.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6, 10, 11, 13, 14, 16, 21) : `Clock`, `AgentConfig`, `PersistedState`, `persisted::{save_state, backoff_delay_ms, remaining_backoff_ms}`, `VaultStore`, `SaveOutcome`, `transition`, `LockEvent`, `Effect`, `LockPolicy`, `Command`, `Journal`. De `sidvault-core` : `LockedVault`, `UnlockedVault`, `EntryId`, `EntryMeta`, `EntryKind`, `EntrySecret`, `TotpConfig`, `TotpAlgorithm`, `generator`, `totp`, `rng::OsRng`, `crypto::kdf::Argon2Params`.
- Produces :
  - `pub trait KdfProfile: Send + Sync { fn params(&self) -> Argon2Params; }`
  - `pub struct FixedProfile(pub Argon2Params);` et `pub struct CalibratedProfile { pub target_ms: u64, pub ram_budget_mib: u32 }` — les deux implémentent `KdfProfile`.
  - `pub fn entry_id_from_hex(texte: &str) -> Option<EntryId>` et `pub fn entry_id_to_hex(id: &EntryId) -> String`
  - `pub fn to_summary(meta: &EntryMeta, has_totp: bool) -> EntrySummary`
  - `pub fn draft_to_secret(draft: &EntrySecretDraft) -> Result<EntrySecret, ErrorKind>`
  - `pub struct AgentOptions { pub store: VaultStore, pub config: AgentConfig, pub kdf: Arc<dyn KdfProfile>, pub clock: Arc<dyn Clock>, pub journal: Arc<Journal>, pub manifest_mode: ManifestMode }`
  - `pub struct AgentHandle { pub commands: mpsc::Sender<Command>, pub lock_events: mpsc::Sender<LockEvent>, pub states: broadcast::Sender<VaultState>, pub state_watch: watch::Receiver<VaultState> }` — `Clone` sur les émetteurs.
  - `pub fn spawn_actor(options: AgentOptions) -> AgentHandle`

**Ce que cette tâche ne fait pas :**
- Elle ne traite **pas** les six messages porteurs de facteurs — `Unlock`, `CreateVault`, `ConfirmVaultCreation`, `AddKeyslot`, `RemoveKeyslot`, `ChangeMasterPassword`. Ils répondent `ErrorKind::Internal` jusqu'à la tâche 23, qui les câble avec la dérivation Argon2id hors section critique. Cette séparation existe pour que la partie « un seul acteur possède l'état mutable » soit revue sans le bruit de la cryptographie.
- Elle ne **clone jamais** la clé de coffre hors de la structure d'état. Le passage à l'état verrouillé **remplace** l'`Option` qui porte le `UnlockedVault` plutôt que d'en garder une référence à côté. C'est le point à vérifier explicitement en revue (§3.6).
- Elle n'exécute **aucune** entrée-sortie depuis la section critique autrement que par `VaultStore`, et jamais depuis le gestionnaire d'un événement de suspension : la transition doit pouvoir s'exécuter même si une écriture de coffre est en cours.
- Elle n'ajoute **aucun** contrôle de concurrence optimiste au niveau d'une entrée : `upsert` remplace inconditionnellement par identifiant. Le contrôle optimiste retenu est celui **au niveau du fichier** (§2.4), qui couvre une défaillance d'une autre nature.
- `SealVaultKeyIfAvailable` est exécuté comme un **non-effet** journalisé. Il n'existe nulle part où sceller tant que J2b n'existe pas.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/actor.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::keyslot::Credentials;
    use sidvault_core::rng::TestRng;
    use sidvault_proto::message::{GeneratePasswordArgs, ListArgs, RevealArgs, RevealReason};
    use sidvault_proto::response::SecretField;
    use sidvault_proto::{Request, RequestKind, Response};

    const MDP: &[u8] = b"mot de passe maitre de test";
    const KEYFILE: &[u8] = &[0x11; 32];
    const T0: i64 = 1_787_048_130_000;

    fn params() -> Argon2Params {
        Argon2Params { m_kib: 8192, t: 1, p: 1 }
    }

    /// Prépare un agent avec un coffre déjà écrit et déjà déverrouillé.
    async fn agent_deverrouille(
        dir: &std::path::Path,
    ) -> (AgentHandle, std::sync::Arc<crate::clock::TestClock>, EntryId) {
        let horloge = std::sync::Arc::new(crate::clock::TestClock::new(T0));
        let (journal, _) = crate::journal::Journal::captured(horloge.clone());
        let journal = std::sync::Arc::new(journal);
        let magasin = VaultStore::new(
            std::sync::Arc::new(crate::fs::win32::Win32Fs),
            crate::paths::VaultPaths::new(dir.to_path_buf()),
            horloge.clone(),
            journal.clone(),
        );

        // Le coffre est fabriqué directement, sans passer par le protocole :
        // les messages porteurs de facteurs sont la tâche 23.
        let mut rng = TestRng::new(3);
        let (mut coffre, _recup) =
            UnlockedVault::create(MDP, KEYFILE, params(), T0, &mut rng).unwrap();
        let id = EntryId::from_bytes([7u8; 16]);
        coffre
            .upsert(
                EntryMeta {
                    id,
                    kind: EntryKind::Login,
                    title: "Banque".to_owned(),
                    urls: vec!["https://banque.example".to_owned()],
                    username: Some("chris".to_owned()),
                    folder: Some("Finance".to_owned()),
                    tags: vec!["important".to_owned()],
                    created_at: T0,
                    updated_at: T0,
                },
                &EntrySecret {
                    password: Some("correct-cheval-batterie-agrafe".to_owned()),
                    note: None,
                    totp: None,
                },
                T0,
                &mut rng,
            )
            .unwrap();
        let generation = match magasin.save(&mut coffre, 0, 10).unwrap() {
            SaveOutcome::Written { generation, .. } => generation,
            autre => panic!("écriture attendue : {autre:?}"),
        };

        let handle = spawn_actor(AgentOptions {
            store: magasin,
            config: AgentConfig::default(),
            kdf: std::sync::Arc::new(FixedProfile(params())),
            clock: horloge.clone(),
            journal,
            manifest_mode: sidvault_proto::ManifestMode::Development,
        });
        // On installe l'état déverrouillé en injectant directement le coffre.
        handle.installer_pour_test(coffre, generation).await;
        (handle, horloge, id)
    }

    async fn demander(handle: &AgentHandle, requete: Request) -> Response {
        let (tx, rx) = tokio::sync::oneshot::channel();
        handle
            .commands
            .send(Command { request: requete, class: TrustClass::Terminal, correlation_id: 1, reply: tx })
            .await
            .unwrap();
        rx.await.unwrap()
    }

    #[tokio::test]
    async fn status_rend_l_etat_et_le_mode_du_manifeste() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;
        let Response::Status(info) = demander(&handle, Request::Status).await else {
            panic!("Status attendu");
        };
        assert_eq!(info.state, VaultState::Unlocked);
        assert_eq!(info.manifest_mode, sidvault_proto::ManifestMode::Development);
        assert!(info.vault_present);
        assert!(info.last_backup_ok);
    }

    #[tokio::test]
    async fn lister_rend_des_metadonnees_sans_aucun_secret() {
        // P1 : aucune réponse sans révélation ne contient un secret en clair.
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, id) = agent_deverrouille(dir.path()).await;
        let reponse = demander(
            &handle,
            Request::ListEntries(ListArgs { folder: None, tag: None, search: None }),
        )
        .await;
        let Response::Entries(entrees) = &reponse else {
            panic!("Entries attendu");
        };
        assert_eq!(entrees.len(), 1);
        assert_eq!(entrees[0].id, entry_id_to_hex(&id));
        assert_eq!(entrees[0].title, "Banque");
        assert!(!entrees[0].has_totp);

        let encode = reponse.encode().unwrap();
        assert!(
            !contient(&encode, b"correct-cheval-batterie-agrafe"),
            "un mot de passe a fuité dans une réponse de liste"
        );
    }

    #[tokio::test]
    async fn une_revelation_nominative_rend_exactement_le_secret_demande() {
        // P2 : exactement le secret associé à l'identifiant demandé.
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, id) = agent_deverrouille(dir.path()).await;
        let reponse = demander(
            &handle,
            Request::RevealSecret(RevealArgs {
                id: entry_id_to_hex(&id),
                field: SecretField::Password,
                reason: RevealReason::ManualFallback,
                origin: None,
            }),
        )
        .await;
        let Response::Secret(secret) = reponse else {
            panic!("Secret attendu : {reponse:?}");
        };
        assert_eq!(secret.field, SecretField::Password);
        assert_eq!(secret.value.expose(), "correct-cheval-batterie-agrafe");

        // Un champ absent est `EntryNotFound`, jamais une valeur vide.
        let reponse = demander(
            &handle,
            Request::RevealSecret(RevealArgs {
                id: entry_id_to_hex(&id),
                field: SecretField::Note,
                reason: RevealReason::Display,
                origin: None,
            }),
        )
        .await;
        assert_eq!(reponse, Response::Error(ErrorKind::EntryNotFound));
    }

    #[tokio::test]
    async fn un_identifiant_inconnu_ou_mal_formé_est_introuvable() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;
        for mauvais in ["", "zz", &"00".repeat(16), "00"] {
            let reponse = demander(
                &handle,
                Request::RevealSecret(RevealArgs {
                    id: mauvais.to_owned(),
                    field: SecretField::Password,
                    reason: RevealReason::Display,
                    origin: None,
                }),
            )
            .await;
            assert_eq!(
                reponse,
                Response::Error(ErrorKind::EntryNotFound),
                "identifiant : {mauvais:?}"
            );
        }
    }

    #[tokio::test]
    async fn la_generation_passe_par_l_agent_et_respecte_ses_bornes() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;
        let reponse = demander(
            &handle,
            Request::GeneratePassword(GeneratePasswordArgs {
                length: 24,
                lowercase: true,
                uppercase: true,
                digits: true,
                symbols: false,
                exclude_ambiguous: true,
            }),
        )
        .await;
        let Response::Generated(mot) = reponse else {
            panic!("Generated attendu");
        };
        assert_eq!(mot.expose().chars().count(), 24);

        let refus = demander(
            &handle,
            Request::GeneratePassword(GeneratePasswordArgs {
                length: 0,
                lowercase: false,
                uppercase: false,
                digits: false,
                symbols: false,
                exclude_ambiguous: false,
            }),
        )
        .await;
        assert_eq!(refus, Response::Error(ErrorKind::InvalidGeneratorParams));
    }

    #[tokio::test]
    async fn un_verrouillage_detruit_le_coffre_et_diffuse_l_etat() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, id) = agent_deverrouille(dir.path()).await;
        let mut abonnement = handle.states.subscribe();

        assert_eq!(demander(&handle, Request::Lock).await, Response::Ok);
        assert_eq!(abonnement.recv().await.unwrap(), VaultState::Locked);

        // P3 : tout message sensible reçoit `VaultLocked`, sans distinguer
        // les états.
        let reponse = demander(
            &handle,
            Request::RevealSecret(RevealArgs {
                id: entry_id_to_hex(&id),
                field: SecretField::Password,
                reason: RevealReason::Display,
                origin: None,
            }),
        )
        .await;
        assert_eq!(reponse, Response::Error(ErrorKind::VaultLocked));
    }

    #[tokio::test]
    async fn une_ecriture_incremente_la_generation_suivie_par_l_acteur() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;
        let brouillon = sidvault_proto::message::EntryDraft {
            id: None,
            kind: sidvault_proto::response::EntryKindWire::SecureNote,
            title: "Codes de secours".to_owned(),
            username: None,
            urls: vec![],
            folder: None,
            tags: vec![],
            secret: sidvault_proto::message::EntrySecretDraft {
                password: None,
                note: Some(sidvault_proto::SecretText::new("ligne 1".to_owned())),
                totp: None,
            },
        };
        let Response::EntrySaved { id } = demander(&handle, Request::CreateEntry(brouillon)).await
        else {
            panic!("EntrySaved attendu");
        };
        assert_eq!(id.len(), 32);

        // Deux écritures de suite : la seconde ne doit pas produire de
        // conflit, ce qui vérifie que l'attente de génération est bien suivie.
        let brouillon = sidvault_proto::message::EntryDraft {
            id: None,
            kind: sidvault_proto::response::EntryKindWire::SecureNote,
            title: "Autre note".to_owned(),
            username: None,
            urls: vec![],
            folder: None,
            tags: vec![],
            secret: sidvault_proto::message::EntrySecretDraft {
                password: None,
                note: Some(sidvault_proto::SecretText::new("ligne 2".to_owned())),
                totp: None,
            },
        };
        assert!(matches!(
            demander(&handle, Request::CreateEntry(brouillon)).await,
            Response::EntrySaved { .. }
        ));

        let octets = std::fs::read(dir.path().join("vault.svault")).unwrap();
        let relu = LockedVault::parse(&octets).unwrap();
        assert_eq!(relu.generation(), 3, "1 à la création, puis deux écritures");
        let ouvert = relu
            .unlock(&Credentials::PasswordKeyfile { password: MDP, keyfile: KEYFILE })
            .unwrap();
        assert_eq!(ouvert.list().len(), 3);
    }

    fn contient(foin: &[u8], aiguille: &[u8]) -> bool {
        foin.windows(aiguille.len()).any(|f| f == aiguille)
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent actor`
Expected: FAIL à la compilation — module `actor` introuvable.

- [ ] **Step 3: Écrire `kdf.rs`**

```rust
//! Choix des paramètres Argon2id.
//!
//! La calibration du document liant §4.4 vise ~1,5 s et coûte une trentaine
//! de secondes à mesurer : la faire tourner dans chaque test rendrait la
//! suite inutilisable. Le profil est donc injecté, comme l'horloge.

use std::sync::OnceLock;
use std::time::Instant;

use sidvault_core::crypto::kdf::{calibrate, Argon2Params};

/// Fournit les paramètres à utiliser pour un nouveau keyslot.
pub trait KdfProfile: Send + Sync {
    /// Paramètres retenus.
    fn params(&self) -> Argon2Params;
}

/// Paramètres fixes. Réservé aux tests et au drapeau `--argon2-fixed`.
#[derive(Debug, Clone, Copy)]
pub struct FixedProfile(pub Argon2Params);

impl KdfProfile for FixedProfile {
    fn params(&self) -> Argon2Params {
        self.0
    }
}

/// Calibration réelle, mesurée une fois et mise en cache.
///
/// La mesure utilise `Instant`, non l'horloge injectée : c'est une durée
/// d'exécution locale, pas une décision de sécurité, et la calibrer contre
/// une horloge de test rendrait des paramètres absurdes.
pub struct CalibratedProfile {
    /// Cible de durée de dérivation, en millisecondes.
    pub target_ms: u64,
    /// Budget mémoire en mébioctets à ne pas dépasser.
    pub ram_budget_mib: u32,
    cache: OnceLock<Argon2Params>,
}

impl CalibratedProfile {
    /// Crée un profil non encore calibré.
    pub fn new(target_ms: u64, ram_budget_mib: u32) -> Self {
        Self { target_ms, ram_budget_mib, cache: OnceLock::new() }
    }
}

impl KdfProfile for CalibratedProfile {
    fn params(&self) -> Argon2Params {
        *self.cache.get_or_init(|| {
            calibrate(self.target_ms, self.ram_budget_mib, |p| {
                let debut = Instant::now();
                // Une dérivation d'essai, sur des valeurs sans intérêt : la
                // calibration mesure un coût, elle ne protège rien.
                let _ = sidvault_core::crypto::kdf::derive_master_key(
                    b"calibration",
                    &[0u8; 32],
                    None,
                    p,
                );
                debut.elapsed().as_millis() as u64
            })
        })
    }
}
```

- [ ] **Step 4: Écrire `convert.rs`**

```rust
//! Conversions entre les types du protocole et ceux du noyau.
//!
//! Elles vivent dans l'agent, seul composant à lier les deux : c'est cette
//! frontière qui fait que `sidvault-proto` n'a jamais besoin de connaître
//! `sidvault-core`.

use data_encoding::HEXLOWER;
use sidvault_core::model::{EntryId, EntryKind, EntryMeta, EntrySecret, TotpAlgorithm, TotpConfig};
use sidvault_core::totp::decode_base32_secret;
use sidvault_proto::message::{EntrySecretDraft, TotpDraft};
use sidvault_proto::response::{EntryKindWire, EntrySummary, KeyslotKindWire};
use sidvault_proto::{ErrorKind, SecretText};

/// Décode un identifiant d'entrée en hexadécimal minuscule.
///
/// Rend `None` sur toute forme inattendue. L'appelant traduit cela en
/// `EntryNotFound` : un identifiant mal formé et un identifiant inexistant
/// sont le même fait du point de vue du client, et les distinguer
/// n'apprendrait rien d'utile.
pub fn entry_id_from_hex(texte: &str) -> Option<EntryId> {
    if texte.len() != 32 {
        return None;
    }
    let octets = HEXLOWER.decode(texte.as_bytes()).ok()?;
    let mut tableau = [0u8; 16];
    tableau.copy_from_slice(&octets);
    Some(EntryId::from_bytes(tableau))
}

/// Encode un identifiant d'entrée en hexadécimal minuscule.
pub fn entry_id_to_hex(id: &EntryId) -> String {
    HEXLOWER.encode(id.as_bytes())
}

/// Projette des métadonnées vers le protocole. **Ne porte aucun secret.**
pub fn to_summary(meta: &EntryMeta, has_totp: bool) -> EntrySummary {
    EntrySummary {
        id: entry_id_to_hex(&meta.id),
        kind: match meta.kind {
            EntryKind::Login => EntryKindWire::Login,
            EntryKind::SecureNote => EntryKindWire::SecureNote,
        },
        title: meta.title.clone(),
        username: meta.username.clone(),
        urls: meta.urls.clone(),
        folder: meta.folder.clone(),
        tags: meta.tags.clone(),
        created_at: meta.created_at,
        updated_at: meta.updated_at,
        has_totp,
    }
}

/// Traduit un type de keyslot du noyau vers le protocole.
pub fn keyslot_kind_to_wire(kind: sidvault_core::KeyslotKind) -> KeyslotKindWire {
    match kind {
        sidvault_core::KeyslotKind::PasswordKeyfile => KeyslotKindWire::PasswordKeyfile,
        sidvault_core::KeyslotKind::Recovery => KeyslotKindWire::Recovery,
        sidvault_core::KeyslotKind::Machine => KeyslotKindWire::Machine,
    }
}

/// Construit un corps secret du noyau depuis un brouillon de client.
///
/// C'est **l'agent** qui décode la graine TOTP : le client ne fait aucune
/// cryptographie, et il n'a donc pas à savoir ce qu'est du Base32.
pub fn draft_to_secret(draft: &EntrySecretDraft) -> Result<EntrySecret, ErrorKind> {
    let totp = match &draft.totp {
        None => None,
        Some(t) => Some(draft_to_totp(t)?),
    };
    Ok(EntrySecret {
        password: draft.password.as_ref().map(|s| s.expose().to_owned()),
        note: draft.note.as_ref().map(|s| s.expose().to_owned()),
        totp,
    })
}

fn draft_to_totp(draft: &TotpDraft) -> Result<TotpConfig, ErrorKind> {
    let secret =
        decode_base32_secret(draft.secret_base32.expose()).map_err(|_| ErrorKind::InvalidGeneratorParams)?;
    let algorithm = match draft.algorithm.as_str() {
        "sha1" => TotpAlgorithm::Sha1,
        "sha256" => TotpAlgorithm::Sha256,
        "sha512" => TotpAlgorithm::Sha512,
        _ => return Err(ErrorKind::InvalidGeneratorParams),
    };
    Ok(TotpConfig {
        secret: secret.to_vec(),
        digits: draft.digits,
        period_secs: draft.period_secs,
        algorithm,
    })
}

/// Enveloppe un secret du noyau pour le fil.
pub fn to_secret_text(valeur: &str) -> SecretText {
    SecretText::new(valeur.to_owned())
}
```

- [ ] **Step 5: Écrire `actor.rs`**

```rust
//! L'acteur : **un seul** possesseur de l'état mutable.
//!
//! Toute mutation transite par lui, en FIFO, ce qui exclut par construction
//! toute écriture déchirée : il ne peut jamais y avoir deux sérialisations
//! concurrentes du même fichier, et la seconde mutation à l'atteindre
//! s'applique à l'état réellement courant, jamais à une copie périmée
//! (`docs/j2a-spec.md` §4.4).

use std::sync::Arc;

use sidvault_core::generator::{
    generate_passphrase, generate_password, PassphrasePolicy, PasswordPolicy,
};
use sidvault_core::model::{EntryId, EntryKind, EntryMeta, EntrySecret};
use sidvault_core::rng::OsRng;
use sidvault_core::{LockedVault, UnlockedVault};
use sidvault_proto::policy::{state_verdict, StateVerdict};
use sidvault_proto::response::{
    EntryKindWire, KeyslotSummary, RevealedSecret, SecretField, StatusInfo, TotpAnswer,
};
use sidvault_proto::{ErrorKind, ManifestMode, Request, Response, TrustClass, VaultState};
use tokio::sync::{broadcast, mpsc, watch};

use crate::backup::list_backups;
use crate::clock::Clock;
use crate::config::AgentConfig;
use crate::convert::{
    draft_to_secret, entry_id_from_hex, entry_id_to_hex, keyslot_kind_to_wire, to_secret_text,
    to_summary,
};
use crate::dispatch::Command;
use crate::journal::Journal;
use crate::kdf::KdfProfile;
use crate::lock::machine::{transition, Effect, LockEvent, LockPolicy};
use crate::persisted::{save_state, PersistedState};
use crate::store::{SaveOutcome, VaultStore};

/// Ce qu'il faut pour démarrer l'acteur.
pub struct AgentOptions {
    /// Accès au fichier coffre.
    pub store: VaultStore,
    /// Réglages, déjà chargés.
    pub config: AgentConfig,
    /// Profil de dérivation.
    pub kdf: Arc<dyn KdfProfile>,
    /// Horloge injectée.
    pub clock: Arc<dyn Clock>,
    /// Journal.
    pub journal: Arc<Journal>,
    /// Mode du manifeste, relayé par `Status`.
    pub manifest_mode: ManifestMode,
}

/// Poignées vers l'acteur.
#[derive(Clone)]
pub struct AgentHandle {
    /// Requêtes de clients.
    pub commands: mpsc::Sender<Command>,
    /// Événements de verrouillage : minuterie, couche Win32, déconnexions.
    pub lock_events: mpsc::Sender<LockEvent>,
    /// Diffusion des changements d'état vers les connexions.
    pub states: broadcast::Sender<VaultState>,
    /// Vue de l'état pour la minuterie.
    pub state_watch: watch::Receiver<VaultState>,
}

/// Coffre construit en mémoire et pas encore écrit.
///
/// Il ne porte **que** le coffre : le fichier-clé et la clé de récupération
/// ont déjà été remis au client `Terminal` qui a lancé la création, et l'agent
/// ne les conserve pas.
struct PendingVault {
    vault: UnlockedVault,
}

struct Etat {
    state: VaultState,
    locked: Option<LockedVault>,
    unlocked: Option<UnlockedVault>,
    pending: Option<PendingVault>,
    /// Génération que l'agent croit présente sur disque. Mise à jour
    /// **seulement** après une écriture réussie.
    generation_on_disk: u32,
    persisted: PersistedState,
    config: AgentConfig,
    store: VaultStore,
    kdf: Arc<dyn KdfProfile>,
    clock: Arc<dyn Clock>,
    journal: Arc<Journal>,
    manifest_mode: ManifestMode,
    last_backup_ok: bool,
    states: broadcast::Sender<VaultState>,
    state_watch: watch::Sender<VaultState>,
}

/// Démarre l'acteur et rend ses poignées.
pub fn spawn_actor(options: AgentOptions) -> AgentHandle {
    let vault_present = options.store.fs().exists(&options.store.paths().vault());
    let initial = crate::lock::machine::initial_state(vault_present);

    let (commands_tx, mut commands_rx) = mpsc::channel::<Command>(64);
    let (lock_tx, mut lock_rx) = mpsc::channel::<LockEvent>(64);
    let (states_tx, _) = broadcast::channel::<VaultState>(64);
    let (watch_tx, watch_rx) = watch::channel(initial);

    let mut etat = Etat {
        state: initial,
        locked: None,
        unlocked: None,
        pending: None,
        generation_on_disk: 0,
        persisted: PersistedState::default(),
        config: options.config,
        store: options.store,
        kdf: options.kdf,
        clock: options.clock,
        journal: options.journal,
        manifest_mode: options.manifest_mode,
        last_backup_ok: true,
        states: states_tx.clone(),
        state_watch: watch_tx,
    };

    // Lecture initiale : l'en-tête seul, sans clé, pour connaître la
    // génération et rattraper l'avertissement de retour en arrière.
    etat.charger_l_entete_initial();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                // **Biaisé, et pour une raison précise.** `biased;` fait
                // examiner les branches dans l'ordre écrit au lieu d'un ordre
                // aléatoire. Un événement de verrouillage — en particulier une
                // suspension, qui dispose de deux secondes fixes — passe donc
                // devant **toutes** les requêtes en file, et n'attend que
                // l'unique opération déjà commencée. C'est le maximum
                // atteignable avec un acteur unique : voir « Limites
                // consignées » pour ce que cela ne couvre pas.
                biased;

                Some(evenement) = lock_rx.recv() => {
                    etat.appliquer(evenement);
                }
                Some(commande) = commands_rx.recv() => {
                    let reponse = etat.traiter(commande.request, commande.class, commande.correlation_id);
                    let _ = commande.reply.send(reponse);
                }
                else => break,
            }
        }
    });

    AgentHandle {
        commands: commands_tx,
        lock_events: lock_tx,
        states: states_tx,
        state_watch: watch_rx,
    }
}

impl Etat {
    fn charger_l_entete_initial(&mut self) {
        self.persisted =
            crate::persisted::load_state(self.store.fs(), self.store.paths(), &self.journal);
        match self.store.read_generation_at(&self.store.paths().vault()) {
            Ok(generation) => {
                self.generation_on_disk = generation;
                let mut etat = self.persisted;
                if let Some(avertissement) = self.store.note_generation(&mut etat, generation) {
                    self.journal.warn(&avertissement);
                } else {
                    self.persisted = etat;
                    let _ =
                        save_state(self.store.fs(), self.store.paths(), &self.persisted);
                }
            }
            Err(_) => self.generation_on_disk = 0,
        }
    }

    /// Applique un événement de verrouillage, puis exécute ses effets.
    fn appliquer(&mut self, evenement: LockEvent) {
        let politique = LockPolicy { always_full_lock: self.config.always_full_lock };
        let t = transition(self.state, evenement, politique);
        for effet in &t.effects {
            self.executer(*effet);
        }
        self.state = t.next;
        let _ = self.state_watch.send(t.next);
    }

    fn executer(&mut self, effet: Effect) {
        match effet {
            // Sans effet en J2a : il n'existe nulle part où sceller. Le
            // journaliser plutôt que l'ignorer en silence évite de laisser
            // croire, en lisant le code, que le scellement a eu lieu.
            Effect::SealVaultKeyIfAvailable => {
                self.journal.info("scellement TPM indisponible (J2b) : la clé est détruite");
            }
            // **Remplace** l'`Option`, plutôt que de garder une référence à
            // côté : c'est ce qui fait que rien ne survit à la transition.
            Effect::DestroyUnlockedVault => {
                self.unlocked = None;
            }
            Effect::DestroyPendingVault => {
                self.pending = None;
            }
            Effect::ClearClipboard => {
                // Le presse-papiers est J2b. Rien à effacer : l'agent n'y a
                // jamais rien déposé en J2a.
            }
            Effect::CancelInFlightRequests => {
                // Les requêtes en vol sont portées par les tâches de
                // connexion ; leur annulation est acquise par le contrôle
                // d'état fait avant traitement, jamais après coup.
            }
            Effect::ResetFailureCounter => {
                self.persisted.consecutive_failures = 0;
                self.persisted.last_failure_unix_ms = 0;
                let _ = save_state(self.store.fs(), self.store.paths(), &self.persisted);
            }
            Effect::RecordFailedAttempt => {
                self.persisted.consecutive_failures =
                    self.persisted.consecutive_failures.saturating_add(1);
                self.persisted.last_failure_unix_ms = self.clock.unix_time_ms();
                let _ = save_state(self.store.fs(), self.store.paths(), &self.persisted);
            }
            Effect::EmitStateChanged(etat) => {
                // Un envoi sans abonné n'est pas une erreur : aucun client
                // n'est peut-être connecté.
                let _ = self.states.send(etat);
            }
        }
    }

    fn traiter(&mut self, requete: Request, class: TrustClass, correlation_id: u64) -> Response {
        // Examen d'état, avec la table du protocole : une seule
        // implémentation, partagée avec les tests exhaustifs.
        match state_verdict(requete.kind(), self.state) {
            StateVerdict::Proceed | StateVerdict::AlreadySatisfied => {}
            StateVerdict::Refuse(erreur) => return Response::Error(erreur),
        }

        match requete {
            Request::Hello(_) => Response::Hello(sidvault_proto::response::HelloOk {
                protocol_version: sidvault_proto::PROTOCOL_VERSION,
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            }),

            Request::Status => Response::Status(StatusInfo {
                state: self.state,
                protocol_version: sidvault_proto::PROTOCOL_VERSION,
                manifest_mode: self.manifest_mode,
                vault_present: self.store.fs().exists(&self.store.paths().vault()),
                last_backup_ok: self.last_backup_ok,
                backup_count: list_backups(self.store.fs(), self.store.paths()).len() as u32,
            }),

            Request::Lock => {
                self.appliquer(LockEvent::Lock { class });
                Response::Ok
            }

            Request::ListEntries(args) => {
                let Some(coffre) = self.unlocked.as_ref() else {
                    return Response::Error(ErrorKind::VaultLocked);
                };
                let resumes = coffre
                    .list()
                    .iter()
                    .filter(|m| correspond(m, &args))
                    .map(|m| {
                        // `has_totp` demande de savoir si le corps porte un
                        // générateur, ce qui exige de le déchiffrer. On le
                        // fait ici et on n'en garde que le booléen : aucun
                        // secret ne sort de cette expression.
                        let porte_totp = coffre
                            .reveal(&m.id)
                            .map(|s| s.totp.is_some())
                            .unwrap_or(false);
                        to_summary(m, porte_totp)
                    })
                    .collect();
                Response::Entries(resumes)
            }

            Request::ListKeyslots => {
                let Some(coffre) = self.unlocked.as_ref() else {
                    return Response::Error(ErrorKind::VaultLocked);
                };
                Response::Keyslots(
                    coffre
                        .keyslots()
                        .into_iter()
                        .map(|k| KeyslotSummary {
                            index: k.index as u32,
                            kind: keyslot_kind_to_wire(k.kind),
                            label_id: k.label_id,
                        })
                        .collect(),
                )
            }

            Request::RevealSecret(args) => {
                let Some(coffre) = self.unlocked.as_ref() else {
                    return Response::Error(ErrorKind::VaultLocked);
                };
                let Some(id) = entry_id_from_hex(&args.id) else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                let Ok(secret) = coffre.reveal(&id) else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                // Nominatif, champ par champ : il n'existe aucun message
                // renvoyant plusieurs corps secrets en une fois.
                let valeur = match args.field {
                    SecretField::Password => secret.password.clone(),
                    SecretField::Note => secret.note.clone(),
                    SecretField::TotpSeed => secret
                        .totp
                        .as_ref()
                        .map(|t| data_encoding::BASE32_NOPAD.encode(&t.secret)),
                };
                match valeur {
                    Some(v) => Response::Secret(RevealedSecret {
                        field: args.field,
                        value: to_secret_text(&v),
                    }),
                    None => Response::Error(ErrorKind::EntryNotFound),
                }
            }

            Request::TotpCode(args) => {
                let Some(coffre) = self.unlocked.as_ref() else {
                    return Response::Error(ErrorKind::VaultLocked);
                };
                let Some(id) = entry_id_from_hex(&args.id) else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                let Ok(secret) = coffre.reveal(&id) else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                let Some(config) = secret.totp.as_ref() else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                let secondes = self.clock.unix_time_ms() / 1_000;
                match (
                    sidvault_core::totp::totp_code(config, secondes),
                    sidvault_core::totp::seconds_remaining(config, secondes),
                ) {
                    (Ok(code), Ok(restant)) => Response::Totp(TotpAnswer {
                        code,
                        seconds_remaining: restant,
                    }),
                    _ => Response::Error(ErrorKind::InvalidGeneratorParams),
                }
            }

            Request::GeneratePassword(args) => {
                let politique = PasswordPolicy {
                    length: args.length as usize,
                    lowercase: args.lowercase,
                    uppercase: args.uppercase,
                    digits: args.digits,
                    symbols: args.symbols,
                    exclude_ambiguous: args.exclude_ambiguous,
                };
                match generate_password(&politique, &mut OsRng) {
                    Ok(mot) => Response::Generated(to_secret_text(&mot)),
                    Err(_) => Response::Error(ErrorKind::InvalidGeneratorParams),
                }
            }

            Request::GeneratePassphrase(args) => {
                let politique = PassphrasePolicy {
                    word_count: args.word_count as usize,
                    separator: args.separator,
                    capitalize: args.capitalize,
                    append_digit: args.append_digit,
                };
                match generate_passphrase(&politique, &mut OsRng) {
                    Ok(phrase) => Response::Generated(to_secret_text(&phrase)),
                    Err(_) => Response::Error(ErrorKind::InvalidGeneratorParams),
                }
            }

            Request::CreateEntry(draft) | Request::UpdateEntry(draft) => {
                self.ecrire_entree(draft, correlation_id)
            }

            Request::DeleteEntry(args) => {
                let Some(coffre) = self.unlocked.as_mut() else {
                    return Response::Error(ErrorKind::VaultLocked);
                };
                let Some(id) = entry_id_from_hex(&args.id) else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                if coffre.remove(&id).is_err() {
                    return Response::Error(ErrorKind::EntryNotFound);
                }
                match self.enregistrer(correlation_id) {
                    Ok(()) => Response::Ok,
                    Err(erreur) => Response::Error(erreur),
                }
            }

            // Câblés par la tâche 23.
            Request::Unlock(_)
            | Request::CreateVault(_)
            | Request::ConfirmVaultCreation
            | Request::AddKeyslot(_)
            | Request::RemoveKeyslot(_)
            | Request::ChangeMasterPassword(_) => Response::Error(ErrorKind::Internal),

            // Refusés plus haut par le dispatch ; jamais atteints ici.
            Request::RequestUnlockWindow
            | Request::CopyToClipboard(_)
            | Request::RenewRecoveryKey => Response::Error(ErrorKind::NotYetSupported),
        }
    }

    fn ecrire_entree(
        &mut self,
        draft: sidvault_proto::message::EntryDraft,
        correlation_id: u64,
    ) -> Response {
        let secret = match draft_to_secret(&draft.secret) {
            Ok(s) => s,
            Err(e) => return Response::Error(e),
        };
        let maintenant = self.clock.unix_time_ms();

        let Some(coffre) = self.unlocked.as_mut() else {
            return Response::Error(ErrorKind::VaultLocked);
        };

        let (id, cree_le) = match &draft.id {
            Some(hex) => {
                let Some(id) = entry_id_from_hex(hex) else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                let Some(existante) = coffre.list().iter().find(|m| m.id == id) else {
                    return Response::Error(ErrorKind::EntryNotFound);
                };
                (id, existante.created_at)
            }
            // L'identifiant est tiré par l'agent, jamais par le client.
            None => (EntryId::generate(&mut OsRng), maintenant),
        };

        let meta = EntryMeta {
            id,
            kind: match draft.kind {
                EntryKindWire::Login => EntryKind::Login,
                EntryKindWire::SecureNote => EntryKind::SecureNote,
            },
            title: draft.title,
            urls: draft.urls,
            username: draft.username,
            folder: draft.folder,
            tags: draft.tags,
            created_at: cree_le,
            updated_at: maintenant,
        };

        if coffre.upsert(meta, &secret, maintenant, &mut OsRng).is_err() {
            return Response::Error(ErrorKind::Internal);
        }
        match self.enregistrer(correlation_id) {
            Ok(()) => Response::EntrySaved { id: entry_id_to_hex(&id) },
            Err(erreur) => Response::Error(erreur),
        }
    }

    /// Écrit le coffre et met à jour l'attente de génération.
    fn enregistrer(&mut self, correlation_id: u64) -> Result<(), ErrorKind> {
        let attendue = self.generation_on_disk;
        let quota = self.config.backup_count;
        let Some(coffre) = self.unlocked.as_mut() else {
            return Err(ErrorKind::VaultLocked);
        };
        match self.store.save(coffre, attendue, quota) {
            Ok(SaveOutcome::Written { generation, backup_ok }) => {
                self.generation_on_disk = generation;
                self.last_backup_ok = backup_ok;
                self.persisted.last_seen_generation = generation;
                let _ = save_state(self.store.fs(), self.store.paths(), &self.persisted);
                Ok(())
            }
            Ok(SaveOutcome::Conflict { conflict_file }) => {
                Err(ErrorKind::WriteConflict { conflict_file })
            }
            Err(e) => {
                self.journal.error(correlation_id, &format!("écriture refusée : {e}"));
                Err(ErrorKind::Internal)
            }
        }
    }
}

fn correspond(meta: &EntryMeta, args: &sidvault_proto::message::ListArgs) -> bool {
    if let Some(dossier) = &args.folder {
        if meta.folder.as_deref() != Some(dossier.as_str()) {
            return false;
        }
    }
    if let Some(etiquette) = &args.tag {
        if !meta.tags.iter().any(|t| t == etiquette) {
            return false;
        }
    }
    if let Some(recherche) = &args.search {
        let besoin = recherche.to_lowercase();
        let trouve = meta.title.to_lowercase().contains(&besoin)
            || meta
                .username
                .as_deref()
                .is_some_and(|u| u.to_lowercase().contains(&besoin))
            || meta.urls.iter().any(|u| u.to_lowercase().contains(&besoin));
        if !trouve {
            return false;
        }
    }
    true
}
```

- [ ] **Step 6: Ajouter le canal d'installation réservé aux tests**

L'installation directe d'un coffre déverrouillé ne peut pas passer par `Command`, qui ne transporte que des requêtes du protocole : c'est un troisième canal, réservé aux tests, plutôt qu'une requête que le protocole n'a pas et n'aura jamais.

Dans `AgentHandle`, ajouter le champ :

```rust
/// Canal d'installation directe d'un coffre déverrouillé.
///
/// **Réservé aux tests.** Aucun chemin de production n'atteint l'état
/// déverrouillé sans passer par `Unlock` ou `ConfirmVaultCreation` ; ce
/// canal existe pour que les tâches 22 et 30 puissent exercer les lectures
/// sans dépendre de la dérivation Argon2id.
pub install: mpsc::Sender<(UnlockedVault, u32)>,
```

et, en tant que méthode :

```rust
impl AgentHandle {
    /// Installe un coffre déjà déverrouillé. **Réservé aux tests.**
    pub async fn installer_pour_test(&self, vault: UnlockedVault, generation: u32) {
        let _ = self.install.send((vault, generation)).await;
        // L'acteur traite en FIFO : un `Status` qui revient prouve que
        // l'installation est déjà appliquée.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ = self
            .commands
            .send(Command {
                request: Request::Status,
                class: TrustClass::Terminal,
                correlation_id: 0,
                reply: tx,
            })
            .await;
        let _ = rx.await;
    }
}
```

Dans `spawn_actor`, créer le canal et l'ajouter au `select!` **entre** la branche des événements de verrouillage et celle des commandes : le `select!` étant biaisé, cette place garantit qu'une installation est appliquée avant le `Status` que la méthode envoie juste après pour se synchroniser.

```rust
    let (install_tx, mut install_rx) = mpsc::channel::<(UnlockedVault, u32)>(1);
```

```rust
                Some((coffre, generation)) = install_rx.recv() => {
                    etat.unlocked = Some(coffre);
                    etat.generation_on_disk = generation;
                    etat.state = VaultState::Unlocked;
                    let _ = etat.state_watch.send(VaultState::Unlocked);
                }
```

et renseigner `install: install_tx` dans la valeur `AgentHandle` rendue.

- [ ] **Step 7: Déclarer et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` :

```rust
pub mod actor;
pub mod convert;
pub mod kdf;

pub use actor::{spawn_actor, AgentHandle, AgentOptions};
pub use kdf::{CalibratedProfile, FixedProfile, KdfProfile};
```

Run: `cargo test -p sidvault-agent actor`
Expected: PASS, 7 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 121 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): add the single-owner actor and its read paths

One actor owns the lock state and the vault, and every mutation goes
through it in FIFO order. That rules out a torn write by construction:
there can never be two concurrent serialisations of the same file, and
the second mutation to arrive applies to the state that is actually
current rather than to a stale copy.

Locking replaces the Option holding the unlocked vault rather than
keeping a reference beside it, and nothing in this module ever clones
the vault key out of the state struct. That is the property a review
has to check, so it is worth stating where it is enforced.

The generation the agent believes is on disk is tracked in the actor
and updated only after a successful write, never re-read from the
in-memory vault whose counter advances before serialisation can fail.

The Argon2 profile is injected like the clock: real calibration costs
about thirty seconds, which would make the test suite unusable.

SealVaultKeyIfAvailable is executed as a logged non-effect. There is
nowhere to seal until J2b, and saying so in the log beats letting a
reader of the code assume sealing happened."
```

---

### Task 23: `sidvault-agent` — les chemins porteurs de facteurs

**Files:**
- Modify: `crates/sidvault-agent/src/actor.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 15, 16, 22) : `LockedBuffer`, `LockEvent`, `Etat`, `KdfProfile`, `persisted::{backoff_delay_ms, remaining_backoff_ms}`, `store::{diagnose, to_error_kind}`. De `sidvault-core` : `Credentials`, `UnlockedVault::{create, verify_credentials, add_keyslot, remove_keyslot, change_master_password}`, `recovery::encode_recovery_key`, `rng::random_array`.
- Produces : le traitement complet de `Unlock`, `CreateVault`, `ConfirmVaultCreation`, `AddKeyslot`, `RemoveKeyslot`, `ChangeMasterPassword`.

**Où tourne Argon2id.** Le travail réellement long n'est ni la lecture ni l'écriture du fichier, mais la dérivation calibrée à ~1,5 s. L'exécuter dans la section critique de l'acteur bloquerait toute lecture pendant 1,5 s à chaque déverrouillage. La dérivation part donc sur `spawn_blocking`, et **seule l'application du résultat** — de l'ordre de la milliseconde — repasse par l'acteur, par un canal interne.

**Ce que cette tâche ne fait pas :**
- Elle n'applique **jamais** la temporisation après la dérivation : le délai est vérifié **avant** tout appel Argon2id, sans quoi le coût même de la temporisation serait partiellement annulé par le travail CPU déjà consenti.
- Elle ne distingue **jamais**, sur le fil, « aucun keyslot de ce type » de « facteurs incorrects ».
- Elle ne conserve **jamais** le fichier-clé ni la clé de récupération après les avoir remis une fois. Aucun message ne permet de les relire.
- Elle n'écrit **rien** sur disque à `CreateVault`. La première écriture est déclenchée par `ConfirmVaultCreation` et par lui seul.
- Elle ne fait **jamais** confiance à « le coffre est déjà déverrouillé » pour `RemoveKeyslot` et `ChangeMasterPassword` : les deux revérifient les facteurs courants par `verify_credentials`.
- `AddKeyslot` répond `NotYetSupported` pour un slot `Machine` — l'enrôlement est J2b — et `DuplicateKeyslotKind` pour les deux autres types, que le noyau refuse déjà en double.

- [ ] **Step 1: Écrire les tests qui échouent**

Ajouter au module de tests de `crates/sidvault-agent/src/actor.rs` :

```rust
    /// Agent sur un répertoire vide, aucun coffre.
    fn agent_vierge(dir: &std::path::Path) -> (AgentHandle, std::sync::Arc<crate::clock::TestClock>) {
        let horloge = std::sync::Arc::new(crate::clock::TestClock::new(T0));
        let (journal, _) = crate::journal::Journal::captured(horloge.clone());
        let journal = std::sync::Arc::new(journal);
        let magasin = VaultStore::new(
            std::sync::Arc::new(crate::fs::win32::Win32Fs),
            crate::paths::VaultPaths::new(dir.to_path_buf()),
            horloge.clone(),
            journal.clone(),
        );
        let handle = spawn_actor(AgentOptions {
            store: magasin,
            config: AgentConfig::default(),
            kdf: std::sync::Arc::new(FixedProfile(params())),
            clock: horloge.clone(),
            journal,
            manifest_mode: sidvault_proto::ManifestMode::Development,
        });
        (handle, horloge)
    }

    #[tokio::test]
    async fn la_creation_est_en_deux_temps_et_n_ecrit_rien_avant_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h) = agent_vierge(dir.path());

        let reponse = demander(
            &handle,
            Request::CreateVault(sidvault_proto::message::CreateVaultArgs {
                master_password: sidvault_proto::SecretText::new("mot de passe maitre".to_owned()),
            }),
        )
        .await;
        let Response::VaultCreated(materiel) = reponse else {
            panic!("VaultCreated attendu : {reponse:?}");
        };
        assert_eq!(materiel.keyfile.len(), 32, "fichier-clé de 256 bits");
        assert!(!materiel.recovery_key.expose().is_empty());

        // Rien sur disque à ce stade.
        assert!(!dir.path().join("vault.svault").exists());

        // L'état est `Création en attente`, et une révélation y reçoit
        // `VaultLocked` comme dans tout autre état non déverrouillé (P3).
        let Response::Status(info) = demander(&handle, Request::Status).await else {
            panic!("Status attendu");
        };
        assert_eq!(info.state, VaultState::PendingCreation);

        assert!(matches!(
            demander(&handle, Request::ConfirmVaultCreation).await,
            Response::EntrySaved { .. }
        ));
        assert!(dir.path().join("vault.svault").exists());

        let Response::Status(info) = demander(&handle, Request::Status).await else {
            panic!("Status attendu");
        };
        assert_eq!(info.state, VaultState::Unlocked);
    }

    #[tokio::test]
    async fn un_lock_de_renderer_ne_detruit_pas_la_creation_en_attente() {
        // P20, exercé à travers l'acteur.
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h) = agent_vierge(dir.path());
        demander(
            &handle,
            Request::CreateVault(sidvault_proto::message::CreateVaultArgs {
                master_password: sidvault_proto::SecretText::new("mot de passe maitre".to_owned()),
            }),
        )
        .await;

        let (tx, rx) = tokio::sync::oneshot::channel();
        handle
            .commands
            .send(Command {
                request: Request::Lock,
                class: TrustClass::Renderer,
                correlation_id: 2,
                reply: tx,
            })
            .await
            .unwrap();
        assert_eq!(rx.await.unwrap(), Response::Ok);

        let Response::Status(info) = demander(&handle, Request::Status).await else {
            panic!("Status attendu");
        };
        assert_eq!(info.state, VaultState::PendingCreation, "toujours en attente");

        // Depuis `Terminal`, en revanche, la création disparaît.
        assert_eq!(demander(&handle, Request::Lock).await, Response::Ok);
        let Response::Status(info) = demander(&handle, Request::Status).await else {
            panic!("Status attendu");
        };
        assert_eq!(info.state, VaultState::NoVault);
        assert_eq!(
            demander(&handle, Request::ConfirmVaultCreation).await,
            Response::Error(ErrorKind::NoPendingVault)
        );
    }

    #[tokio::test]
    async fn un_deverrouillage_reussit_avec_les_bons_facteurs_et_echoue_sinon() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;
        assert_eq!(demander(&handle, Request::Lock).await, Response::Ok);

        let mauvais = Request::Unlock(sidvault_proto::message::UnlockArgs {
            master_password: sidvault_proto::SecretText::new("faux".to_owned()),
            keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
        });
        assert_eq!(
            demander(&handle, mauvais).await,
            Response::Error(ErrorKind::InvalidCredentials)
        );

        // Un fichier-clé absent produit la **même** erreur : aucun oracle.
        let sans_fichier = Request::Unlock(sidvault_proto::message::UnlockArgs {
            master_password: sidvault_proto::SecretText::new(
                String::from_utf8(MDP.to_vec()).unwrap(),
            ),
            keyfile: None,
        });
        assert_eq!(
            demander(&handle, sans_fichier).await,
            Response::Error(ErrorKind::InvalidCredentials)
        );

        let bon = Request::Unlock(sidvault_proto::message::UnlockArgs {
            master_password: sidvault_proto::SecretText::new(
                String::from_utf8(MDP.to_vec()).unwrap(),
            ),
            keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
        });
        assert_eq!(demander(&handle, bon).await, Response::Unlocked);
    }

    #[tokio::test]
    async fn p12_la_temporisation_progresse_puis_revient_a_zero() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, horloge, _id) = agent_deverrouille(dir.path()).await;
        assert_eq!(demander(&handle, Request::Lock).await, Response::Ok);

        let mauvais = || {
            Request::Unlock(sidvault_proto::message::UnlockArgs {
                master_password: sidvault_proto::SecretText::new("faux".to_owned()),
                keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
            })
        };

        assert_eq!(
            demander(&handle, mauvais()).await,
            Response::Error(ErrorKind::InvalidCredentials)
        );
        // Immédiatement après un échec, la temporisation est active.
        match demander(&handle, mauvais()).await {
            Response::Error(ErrorKind::RateLimited { retry_after_ms }) => {
                assert!(retry_after_ms > 0 && retry_after_ms <= 1_000, "{retry_after_ms}");
            }
            autre => panic!("RateLimited attendu : {autre:?}"),
        }

        // Une fois le délai écoulé, la tentative repart.
        horloge.advance_ms(1_500);
        assert_eq!(
            demander(&handle, mauvais()).await,
            Response::Error(ErrorKind::InvalidCredentials)
        );

        // Un succès remet le compteur exactement à zéro.
        horloge.advance_ms(60_000);
        let bon = Request::Unlock(sidvault_proto::message::UnlockArgs {
            master_password: sidvault_proto::SecretText::new(
                String::from_utf8(MDP.to_vec()).unwrap(),
            ),
            keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
        });
        assert_eq!(demander(&handle, bon).await, Response::Unlocked);
        let etat = crate::persisted::load_state(
            &crate::fs::win32::Win32Fs,
            &crate::paths::VaultPaths::new(dir.path().to_path_buf()),
            &crate::journal::Journal::captured(std::sync::Arc::new(
                crate::clock::TestClock::new(0),
            ))
            .0,
        );
        assert_eq!(etat.consecutive_failures, 0);
    }

    #[tokio::test]
    async fn changer_le_mot_de_passe_exige_les_facteurs_courants() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;

        let mauvais = Request::ChangeMasterPassword(
            sidvault_proto::message::ChangeMasterPasswordArgs {
                current_password: sidvault_proto::SecretText::new("faux".to_owned()),
                current_keyfile: sidvault_proto::SecretBlob::new(KEYFILE.to_vec()),
                new_password: sidvault_proto::SecretText::new("nouveau".to_owned()),
                new_keyfile: sidvault_proto::SecretBlob::new(KEYFILE.to_vec()),
            },
        );
        assert_eq!(
            demander(&handle, mauvais).await,
            Response::Error(ErrorKind::InvalidCredentials)
        );

        let bon = Request::ChangeMasterPassword(
            sidvault_proto::message::ChangeMasterPasswordArgs {
                current_password: sidvault_proto::SecretText::new(
                    String::from_utf8(MDP.to_vec()).unwrap(),
                ),
                current_keyfile: sidvault_proto::SecretBlob::new(KEYFILE.to_vec()),
                new_password: sidvault_proto::SecretText::new("un nouveau mot de passe".to_owned()),
                new_keyfile: sidvault_proto::SecretBlob::new(KEYFILE.to_vec()),
            },
        );
        assert_eq!(demander(&handle, bon).await, Response::Ok);

        // L'ancien mot de passe n'ouvre plus le coffre.
        assert_eq!(demander(&handle, Request::Lock).await, Response::Ok);
        let ancien = Request::Unlock(sidvault_proto::message::UnlockArgs {
            master_password: sidvault_proto::SecretText::new(
                String::from_utf8(MDP.to_vec()).unwrap(),
            ),
            keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
        });
        assert_eq!(
            demander(&handle, ancien).await,
            Response::Error(ErrorKind::InvalidCredentials)
        );
    }

    #[tokio::test]
    async fn ajouter_un_keyslot_machine_n_est_pas_encore_disponible() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;
        let requete = Request::AddKeyslot(sidvault_proto::message::AddKeyslotArgs {
            kind: sidvault_proto::response::KeyslotKindWire::Machine,
            master_password: sidvault_proto::SecretText::new(
                String::from_utf8(MDP.to_vec()).unwrap(),
            ),
            keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
            label_id: 4242,
        });
        assert_eq!(
            demander(&handle, requete).await,
            Response::Error(ErrorKind::NotYetSupported)
        );

        let doublon = Request::AddKeyslot(sidvault_proto::message::AddKeyslotArgs {
            kind: sidvault_proto::response::KeyslotKindWire::Recovery,
            master_password: sidvault_proto::SecretText::new(
                String::from_utf8(MDP.to_vec()).unwrap(),
            ),
            keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
            label_id: 0,
        });
        assert_eq!(
            demander(&handle, doublon).await,
            Response::Error(ErrorKind::DuplicateKeyslotKind)
        );
    }

    #[tokio::test]
    async fn revoquer_le_dernier_keyslot_ouvrable_est_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;
        // Le coffre porte le slot 0 (mot de passe + fichier-clé) et le slot 1
        // (récupération). Retirer les deux successivement doit finir par
        // `WouldStrandVault`.
        let retirer = |index| {
            Request::RemoveKeyslot(sidvault_proto::message::RemoveKeyslotArgs {
                index,
                master_password: sidvault_proto::SecretText::new(
                    String::from_utf8(MDP.to_vec()).unwrap(),
                ),
                keyfile: Some(sidvault_proto::SecretBlob::new(KEYFILE.to_vec())),
            })
        };
        assert_eq!(demander(&handle, retirer(1)).await, Response::Ok);
        assert_eq!(
            demander(&handle, retirer(0)).await,
            Response::Error(ErrorKind::WouldStrandVault)
        );
        assert_eq!(
            demander(&handle, retirer(9)).await,
            Response::Error(ErrorKind::NoSuchKeyslot)
        );
    }
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent actor`
Expected: FAIL — les six messages répondent encore `Internal`.

- [ ] **Step 3: Ajouter le canal interne de dérivation**

Dans `actor.rs`, ajouter le type et le canal :

```rust
/// Résultat d'une dérivation Argon2id, revenu à l'acteur.
///
/// La dérivation tourne sur `spawn_blocking` : seule l'application du
/// résultat, de l'ordre de la milliseconde, repasse par la section critique
/// (`docs/j2a-spec.md` §4.4).
enum Derivation {
    Unlock {
        resultat: Result<UnlockedVault, sidvault_core::Error>,
        reply: tokio::sync::oneshot::Sender<Response>,
        correlation_id: u64,
    },
    Creation {
        resultat: Result<(UnlockedVault, sidvault_core::RecoveryKey), sidvault_core::Error>,
        keyfile: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<Response>,
        correlation_id: u64,
    },
}
```

Dans `spawn_actor`, créer `let (deriv_tx, mut deriv_rx) = mpsc::channel::<Derivation>(8);`, le stocker dans `Etat` (`derivations: mpsc::Sender<Derivation>`), et l'ajouter au `select!` :

```rust
                Some(derivation) = deriv_rx.recv() => {
                    etat.appliquer_derivation(derivation);
                }
```

Et modifier `traiter` pour que sa signature rende `Option<Response>` : `None` signifie « la réponse viendra par le canal de dérivation ». Le corps du `select!` devient :

```rust
                Some(commande) = commands_rx.recv() => {
                    let Command { request, class, correlation_id, reply } = commande;
                    match etat.traiter(request, class, correlation_id, reply) {
                        Some((reponse, reply)) => { let _ = reply.send(reponse); }
                        None => {}
                    }
                }
```

`traiter` prend donc `reply: oneshot::Sender<Response>` et rend `Option<(Response, oneshot::Sender<Response>)>` : elle rend le canal intact quand elle répond tout de suite, et le garde quand la réponse est différée. C'est plus verbeux qu'un `Response` nu, et c'est le prix de n'avoir qu'un seul acteur ; l'alternative — répondre depuis la tâche bloquante — sortirait la clé de coffre de l'état.

**Conséquence mécanique sur les bras écrits à la tâche 22 :** chacun d'eux rendait un `Response` nu et doit maintenant rendre `Some((réponse, reply))`. Les `return Response::Error(...)` internes deviennent `return Some((Response::Error(...), reply))`. Aucune logique ne change ; c'est une transformation uniforme du type de retour, à appliquer à tous les bras de `traiter` avant d'écrire les six nouveaux.

- [ ] **Step 4: Écrire les six traitements**

Remplacer, dans `traiter`, le bras qui rend `Internal` :

```rust
            Request::Unlock(args) => {
                // Le délai est appliqué **avant** toute dérivation Argon2id,
                // jamais après un calcul inutile : sans cela, le coût même de
                // la temporisation serait partiellement annulé par le travail
                // CPU déjà consenti à chaque essai.
                let restant = crate::persisted::remaining_backoff_ms(
                    &self.persisted,
                    self.clock.unix_time_ms(),
                );
                if restant > 0 {
                    return Some((
                        Response::Error(ErrorKind::RateLimited { retry_after_ms: restant }),
                        reply,
                    ));
                }

                let Some(verrouille) = self.locked.clone() else {
                    return Some((Response::Error(ErrorKind::NoVault), reply));
                };
                let mot_de_passe = match crate::memlock::LockedBuffer::from_slice(
                    args.master_password.expose().as_bytes(),
                ) {
                    Ok(b) => b,
                    Err(_) => return Some((Response::Error(ErrorKind::Internal), reply)),
                };
                let fichier_cle = args.keyfile.as_ref().map(|k| k.expose().to_vec());
                let canal = self.derivations.clone();

                // Hors de la section critique : 1,5 s de dérivation ne doit
                // bloquer aucune lecture.
                tokio::task::spawn_blocking(move || {
                    let resultat = match &fichier_cle {
                        Some(octets) => verrouille.unlock(&Credentials::PasswordKeyfile {
                            password: mot_de_passe.expose(),
                            keyfile: octets,
                        }),
                        // Aucun fichier-clé fourni sur machine non enrôlée :
                        // le noyau ne trouvera aucun keyslot correspondant, ce
                        // qui produit la même erreur qu'un mauvais mot de
                        // passe. Aucun oracle.
                        None => Err(sidvault_core::Error::NoMatchingKeyslot),
                    };
                    let _ = canal.blocking_send(Derivation::Unlock {
                        resultat,
                        reply,
                        correlation_id,
                    });
                });
                None
            }

            Request::CreateVault(args) => {
                // Le fichier-clé est tiré du CSPRNG système par l'agent :
                // 256 bits, jamais dérivé d'un fichier fourni par
                // l'utilisateur (`docs/design.md` §4.2).
                let keyfile: [u8; 32] = sidvault_core::rng::random_array(&mut OsRng);
                let mot_de_passe = match crate::memlock::LockedBuffer::from_slice(
                    args.master_password.expose().as_bytes(),
                ) {
                    Ok(b) => b,
                    Err(_) => return Some((Response::Error(ErrorKind::Internal), reply)),
                };
                let params = self.kdf.params();
                let maintenant = self.clock.unix_time_ms();
                let canal = self.derivations.clone();
                let copie = keyfile.to_vec();

                tokio::task::spawn_blocking(move || {
                    let resultat = UnlockedVault::create(
                        mot_de_passe.expose(),
                        &keyfile,
                        params,
                        maintenant,
                        &mut OsRng,
                    );
                    let _ = canal.blocking_send(Derivation::Creation {
                        resultat,
                        keyfile: copie,
                        reply,
                        correlation_id,
                    });
                });
                None
            }

            Request::ConfirmVaultCreation => {
                let Some(en_attente) = self.pending.take() else {
                    return Some((Response::Error(ErrorKind::NoPendingVault), reply));
                };
                let mut coffre = en_attente.vault;
                // Première écriture : la génération attendue sur disque est
                // zéro, aucun fichier n'existant encore.
                match self.store.save(&mut coffre, 0, self.config.backup_count) {
                    Ok(SaveOutcome::Written { generation, backup_ok }) => {
                        self.generation_on_disk = generation;
                        self.last_backup_ok = backup_ok;
                        self.persisted.last_seen_generation = generation;
                        let _ = save_state(self.store.fs(), self.store.paths(), &self.persisted);
                        self.unlocked = Some(coffre);
                        self.appliquer(LockEvent::CreationConfirmed);
                        Some((Response::EntrySaved { id: String::new() }, reply))
                    }
                    Ok(SaveOutcome::Conflict { conflict_file }) => {
                        // Un coffre est apparu entre-temps : la création n'est
                        // pas appliquée, et ce qui a été construit est
                        // préservé chiffré.
                        Some((
                            Response::Error(ErrorKind::WriteConflict { conflict_file }),
                            reply,
                        ))
                    }
                    Err(e) => {
                        self.journal
                            .error(correlation_id, &format!("première écriture refusée : {e}"));
                        Some((Response::Error(ErrorKind::Internal), reply))
                    }
                }
            }

            Request::AddKeyslot(args) => {
                use sidvault_proto::response::KeyslotKindWire as K;
                let erreur = match args.kind {
                    // L'enrôlement de machine est J2b : Windows Hello, NCrypt
                    // et le scellement TPM n'existent pas encore.
                    K::Machine => ErrorKind::NotYetSupported,
                    // Le noyau refuse un second slot de ces deux types
                    // singuliers : leur rotation a sa propre méthode.
                    K::PasswordKeyfile | K::Recovery => ErrorKind::DuplicateKeyslotKind,
                };
                Some((Response::Error(erreur), reply))
            }

            Request::RemoveKeyslot(args) => {
                let Some(coffre) = self.unlocked.as_mut() else {
                    return Some((Response::Error(ErrorKind::VaultLocked), reply));
                };
                // Ré-authentification : une session déverrouillée laissée sans
                // surveillance ne suffit pas à révoquer un keyslot.
                let facteurs = Credentials::PasswordKeyfile {
                    password: args.master_password.expose().as_bytes(),
                    keyfile: args.keyfile.as_ref().map(|k| k.expose()).unwrap_or(&[]),
                };
                if let Err(e) = coffre.verify_credentials(&facteurs) {
                    return Some((
                        Response::Error(crate::store::to_error_kind(&crate::store::diagnose(&e))),
                        reply,
                    ));
                }
                match coffre.remove_keyslot(args.index as usize) {
                    Ok(()) => match self.enregistrer(correlation_id) {
                        Ok(()) => Some((Response::Ok, reply)),
                        Err(erreur) => Some((Response::Error(erreur), reply)),
                    },
                    Err(sidvault_core::Error::NoSuchKeyslot) => {
                        Some((Response::Error(ErrorKind::NoSuchKeyslot), reply))
                    }
                    Err(sidvault_core::Error::WouldStrandVault) => {
                        Some((Response::Error(ErrorKind::WouldStrandVault), reply))
                    }
                    Err(_) => Some((Response::Error(ErrorKind::Internal), reply)),
                }
            }

            Request::ChangeMasterPassword(args) => {
                let params = self.kdf.params();
                let Some(coffre) = self.unlocked.as_mut() else {
                    return Some((Response::Error(ErrorKind::VaultLocked), reply));
                };
                let facteurs = Credentials::PasswordKeyfile {
                    password: args.current_password.expose().as_bytes(),
                    keyfile: args.current_keyfile.expose(),
                };
                if let Err(e) = coffre.verify_credentials(&facteurs) {
                    return Some((
                        Response::Error(crate::store::to_error_kind(&crate::store::diagnose(&e))),
                        reply,
                    ));
                }
                if coffre
                    .change_master_password(
                        args.new_password.expose().as_bytes(),
                        args.new_keyfile.expose(),
                        params,
                        &mut OsRng,
                    )
                    .is_err()
                {
                    return Some((Response::Error(ErrorKind::Internal), reply));
                }
                match self.enregistrer(correlation_id) {
                    Ok(()) => Some((Response::Ok, reply)),
                    Err(erreur) => Some((Response::Error(erreur), reply)),
                }
            }
```

> **Réserve à consigner dans le corps du commit.** `ChangeMasterPassword` et `RemoveKeyslot` exécutent une dérivation Argon2id — celle de `verify_credentials`, puis celle du nouveau keyslot — **dans** la section critique de l'acteur, contrairement à `Unlock` et `CreateVault`. Les sortir exigerait de faire voyager le `UnlockedVault`, donc la clé de coffre, hors de la structure d'état, ce que le §3.6 interdit explicitement de faire. Le coût est une indisponibilité de l'ordre de trois secondes pour ces deux opérations rares et délibérées, contre une clé de coffre qui ne quitte jamais l'acteur. L'arbitrage est assumé, et il est à revoir le jour où `sidvault-core` exposera une réécriture de keyslot ne prenant pas le coffre par valeur.

- [ ] **Step 5: Écrire l'application des dérivations**

```rust
impl Etat {
    fn appliquer_derivation(&mut self, derivation: Derivation) {
        match derivation {
            Derivation::Unlock { resultat, reply, correlation_id } => match resultat {
                Ok(coffre) => {
                    self.unlocked = Some(coffre);
                    self.locked = None;
                    self.appliquer(LockEvent::UnlockSucceeded);
                    let _ = reply.send(Response::Unlocked);
                }
                Err(e) => {
                    self.journal
                        .error(correlation_id, &format!("déverrouillage refusé : {e}"));
                    self.appliquer(LockEvent::UnlockFailed);
                    let diagnostic = crate::store::diagnose(&e);
                    let _ = reply
                        .send(Response::Error(crate::store::to_error_kind(&diagnostic)));
                }
            },
            Derivation::Creation { resultat, keyfile, reply, correlation_id } => match resultat {
                Ok((coffre, recuperation)) => {
                    self.pending = Some(PendingVault { vault: coffre });
                    self.appliquer(LockEvent::VaultCreated);
                    // Remis **une seule fois**. L'agent ne conserve ni le
                    // fichier-clé ni la clé de récupération : aucun message ne
                    // permet de les relire.
                    let materiel = sidvault_proto::response::VaultCreationMaterial {
                        keyfile: sidvault_proto::SecretBlob::new(keyfile),
                        recovery_key: sidvault_proto::SecretText::new(
                            sidvault_core::encode_recovery_key(&recuperation).to_string(),
                        ),
                    };
                    let _ = reply.send(Response::VaultCreated(materiel));
                }
                Err(e) => {
                    self.journal
                        .error(correlation_id, &format!("création refusée : {e}"));
                    let _ = reply.send(Response::Error(ErrorKind::Internal));
                }
            },
        }
    }
}
```

Et, dans `charger_l_entete_initial`, charger aussi le coffre verrouillé, pour que `Unlock` ait quelque chose à ouvrir :

```rust
        match self.store.load_locked() {
            Ok(Some(coffre)) => self.locked = Some(coffre),
            Ok(None) => {}
            Err(diagnostic) => {
                self.journal
                    .warn(&format!("coffre non chargé au démarrage : {diagnostic:?}"));
            }
        }
```

Après un verrouillage, le coffre verrouillé doit être relu pour qu'un nouveau `Unlock` soit possible : ajouter à l'effet `DestroyUnlockedVault` le rechargement de l'en-tête chiffré, qui ne porte aucun secret :

```rust
            Effect::DestroyUnlockedVault => {
                self.unlocked = None;
                // Relire le fichier chiffré : c'est ce qui rend un nouveau
                // `Unlock` possible sans redémarrer l'agent. Aucun secret
                // n'est chargé, le contenu reste chiffré.
                self.locked = self.store.load_locked().ok().flatten();
            }
```

- [ ] **Step 6: Vérifier**

Run: `cargo test -p sidvault-agent actor`
Expected: PASS, 14 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 128 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): wire the credential-bearing messages

Unlock and CreateVault run their ~1.5 s derivation on a blocking task
and only the application of the result — a millisecond — re-enters the
actor, so a derivation never blocks a read.

The backoff is checked before any derivation, never after. Applying it
afterwards would let the CPU work already spent cancel part of what the
delay is for.

A missing key file produces the same InvalidCredentials as a wrong
password: no oracle, and nothing on the wire distinguishes no keyslot of
this kind from wrong factors.

RemoveKeyslot and ChangeMasterPassword re-verify the current factors
through core's verify_credentials rather than trusting an already
unlocked session. Their derivations do run inside the actor's critical
section: moving them out would mean sending the unlocked vault, and so
the vault key, out of the state struct, which section 3.6 forbids. Three
seconds of unavailability on two rare, deliberate operations is the
accepted price.

Creation writes nothing to disk. The key file and the recovery key are
handed over exactly once, and no message can read them back."
```

---

### Task 24: `sidvault-agent` — le binaire

**Files:**
- Rewrite: `crates/sidvault-agent/src/bin/sidvault-agent.rs`
- Modify: `crates/sidvault-agent/src/actor.rs` (drapeau de suspension)
- Create: `crates/sidvault-agent/src/run.rs`
- Modify: `crates/sidvault-agent/src/lib.rs`

**Interfaces:**
- Consumes (tâches 6 à 23) : tout l'agent.
- Produces :
  - `pub struct AgentArgs { pub vault_root: Option<PathBuf>, pub instance_tag: String, pub installed_root: PathBuf, pub argon2_fixed: Option<Argon2Params> }` — `parse(args: impl Iterator<Item = String>) -> Result<Self, String>`.
  - `pub async fn run(args: AgentArgs) -> Result<(), Box<dyn std::error::Error>>`

**Ce que cette tâche ne fait pas :**
- Elle n'utilise **pas** `clap`. Le binaire résident vise cinq à dix mébioctets, ses quatre drapeaux sont tous techniques, et une analyse à la main de quatre drapeaux tient en trente lignes vérifiables. `clap` reste justifié côté CLI, où il y a une dizaine de sous-commandes imbriquées.
- Elle ne crée **aucune** tâche planifiée de démarrage : c'est l'installeur, J5.
- Elle ne s'abonne à **aucun** événement Windows de session ni d'alimentation : leur production est J2b. Leur consommation existe déjà — `AgentHandle::lock_events` accepte l'événement, et les tests l'injectent directement.
- Le second processus, si le mutex est déjà pris, **quitte immédiatement** avec le code `0` : sans ouvrir le pipe, sans toucher au coffre, sans rien écrire. Ce n'est pas une erreur, c'est le comportement voulu.
- Elle n'écrit **jamais** le manifeste de développement sur disque.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault-agent/src/run.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn parser(mots: &[&str]) -> Result<AgentArgs, String> {
        AgentArgs::parse(mots.iter().map(|m| (*m).to_owned()))
    }

    #[test]
    fn les_defauts_sont_ceux_de_la_production() {
        let a = parser(&[]).unwrap();
        assert!(a.vault_root.is_none(), "la racine vient de %LOCALAPPDATA%");
        assert_eq!(a.instance_tag, "", "noms exactement ceux de la spécification");
        assert!(a.argon2_fixed.is_none(), "calibration réelle par défaut");
        assert!(a.installed_root.ends_with("SidVault"));
    }

    #[test]
    fn les_drapeaux_de_test_se_lisent() {
        let a = parser(&[
            "--vault-root",
            "C:\\tmp\\coffre",
            "--instance-tag",
            "t1",
            "--argon2-fixed",
            "8192,1,1",
        ])
        .unwrap();
        assert_eq!(a.vault_root.as_deref(), Some(std::path::Path::new("C:\\tmp\\coffre")));
        assert_eq!(a.instance_tag, "t1");
        assert_eq!(
            a.argon2_fixed,
            Some(sidvault_core::crypto::kdf::Argon2Params { m_kib: 8192, t: 1, p: 1 })
        );
    }

    #[test]
    fn tout_argument_inconnu_ou_incomplet_est_refuse() {
        for mauvais in [
            vec!["--inconnu"],
            vec!["--vault-root"],
            vec!["--argon2-fixed", "8192,1"],
            vec!["--argon2-fixed", "a,b,c"],
            vec!["positionnel"],
        ] {
            assert!(parser(&mauvais).is_err(), "accepté à tort : {mauvais:?}");
        }
    }

    #[test]
    fn un_drapeau_de_suspension_resistant_est_signale_au_demarrage() {
        let dir = tempfile::tempdir().unwrap();
        let fs = crate::fs::win32::Win32Fs;
        let chemins = crate::paths::VaultPaths::new(dir.path().to_path_buf());
        crate::fs::VaultFs::create_dir_all(&fs, chemins.root()).unwrap();
        let mut f = crate::fs::VaultFs::create_new(&fs, &chemins.suspend_flag()).unwrap();
        f.close().unwrap();

        let horloge = std::sync::Arc::new(crate::clock::TestClock::new(0));
        let (journal, capture) = crate::journal::Journal::captured(horloge);
        verifier_le_drapeau_de_suspension(&fs, &chemins, &journal);

        let texte = String::from_utf8(capture.lock().unwrap().clone()).unwrap();
        assert!(texte.contains("[AVERT]"), "{texte}");
        // Le drapeau est effacé, sans quoi l'avertissement se répéterait à
        // chaque démarrage sans rien signaler de nouveau.
        assert!(!crate::fs::VaultFs::exists(&fs, &chemins.suspend_flag()));
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault-agent run`
Expected: FAIL à la compilation — module `run` introuvable.

- [ ] **Step 3: Écrire `run.rs`**

```rust
//! Assemblage et boucle principale de l'agent.

use std::path::PathBuf;
use std::sync::Arc;

use sidvault_core::crypto::kdf::Argon2Params;

use crate::clock::{Clock, SystemClock};
use crate::config::load_config;
use crate::dispatch::{serve_connection, ConnectionContext};
use crate::fs::VaultFs;
use crate::journal::Journal;
use crate::kdf::{CalibratedProfile, FixedProfile, KdfProfile};
use crate::lock::timer::run_idle_checker;
use crate::manifest::resolve;
use crate::paths::{sweep_orphan_temps, VaultPaths};
use crate::pipe::{pipe_name, PipeListener};
use crate::store::VaultStore;
use crate::verify::verify_client;
use crate::win32::instance::{mutex_name, InstanceError, SingleInstance};
use crate::win32::security::current_user_sid;
use crate::{actor, AgentOptions};

/// Arguments du binaire.
///
/// Quatre drapeaux, tous techniques. `--instance-tag` et `--argon2-fixed`
/// n'existent que pour les tests : avec l'étiquette vide, les noms du pipe et
/// du mutex sont **exactement** ceux de la spécification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentArgs {
    /// Racine du coffre. `None` signifie `%LOCALAPPDATA%\SidVault`.
    pub vault_root: Option<PathBuf>,
    /// Suffixe des noms de pipe et de mutex. Vide en production.
    pub instance_tag: String,
    /// Racine installée où chercher un manifeste écrit par l'installeur.
    pub installed_root: PathBuf,
    /// Paramètres Argon2id imposés, au lieu d'une calibration mesurée.
    /// **Réservé aux tests** : la calibration réelle coûte une trentaine de
    /// secondes.
    pub argon2_fixed: Option<Argon2Params>,
}

impl Default for AgentArgs {
    fn default() -> Self {
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        Self {
            vault_root: None,
            instance_tag: String::new(),
            installed_root: program_files.join("SidVault"),
            argon2_fixed: None,
        }
    }
}

impl AgentArgs {
    /// Analyse les arguments, sans dépendance tierce.
    pub fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut sortie = Self::default();
        let mut args = args.peekable();
        while let Some(mot) = args.next() {
            match mot.as_str() {
                "--vault-root" => {
                    sortie.vault_root =
                        Some(PathBuf::from(args.next().ok_or("--vault-root exige un chemin")?))
                }
                "--instance-tag" => {
                    sortie.instance_tag = args.next().ok_or("--instance-tag exige une valeur")?
                }
                "--installed-root" => {
                    sortie.installed_root =
                        PathBuf::from(args.next().ok_or("--installed-root exige un chemin")?)
                }
                "--argon2-fixed" => {
                    let valeur = args.next().ok_or("--argon2-fixed exige m_kib,t,p")?;
                    let champs: Vec<&str> = valeur.split(',').collect();
                    if champs.len() != 3 {
                        return Err("--argon2-fixed attend trois entiers séparés par des virgules".to_owned());
                    }
                    let lire = |s: &str| s.parse::<u32>().map_err(|_| "entier invalide".to_owned());
                    sortie.argon2_fixed = Some(Argon2Params {
                        m_kib: lire(champs[0])?,
                        t: lire(champs[1])?,
                        p: lire(champs[2])?,
                    });
                }
                autre => return Err(format!("argument inconnu : {autre}")),
            }
        }
        Ok(sortie)
    }
}

/// Signale, puis efface, un drapeau de suspension resté en place.
///
/// Sa présence au démarrage signifie que le traitement d'une suspension n'a
/// pas atteint sa fin — **preuve indirecte, jamais définitive** (§3.4). Il
/// est effacé, sans quoi l'avertissement se répéterait à chaque démarrage
/// sans rien signaler de nouveau.
pub fn verifier_le_drapeau_de_suspension(
    fs: &dyn VaultFs,
    chemins: &VaultPaths,
    journal: &Journal,
) {
    if !fs.exists(&chemins.suspend_flag()) {
        return;
    }
    journal.warn(
        "un traitement de suspension précédent n'a pas atteint sa fin : la clé de coffre a peut-être survécu à une mise en veille",
    );
    if let Err(e) = fs.remove_file(&chemins.suspend_flag()) {
        journal.warn(&format!("drapeau de suspension non effacé : {e}"));
    }
}

/// Démarre l'agent et sert le pipe jusqu'à l'arrêt du processus.
pub async fn run(args: AgentArgs) -> Result<(), Box<dyn std::error::Error>> {
    let horloge: Arc<dyn Clock> = Arc::new(SystemClock::default());
    let journal = Arc::new(Journal::to_stderr(Arc::clone(&horloge)));

    let sid = current_user_sid()?;

    // Instance unique **avant tout le reste**.
    let _instance = match SingleInstance::acquire(&mutex_name(&sid, &args.instance_tag)) {
        Ok(jeton) => jeton,
        Err(InstanceError::AlreadyRunning) => {
            journal.info("un agent SidVault tourne déjà pour cette session : arrêt immédiat");
            return Ok(());
        }
        Err(e) => return Err(Box::new(e)),
    };

    let chemins = match args.vault_root.clone() {
        Some(racine) => VaultPaths::new(racine),
        None => VaultPaths::from_environment()?,
    };
    let fs: Arc<dyn VaultFs> = Arc::new(crate::fs::win32::Win32Fs);
    fs.create_dir_all(chemins.root())?;

    sweep_orphan_temps(fs.as_ref(), &chemins, &journal);
    verifier_le_drapeau_de_suspension(fs.as_ref(), &chemins, &journal);

    let config = load_config(fs.as_ref(), &chemins, &journal);

    let exe = std::env::current_exe()?;
    let resolution = resolve(fs.as_ref(), &exe, &args.installed_root, &journal)?;

    let kdf: Arc<dyn KdfProfile> = match args.argon2_fixed {
        Some(p) => Arc::new(FixedProfile(p)),
        // 1,5 s de cible, moitié de 2 Gio de budget : les vraies valeurs
        // viendront de `GlobalMemoryStatusEx` à J2b, où la mesure de mémoire
        // disponible rejoint le reste des appels Win32 de session.
        None => Arc::new(CalibratedProfile::new(1_500, 2_048)),
    };

    let magasin = VaultStore::new(
        Arc::clone(&fs),
        chemins.clone(),
        Arc::clone(&horloge),
        Arc::clone(&journal),
    );
    let handle = actor::spawn_actor(AgentOptions {
        store: magasin,
        config,
        kdf,
        clock: Arc::clone(&horloge),
        journal: Arc::clone(&journal),
        manifest_mode: resolution.mode,
    });

    // Un seul contrôle périodique, deux seuils.
    tokio::spawn(run_idle_checker(
        Arc::clone(&horloge),
        Arc::new(crate::idle::SystemIdleSource),
        config,
        handle.state_watch.clone(),
        handle.lock_events.clone(),
    ));

    let nom = pipe_name(&sid, &args.instance_tag);
    let mut ecouteur = PipeListener::bind(nom.clone())?;
    journal.info(&format!("agent démarré, pipe {nom}"));

    loop {
        let connexion = ecouteur.accept().await?;

        // Vérification **à l'acceptation**, avant tout message.
        use std::os::windows::io::AsRawHandle;
        let identite = match verify_client(
            connexion.as_raw_handle(),
            &resolution.trust_root,
            &resolution.manifest,
        ) {
            Ok(i) => i,
            Err(e) => {
                journal.warn(&format!("connexion refusée : {e}"));
                // La connexion est simplement abandonnée : aucun message n'a
                // été lu, aucune réponse n'est due à un client dont l'identité
                // n'est pas établie.
                drop(connexion);
                continue;
            }
        };
        journal.info(&format!(
            "connexion acceptée : pid {}, classe {:?}",
            identite.pid, identite.class
        ));

        let ctx = ConnectionContext {
            class: identite.class,
            commands: handle.commands.clone(),
            events: handle.states.clone(),
            lock_events: handle.lock_events.clone(),
            journal: Arc::clone(&journal),
        };
        tokio::spawn(serve_connection(connexion, ctx));
    }
}
```

- [ ] **Step 4: Écrire le drapeau de suspension autour de la transition**

Dans `actor.rs`, la méthode `appliquer` encadre le seul événement `Suspending` :

```rust
    fn appliquer(&mut self, evenement: LockEvent) {
        // Le drapeau est écrit en tout début de traitement et effacé à la
        // toute fin : sa présence au démarrage suivant signale que le
        // traitement n'a pas fini. Seul l'événement de suspension le mérite,
        // parce qu'il est le seul dont l'interruption soit invisible en temps
        // réel (§3.4).
        let suspension = evenement == LockEvent::Suspending;
        if suspension {
            if let Ok(fichier) = self.store.fs().create_new(&self.store.paths().suspend_flag()) {
                let _ = fichier.close();
            }
        }

        let politique = LockPolicy { always_full_lock: self.config.always_full_lock };
        let t = transition(self.state, evenement, politique);
        for effet in &t.effects {
            self.executer(*effet);
        }
        self.state = t.next;
        let _ = self.state_watch.send(t.next);

        if suspension {
            let _ = self.store.fs().remove_file(&self.store.paths().suspend_flag());
        }
    }
```

- [ ] **Step 5: Mesurer la marge du budget de suspension**

La seconde détection *a posteriori* exigée par le §3.4. Elle **n'éprouve pas** le budget réel de deux secondes — rien ne peut le faire depuis un processus utilisateur — mais elle donne une marge chiffrée et un signal de régression. Ajouter au module de tests de `crates/sidvault-agent/src/actor.rs`, où `agent_deverrouille` existe depuis la tâche 22 :

```rust
    /// §3.4 : marge entre l'injection d'un événement de suspension et la fin
    /// de la transition. Ne teste pas le budget de deux secondes, qui reste
    /// une hypothèse documentée sans mesure de ce projet ; donne une marge
    /// chiffrée et un signal de régression.
    #[tokio::test]
    async fn la_transition_de_suspension_reste_tres_en_dessous_du_budget() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _h, _id) = agent_deverrouille(dir.path()).await;

        let debut = std::time::Instant::now();
        handle
            .lock_events
            .send(crate::LockEvent::Suspending)
            .await
            .unwrap();
        // L'acteur traite en FIFO et son `select!` est biaisé en faveur des
        // événements : une réponse à `Status` prouve que la transition est
        // terminée.
        let Response::Status(info) = demander(&handle, Request::Status).await else {
            panic!("Status attendu");
        };
        let ecoule = debut.elapsed();

        assert_eq!(info.state, VaultState::SessionLocked);
        assert!(
            ecoule < std::time::Duration::from_millis(200),
            "transition de suspension en {ecoule:?} : la marge sur le budget de deux secondes s'est effondrée"
        );
        // Le drapeau a été écrit **et** effacé : sa présence signalerait un
        // traitement inachevé au démarrage suivant.
        assert!(!dir.path().join("suspend.inflight").exists());
    }
```

- [ ] **Step 6: Écrire le binaire**

`crates/sidvault-agent/src/bin/sidvault-agent.rs` :

```rust
//! Processus résident de SidVault.
//!
//! Démarre **verrouillé**, sans exception : il n'existe aucun chemin de
//! démarrage restaurant un état déverrouillé.

fn main() {
    let args = match sidvault_agent::run::AgentArgs::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(message) => {
            eprintln!("sidvault-agent : {message}");
            std::process::exit(2);
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sidvault-agent : ordonnanceur indisponible : {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = runtime.block_on(sidvault_agent::run::run(args)) {
        eprintln!("sidvault-agent : {e}");
        std::process::exit(1);
    }
}
```

- [ ] **Step 7: Déclarer et vérifier**

Dans `crates/sidvault-agent/src/lib.rs` : `pub mod run;`.

Run: `cargo test -p sidvault-agent run`
Expected: PASS, 4 tests.

Run: `cargo test -p sidvault-agent`
Expected: PASS, 133 tests.

Run: `cargo run -p sidvault-agent --bin sidvault-agent -- --inconnu`
Expected: message d'erreur, code de sortie 2.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 7: Commit**

```bash
git add crates/sidvault-agent/
git commit -m "feat(agent): assemble the resident process

Startup order matters and is fixed: single-instance mutex first, then
orphan temp sweep, then the suspend flag check, then config, manifest,
actor, idle checker, pipe. A second process that finds the mutex taken
exits immediately with status 0 — no pipe, no vault, nothing written.

Client verification happens at accept time, before a single message is
read, and a refused connection is simply dropped: nothing is owed to a
client whose identity is not established.

Argument parsing is thirty hand-written lines rather than clap. The
resident binary targets five to ten megabytes and has four technical
flags; clap stays where there are a dozen nested subcommands, in the
CLI.

The suspend flag is written at the very start of handling a suspend
event and erased at the very end, so its presence next startup means
the handler did not finish. That is indirect evidence and never proof,
which is exactly what the specification claims for it."
```

---

### Task 25: `sidvault` — transport bloquant, invite masquée et commandes de lecture

**Files:**
- Create: `crates/sidvault/src/win32.rs`, `crates/sidvault/src/pipe.rs`, `crates/sidvault/src/console.rs`, `crates/sidvault/src/exit.rs`, `crates/sidvault/src/render.rs`
- Rewrite: `crates/sidvault/src/lib.rs`, `crates/sidvault/src/bin/sidvault.rs`

**Interfaces:**
- Consumes (`sidvault-proto`) : `Request`, `Response`, `ErrorKind`, `Event`, `codec::*`, `SecretText`.
- Produces :
  - `pub fn current_user_sid() -> std::io::Result<String>` et `pub fn default_pipe_name() -> std::io::Result<String>`
  - `pub struct AgentConnection` — `connect(pipe_name: &str) -> Result<Self, CliError>`, `hello(&mut self) -> Result<HelloOk, CliError>`, `call(&mut self, requete: &Request) -> Result<Response, CliError>`.
  - `pub enum CliError { AgentUnreachable, Transport, Protocol(ErrorKind) }`
  - `pub fn read_hidden_line(invite: &str) -> std::io::Result<zeroize::Zeroizing<String>>`
  - `pub fn stdin_is_terminal() -> bool`
  - `pub mod exit` : `SUCCESS = 0`, `USAGE = 2`, `AGENT_UNREACHABLE = 3`, `VAULT_LOCKED = 4`, `NOT_FOUND = 5`, `AMBIGUOUS = 6`, `CORRUPT = 7`, `NO_TOTP = 8`, `GENERATOR = 9`, `CREDENTIALS = 10`, `RATE_LIMITED = 11`, plus `pub fn code_for(erreur: &ErrorKind) -> i32`.
  - `pub fn print_status(info: &StatusInfo, json: bool)`, `pub fn print_entries(entrees: &[EntrySummary], json: bool)`, `pub fn print_keyslots(...)`, `pub fn print_generated(valeur: &SecretText, print: bool)`
  - binaire `sidvault` : `status`, `list`, `generate password|passphrase`, `keyslot list`.

**Ce que cette tâche ne fait pas :**
- Le CLI ne linke **jamais** `sidvault-core`, ne fait aucune cryptographie et ne détient jamais la clé de coffre.
- L'invite masquée n'est **jamais** contournable : aucun mot de passe en argument de ligne de commande, aucune variable d'environnement, aucun fichier, aucune lecture sur l'entrée standard. Aucun script ne peut déverrouiller le coffre sans qu'un humain tape au clavier. Cette tâche n'ouvre **aucun** raccourci de saisie non interactive, et n'en ouvrira pas en compensation d'un test difficile — c'est le rôle du client de test de la tâche 28.
- `--json` ne change **jamais** la politique de visibilité : un champ secret non demandé est **absent** de l'objet, jamais présent à `null` ni masqué par une chaîne. Son absence est structurelle.
- Le comportement ne change **pas** selon que la sortie est un terminal ou non : le drapeau explicite est le garde-fou, pas la détection de terminal.

**Duplication assumée du SID.** Le CLI a besoin du nom du pipe, donc du SID de l'utilisateur, et il lui est **interdit** de lier `sidvault-agent`. Les quarante lignes de résolution du SID sont donc écrites deux fois, dans deux crates. L'alternative serait une cinquième crate pour deux fonctions, ou un client qui lie l'agent — ce que l'architecture interdit par le compilateur. Ce que cette duplication risque, c'est de dériver : le test de bout en bout de la tâche 29 fait connecter le vrai CLI au vrai agent, ce qui échoue immédiatement si les deux calculs de nom divergent.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault/src/exit.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_proto::ErrorKind;

    #[test]
    fn les_codes_sont_ceux_de_la_specification() {
        assert_eq!(SUCCESS, 0);
        assert_eq!(USAGE, 2);
        assert_eq!(AGENT_UNREACHABLE, 3);
        assert_eq!(VAULT_LOCKED, 4);
        assert_eq!(NOT_FOUND, 5);
        assert_eq!(AMBIGUOUS, 6);
        assert_eq!(CORRUPT, 7);
        assert_eq!(NO_TOTP, 8);
        assert_eq!(GENERATOR, 9);
        assert_eq!(CREDENTIALS, 10);
        assert_eq!(RATE_LIMITED, 11);
    }

    #[test]
    fn les_trois_etats_operationnels_restent_distincts() {
        // 4, 5 et 7 sont délibérément distincts : aucun de ces trois cas
        // n'est un secret à deviner (§6.4).
        assert_eq!(code_for(&ErrorKind::VaultLocked), VAULT_LOCKED);
        assert_eq!(code_for(&ErrorKind::EntryNotFound), NOT_FOUND);
        assert_eq!(code_for(&ErrorKind::CorruptVault), CORRUPT);
        assert_ne!(code_for(&ErrorKind::VaultLocked), code_for(&ErrorKind::EntryNotFound));
    }

    #[test]
    fn chaque_erreur_du_protocole_a_un_code() {
        for erreur in ErrorKind::ALL {
            let code = code_for(&erreur);
            assert!((1..=11).contains(&code), "{erreur:?} → {code}");
        }
    }
}
```

`crates/sidvault/src/render.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_proto::response::{EntryKindWire, EntrySummary};

    fn entree() -> EntrySummary {
        EntrySummary {
            id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            kind: EntryKindWire::Login,
            title: "Banque".to_owned(),
            username: Some("chris".to_owned()),
            urls: vec!["https://banque.example".to_owned()],
            folder: Some("Finance".to_owned()),
            tags: vec!["important".to_owned()],
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_005_000,
            has_totp: true,
        }
    }

    #[test]
    fn la_liste_affiche_un_prefixe_court_de_huit_caracteres() {
        let texte = format_entries(&[entree()], false);
        assert!(texte.contains("01020304"), "{texte}");
        assert!(!texte.contains("0102030405060708090a"), "identifiant complet affiché : {texte}");
        assert!(texte.contains("Banque"), "{texte}");
    }

    #[test]
    fn le_json_porte_l_identifiant_complet_et_aucun_champ_secret() {
        let texte = format_entries(&[entree()], true);
        assert!(texte.contains("0102030405060708090a0b0c0d0e0f10"), "{texte}");
        assert!(!texte.contains("password"), "un champ secret est apparu : {texte}");
        assert!(!texte.contains("null"), "un champ absent doit être absent, pas nul : {texte}");
        assert!(texte.contains("\"has_totp\":true"), "{texte}");
    }

    #[test]
    fn un_champ_absent_est_absent_de_l_objet() {
        let mut e = entree();
        e.username = None;
        e.folder = None;
        let texte = format_entries(&[e], true);
        assert!(!texte.contains("username"), "{texte}");
        assert!(!texte.contains("folder"), "{texte}");
    }

    #[test]
    fn le_json_echappe_ce_qui_doit_l_etre() {
        let mut e = entree();
        e.title = "guillemet \" et contre-oblique \\ et saut\n".to_owned();
        let texte = format_entries(&[e], true);
        assert!(texte.contains("\\\""), "{texte}");
        assert!(texte.contains("\\\\"), "{texte}");
        assert!(texte.contains("\\n"), "{texte}");
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault`
Expected: FAIL à la compilation — modules introuvables.

- [ ] **Step 3: Écrire `win32.rs` et `pipe.rs`**

`crates/sidvault/src/win32.rs` — le SID, dupliqué à dessein. **Recopier ici, à l'identique, le corps de `current_user_sid` écrit à la tâche 20** dans `crates/sidvault-agent/src/win32/security.rs`, avec les mêmes commentaires `// SAFETY:`. Seule la documentation de module change :

```rust
//! Résolution du SID de l'utilisateur courant, côté client.
//!
//! **Duplication assumée.** Le CLI a besoin du nom du pipe, donc du SID, et
//! il lui est interdit de lier `sidvault-agent` — c'est une frontière
//! appliquée par le compilateur (`docs/design.md` §3). L'alternative serait
//! une cinquième crate pour deux fonctions. Ce que cette duplication risque
//! est de dériver ; le test de bout en bout fait connecter le vrai CLI au
//! vrai agent, et il échoue immédiatement si les deux calculs de nom
//! divergent.
//!
//! **`unsafe` est autorisé dans ce fichier.**
```

`crates/sidvault/src/pipe.rs` :

```rust
//! Transport bloquant vers le pipe de l'agent.
//!
//! Le CLI est un processus court : il n'a besoin d'aucun ordonnanceur
//! asynchrone, et une lecture bloquante sur un handle de fichier est
//! exactement ce que fait un client de named pipe.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;

use sidvault_proto::codec::{encode_frame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::HelloArgs;
use sidvault_proto::response::HelloOk;
use sidvault_proto::{ErrorKind, Request, Response, PROTOCOL_VERSION};

/// Niveau d'usurpation exigé : l'agent peut identifier l'appelant, jamais
/// l'usurper. Fixé explicitement, jamais laissé au défaut.
const SECURITY_IDENTIFICATION: u32 = 0x0002_0000;
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;

/// Nom du pipe par défaut.
pub fn default_pipe_name() -> std::io::Result<String> {
    Ok(format!(r"\\.\pipe\sidvault-{}", crate::win32::current_user_sid()?))
}

/// Échec côté client.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// L'agent ne répond pas, ou n'est pas démarré.
    #[error("l'agent SidVault ne répond pas : est-il démarré ?")]
    AgentUnreachable,
    /// La connexion s'est rompue ou a rendu une trame inutilisable.
    #[error("la communication avec l'agent a échoué")]
    Transport,
    /// L'agent a répondu une erreur métier.
    #[error("{0}")]
    Protocol(ErrorKind),
}

/// Connexion à l'agent.
pub struct AgentConnection {
    fichier: File,
    decodeur: FrameDecoder,
    suivant: u64,
}

impl AgentConnection {
    /// Ouvre la connexion.
    pub fn connect(pipe_name: &str) -> Result<Self, CliError> {
        let fichier = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION | SECURITY_SQOS_PRESENT)
            .open(pipe_name)
            .map_err(|_| CliError::AgentUnreachable)?;
        Ok(Self { fichier, decodeur: FrameDecoder::new(), suivant: 1 })
    }

    /// Premier message obligatoire.
    pub fn hello(&mut self) -> Result<HelloOk, CliError> {
        match self.call(&Request::Hello(HelloArgs { protocol_version: PROTOCOL_VERSION }))? {
            Response::Hello(ok) => Ok(ok),
            Response::Error(e) => Err(CliError::Protocol(e)),
            _ => Err(CliError::Transport),
        }
    }

    /// Envoie une requête et attend **sa** réponse.
    ///
    /// Les trames d'événement — corrélées à `0` — sont ignorées au passage :
    /// le CLI est un processus court qui n'a rien à faire d'un changement
    /// d'état, mais il doit les consommer pour retrouver sa réponse.
    pub fn call(&mut self, requete: &Request) -> Result<Response, CliError> {
        let id = self.suivant;
        self.suivant += 1;

        let corps = requete.encode().map_err(|_| CliError::Transport)?;
        let trame = encode_frame(id, &corps).map_err(|_| CliError::Transport)?;
        self.fichier.write_all(&trame).map_err(|_| CliError::Transport)?;

        let mut tampon = [0u8; 8192];
        loop {
            match self.decodeur.next_frame() {
                Ok(Some(recue)) => {
                    if recue.correlation_id == EVENT_CORRELATION_ID {
                        continue;
                    }
                    if recue.correlation_id != id {
                        return Err(CliError::Transport);
                    }
                    return Response::decode(&recue.body).map_err(|_| CliError::Transport);
                }
                Ok(None) => {}
                Err(_) => return Err(CliError::Transport),
            }
            match self.fichier.read(&mut tampon) {
                Ok(0) | Err(_) => return Err(CliError::Transport),
                Ok(n) => self.decodeur.push(&tampon[..n]),
            }
        }
    }
}
```

- [ ] **Step 4: Écrire `console.rs`**

```rust
//! Invite masquée dans le terminal.
//!
//! Écrite directement en Win32 — désactiver l'écho, lire, restaurer — plutôt
//! qu'avec une dépendance tierce pour une fonction aussi ciblée
//! (`docs/j2a-spec.md` §6.1).
//!
//! **`unsafe` est autorisé dans ce fichier.**

use std::io::{BufRead, Write};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
};
use zeroize::Zeroizing;

/// L'entrée standard est-elle une console ?
///
/// C'est la seule chose que le CLI teste : quand ce n'est pas le cas, les
/// commandes qui exigent une saisie **échouent immédiatement** avec un
/// message clair, plutôt que de bloquer sur une saisie qui ne viendra jamais.
pub fn stdin_is_terminal() -> bool {
    // SAFETY: `GetStdHandle` ne prend qu'une constante ; `GetConsoleMode`
    // écrit dans une variable locale valide. Un handle redirigé n'est pas une
    // console et l'appel échoue, ce qui est précisément la réponse cherchée.
    unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0u32;
        GetConsoleMode(handle, &mut mode) != 0
    }
}

/// Lit une ligne sans l'afficher.
///
/// Le tampon rendu est effaçable et **doit** être détruit dès la trame
/// émise : rien n'est conservé.
pub fn read_hidden_line(invite: &str) -> std::io::Result<Zeroizing<String>> {
    print!("{invite}");
    std::io::stdout().flush()?;

    // SAFETY: handle de console valide ; `mode` est une variable locale.
    let handle: HANDLE = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0u32;
    // SAFETY: idem.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return Err(std::io::Error::other(
            "l'entrée standard n'est pas un terminal : SidVault ne lit un mot de passe maître que depuis un clavier",
        ));
    }

    // SAFETY: on retire uniquement le bit d'écho du mode déjà lu, et on le
    // restaure sans condition plus bas — y compris si la lecture échoue.
    unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) };

    let mut ligne = Zeroizing::new(String::new());
    let lecture = std::io::stdin().lock().read_line(&mut ligne);

    // SAFETY: restauration du mode d'origine, exactement tel qu'il a été lu.
    unsafe { SetConsoleMode(handle, mode) };
    println!();

    lecture?;
    while ligne.ends_with('\n') || ligne.ends_with('\r') {
        ligne.pop();
    }
    Ok(ligne)
}
```

> **Piège : `Zeroizing<String>` et `pop`.** Retirer les fins de ligne par `pop` laisse les octets retirés dans la capacité de la chaîne, que `Zeroizing` effacera de toute façon à la destruction : c'est acceptable. Ce qui ne le serait **pas**, c'est de construire une nouvelle `String` par `trim().to_owned()`, qui laisserait l'originale non effaçable si elle n'était pas déjà dans un `Zeroizing`. L'ordre écrit ici — lire dans le `Zeroizing`, puis tronquer en place — est le seul qui n'ait pas de copie hors enveloppe.

- [ ] **Step 5: Écrire `exit.rs` et `render.rs`**

`crates/sidvault/src/exit.rs` :

```rust
//! Codes de sortie (`docs/j2a-spec.md` §6.4).

use sidvault_proto::ErrorKind;

/// Succès.
pub const SUCCESS: i32 = 0;
/// Erreur d'utilisation.
pub const USAGE: i32 = 2;
/// Agent injoignable.
pub const AGENT_UNREACHABLE: i32 = 3;
/// Coffre verrouillé.
pub const VAULT_LOCKED: i32 = 4;
/// Sélecteur introuvable.
pub const NOT_FOUND: i32 = 5;
/// Sélecteur ambigu.
pub const AMBIGUOUS: i32 = 6;
/// Coffre ou entrée corrompu.
pub const CORRUPT: i32 = 7;
/// Pas de générateur TOTP sur cette entrée.
pub const NO_TOTP: i32 = 8;
/// Paramètres de génération invalides.
pub const GENERATOR: i32 = 9;
/// Identifiants refusés.
pub const CREDENTIALS: i32 = 10;
/// Temporisation active.
pub const RATE_LIMITED: i32 = 11;

/// Code de sortie associé à une erreur du protocole.
///
/// Les codes `4`, `5` et `7` sont délibérément distincts : aucun de ces trois
/// cas n'est un secret à deviner, ce sont des états opérationnels normaux à
/// distinguer clairement pour l'utilisateur.
pub fn code_for(erreur: &ErrorKind) -> i32 {
    match erreur {
        ErrorKind::VaultLocked => VAULT_LOCKED,
        ErrorKind::EntryNotFound => NOT_FOUND,
        ErrorKind::CorruptVault | ErrorKind::UnsupportedVaultFormat { .. } => CORRUPT,
        ErrorKind::InvalidGeneratorParams => GENERATOR,
        ErrorKind::InvalidCredentials => CREDENTIALS,
        ErrorKind::RateLimited { .. } => RATE_LIMITED,
        ErrorKind::ProtocolVersionMismatch | ErrorKind::MalformedFrame => AGENT_UNREACHABLE,
        // Tout le reste est une erreur d'utilisation du point de vue de qui
        // tape la commande : classe insuffisante, coffre déjà présent,
        // fonction pas encore disponible, conflit d'écriture.
        _ => USAGE,
    }
}
```

`crates/sidvault/src/render.rs` :

```rust
//! Rendu texte et JSON.
//!
//! **`--json` ne change jamais la politique de visibilité** : un champ secret
//! non demandé est **absent** de l'objet, pas présent à `null` ni masqué par
//! une chaîne. Son absence est structurelle, pas cosmétique, pour qu'un
//! script mal écrit ne puisse pas la contourner par inadvertance.
//!
//! Le JSON est écrit à la main : les objets rendus ici ont trois formes
//! connues, et une dépendance de sérialisation de plus dans un client de
//! gestionnaire de mots de passe se justifierait mal pour trois formes.

use sidvault_proto::response::{
    EntryKindWire, EntrySummary, KeyslotKindWire, KeyslotSummary, StatusInfo,
};
use sidvault_proto::{ManifestMode, SecretText};

/// Échappe une chaîne pour un littéral JSON.
fn json_string(valeur: &str) -> String {
    let mut sortie = String::with_capacity(valeur.len() + 2);
    sortie.push('"');
    for c in valeur.chars() {
        match c {
            '"' => sortie.push_str("\\\""),
            '\\' => sortie.push_str("\\\\"),
            '\n' => sortie.push_str("\\n"),
            '\r' => sortie.push_str("\\r"),
            '\t' => sortie.push_str("\\t"),
            c if (c as u32) < 0x20 => sortie.push_str(&format!("\\u{:04x}", c as u32)),
            c => sortie.push(c),
        }
    }
    sortie.push('"');
    sortie
}

fn json_array(valeurs: &[String]) -> String {
    let elements: Vec<String> = valeurs.iter().map(|v| json_string(v)).collect();
    format!("[{}]", elements.join(","))
}

/// Préfixe court d'identifiant, sur le modèle des empreintes Git courtes.
pub fn short_id(id: &str) -> &str {
    &id[..id.len().min(8)]
}

/// Rend l'état de l'agent.
pub fn format_status(info: &StatusInfo, json: bool) -> String {
    if json {
        let mode = match info.manifest_mode {
            ManifestMode::Installed => "installed",
            ManifestMode::Development => "development",
        };
        format!(
            "{{\"state\":{},\"protocol_version\":{},\"manifest_mode\":{},\"vault_present\":{},\"last_backup_ok\":{},\"backup_count\":{}}}",
            json_string(&info.state.to_string()),
            info.protocol_version,
            json_string(mode),
            info.vault_present,
            info.last_backup_ok,
            info.backup_count
        )
    } else {
        let mut lignes = vec![
            format!("état          : {}", info.state),
            format!("coffre        : {}", if info.vault_present { "présent" } else { "absent" }),
            format!("sauvegardes   : {}", info.backup_count),
        ];
        if !info.last_backup_ok {
            lignes.push(
                "attention     : la dernière sauvegarde n'a pas pu être écrite".to_owned(),
            );
        }
        if info.manifest_mode == ManifestMode::Development {
            lignes.push(
                "attention     : l'agent ne tourne pas contre un manifeste installé ; la vérification des binaires clients ne protège contre aucun attaquant".to_owned(),
            );
        }
        lignes.join("\n")
    }
}

/// Rend une liste d'entrées.
pub fn format_entries(entrees: &[EntrySummary], json: bool) -> String {
    if json {
        let objets: Vec<String> = entrees
            .iter()
            .map(|e| {
                let mut champs = vec![
                    format!("\"id\":{}", json_string(&e.id)),
                    format!(
                        "\"kind\":{}",
                        json_string(match e.kind {
                            EntryKindWire::Login => "login",
                            EntryKindWire::SecureNote => "note",
                        })
                    ),
                    format!("\"title\":{}", json_string(&e.title)),
                    format!("\"urls\":{}", json_array(&e.urls)),
                    format!("\"tags\":{}", json_array(&e.tags)),
                    format!("\"created_at\":{}", e.created_at),
                    format!("\"updated_at\":{}", e.updated_at),
                    format!("\"has_totp\":{}", e.has_totp),
                ];
                // Un champ absent est **absent**, jamais nul.
                if let Some(u) = &e.username {
                    champs.push(format!("\"username\":{}", json_string(u)));
                }
                if let Some(d) = &e.folder {
                    champs.push(format!("\"folder\":{}", json_string(d)));
                }
                format!("{{{}}}", champs.join(","))
            })
            .collect();
        format!("[{}]", objets.join(","))
    } else {
        entrees
            .iter()
            .map(|e| {
                format!(
                    "{}  {}{}{}",
                    short_id(&e.id),
                    e.title,
                    e.username
                        .as_deref()
                        .map(|u| format!("  ({u})"))
                        .unwrap_or_default(),
                    if e.has_totp { "  [totp]" } else { "" }
                )
            })
            .collect::<Vec<String>>()
            .join("\n")
    }
}

/// Rend une liste de keyslots.
pub fn format_keyslots(keyslots: &[KeyslotSummary], json: bool) -> String {
    let nom = |k: KeyslotKindWire| match k {
        KeyslotKindWire::PasswordKeyfile => "mot de passe + fichier-clé",
        KeyslotKindWire::Recovery => "clé de récupération",
        KeyslotKindWire::Machine => "machine",
    };
    if json {
        let objets: Vec<String> = keyslots
            .iter()
            .map(|k| {
                format!(
                    "{{\"index\":{},\"kind\":{},\"label_id\":{}}}",
                    k.index,
                    json_string(nom(k.kind)),
                    k.label_id
                )
            })
            .collect();
        format!("[{}]", objets.join(","))
    } else {
        keyslots
            .iter()
            .map(|k| format!("{}  {}", k.index, nom(k.kind)))
            .collect::<Vec<String>>()
            .join("\n")
    }
}

/// Rend un secret généré.
///
/// L'impression n'a lieu que derrière un drapeau explicite ; l'avertissement
/// part sur la sortie d'erreur **à chaque exécution**, jamais une fois pour
/// toutes : qui script cette commande en boucle doit revoir l'avertissement
/// en boucle.
pub fn print_generated(valeur: &SecretText) {
    eprintln!("attention : ce secret est désormais dans l'historique de ce terminal.");
    println!("{}", valeur.expose());
}
```

- [ ] **Step 6: Écrire le binaire et les commandes de lecture**

`crates/sidvault/src/lib.rs` :

```rust
//! Bibliothèque du client en ligne de commande.
//!
//! **Ne lie jamais `sidvault-core`** : le CLI ne fait aucune cryptographie et
//! ne détient jamais la clé de coffre. Sa raison d'être dans J2a est de
//! rendre l'agent vérifiable de bout en bout avant qu'aucune interface
//! graphique n'existe.

#![deny(clippy::all)]
#![warn(missing_docs)]

pub mod console;
pub mod exit;
pub mod pipe;
pub mod render;
pub mod win32;

pub use console::{read_hidden_line, stdin_is_terminal};
pub use pipe::{default_pipe_name, AgentConnection, CliError};
```

`crates/sidvault/src/bin/sidvault.rs` :

```rust
//! Client en ligne de commande de SidVault.

use clap::{Parser, Subcommand};
use sidvault::exit;
use sidvault::pipe::{default_pipe_name, AgentConnection, CliError};
use sidvault::render;
use sidvault_proto::message::{GeneratePassphraseArgs, GeneratePasswordArgs, ListArgs};
use sidvault_proto::{Request, Response};

/// Noms de commandes et de drapeaux en anglais, textes en français : c'est
/// l'usage des outils en ligne de commande, et un drapeau accentué pose un
/// vrai problème de saisie sur console Windows.
#[derive(Parser)]
#[command(name = "sidvault", about = "Client en ligne de commande de SidVault")]
struct Cli {
    /// Nom du pipe de l'agent. Réservé aux tests.
    #[arg(long, hide = true)]
    pipe: Option<String>,
    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    /// État de l'agent. Lecture seule, toujours disponible.
    Status {
        /// Sortie JSON.
        #[arg(long)]
        json: bool,
    },
    /// Liste les entrées du coffre.
    List {
        /// Filtre sur le dossier.
        #[arg(long)]
        folder: Option<String>,
        /// Filtre sur une étiquette.
        #[arg(long)]
        tag: Option<String>,
        /// Recherche libre.
        #[arg(long)]
        search: Option<String>,
        /// Sortie JSON.
        #[arg(long)]
        json: bool,
    },
    /// Génère un secret.
    Generate {
        #[command(subcommand)]
        quoi: Generation,
    },
    /// Opérations sur les keyslots.
    Keyslot {
        #[command(subcommand)]
        quoi: Keyslot,
    },
}

#[derive(Subcommand)]
enum Generation {
    /// Mot de passe aléatoire.
    Password {
        /// Longueur.
        #[arg(long, default_value_t = 20)]
        length: u32,
        /// Exclut les symboles.
        #[arg(long)]
        no_symbols: bool,
        /// Exclut les caractères ambigus.
        #[arg(long)]
        exclude_ambiguous: bool,
        /// Imprime le secret dans le terminal.
        #[arg(long)]
        print: bool,
    },
    /// Phrase de passe.
    Passphrase {
        /// Nombre de mots.
        #[arg(long, default_value_t = 6)]
        words: u32,
        /// Imprime le secret dans le terminal.
        #[arg(long)]
        print: bool,
    },
}

#[derive(Subcommand)]
enum Keyslot {
    /// Liste les keyslots. **Lecture seule** : l'ajout, la révocation et le
    /// changement de mot de passe maître existent dans le protocole mais
    /// aucune commande ne les expose en J2a.
    List {
        /// Sortie JSON.
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let code = executer(cli);
    std::process::exit(code);
}

fn executer(cli: Cli) -> i32 {
    let nom = match cli.pipe.clone() {
        Some(n) => n,
        None => match default_pipe_name() {
            Ok(n) => n,
            Err(_) => {
                eprintln!("impossible de déterminer le nom du pipe de l'agent");
                return exit::AGENT_UNREACHABLE;
            }
        },
    };

    let mut connexion = match AgentConnection::connect(&nom) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return exit::AGENT_UNREACHABLE;
        }
    };
    if let Err(e) = connexion.hello() {
        eprintln!("{e}");
        return exit::AGENT_UNREACHABLE;
    }

    let (requete, rendu): (Request, Rendu) = match cli.commande {
        Commande::Status { json } => (Request::Status, Rendu::Status { json }),
        Commande::List { folder, tag, search, json } => (
            Request::ListEntries(ListArgs { folder, tag, search }),
            Rendu::Entries { json },
        ),
        Commande::Generate { quoi } => match quoi {
            Generation::Password { length, no_symbols, exclude_ambiguous, print } => (
                Request::GeneratePassword(GeneratePasswordArgs {
                    length,
                    lowercase: true,
                    uppercase: true,
                    digits: true,
                    symbols: !no_symbols,
                    exclude_ambiguous,
                }),
                Rendu::Generated { print },
            ),
            Generation::Passphrase { words, print } => (
                Request::GeneratePassphrase(GeneratePassphraseArgs {
                    word_count: words,
                    separator: '-',
                    capitalize: false,
                    append_digit: false,
                }),
                Rendu::Generated { print },
            ),
        },
        Commande::Keyslot { quoi } => match quoi {
            Keyslot::List { json } => (Request::ListKeyslots, Rendu::Keyslots { json }),
        },
    };

    match connexion.call(&requete) {
        Ok(Response::Status(info)) => {
            let Rendu::Status { json } = rendu else { return exit::USAGE };
            println!("{}", render::format_status(&info, json));
            exit::SUCCESS
        }
        Ok(Response::Entries(entrees)) => {
            let Rendu::Entries { json } = rendu else { return exit::USAGE };
            println!("{}", render::format_entries(&entrees, json));
            exit::SUCCESS
        }
        Ok(Response::Keyslots(keyslots)) => {
            let Rendu::Keyslots { json } = rendu else { return exit::USAGE };
            println!("{}", render::format_keyslots(&keyslots, json));
            exit::SUCCESS
        }
        Ok(Response::Generated(valeur)) => {
            let Rendu::Generated { print } = rendu else { return exit::USAGE };
            if print {
                render::print_generated(&valeur);
                exit::SUCCESS
            } else {
                // Le presse-papiers est l'usage par défaut et dépend de J2b :
                // sans `--print`, il n'y a aucun chemin de sortie en J2a.
                eprintln!("la copie dans le presse-papiers n'est pas encore disponible ; utilisez --print en connaissance de cause");
                exit::USAGE
            }
        }
        Ok(Response::Error(e)) => {
            eprintln!("{e}");
            exit::code_for(&e)
        }
        Ok(_) => {
            eprintln!("réponse inattendue de l'agent");
            exit::USAGE
        }
        Err(CliError::Protocol(e)) => {
            eprintln!("{e}");
            exit::code_for(&e)
        }
        Err(e) => {
            eprintln!("{e}");
            exit::AGENT_UNREACHABLE
        }
    }
}

enum Rendu {
    Status { json: bool },
    Entries { json: bool },
    Keyslots { json: bool },
    Generated { print: bool },
}
```

> **`--pipe` est masqué de l'aide** (`hide = true`) parce qu'il n'existe que pour les tests : le nom du pipe se calcule à partir du SID, et le laisser visible inviterait à le passer à la main. Ce n'est pas un secret pour autant — un nom de pipe n'en est pas un — simplement une option sans usage légitime pour un utilisateur.

- [ ] **Step 7: Vérifier**

Run: `cargo test -p sidvault`
Expected: PASS, 7 tests.

Run: `cargo run -p sidvault --bin sidvault -- status`
Expected: code de sortie 3 et le message « l'agent SidVault ne répond pas » si aucun agent ne tourne.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 8: Commit**

```bash
git add crates/sidvault/
git commit -m "feat(cli): add the blocking transport and the read-only commands

The CLI is a short-lived process, so the transport is a blocking handle
rather than an async runtime, and it consumes but ignores event frames
while waiting for its own correlation id.

The masked prompt is written straight against the console API: disable
echo, read, restore — restored unconditionally, including when the read
fails. When stdin is not a console the prompt fails immediately with a
clear message rather than blocking on input that will never come, and
no non-interactive shortcut is opened in compensation.

--json never changes the visibility policy: a secret field that was not
asked for is absent from the object, not present as null and not masked
by a string. The JSON is hand-written because these three shapes do not
justify another serialisation dependency in a password manager client.

SID resolution is duplicated from the agent on purpose: a client may not
link sidvault-core or the agent, and a fifth crate for two functions
would be worse. The end-to-end test connects the real CLI to the real
agent, so the two name computations cannot drift apart unnoticed."
```

---

### Task 26: `sidvault` — sélecteur d'entrée, déverrouillage et commandes d'entrée

**Files:**
- Create: `crates/sidvault/src/selector.rs`
- Modify: `crates/sidvault/src/lib.rs`, `crates/sidvault/src/bin/sidvault.rs`

**Interfaces:**
- Consumes (tâche 25) : `AgentConnection`, `read_hidden_line`, `stdin_is_terminal`, `exit`, `render`.
- Produces :
  - `pub enum SelectorError { NotFound, Ambiguous(Vec<String>) }`
  - `pub fn resolve(entrees: &[EntrySummary], selecteur: &str) -> Result<String, SelectorError>` — rend l'identifiant **complet**.
  - Sous-commandes `unlock`, `lock`, `show`, `add`, `edit`, `remove`, `totp`.

**Règle du sélecteur** (§6.2) : un préfixe d'identifiant s'il est unique, à défaut une correspondance **exacte** de titre si elle est unique. En cas d'ambiguïté, le CLI **refuse** et liste les candidats avec leur identifiant complet — jamais de choix implicite du premier résultat sur un objet aussi sensible.

**Ce que cette tâche ne fait pas :**
- Elle ne choisit **jamais** le premier candidat en cas d'ambiguïté.
- Elle ne fait **aucune** correspondance approximative de titre : exacte ou rien.
- Elle n'imprime un secret que derrière `--reveal`, **jamais** par défaut, et toujours avec un avertissement sur la sortie d'erreur, émis **à chaque exécution**. Le comportement ne change pas selon que la sortie est un terminal ou non.
- Elle ne lit le mot de passe maître que par l'invite masquée : aucun argument, aucune variable d'environnement, aucun fichier, aucune lecture sur l'entrée standard.
- Quand l'entrée standard n'est pas un terminal, `add`/`edit` sans moyen de saisie et `remove` sans `--yes` **échouent immédiatement** avec un message clair plutôt que de bloquer sur une saisie qui ne viendra jamais.
- **Exception assumée : le code TOTP s'imprime par défaut.** Un code auto-expirant en trente à soixante secondes a une fenêtre d'exploitation bornée, sans commune mesure avec un mot de passe permanent.

- [ ] **Step 1: Écrire les tests qui échouent**

`crates/sidvault/src/selector.rs`, en bas du fichier :

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_proto::response::EntryKindWire;

    fn entree(id: &str, titre: &str) -> EntrySummary {
        EntrySummary {
            id: id.to_owned(),
            kind: EntryKindWire::Login,
            title: titre.to_owned(),
            username: None,
            urls: vec![],
            folder: None,
            tags: vec![],
            created_at: 0,
            updated_at: 0,
            has_totp: false,
        }
    }

    fn corpus() -> Vec<EntrySummary> {
        vec![
            entree("aaaa1111000000000000000000000000", "Banque"),
            entree("aaaa2222000000000000000000000000", "Banque professionnelle"),
            entree("bbbb3333000000000000000000000000", "Forum"),
        ]
    }

    #[test]
    fn un_prefixe_unique_resout_vers_l_identifiant_complet() {
        assert_eq!(
            resolve(&corpus(), "bbbb").unwrap(),
            "bbbb3333000000000000000000000000"
        );
        assert_eq!(
            resolve(&corpus(), "aaaa1111").unwrap(),
            "aaaa1111000000000000000000000000"
        );
    }

    #[test]
    fn un_prefixe_ambigu_est_refuse_et_liste_les_candidats() {
        match resolve(&corpus(), "aaaa") {
            Err(SelectorError::Ambiguous(candidats)) => {
                assert_eq!(candidats.len(), 2);
                assert!(candidats.iter().all(|c| c.len() == 32), "identifiants complets attendus");
            }
            autre => panic!("ambiguïté attendue : {autre:?}"),
        }
    }

    #[test]
    fn un_titre_exact_resout_quand_aucun_prefixe_ne_correspond() {
        assert_eq!(
            resolve(&corpus(), "Forum").unwrap(),
            "bbbb3333000000000000000000000000"
        );
        // Exact, jamais approximatif : « Banq » ne résout rien.
        assert!(matches!(resolve(&corpus(), "Banq"), Err(SelectorError::NotFound)));
        // Et un titre exact ambigu reste ambigu.
        let mut deux = corpus();
        deux.push(entree("cccc4444000000000000000000000000", "Forum"));
        assert!(matches!(resolve(&deux, "Forum"), Err(SelectorError::Ambiguous(_))));
    }

    #[test]
    fn le_prefixe_l_emporte_sur_le_titre() {
        // Un corpus où « bbbb3333 » est à la fois un préfixe valide et le
        // titre d'une autre entrée : le préfixe décide, sans ambiguïté
        // inventée entre deux règles.
        let mut corpus = corpus();
        corpus.push(entree("dddd5555000000000000000000000000", "bbbb3333"));
        assert_eq!(
            resolve(&corpus, "bbbb3333").unwrap(),
            "bbbb3333000000000000000000000000"
        );
    }

    #[test]
    fn un_selecteur_vide_ou_inconnu_est_introuvable() {
        assert!(matches!(resolve(&corpus(), ""), Err(SelectorError::NotFound)));
        assert!(matches!(resolve(&corpus(), "zzzz"), Err(SelectorError::NotFound)));
        assert!(matches!(resolve(&[], "aaaa"), Err(SelectorError::NotFound)));
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run: `cargo test -p sidvault selector`
Expected: FAIL à la compilation — module `selector` introuvable.

- [ ] **Step 3: Écrire `selector.rs`**

```rust
//! Résolution d'un sélecteur d'entrée.
//!
//! Un préfixe d'identifiant s'il est unique, à défaut une correspondance
//! **exacte** de titre si elle est unique. En cas d'ambiguïté, le CLI refuse
//! et liste les candidats : jamais de choix implicite du premier résultat sur
//! un objet aussi sensible (`docs/j2a-spec.md` §6.2).

use sidvault_proto::response::EntrySummary;

/// Échec de résolution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    /// Aucune entrée ne correspond.
    #[error("aucune entrée ne correspond à ce sélecteur")]
    NotFound,
    /// Plusieurs entrées correspondent.
    #[error("plusieurs entrées correspondent à ce sélecteur")]
    Ambiguous(
        /// Identifiants **complets** des candidats, pour que l'utilisateur
        /// puisse en désigner un sans ambiguïté au coup suivant.
        Vec<String>,
    ),
}

/// Résout un sélecteur en identifiant complet.
///
/// Le préfixe d'identifiant est essayé **d'abord** : un identifiant est une
/// valeur que le CLI a lui-même affichée, alors qu'un titre est une chaîne
/// choisie par l'utilisateur et qui pourrait imiter un préfixe. Faire décider
/// le préfixe évite d'inventer une ambiguïté entre deux règles.
pub fn resolve(entrees: &[EntrySummary], selecteur: &str) -> Result<String, SelectorError> {
    if selecteur.is_empty() {
        return Err(SelectorError::NotFound);
    }

    let par_prefixe: Vec<&EntrySummary> =
        entrees.iter().filter(|e| e.id.starts_with(selecteur)).collect();
    match par_prefixe.len() {
        1 => return Ok(par_prefixe[0].id.clone()),
        0 => {}
        _ => {
            return Err(SelectorError::Ambiguous(
                par_prefixe.iter().map(|e| e.id.clone()).collect(),
            ))
        }
    }

    let par_titre: Vec<&EntrySummary> = entrees.iter().filter(|e| e.title == selecteur).collect();
    match par_titre.len() {
        1 => Ok(par_titre[0].id.clone()),
        0 => Err(SelectorError::NotFound),
        _ => Err(SelectorError::Ambiguous(
            par_titre.iter().map(|e| e.id.clone()).collect(),
        )),
    }
}
```

- [ ] **Step 4: Ajouter les sous-commandes**

Dans `crates/sidvault/src/bin/sidvault.rs`, ajouter à l'énumération `Commande` :

```rust
    /// Déverrouille le coffre. Invite masquée, jamais d'autre provenance.
    Unlock {
        /// Chemin du fichier-clé, requis sur machine non enrôlée. **Le CLI
        /// lit ce fichier pour son propre compte** : ce chemin ne traverse
        /// jamais le pipe.
        #[arg(long)]
        keyfile: Option<std::path::PathBuf>,
    },
    /// Verrouille le coffre.
    Lock,
    /// Affiche une entrée.
    Show {
        /// Préfixe d'identifiant ou titre exact.
        selecteur: String,
        /// Champ à lire.
        #[arg(long, value_parser = ["password", "note", "totp"], default_value = "password")]
        field: String,
        /// Imprime le secret dans le terminal.
        #[arg(long)]
        reveal: bool,
        /// Sortie JSON.
        #[arg(long)]
        json: bool,
    },
    /// Crée une entrée.
    Add {
        /// Titre.
        #[arg(long)]
        title: String,
        /// Nom d'utilisateur.
        #[arg(long)]
        username: Option<String>,
        /// URL associée, répétable.
        #[arg(long)]
        url: Vec<String>,
        /// Dossier.
        #[arg(long)]
        folder: Option<String>,
        /// Étiquette, répétable.
        #[arg(long)]
        tag: Vec<String>,
        /// Fait générer le mot de passe par l'agent.
        #[arg(long)]
        generate: bool,
        /// Note sécurisée au lieu d'un identifiant.
        #[arg(long)]
        note: bool,
    },
    /// Modifie une entrée.
    Edit {
        /// Préfixe d'identifiant ou titre exact.
        selecteur: String,
        /// Nouveau titre.
        #[arg(long)]
        title: Option<String>,
        /// Nouveau nom d'utilisateur.
        #[arg(long)]
        username: Option<String>,
        /// Remplace le mot de passe par une saisie masquée.
        #[arg(long)]
        password: bool,
    },
    /// Supprime une entrée.
    Remove {
        /// Préfixe d'identifiant ou titre exact.
        selecteur: String,
        /// Confirme sans poser de question.
        #[arg(long)]
        yes: bool,
    },
    /// Calcule le code TOTP d'une entrée.
    Totp {
        /// Préfixe d'identifiant ou titre exact.
        selecteur: String,
        /// Sortie JSON.
        #[arg(long)]
        json: bool,
    },
```

et les traitements correspondants, chacun résolvant d'abord son sélecteur par un `ListEntries` :

```rust
fn resoudre(
    connexion: &mut AgentConnection,
    selecteur: &str,
) -> Result<String, i32> {
    let entrees = match connexion.call(&Request::ListEntries(ListArgs {
        folder: None,
        tag: None,
        search: None,
    })) {
        Ok(Response::Entries(e)) => e,
        Ok(Response::Error(e)) => {
            eprintln!("{e}");
            return Err(exit::code_for(&e));
        }
        _ => {
            eprintln!("réponse inattendue de l'agent");
            return Err(exit::USAGE);
        }
    };
    match sidvault::selector::resolve(&entrees, selecteur) {
        Ok(id) => Ok(id),
        Err(sidvault::selector::SelectorError::NotFound) => {
            eprintln!("aucune entrée ne correspond à « {selecteur} »");
            Err(exit::NOT_FOUND)
        }
        Err(sidvault::selector::SelectorError::Ambiguous(candidats)) => {
            eprintln!("« {selecteur} » est ambigu ; candidats :");
            for id in candidats {
                eprintln!("  {id}");
            }
            Err(exit::AMBIGUOUS)
        }
    }
}
```

`unlock` :

```rust
fn commande_unlock(
    connexion: &mut AgentConnection,
    keyfile: Option<std::path::PathBuf>,
) -> i32 {
    if !sidvault::stdin_is_terminal() {
        eprintln!("le mot de passe maître ne se lit qu'au clavier : aucun script ne peut déverrouiller le coffre");
        return exit::USAGE;
    }

    // Le fichier-clé est lu par le CLI, **pour son propre compte**, sur un
    // chemin que l'utilisateur lui a donné en argument et que l'agent ne voit
    // jamais.
    let octets = match keyfile.as_ref().map(std::fs::read) {
        None => None,
        Some(Ok(o)) => Some(o),
        Some(Err(e)) => {
            eprintln!("fichier-clé illisible : {e}");
            return exit::USAGE;
        }
    };

    let mot_de_passe = match sidvault::read_hidden_line("Mot de passe maître : ") {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return exit::USAGE;
        }
    };

    let requete = Request::Unlock(sidvault_proto::message::UnlockArgs {
        master_password: sidvault_proto::SecretText::new(mot_de_passe.to_string()),
        keyfile: octets.map(sidvault_proto::SecretBlob::new),
    });
    // `mot_de_passe` et `requete` sont détruits à la fin de cette fonction ;
    // le tampon de saisie est d'un type effaçable et n'est jamais conservé.
    match connexion.call(&requete) {
        Ok(Response::Unlocked) => {
            println!("coffre déverrouillé");
            exit::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("{e}");
            exit::code_for(&e)
        }
        _ => {
            eprintln!("réponse inattendue de l'agent");
            exit::USAGE
        }
    }
}
```

`show` — l'impression d'un secret n'a lieu que derrière `--reveal`, avec un avertissement à chaque exécution :

```rust
fn commande_show(
    connexion: &mut AgentConnection,
    selecteur: &str,
    field: &str,
    reveal: bool,
    json: bool,
) -> i32 {
    let id = match resoudre(connexion, selecteur) {
        Ok(id) => id,
        Err(code) => return code,
    };
    let champ = match field {
        "password" => sidvault_proto::response::SecretField::Password,
        "note" => sidvault_proto::response::SecretField::Note,
        "totp" => sidvault_proto::response::SecretField::TotpSeed,
        _ => return exit::USAGE,
    };
    if !reveal {
        eprintln!("aucun secret n'est imprimé sans --reveal ; la copie dans le presse-papiers n'est pas encore disponible");
        return exit::USAGE;
    }
    let requete = Request::RevealSecret(sidvault_proto::message::RevealArgs {
        id,
        field: champ,
        reason: sidvault_proto::message::RevealReason::ManualFallback,
        origin: None,
    });
    match connexion.call(&requete) {
        Ok(Response::Secret(secret)) => {
            eprintln!("attention : ce secret est désormais dans l'historique de ce terminal ; fermez cette fenêtre après usage.");
            if json {
                // Le champ demandé est présent ; aucun autre ne l'est.
                println!("{{\"value\":{}}}", sidvault::render::json_quote(secret.value.expose()));
            } else {
                println!("{}", secret.value.expose());
            }
            exit::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("{e}");
            exit::code_for(&e)
        }
        _ => exit::USAGE,
    }
}
```

`totp`, `remove`, `add` et `edit` suivent le même patron. Trois précisions qui ne se devinent pas :

- `totp` **imprime par défaut**, sans `--reveal` : exception assumée du §6.3. Une réponse `EntryNotFound` sur une entrée existante signifie « pas de générateur TOTP » et sort avec le code `8`, non `5`.
- `remove` sans `--yes` demande une confirmation ; si l'entrée standard n'est pas un terminal, il échoue immédiatement avec le code `2`.
- `add --generate` demande le mot de passe à l'agent par `GeneratePassword` **avant** `CreateEntry`, et ne l'imprime jamais : la génération vit dans `sidvault-core`, que le CLI ne linke pas, et faire passer la génération par l'agent garantit une unique implémentation dans tout le système. Sans `--generate`, `add` lit le mot de passe par une invite masquée, et échoue si l'entrée standard n'est pas un terminal.

Rendre `json_quote` public dans `render.rs` — c'est la fonction `json_string` de la tâche 25, renommée et exportée :

```rust
/// Échappe une chaîne pour un littéral JSON.
pub fn json_quote(valeur: &str) -> String { /* corps de `json_string` */ }
```

- [ ] **Step 5: Vérifier**

Run: `cargo test -p sidvault`
Expected: PASS, 12 tests.

Run: `cargo run -p sidvault --bin sidvault -- show quoi --reveal`
Expected: code de sortie 3, aucun agent ne tournant.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault/
git commit -m "feat(cli): resolve entry selectors and add the entry commands

An id prefix is tried before an exact title, because an id is a value
the CLI printed itself while a title is user-chosen and could imitate a
prefix. Making the prefix win avoids inventing an ambiguity between two
rules.

An ambiguous selector is refused and the candidates are listed with
their full ids. Picking the first result on an object this sensitive is
not a convenience, and no approximate title matching exists at all.

No secret prints without --reveal, and the warning goes to stderr on
every single run rather than once: someone scripting --reveal in a loop
should see the warning in a loop. The behaviour does not change based on
whether stdout is a terminal — the explicit flag is the guard rail, not
terminal detection.

The TOTP code prints by default. A code that expires in thirty to sixty
seconds has a bounded exploitation window, unlike a permanent password,
and the design already makes that choice for the browser extension.

The key file is read by the CLI for its own account, from a path the
user passed on the command line and that never crosses the pipe."
```

---

### Task 27: `sidvault` — `init`, la création en deux temps

**Files:**
- Modify: `crates/sidvault/src/bin/sidvault.rs`

**Interfaces:**
- Consumes (tâches 25, 26) : `AgentConnection`, `read_hidden_line`, `stdin_is_terminal`, `exit`.
- Produces : la sous-commande `init --keyfile-out <chemin>`.

**Séquence**, littéralement celle du §6.5 :

1. `sidvault status` signale l'absence de coffre.
2. `sidvault init` : invite masquée du mot de passe maître, **saisie deux fois**. Envoie `CreateVault`.
3. L'agent construit le coffre en mémoire et renvoie **une seule fois** le fichier-clé et la clé de récupération. **Rien n'est écrit sur disque.**
4. Le CLI écrit le fichier-clé au chemin exigé par `--keyfile-out`, affiche la clé de récupération en Base32 groupée précédée de l'avertissement ci-dessous, et exige une confirmation explicite tapée par l'utilisateur.
5. `ConfirmVaultCreation` : première écriture atomique, coffre à l'état Déverrouillé.

**Ce que cette tâche ne fait pas :**
- Elle n'écrit **jamais** le fichier-clé à côté du coffre par défaut. `--keyfile-out` est **obligatoire** : le placer par défaut à côté du coffre annulerait sa fonction de poivre, un vol de machine livrant alors les deux facteurs d'un coup.
- Elle ne conserve **rien** : ni le fichier-clé, ni la clé de récupération, ni le mot de passe maître.
- Elle n'accepte **aucune** confirmation implicite : pas de `--yes`, pas de valeur par défaut. Si l'entrée standard n'est pas un terminal, `init` échoue immédiatement.
- Elle n'écrase **jamais** un fichier-clé existant : l'écriture se fait en création exclusive.
- Elle ne prétend **pas** produire le kit de récupération. Le kit — mise en page imprimable, clé transcriptible et fichier-clé en QR code — est rendu et imprimé par la surface native de l'agent, en J2b.

**Avertissement à afficher tel quel**, avant la clé et avant la confirmation :

```
ATTENTION — ceci n'est pas le kit de récupération.

La clé de récupération ci-dessous ouvre votre coffre à elle seule, sans mot
de passe maître ni fichier-clé. Elle n'est JAMAIS relisible : SidVault ne la
conserve que sous forme dérivée, et aucune commande ne la réaffichera.

Transcrivez-la MAINTENANT sur un support physique, hors ligne, et rangez-le
en sécurité. Un coffre créé avec cette version ne pourra jamais recevoir son
kit imprimé rétroactivement.

Cette clé se trouve désormais dans l'historique de ce terminal : dans le
défilement de la fenêtre, dans le tampon de tout multiplexeur en cours
d'usage, et dans tout enregistrement d'écran ouvert à cet instant. Fermez
cette fenêtre dès la transcription faite.
```

**Ce chemin est temporaire, et son retrait est une exigence, pas une intention.** La création de coffre par le CLI n'existe que parce que J2a doit être vérifiable de bout en bout avant qu'aucune surface graphique n'existe. Son verrouillage derrière un indicateur de développement explicite fait partie du critère de fin de J2b.

- [ ] **Step 1: Écrire le test qui échoue**

Ce chemin exige un terminal réel : il est couvert par la **procédure manuelle** de la tâche 32, et par le client de test de la tâche 28 pour tout ce qui ne passe pas par l'invite. Le seul test automatisable ici est le refus propre en l'absence de terminal. Dans `crates/sidvault/tests/init_sans_terminal.rs` :

```rust
//! `init` doit échouer proprement quand l'entrée standard n'est pas un
//! terminal, plutôt que bloquer sur une saisie qui ne viendra jamais
//! (`docs/j2a-spec.md` §6.3).

#[test]
fn init_echoue_immediatement_sans_terminal() {
    let exe = env!("CARGO_BIN_EXE_sidvault");
    let dir = tempfile::tempdir().unwrap();
    let sortie = std::process::Command::new(exe)
        .args([
            "--pipe",
            r"\\.\pipe\sidvault-inexistant-pour-ce-test",
            "init",
            "--keyfile-out",
        ])
        .arg(dir.path().join("k.key"))
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();

    // Le code est 3 (agent injoignable) ou 2 (usage) selon lequel des deux
    // contrôles tombe le premier ; ce qui compte est que la commande **rende
    // la main** au lieu d'attendre une saisie.
    let code = sortie.status.code().unwrap();
    assert!(code == 2 || code == 3, "code obtenu : {code}");
    assert!(!dir.path().join("k.key").exists(), "aucun fichier-clé écrit");
}
```

Ajouter `tempfile` aux `dev-dependencies` de `crates/sidvault/Cargo.toml`.

- [ ] **Step 2: Vérifier que le test échoue**

Run: `cargo test -p sidvault --test init_sans_terminal`
Expected: FAIL — la sous-commande `init` n'existe pas, `clap` sort avec le code 2 pour une raison différente. Le test passera pour la bonne raison une fois la commande écrite.

- [ ] **Step 3: Ajouter la sous-commande**

Dans `Commande` :

```rust
    /// Crée le coffre. **Chemin temporaire** : il sera verrouillé derrière un
    /// indicateur de développement dès que le kit de récupération natif
    /// existera (J2b).
    Init {
        /// Chemin où écrire le fichier-clé. **Obligatoire** : le placer à
        /// côté du coffre annulerait sa fonction de poivre, un vol de machine
        /// livrant alors les deux facteurs d'un coup.
        #[arg(long)]
        keyfile_out: std::path::PathBuf,
    },
```

- [ ] **Step 4: Écrire le traitement**

```rust
const AVERTISSEMENT_KIT: &str = "\
ATTENTION — ceci n'est pas le kit de récupération.

La clé de récupération ci-dessous ouvre votre coffre à elle seule, sans mot
de passe maître ni fichier-clé. Elle n'est JAMAIS relisible : SidVault ne la
conserve que sous forme dérivée, et aucune commande ne la réaffichera.

Transcrivez-la MAINTENANT sur un support physique, hors ligne, et rangez-le
en sécurité. Un coffre créé avec cette version ne pourra jamais recevoir son
kit imprimé rétroactivement.

Cette clé se trouve désormais dans l'historique de ce terminal : dans le
défilement de la fenêtre, dans le tampon de tout multiplexeur en cours
d'usage, et dans tout enregistrement d'écran ouvert à cet instant. Fermez
cette fenêtre dès la transcription faite.
";

fn commande_init(
    connexion: &mut AgentConnection,
    keyfile_out: std::path::PathBuf,
) -> i32 {
    if !sidvault::stdin_is_terminal() {
        eprintln!("le mot de passe maître ne se lit qu'au clavier : `init` exige un terminal");
        return exit::USAGE;
    }

    // Refuser **avant** toute saisie si la destination est déjà prise : rien
    // de plus désagréable qu'un mot de passe tapé deux fois pour rien.
    if keyfile_out.exists() {
        eprintln!("{} existe déjà : choisissez un autre chemin", keyfile_out.display());
        return exit::USAGE;
    }

    let premiere = match sidvault::read_hidden_line("Nouveau mot de passe maître : ") {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return exit::USAGE;
        }
    };
    let seconde = match sidvault::read_hidden_line("Confirmez le mot de passe maître : ") {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return exit::USAGE;
        }
    };
    // Comparaison en temps constant : `SecretText` s'en charge, là où deux
    // `String` se compareraient à court-circuit.
    let a = sidvault_proto::SecretText::new(premiere.to_string());
    let b = sidvault_proto::SecretText::new(seconde.to_string());
    if a != b {
        eprintln!("les deux saisies diffèrent : rien n'a été créé");
        return exit::USAGE;
    }
    drop(b);

    let materiel = match connexion.call(&Request::CreateVault(
        sidvault_proto::message::CreateVaultArgs { master_password: a },
    )) {
        Ok(Response::VaultCreated(m)) => m,
        Ok(Response::Error(e)) => {
            eprintln!("{e}");
            return exit::code_for(&e);
        }
        _ => {
            eprintln!("réponse inattendue de l'agent");
            return exit::USAGE;
        }
    };

    // Création exclusive : ne jamais écraser un fichier-clé existant.
    let ecriture = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&keyfile_out)
        .and_then(|mut f| std::io::Write::write_all(&mut f, materiel.keyfile.expose()));
    if let Err(e) = ecriture {
        eprintln!("fichier-clé non écrit ({e}) : la création est abandonnée");
        // Le coffre en attente sera détruit par le `Lock` ci-dessous, ou à
        // l'expiration de son minuteur propre. Rien n'a été écrit sur disque
        // côté coffre : il n'y a donc rien à annuler.
        let _ = connexion.call(&Request::Lock);
        return exit::USAGE;
    }
    println!("fichier-clé écrit : {}", keyfile_out.display());

    println!("\n{AVERTISSEMENT_KIT}");
    println!("Clé de récupération :\n\n    {}\n", materiel.recovery_key.expose());

    // Confirmation explicite tapée par l'utilisateur : aucune valeur par
    // défaut, aucun `--yes`.
    print!("Tapez « transcrite » pour confirmer la création : ");
    if std::io::Write::flush(&mut std::io::stdout()).is_err() {
        return exit::USAGE;
    }
    let mut reponse = String::new();
    if std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut reponse).is_err() {
        return exit::USAGE;
    }
    if reponse.trim() != "transcrite" {
        eprintln!("création abandonnée : rien n'a été écrit sur disque");
        let _ = connexion.call(&Request::Lock);
        return exit::USAGE;
    }

    match connexion.call(&Request::ConfirmVaultCreation) {
        Ok(Response::EntrySaved { .. }) => {
            println!("coffre créé et déverrouillé");
            exit::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("{e}");
            exit::code_for(&e)
        }
        _ => {
            eprintln!("réponse inattendue de l'agent");
            exit::USAGE
        }
    }
}
```

> **Pourquoi l'abandon envoie `Lock` plutôt que rien.** Un coffre en attente porte une clé de coffre **et** une clé de récupération résidentes ; le laisser vivre jusqu'à l'expiration de son minuteur de trois cents secondes serait accepter cinq minutes d'exposition pour une création que l'utilisateur vient d'abandonner. `Lock` depuis un client `Terminal` le détruit immédiatement, et c'est précisément la classe à laquelle cette destruction est réservée.

- [ ] **Step 5: Vérifier**

Run: `cargo test -p sidvault`
Expected: PASS, 13 tests.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/sidvault/
git commit -m "feat(cli): create a vault in two steps, with the warning it needs

CreateVault builds the vault in memory and hands back the key file and
the recovery key exactly once; nothing touches the disk until
ConfirmVaultCreation. The CLI writes the key file, prints the recovery
key, and demands a typed confirmation.

--keyfile-out is mandatory. Defaulting it beside the vault would cancel
its function as a pepper: one stolen machine would hand over both
factors at once.

The warning says plainly that this is not the recovery kit, that the key
is never readable again, and that it now sits in the terminal's
scrollback, in any multiplexer buffer and in any screen recording open
at that moment. A vault created with this version can never receive its
printed kit retroactively, and that is an accepted irreversible
consequence rather than a detail to discover later.

Abandoning at the confirmation prompt sends Lock rather than walking
away: a pending vault holds both a vault key and a recovery key in
memory, and waiting out its five-minute timer would mean accepting five
minutes of exposure for a creation the user just abandoned.

This whole path is temporary. Locking it behind an explicit development
flag is part of J2b's completion criterion, not an improvement left to
whoever implements it."
```

---

### Task 28: `sidvault-testclient` — le client de test

**Files:**
- Rewrite: `crates/sidvault-testclient/src/main.rs`

**Interfaces:**
- Consumes (tâches 25, 26) : `sidvault::pipe::{AgentConnection, CliError}`, `sidvault_proto::*`.
- Produces : le binaire `sidvault-testclient`, pilotable par un script sur son entrée standard.

**Pourquoi ce binaire existe, et pourquoi son nom est une contrainte technique.** L'agent n'attribue de classe qu'à des noms de fichier connus et codés en dur, ce qui interdit d'en faire un test d'intégration cargo : cargo place les binaires de test sous des noms suffixés d'un hachage de compilation, qui change à chaque compilation et ne peut figurer dans aucune table. C'est donc une **cible binaire nommée du workspace**, invoquée en tant que processus par les cas de test. C'est ce qui fait exister l'entrée `sidvault-testclient.exe → terminal` du manifeste de développement, sans laquelle le premier point du critère de fin est inatteignable.

**Pourquoi un script sur l'entrée standard, et non une commande par invocation.** Une déconnexion d'un client `Terminal` détruit un coffre en attente de confirmation (§3.2, §5.2). `create` puis `confirm` dans **deux processus** échoueraient donc systématiquement — la création disparaîtrait entre les deux. Le client lit une suite de verbes sur son entrée standard et les exécute **sur une seule connexion**, ce qui est aussi la façon dont un client réel se comporte.

**Le mot de passe maître arrive par l'entrée standard, et c'est exactement le mécanisme interdit au CLI.** Il est admis ici, et **seulement** ici, pour trois raisons qui doivent tenir ensemble : ce binaire n'est jamais livré ni installé, il n'existe que dans l'arbre de compilation, et il n'a jamais d'entrée dans le manifeste écrit par l'installeur de J5. **Le CLI ne doit jamais acquérir ce mécanisme**, en compensation d'un test difficile ou pour quelque autre raison : ouvrir un chemin par lequel un script pourrait alimenter l'invite du CLI reviendrait à créer exactement la convenance que le modèle de menace P2 interdit.

**Ce que ce client ne doit surtout pas devenir :** un binaire livré. Il ne figure pas dans la table des composants de `docs/design.md` §3, et c'est voulu. Le fait qu'il soit une cible binaire nommée plutôt qu'un test d'intégration ne change rien à cela : c'est une contrainte d'identité de fichier, jamais une promotion au rang de composant livrable.

**Ce que cette tâche ne fait pas :**
- Elle n'ajoute **aucun** message au protocole, et n'obtient **aucun** privilège qu'un client `Terminal` ordinaire n'aurait pas. L'agent ne peut pas le distinguer du CLI et n'a pas à le faire.
- Elle ne linke ni `sidvault-core` ni `sidvault-agent`.
- Elle n'imprime rien sur la sortie standard qui ne soit destiné à être analysé par un cas de test.

**Grammaire du script**, une commande par ligne, réponse d'une ligne `ok …` ou `err <variante>` :

| Ligne | Effet | Réponse |
|---|---|---|
| `status` | `Status` | `ok state=<état> mode=<mode> vault=<bool>` |
| `create <chemin-fichier-clé> <mot-de-passe>` | `CreateVault`, écrit le fichier-clé | `ok recovery=<base32>` |
| `confirm` | `ConfirmVaultCreation` | `ok` |
| `unlock <chemin-fichier-clé> <mot-de-passe>` | `Unlock` | `ok` |
| `lock` | `Lock` | `ok` |
| `list` | `ListEntries` | `ok n=<compte>` puis une ligne `entry <id> <titre>` par entrée |
| `add <titre> <mot-de-passe>` | `CreateEntry` | `ok id=<hex>` |
| `reveal <id>` | `RevealSecret` du mot de passe | `ok value=<valeur>` |
| `keyslots` | `ListKeyslots` | `ok n=<compte>` |

Le séparateur d'arguments est l'espace, et le dernier argument court jusqu'à la fin de la ligne : un mot de passe de test peut donc contenir des espaces, jamais de saut de ligne.

- [ ] **Step 1: Écrire le binaire**

```rust
//! Client de test de SidVault.
//!
//! Client de classe `Terminal` comme le CLI, et rien de plus : il ne linke
//! aucun moteur de rendu web, n'affiche rien, ne conserve rien, et transmet
//! directement à l'agent par le pipe. La seule chose qui le distingue du CLI
//! est **d'où lui vient le mot de passe maître** : du cas de test qui
//! l'invoque, par l'entrée standard, plutôt que d'une invite masquée
//! (`docs/j2a-spec.md` §9.1).
//!
//! **Il n'appartient pas au produit.** Il n'est jamais livré, jamais
//! installé, et n'a jamais d'entrée dans le manifeste écrit par l'installeur
//! de J5. Le mécanisme d'alimentation par l'entrée standard qu'il emploie est
//! précisément celui que le CLI n'a pas le droit d'acquérir.
//!
//! Lit une suite de verbes sur son entrée standard et les exécute **sur une
//! seule connexion** : une déconnexion détruirait un coffre en attente de
//! confirmation, si bien que `create` et `confirm` doivent tenir dans la même
//! exécution.

use std::io::{BufRead, Write};

use sidvault::pipe::AgentConnection;
use sidvault_proto::message::{
    CreateVaultArgs, EntryDraft, EntrySecretDraft, ListArgs, RevealArgs, RevealReason, UnlockArgs,
};
use sidvault_proto::response::{EntryKindWire, SecretField};
use sidvault_proto::{Request, Response, SecretBlob, SecretText};

fn main() {
    let mut args = std::env::args().skip(1);
    let mut nom_du_pipe = None;
    while let Some(mot) = args.next() {
        match mot.as_str() {
            "--pipe" => nom_du_pipe = args.next(),
            autre => {
                eprintln!("argument inconnu : {autre}");
                std::process::exit(2);
            }
        }
    }
    let Some(nom) = nom_du_pipe else {
        eprintln!("--pipe est obligatoire");
        std::process::exit(2);
    };

    let mut connexion = match AgentConnection::connect(&nom) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(3);
        }
    };
    if let Err(e) = connexion.hello() {
        eprintln!("{e}");
        std::process::exit(3);
    }

    let entree = std::io::stdin();
    for ligne in entree.lock().lines() {
        let ligne = match ligne {
            Ok(l) => l,
            Err(_) => break,
        };
        let ligne = ligne.trim_end();
        if ligne.is_empty() {
            continue;
        }
        if !executer(&mut connexion, ligne) {
            std::process::exit(1);
        }
    }
}

/// Exécute une ligne. Rend `false` si le cas de test doit s'arrêter.
fn executer(connexion: &mut AgentConnection, ligne: &str) -> bool {
    let (verbe, reste) = match ligne.split_once(' ') {
        Some((v, r)) => (v, r),
        None => (ligne, ""),
    };

    let requete = match verbe {
        "status" => Request::Status,
        "lock" => Request::Lock,
        "list" => Request::ListEntries(ListArgs { folder: None, tag: None, search: None }),
        "keyslots" => Request::ListKeyslots,

        "create" => {
            let Some((chemin, mot_de_passe)) = reste.split_once(' ') else {
                return echec("create exige un chemin et un mot de passe");
            };
            // Le fichier-clé sera écrit après la réponse : on retient le
            // chemin.
            return creer(connexion, chemin, mot_de_passe);
        }
        "confirm" => Request::ConfirmVaultCreation,

        "unlock" => {
            let Some((chemin, mot_de_passe)) = reste.split_once(' ') else {
                return echec("unlock exige un chemin et un mot de passe");
            };
            // Le fichier-clé est lu par le client, **pour son propre
            // compte** : le chemin ne traverse jamais le pipe.
            let octets = match std::fs::read(chemin) {
                Ok(o) => o,
                Err(e) => return echec(&format!("fichier-clé illisible : {e}")),
            };
            Request::Unlock(UnlockArgs {
                master_password: SecretText::new(mot_de_passe.to_owned()),
                keyfile: Some(SecretBlob::new(octets)),
            })
        }

        "add" => {
            let Some((titre, mot_de_passe)) = reste.split_once(' ') else {
                return echec("add exige un titre et un mot de passe");
            };
            Request::CreateEntry(EntryDraft {
                id: None,
                kind: EntryKindWire::Login,
                title: titre.to_owned(),
                username: None,
                urls: vec![],
                folder: None,
                tags: vec![],
                secret: EntrySecretDraft {
                    password: Some(SecretText::new(mot_de_passe.to_owned())),
                    note: None,
                    totp: None,
                },
            })
        }

        "reveal" => Request::RevealSecret(RevealArgs {
            id: reste.to_owned(),
            field: SecretField::Password,
            reason: RevealReason::ManualFallback,
            origin: None,
        }),

        autre => return echec(&format!("verbe inconnu : {autre}")),
    };

    repondre(connexion, requete)
}

fn creer(connexion: &mut AgentConnection, chemin: &str, mot_de_passe: &str) -> bool {
    let requete = Request::CreateVault(CreateVaultArgs {
        master_password: SecretText::new(mot_de_passe.to_owned()),
    });
    match connexion.call(&requete) {
        Ok(Response::VaultCreated(materiel)) => {
            if let Err(e) = std::fs::write(chemin, materiel.keyfile.expose()) {
                return echec(&format!("fichier-clé non écrit : {e}"));
            }
            imprimer(&format!("ok recovery={}", materiel.recovery_key.expose()));
            true
        }
        Ok(Response::Error(e)) => echec_protocole(&e),
        Ok(_) => echec("réponse inattendue"),
        Err(e) => echec(&format!("{e}")),
    }
}

fn repondre(connexion: &mut AgentConnection, requete: Request) -> bool {
    match connexion.call(&requete) {
        Ok(Response::Ok) | Ok(Response::Unlocked) => imprimer_ok(),
        Ok(Response::EntrySaved { id }) => {
            imprimer(&format!("ok id={id}"));
            true
        }
        Ok(Response::Status(info)) => {
            imprimer(&format!(
                "ok state={} mode={:?} vault={}",
                info.state, info.manifest_mode, info.vault_present
            ));
            true
        }
        Ok(Response::Entries(entrees)) => {
            imprimer(&format!("ok n={}", entrees.len()));
            for e in &entrees {
                imprimer(&format!("entry {} {}", e.id, e.title));
            }
            true
        }
        Ok(Response::Keyslots(keyslots)) => {
            imprimer(&format!("ok n={}", keyslots.len()));
            true
        }
        Ok(Response::Secret(secret)) => {
            imprimer(&format!("ok value={}", secret.value.expose()));
            true
        }
        Ok(Response::Generated(valeur)) => {
            imprimer(&format!("ok value={}", valeur.expose()));
            true
        }
        Ok(Response::Hello(_)) | Ok(Response::VaultCreated(_)) => echec("réponse inattendue"),
        Ok(Response::Error(e)) => echec_protocole(&e),
        Err(e) => echec(&format!("{e}")),
    }
}

fn imprimer(ligne: &str) {
    println!("{ligne}");
    let _ = std::io::stdout().flush();
}

fn imprimer_ok() -> bool {
    imprimer("ok");
    true
}

/// Une erreur métier n'arrête pas le script : le cas de test l'observe.
fn echec_protocole(erreur: &sidvault_proto::ErrorKind) -> bool {
    imprimer(&format!("err {erreur:?}"));
    true
}

/// Une erreur de transport ou d'usage arrête le script.
fn echec(message: &str) -> bool {
    imprimer(&format!("err {message}"));
    false
}
```

- [ ] **Step 2: Vérifier**

Run: `cargo build --workspace`
Expected: succès, et `target/debug/sidvault-testclient.exe` existe.

Run: `cargo run -p sidvault-testclient -- --pipe "\\\\.\\pipe\\inexistant" < NUL`
Expected: code de sortie 3, message d'agent injoignable.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 3: Commit**

```bash
git add crates/sidvault-testclient/
git commit -m "test: add the scripted Terminal-class test client

The agent grants a trust class only to hard-coded file names, so this
cannot be a cargo integration test: cargo suffixes those binaries with a
build hash that changes every compilation. It is a named binary target,
invoked as a process by the test cases, and that is what makes the
sidvault-testclient.exe entry in the development manifest exist.

It reads verbs from stdin and runs them on one connection. Two processes
would not work: a Terminal-class disconnection destroys a vault pending
confirmation, so create and confirm have to happen inside one run.

The master password arrives on stdin, which is exactly the mechanism the
CLI is forbidden to have. It is allowed here and only here because this
binary is never shipped, never installed, and never appears in the
manifest an installer writes. The CLI must not acquire it, in
compensation for a difficult test or for any other reason.

It gains no message and no privilege an ordinary Terminal client lacks.
The agent cannot tell it from the CLI and does not need to."
```

---

### Task 29: tests de bout en bout et rejet de l'imposteur

**Files:**
- Create: `crates/sidvault-agent/tests/harness/mod.rs`
- Create: `crates/sidvault-agent/tests/end_to_end.rs`
- Create: `crates/sidvault-agent/tests/impostor.rs`

**Interfaces:**
- Consumes : les quatre binaires compilés.
- Produces : `harness::{repertoire_de_sortie, AgentDeTest, script}`.

**Comment les tests trouvent les binaires.** Un test d'intégration cargo s'exécute depuis `target\debug\deps\` : son parent est `target\debug\`, où vivent les quatre exécutables du projet — et qui est **exactement** la racine de confiance que l'agent retient au démarrage en mode développement. Les tests ne codent donc aucun chemin en dur et n'utilisent pas `CARGO_BIN_EXE_*`, qui n'est défini que pour les binaires du paquet courant.

**Ce que cette tâche ne fait pas :**
- Elle n'injecte **aucune** panne : les quatre processus sont séparés, et la panne injectée est déjà couverte, dans le processus, par le test P7 de la tâche 13. La terminaison brutale réelle est la tâche 31.
- Elle ne pilote **jamais** l'invite masquée du CLI. Le CLI n'est exercé ici que sur ses commandes sans saisie ; l'invite fait l'objet de la procédure manuelle de la tâche 32.
- Elle ne fabrique **pas** un faux manifeste. La racine de confiance et le manifeste sont ceux que l'agent retient réellement au démarrage, jamais une constante recopiée dans le test.
- Elle ne simule **rien** de la vérification d'empreinte : elle lance de vrais processus imposteurs et vérifie qu'un vrai serveur les rejette. Simuler ce contrôle reviendrait à asserter contre soi-même.

- [ ] **Step 1: Écrire le harnais**

`crates/sidvault-agent/tests/harness/mod.rs` :

```rust
//! Harnais commun aux tests de bout en bout.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

/// Répertoire de sortie de cargo, qui est aussi la racine de confiance que
/// l'agent retient au démarrage en mode développement.
pub fn repertoire_de_sortie() -> PathBuf {
    let mut chemin = std::env::current_exe().expect("chemin du binaire de test");
    chemin.pop(); // deps/
    chemin.pop(); // debug/ ou release/
    chemin
}

/// Chemin d'un exécutable du projet.
pub fn binaire(nom: &str) -> PathBuf {
    repertoire_de_sortie().join(format!("{nom}.exe"))
}

/// Agent lancé pour un test, arrêté à la destruction.
pub struct AgentDeTest {
    processus: Child,
    /// Nom du pipe servi.
    pub pipe: String,
    /// Racine du coffre, dans un répertoire temporaire.
    pub racine: tempfile::TempDir,
}

impl AgentDeTest {
    /// Démarre un agent isolé : sa propre racine de coffre, son propre nom de
    /// pipe et de mutex, des paramètres Argon2id fixes.
    pub fn demarrer(etiquette: &str) -> Self {
        let racine = tempfile::tempdir().expect("répertoire temporaire");
        // Une racine installée qui n'existe pas : le mode développement est
        // choisi par l'agent lui-même, jamais imposé par un drapeau.
        let installee = racine.path().join("aucune-installation");

        let processus = Command::new(binaire("sidvault-agent"))
            .arg("--vault-root")
            .arg(racine.path())
            .arg("--instance-tag")
            .arg(etiquette)
            .arg("--installed-root")
            .arg(&installee)
            .arg("--argon2-fixed")
            .arg("8192,1,1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("agent démarré");

        let sid = sid_courant();
        let pipe = format!(r"\\.\pipe\sidvault-{sid}-{etiquette}");
        let agent = Self { processus, pipe, racine };
        agent.attendre_le_pipe();
        agent
    }

    /// Attend que le pipe accepte une connexion, ou échoue le test.
    fn attendre_le_pipe(&self) {
        for _ in 0..200 {
            if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.pipe)
                .is_ok()
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("le pipe {} n'est jamais devenu disponible", self.pipe);
    }

    /// Exécute un script par le client de test et rend ses lignes de sortie.
    pub fn script(&self, lignes: &[&str]) -> Vec<String> {
        let mut enfant = Command::new(binaire("sidvault-testclient"))
            .arg("--pipe")
            .arg(&self.pipe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("client de test démarré");

        {
            let entree = enfant.stdin.as_mut().expect("entrée standard");
            for ligne in lignes {
                writeln!(entree, "{ligne}").expect("écriture du script");
            }
        }
        let sortie = enfant.wait_with_output().expect("client de test terminé");
        assert!(
            sortie.status.success(),
            "le client de test a échoué : {}",
            String::from_utf8_lossy(&sortie.stdout)
        );
        BufReader::new(sortie.stdout.as_slice())
            .lines()
            .map(|l| l.expect("ligne de sortie"))
            .collect()
    }

    /// Lance le vrai CLI et rend `(code de sortie, sortie standard)`.
    pub fn cli(&self, args: &[&str]) -> (i32, String) {
        let sortie = Command::new(binaire("sidvault"))
            .arg("--pipe")
            .arg(&self.pipe)
            .args(args)
            .output()
            .expect("CLI exécuté");
        (
            sortie.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&sortie.stdout).into_owned(),
        )
    }
}

impl Drop for AgentDeTest {
    fn drop(&mut self) {
        let _ = self.processus.kill();
        let _ = self.processus.wait();
    }
}

/// SID de l'utilisateur courant, obtenu par le CLI plutôt que réimplémenté
/// une troisième fois : le test emprunte le même calcul que le client réel.
fn sid_courant() -> String {
    // `whoami /user` rend le SID sans dépendance ni `unsafe` dans le test.
    let sortie = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("whoami");
    let texte = String::from_utf8_lossy(&sortie.stdout);
    texte
        .rsplit(',')
        .next()
        .expect("champ SID")
        .trim()
        .trim_matches('"')
        .to_owned()
}
```

- [ ] **Step 2: Écrire le scénario de bout en bout**

`crates/sidvault-agent/tests/end_to_end.rs` :

```rust
//! Scénario de bout en bout, piloté par `sidvault-testclient`
//! (`docs/j2a-spec.md` §9.1, §9.2).
//!
//! Agent réel démarré verrouillé, vrai named pipe, manifeste réel,
//! autorisation réelle, coffre réel. Le mot de passe maître vient du cas de
//! test ; tout le reste est exercé sans concession.

mod harness;

use harness::AgentDeTest;

const MDP: &str = "un mot de passe maitre de test assez long";

#[test]
fn le_cycle_complet_traverse_l_agent_reel() {
    let agent = AgentDeTest::demarrer("e2e");
    let fichier_cle = agent.racine.path().join("test.keyfile");
    let chemin = fichier_cle.display().to_string();

    // L'agent démarre **sans coffre** : aucun chemin de démarrage ne
    // restaure un état déverrouillé.
    let lignes = agent.script(&["status"]);
    assert!(lignes[0].contains("state=aucun coffre"), "{:?}", lignes);

    // Création, confirmation, écriture, listage, révélation, verrouillage —
    // sur une seule connexion, parce qu'une déconnexion détruirait le coffre
    // en attente.
    let lignes = agent.script(&[
        &format!("create {chemin} {MDP}"),
        "status",
        "confirm",
        "status",
        &format!("add Banque mot-de-passe-de-la-banque"),
        "list",
        "keyslots",
        "lock",
        "status",
    ]);

    assert!(lignes[0].starts_with("ok recovery="), "{:?}", lignes);
    assert!(
        !lignes[0]["ok recovery=".len()..].trim().is_empty(),
        "clé de récupération vide"
    );
    assert!(lignes[1].contains("state=création en attente"), "{:?}", lignes);
    assert_eq!(lignes[2], "ok", "confirmation : {:?}", lignes);
    assert!(lignes[3].contains("state=déverrouillé"), "{:?}", lignes);
    assert!(lignes[4].starts_with("ok id="), "{:?}", lignes);
    assert!(lignes[5].starts_with("ok n=1"), "{:?}", lignes);
    let id = lignes[6]
        .strip_prefix("entry ")
        .and_then(|r| r.split_once(' '))
        .map(|(id, _)| id.to_owned())
        .expect("identifiant listé");
    assert!(lignes[7].starts_with("ok n=2"), "deux keyslots : {:?}", lignes);
    assert_eq!(lignes[8], "ok", "verrouillage : {:?}", lignes);
    assert!(lignes[9].contains("state=verrouillé"), "{:?}", lignes);

    // Le fichier-clé a bien été écrit par le client, sur le chemin qu'il a
    // choisi — l'agent ne l'a jamais vu.
    assert_eq!(std::fs::read(&fichier_cle).unwrap().len(), 32);

    // Le coffre existe sur disque et n'est pas lisible en clair.
    let octets = std::fs::read(agent.racine.path().join("vault.svault")).unwrap();
    assert!(
        !octets.windows(24).any(|f| f == b"mot-de-passe-de-la-banqu"),
        "un secret est en clair dans le fichier"
    );

    // Déverrouillage par mot de passe **et** fichier-clé, puis révélation
    // nominative.
    let lignes = agent.script(&[
        &format!("unlock {chemin} {MDP}"),
        &format!("reveal {id}"),
    ]);
    assert_eq!(lignes[0], "ok", "déverrouillage : {:?}", lignes);
    assert_eq!(lignes[1], "ok value=mot-de-passe-de-la-banque", "{:?}", lignes);

    // Un mauvais mot de passe est refusé, sans dire lequel des deux facteurs
    // est en cause.
    let lignes = agent.script(&["lock", &format!("unlock {chemin} mauvais")]);
    assert_eq!(lignes[0], "ok");
    assert_eq!(lignes[1], "err InvalidCredentials", "{:?}", lignes);
}

#[test]
fn le_vrai_cli_se_connecte_au_meme_pipe_et_sert_ses_commandes_sans_saisie() {
    // C'est ce qui vérifie le câblage réel entre deux binaires compilés
    // séparément, que le client de test seul ne prouverait pas — y compris le
    // fait que les deux calculent le même nom de pipe.
    let agent = AgentDeTest::demarrer("cli");
    let fichier_cle = agent.racine.path().join("test.keyfile");
    let chemin = fichier_cle.display().to_string();

    let lignes = agent.script(&[&format!("create {chemin} {MDP}"), "confirm"]);
    assert!(lignes[0].starts_with("ok recovery="));
    assert_eq!(lignes[1], "ok");

    for (args, attendu) in [
        (vec!["status"], "déverrouillé"),
        (vec!["list"], ""),
        (vec!["keyslot", "list"], "mot de passe + fichier-clé"),
        (vec!["generate", "password", "--print"], ""),
    ] {
        let (code, sortie) = agent.cli(&args);
        assert_eq!(code, 0, "`sidvault {args:?}` a rendu {code} : {sortie}");
        assert!(sortie.contains(attendu), "`sidvault {args:?}` : {sortie}");
    }

    // Le CLI est bien accepté en classe `Terminal` : `keyslot list` est ouvert
    // à toutes les classes, mais `status` rapporte le mode du manifeste, et le
    // JSON doit rester analysable.
    let (code, sortie) = agent.cli(&["status", "--json"]);
    assert_eq!(code, 0);
    assert!(sortie.contains("\"manifest_mode\":\"development\""), "{sortie}");
}

#[test]
fn un_second_agent_quitte_immediatement() {
    let _premier = AgentDeTest::demarrer("unique");
    // Le même mutex : le second processus doit quitter avec le code 0, sans
    // ouvrir le pipe et sans rien écrire.
    let racine = tempfile::tempdir().unwrap();
    let sortie = std::process::Command::new(harness::binaire("sidvault-agent"))
        .arg("--vault-root")
        .arg(racine.path())
        .arg("--instance-tag")
        .arg("unique")
        .arg("--installed-root")
        .arg(racine.path().join("aucune"))
        .output()
        .expect("second agent");
    assert_eq!(sortie.status.code(), Some(0));
    assert!(!racine.path().join("vault.svault").exists());
}
```

- [ ] **Step 3: Écrire le rejet de l'imposteur**

`crates/sidvault-agent/tests/impostor.rs` :

```rust
//! P14 : les quatre combinaisons (chemin sous la racine de confiance) ×
//! (empreinte présente au manifeste), avec de **vrais** processus.
//!
//! La racine est celle que l'agent retient au démarrage — le répertoire de
//! sortie de cargo — et non une constante `%ProgramFiles%` codée dans le
//! test.

mod harness;

use harness::{binaire, repertoire_de_sortie, AgentDeTest};

/// Copie un binaire en lui ajoutant un octet : même code, **empreinte
/// différente**. Un octet en fin de fichier PE est une donnée de surcharge
/// ignorée au chargement, si bien que la copie s'exécute toujours.
fn copie_modifiee(source: &std::path::Path, destination: &std::path::Path) {
    let mut octets = std::fs::read(source).expect("lecture du binaire source");
    octets.push(0);
    std::fs::write(destination, octets).expect("écriture de la copie");
}

fn tenter_une_connexion(exe: &std::path::Path, pipe: &str) -> std::process::Output {
    let mut enfant = std::process::Command::new(exe)
        .arg("--pipe")
        .arg(pipe)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("imposteur démarré");
    {
        use std::io::Write;
        let entree = enfant.stdin.as_mut().expect("entrée standard");
        let _ = writeln!(entree, "status");
    }
    enfant.wait_with_output().expect("imposteur terminé")
}

#[test]
fn seule_la_combinaison_chemin_et_empreinte_valides_est_acceptee() {
    let agent = AgentDeTest::demarrer("imposteur");
    let vrai = binaire("sidvault-testclient");

    // (sous la racine, empreinte présente) — le seul cas accepté.
    let sortie = tenter_une_connexion(&vrai, &agent.pipe);
    assert!(
        sortie.status.success(),
        "le vrai client de test doit être accepté : {}",
        String::from_utf8_lossy(&sortie.stderr)
    );

    // (sous la racine, empreinte absente) — nom de la forme que cargo dépose
    // réellement dans ce répertoire à chaque compilation, et octets
    // différents de tout binaire connu. Ce cas n'existera plus en mode
    // installé, où la racine n'est pas inscriptible.
    let interne = repertoire_de_sortie().join("sidvault_core-3f2a91c4e0b7d5a8.exe");
    copie_modifiee(&vrai, &interne);
    let sortie = tenter_une_connexion(&interne, &agent.pipe);
    assert!(
        !sortie.status.success(),
        "un binaire inconnu dans la racine doit être rejeté"
    );

    // (hors de la racine, empreinte présente) — mêmes octets que le vrai
    // client, ailleurs. C'est ce cas que la canonisation du chemin protège.
    let dehors = tempfile::tempdir().unwrap();
    let copie_fidele = dehors.path().join("sidvault-testclient.exe");
    std::fs::copy(&vrai, &copie_fidele).expect("copie fidèle");
    let sortie = tenter_une_connexion(&copie_fidele, &agent.pipe);
    assert!(
        !sortie.status.success(),
        "un binaire hors racine doit être rejeté même avec une empreinte connue"
    );

    // (hors de la racine, empreinte absente) — les deux contrôles échouent.
    let etranger = dehors.path().join("etranger.exe");
    copie_modifiee(&vrai, &etranger);
    let sortie = tenter_une_connexion(&etranger, &agent.pipe);
    assert!(!sortie.status.success(), "un binaire étranger doit être rejeté");

    // Nettoyage : ce fichier vit dans le répertoire de sortie de cargo, pas
    // dans un temporaire.
    let _ = std::fs::remove_file(&interne);
}
```

- [ ] **Step 3 bis: Écrire P19 — la classe attribuée est exactement celle du manifeste**

Ces deux tests écrivent dans une racine de confiance **privée**, jamais dans le répertoire de sortie de cargo : le second y produit délibérément un manifeste contradictoire, ce qui ferait refuser de démarrer tout autre agent lancé au même moment par un test voisin. Ajouter à `crates/sidvault-agent/tests/impostor.rs` :

```rust
/// Prépare une racine de confiance privée : une copie de l'agent, plus les
/// binaires clients demandés. Rend le chemin de l'agent copié.
fn racine_privee(
    dir: &std::path::Path,
    clients: &[(&str, bool)],
) -> std::path::PathBuf {
    let agent = dir.join("sidvault-agent.exe");
    std::fs::copy(binaire("sidvault-agent"), &agent).expect("copie de l'agent");
    for (nom, modifier) in clients {
        let destination = dir.join(nom);
        if *modifier {
            copie_modifiee(&binaire("sidvault-testclient"), &destination);
        } else {
            std::fs::copy(binaire("sidvault-testclient"), &destination).expect("copie du client");
        }
    }
    agent
}

#[test]
fn p19_chaque_classe_est_celle_que_le_manifeste_associe_a_l_empreinte() {
    let dir = tempfile::tempdir().unwrap();
    // Trois noms connus, **trois empreintes distinctes** : l'octet ajouté
    // suffit à les séparer, et chacun reçoit donc sa propre classe.
    let agent_exe = racine_privee(
        dir.path(),
        &[
            ("sidvault.exe", true),
            ("sidvault-ui.exe", true),
            ("sidvault-proxy.exe", true),
        ],
    );

    let racine_coffre = tempfile::tempdir().unwrap();
    let etiquette = "p19-classes";
    let mut agent = std::process::Command::new(&agent_exe)
        .arg("--vault-root")
        .arg(racine_coffre.path())
        .arg("--instance-tag")
        .arg(etiquette)
        .arg("--installed-root")
        .arg(racine_coffre.path().join("aucune"))
        .arg("--argon2-fixed")
        .arg("8192,1,1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("agent privé démarré");

    let pipe = attendre_le_pipe(etiquette);

    // `Unlock` est réservé à `Terminal` : la réponse départage les trois
    // classes sans qu'aucun message ne porte de classe.
    for (nom, attendu_autorise) in [
        ("sidvault.exe", true),
        ("sidvault-ui.exe", false),
        ("sidvault-proxy.exe", false),
    ] {
        let sortie = tenter_une_connexion_avec(
            &dir.path().join(nom),
            &pipe,
            "unlock chemin-inexistant mot-de-passe",
        );
        let texte = String::from_utf8_lossy(&sortie.stdout);
        if attendu_autorise {
            // Refusé pour une raison **métier** — le fichier-clé n'existe
            // pas — jamais pour une raison de classe.
            assert!(
                !texte.contains("ClientNotAllowed"),
                "{nom} devrait être de classe Terminal : {texte}"
            );
        } else {
            assert!(
                texte.contains("ClientNotAllowed"),
                "{nom} ne devrait pas être de classe Terminal : {texte}"
            );
        }
    }

    let _ = agent.kill();
    let _ = agent.wait();
}

#[test]
fn p19_un_manifeste_contradictoire_fait_refuser_le_demarrage() {
    let dir = tempfile::tempdir().unwrap();
    // Deux noms connus de classes **différentes**, aux octets **identiques** :
    // une même empreinte pour deux classes. L'agent doit refuser de démarrer
    // plutôt que d'en choisir une.
    let agent_exe = racine_privee(
        dir.path(),
        &[("sidvault.exe", false), ("sidvault-ui.exe", false)],
    );

    let racine_coffre = tempfile::tempdir().unwrap();
    let sortie = std::process::Command::new(&agent_exe)
        .arg("--vault-root")
        .arg(racine_coffre.path())
        .arg("--instance-tag")
        .arg("p19-contradiction")
        .arg("--installed-root")
        .arg(racine_coffre.path().join("aucune"))
        .output()
        .expect("agent privé");

    assert_ne!(
        sortie.status.code(),
        Some(0),
        "l'agent doit refuser de démarrer sur un manifeste contradictoire"
    );
    assert!(!racine_coffre.path().join("vault.svault").exists());
}

/// Attend le pipe d'un agent lancé à la main.
fn attendre_le_pipe(etiquette: &str) -> String {
    let sortie = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("whoami");
    let texte = String::from_utf8_lossy(&sortie.stdout);
    let sid = texte
        .rsplit(',')
        .next()
        .expect("champ SID")
        .trim()
        .trim_matches('"')
        .to_owned();
    let pipe = format!(r"\\.\pipe\sidvault-{sid}-{etiquette}");
    for _ in 0..200 {
        if std::fs::OpenOptions::new().read(true).write(true).open(&pipe).is_ok() {
            return pipe;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("le pipe {pipe} n'est jamais devenu disponible");
}

/// Comme `tenter_une_connexion`, avec une ligne de script choisie.
fn tenter_une_connexion_avec(
    exe: &std::path::Path,
    pipe: &str,
    ligne: &str,
) -> std::process::Output {
    let mut enfant = std::process::Command::new(exe)
        .arg("--pipe")
        .arg(pipe)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("client démarré");
    {
        use std::io::Write;
        let entree = enfant.stdin.as_mut().expect("entrée standard");
        let _ = writeln!(entree, "{ligne}");
    }
    enfant.wait_with_output().expect("client terminé")
}
```

> **Pourquoi `Unlock` sert de révélateur de classe.** Aucun message ne porte de classe et aucune réponse ne la nomme : la seule façon de l'observer est d'envoyer un message dont l'autorisation en dépend. `Unlock` est réservé à `Terminal`, donc `ClientNotAllowed` ou son absence départage exactement les trois classes. Pour le client `Terminal`, le refus attendu est **métier** — le fichier-clé nommé n'existe pas — et surtout pas `ClientNotAllowed` : c'est cette distinction que le test vérifie, pas un simple succès.

> **Pourquoi l'imposteur « sous la racine » doit avoir des octets différents.** Le manifeste est une correspondance **empreinte → classe**, et l'empreinte seule décide : une copie exacte du client de test, même renommée, porterait la même empreinte et serait donc acceptée — c'est le comportement voulu, pas un défaut. Ce que le test doit exercer est le cas réel : un exécutable de test que cargo vient de compiler, dont le nom n'est pas reconnu **et** dont les octets ne figurent pas au manifeste. L'octet ajouté produit exactement cela.

- [ ] **Step 4: Vérifier**

Run: `cargo build --workspace`
Expected: succès — les tests lancent les binaires, ils doivent donc exister.

Run: `cargo test -p sidvault-agent --test end_to_end`
Expected: PASS, 3 tests.

Run: `cargo test -p sidvault-agent --test impostor`
Expected: PASS, 3 tests.

Run: `cargo test --workspace`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sidvault-agent/tests/
git commit -m "test: drive the whole agent end to end and reject impostors

The scenario runs a real agent started locked, a real named pipe, the
real development manifest, real authorisation and a real vault file:
creation with confirmation, unlock by password and key file, listing,
nominative reveal, manual lock. The test client feeds the master
password; nothing else is conceded.

The real CLI then connects to the same pipe and runs the commands that
need no password entry. That is what verifies the wiring between two
separately compiled binaries — including that both compute the same pipe
name from the SID, which the test client alone would not prove.

Impostor rejection covers all four combinations of path-under-root and
fingerprint-in-manifest with real processes. The in-root impostor
carries a cargo-style hash-suffixed name and a modified byte, because
the manifest maps fingerprint to class: an exact copy would be accepted
by design, and the case worth testing is the one that actually occurs in
that directory on every build.

Two further tests copy the agent into a private trust root to prove the
fingerprint-to-class mapping for all three classes, and that two names
of different classes sharing one fingerprint make the agent refuse to
start. They use a private directory rather than cargo's output
directory: the second one deliberately builds a contradictory manifest,
which would stop any neighbouring test's agent from starting.

Tests locate binaries from the test executable's own parent directory,
which is also the trust root the agent picks at startup. No path is
hard-coded and no fake manifest is fabricated."
```

---

### Task 30: propriétés croisées, observées sur le fil

**Files:**
- Create: `crates/sidvault-agent/tests/wire/mod.rs`
- Create: `crates/sidvault-agent/tests/properties_wire.rs`

**Interfaces:**
- Consumes : `spawn_actor`, `AgentOptions`, `AgentHandle`, `serve_connection`, `ConnectionContext`, `Command`, `VaultStore`, `VaultPaths`, `Journal`, `TestClock`, `FixedProfile`, `fs::win32::Win32Fs`, `AgentConfig`, `LockEvent`, et `sidvault_proto::*`.
- Produces : `wire::ConnexionDeTest` — `nouvelle(class: TrustClass) -> Self`, `avec_agent(agent: &AgentPartage, class: TrustClass) -> Self`, `appel(&mut self, Request) -> Response`, `envoyer_brut(&mut self, &[u8])`, `recevoir(&mut self) -> Option<Frame>`.

**Pourquoi ces propriétés sont ici et non dans les modules.** Elles portent sur ce qui est **observable sur le fil**, pas sur ce qui compile. Vérifier qu'une révélation est refusée en état verrouillé « parce que ça compile » est une garantie réelle mais ne dit rien du contrat observable : il faut en plus envoyer les octets et vérifier la réponse reçue (§8.1). Ces tests emploient un flux en mémoire plutôt qu'un vrai pipe, parce que la classe de confiance est un paramètre de la connexion et que la vérification d'empreinte, elle, a ses propres tests avec de vrais processus (tâche 29).

**Ce que cette tâche ne fait pas :**
- Elle n'échantillonne **rien** là où le domaine est fini : vingt-et-un messages × trois classes, et cinq états, sont énumérés exhaustivement.
- Elle ne vérifie **aucune** invariance de latence. Les réponses « coffre absent », « coffre verrouillé » et « identifiants refusés » ne doivent jamais différer par leur **contenu** — P3 le couvre — mais ce plan n'affirme pas qu'elles ne diffèrent jamais par leur temps de réponse : une mesure de latence en intégration continue partagée est bruitée au point d'être inexploitable comme preuve. Limite assumée, pas travail restant caché.

- [ ] **Step 1: Écrire le harnais de flux**

`crates/sidvault-agent/tests/wire/mod.rs` :

```rust
//! Connexion de test sur flux en mémoire.

use std::sync::Arc;

use sidvault_agent::clock::TestClock;
use sidvault_agent::config::AgentConfig;
use sidvault_agent::dispatch::{serve_connection, ConnectionContext};
use sidvault_agent::journal::Journal;
use sidvault_agent::kdf::FixedProfile;
use sidvault_agent::paths::VaultPaths;
use sidvault_agent::store::VaultStore;
use sidvault_agent::{spawn_actor, AgentHandle, AgentOptions};
use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_proto::codec::{encode_frame, Frame, FrameDecoder};
use sidvault_proto::message::HelloArgs;
use sidvault_proto::{Request, Response, TrustClass, PROTOCOL_VERSION};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Paramètres de dérivation volontairement faibles : ces tests exercent des
/// décisions d'autorisation, jamais la solidité d'Argon2id.
pub fn params() -> Argon2Params {
    Argon2Params { m_kib: 8192, t: 1, p: 1 }
}

/// Agent partagé par plusieurs connexions de classes différentes.
pub struct AgentPartage {
    /// Poignées de l'acteur.
    pub handle: AgentHandle,
    /// Racine du coffre.
    pub racine: tempfile::TempDir,
    /// Journal, conservé vivant.
    pub journal: Arc<Journal>,
}

impl AgentPartage {
    /// Démarre un agent sans coffre.
    pub fn nouveau() -> Self {
        let racine = tempfile::tempdir().expect("répertoire temporaire");
        let horloge = Arc::new(TestClock::new(1_787_048_130_000));
        let (journal, _) = Journal::captured(horloge.clone());
        let journal = Arc::new(journal);
        let magasin = VaultStore::new(
            Arc::new(sidvault_agent::fs::win32::Win32Fs),
            VaultPaths::new(racine.path().to_path_buf()),
            horloge.clone(),
            journal.clone(),
        );
        let handle = spawn_actor(AgentOptions {
            store: magasin,
            config: AgentConfig::default(),
            kdf: Arc::new(FixedProfile(params())),
            clock: horloge,
            journal: journal.clone(),
            manifest_mode: sidvault_proto::ManifestMode::Development,
        });
        Self { handle, racine, journal }
    }
}

/// Connexion cliente sur flux en mémoire.
pub struct ConnexionDeTest {
    flux: tokio::io::DuplexStream,
    decodeur: FrameDecoder,
    suivant: u64,
    _lock_events: tokio::sync::mpsc::Receiver<sidvault_agent::LockEvent>,
}

impl ConnexionDeTest {
    /// Ouvre une connexion de la classe donnée sur l'agent donné.
    pub fn avec_agent(agent: &AgentPartage, class: TrustClass) -> Self {
        let (client, serveur) = tokio::io::duplex(1 << 20);
        let (lock_events, lock_events_rx) = tokio::sync::mpsc::channel(64);

        // Les événements de verrouillage émis par le dispatch — une
        // déconnexion — sont observés par ce test, non transmis à l'acteur :
        // chaque test décide s'il veut les injecter.
        tokio::spawn(serve_connection(
            serveur,
            ConnectionContext {
                class,
                commands: agent.handle.commands.clone(),
                events: agent.handle.states.clone(),
                lock_events,
                journal: agent.journal.clone(),
            },
        ));

        Self {
            flux: client,
            decodeur: FrameDecoder::new(),
            suivant: 1,
            _lock_events: lock_events_rx,
        }
    }

    /// Envoie une requête et rend la réponse corrélée.
    pub async fn appel(&mut self, requete: Request) -> Response {
        let id = self.suivant;
        self.suivant += 1;
        let trame = encode_frame(id, &requete.encode().expect("encodage")).expect("trame");
        self.flux.write_all(&trame).await.expect("écriture");
        loop {
            let recue = self.recevoir().await.expect("réponse attendue");
            if recue.correlation_id == 0 {
                continue;
            }
            assert_eq!(recue.correlation_id, id, "réponse mal corrélée");
            return Response::decode(&recue.body).expect("décodage de la réponse");
        }
    }

    /// Envoie des octets bruts.
    pub async fn envoyer_brut(&mut self, octets: &[u8]) {
        self.flux.write_all(octets).await.expect("écriture");
    }

    /// Rend la prochaine trame, ou `None` si la connexion s'est fermée.
    pub async fn recevoir(&mut self) -> Option<Frame> {
        loop {
            if let Ok(Some(trame)) = self.decodeur.next_frame() {
                return Some(trame);
            }
            let mut tampon = [0u8; 8192];
            match self.flux.read(&mut tampon).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.decodeur.push(&tampon[..n]),
            }
        }
    }

    /// Poignée de main obligatoire.
    pub async fn poignee_de_main(&mut self) {
        let reponse = self
            .appel(Request::Hello(HelloArgs { protocol_version: PROTOCOL_VERSION }))
            .await;
        assert!(matches!(reponse, Response::Hello(_)), "poignée refusée : {reponse:?}");
    }
}
```

- [ ] **Step 2: Écrire les propriétés**

`crates/sidvault-agent/tests/properties_wire.rs` :

```rust
//! Propriétés observées sur le fil (`docs/j2a-spec.md` §8.2).

mod wire;

use sidvault_agent::LockEvent;
use sidvault_proto::message::{
    AddKeyslotArgs, BrowserOrigin, ChangeMasterPasswordArgs, CopyArgs, CreateVaultArgs, DeleteArgs,
    EntryDraft, EntrySecretDraft, GeneratePassphraseArgs, GeneratePasswordArgs, HelloArgs,
    ListArgs, RemoveKeyslotArgs, RevealArgs, RevealReason, TotpArgs, UnlockArgs,
};
use sidvault_proto::policy::{is_allowed, required_state, RequiredState};
use sidvault_proto::response::{EntryKindWire, KeyslotKindWire, SecretField};
use sidvault_proto::{
    ErrorKind, Event, Request, RequestKind, Response, SecretBlob, SecretText, TrustClass,
    VaultState, PROTOCOL_VERSION,
};
use wire::{AgentPartage, ConnexionDeTest};

const MDP: &str = "un mot de passe maitre de test";

/// Une requête bien formée par variante, pour l'énumération exhaustive.
fn requete_pour(kind: RequestKind, origine: bool) -> Request {
    let id = "00".repeat(16);
    let origin = if origine {
        Some(BrowserOrigin {
            scheme: "https".to_owned(),
            host: "exemple.test".to_owned(),
            port: None,
            third_party_iframe: false,
        })
    } else {
        None
    };
    let brouillon = |titre: &str| EntryDraft {
        id: None,
        kind: EntryKindWire::Login,
        title: titre.to_owned(),
        username: None,
        urls: vec![],
        folder: None,
        tags: vec![],
        secret: EntrySecretDraft {
            password: Some(SecretText::new("x".to_owned())),
            note: None,
            totp: None,
        },
    };
    match kind {
        RequestKind::Hello => Request::Hello(HelloArgs { protocol_version: PROTOCOL_VERSION }),
        RequestKind::Status => Request::Status,
        RequestKind::Lock => Request::Lock,
        RequestKind::RequestUnlockWindow => Request::RequestUnlockWindow,
        RequestKind::Unlock => Request::Unlock(UnlockArgs {
            master_password: SecretText::new(MDP.to_owned()),
            keyfile: Some(SecretBlob::new(vec![0u8; 32])),
        }),
        RequestKind::CreateVault => Request::CreateVault(CreateVaultArgs {
            master_password: SecretText::new(MDP.to_owned()),
        }),
        RequestKind::ConfirmVaultCreation => Request::ConfirmVaultCreation,
        RequestKind::ListEntries => {
            Request::ListEntries(ListArgs { folder: None, tag: None, search: None })
        }
        RequestKind::ListKeyslots => Request::ListKeyslots,
        RequestKind::RevealSecret => Request::RevealSecret(RevealArgs {
            id: id.clone(),
            field: SecretField::Password,
            reason: RevealReason::ManualFallback,
            origin: origin.clone(),
        }),
        RequestKind::TotpCode => Request::TotpCode(TotpArgs { id: id.clone(), origin }),
        RequestKind::CopyToClipboard => {
            Request::CopyToClipboard(CopyArgs { id: id.clone(), field: SecretField::Password })
        }
        RequestKind::GeneratePassword => Request::GeneratePassword(GeneratePasswordArgs {
            length: 16,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }),
        RequestKind::GeneratePassphrase => Request::GeneratePassphrase(GeneratePassphraseArgs {
            word_count: 5,
            separator: '-',
            capitalize: false,
            append_digit: false,
        }),
        RequestKind::CreateEntry => Request::CreateEntry(brouillon("créée")),
        RequestKind::UpdateEntry => Request::UpdateEntry(brouillon("modifiée")),
        RequestKind::DeleteEntry => Request::DeleteEntry(DeleteArgs { id }),
        RequestKind::AddKeyslot => Request::AddKeyslot(AddKeyslotArgs {
            kind: KeyslotKindWire::Machine,
            master_password: SecretText::new(MDP.to_owned()),
            keyfile: Some(SecretBlob::new(vec![0u8; 32])),
            label_id: 1,
        }),
        RequestKind::RemoveKeyslot => Request::RemoveKeyslot(RemoveKeyslotArgs {
            index: 0,
            master_password: SecretText::new(MDP.to_owned()),
            keyfile: Some(SecretBlob::new(vec![0u8; 32])),
        }),
        RequestKind::ChangeMasterPassword => {
            Request::ChangeMasterPassword(ChangeMasterPasswordArgs {
                current_password: SecretText::new(MDP.to_owned()),
                current_keyfile: SecretBlob::new(vec![0u8; 32]),
                new_password: SecretText::new("nouveau".to_owned()),
                new_keyfile: SecretBlob::new(vec![0u8; 32]),
            })
        }
        RequestKind::RenewRecoveryKey => Request::RenewRecoveryKey,
    }
}

/// P17 : pour chaque message croisé avec chaque classe, la réponse observée
/// est celle du tableau d'autorisation. Produit fini, énuméré.
#[tokio::test]
async fn p17_la_table_d_autorisation_est_respectee_pour_les_63_combinaisons() {
    let mut vus = 0usize;
    for classe in TrustClass::ALL {
        let agent = AgentPartage::nouveau();
        let mut connexion = ConnexionDeTest::avec_agent(&agent, classe);
        connexion.poignee_de_main().await;

        for kind in RequestKind::ALL {
            if kind == RequestKind::Hello {
                // Déjà envoyé : un second `Hello` n'a pas de sens dans cette
                // énumération.
                vus += 1;
                continue;
            }
            // L'origine est portée quand et seulement quand la classe est
            // `Browser`, pour que la règle d'origine ne masque pas la règle de
            // classe.
            let requete = requete_pour(kind, classe == TrustClass::Browser);
            let reponse = connexion.appel(requete).await;

            if !is_allowed(kind, classe) {
                assert_eq!(
                    reponse,
                    Response::Error(ErrorKind::ClientNotAllowed),
                    "{kind:?} depuis {classe:?}"
                );
            } else {
                assert_ne!(
                    reponse,
                    Response::Error(ErrorKind::ClientNotAllowed),
                    "{kind:?} depuis {classe:?} devrait être autorisé"
                );
            }
            vus += 1;
        }
    }
    assert_eq!(vus, 63, "21 messages × 3 classes");
}

/// P17, second volet : le refus des sept messages réservés survient **sans
/// qu'aucun champ propre au message n'ait été décodé**.
#[tokio::test]
async fn p17_le_refus_precede_le_decodage_de_la_charge_utile() {
    const RESERVES: [RequestKind; 7] = [
        RequestKind::Unlock,
        RequestKind::CreateVault,
        RequestKind::ConfirmVaultCreation,
        RequestKind::AddKeyslot,
        RequestKind::RemoveKeyslot,
        RequestKind::ChangeMasterPassword,
        RequestKind::RenewRecoveryKey,
    ];

    for classe in [TrustClass::Renderer, TrustClass::Browser] {
        let agent = AgentPartage::nouveau();
        let mut connexion = ConnexionDeTest::avec_agent(&agent, classe);
        connexion.poignee_de_main().await;

        for kind in RESERVES {
            // Charge utile délibérément indécodable : si le refus dépendait
            // de son décodage, la réponse serait `MalformedFrame`.
            let mut corps = Vec::new();
            ciborium::into_writer(
                &sidvault_proto::RequestEnvelope { kind, payload: vec![0xFF, 0xFE, 0xFD] },
                &mut corps,
            )
            .unwrap();
            let trame = sidvault_proto::encode_frame(1_000 + kind as u64, &corps).unwrap();
            connexion.envoyer_brut(&trame).await;
            let recue = connexion.recevoir().await.expect("réponse attendue");
            assert_eq!(
                Response::decode(&recue.body).unwrap(),
                Response::Error(ErrorKind::ClientNotAllowed),
                "{kind:?} depuis {classe:?}"
            );
        }
    }
}

/// P18 : aucune réponse à une séquence émise par `Renderer` ou `Browser` ne
/// contient, en sous-suite d'octets, le fichier-clé ni la clé de récupération.
#[tokio::test]
async fn p18_aucun_secret_de_creation_ne_fuit_vers_les_deux_autres_classes() {
    let agent = AgentPartage::nouveau();

    // Un client `Terminal` crée le coffre et reçoit le matériel une fois.
    let mut terminal = ConnexionDeTest::avec_agent(&agent, TrustClass::Terminal);
    terminal.poignee_de_main().await;
    let Response::VaultCreated(materiel) = terminal
        .appel(Request::CreateVault(CreateVaultArgs {
            master_password: SecretText::new(MDP.to_owned()),
        }))
        .await
    else {
        panic!("création attendue");
    };
    let fichier_cle = materiel.keyfile.expose().to_vec();
    let recuperation = materiel.recovery_key.expose().to_owned();
    assert!(matches!(
        terminal.appel(Request::ConfirmVaultCreation).await,
        Response::EntrySaved { .. }
    ));

    for classe in [TrustClass::Renderer, TrustClass::Browser] {
        let mut connexion = ConnexionDeTest::avec_agent(&agent, classe);
        connexion.poignee_de_main().await;
        for kind in RequestKind::ALL {
            if kind == RequestKind::Hello {
                continue;
            }
            let requete = requete_pour(kind, classe == TrustClass::Browser);
            let reponse = connexion.appel(requete).await;
            let octets = reponse.encode().expect("encodage de la réponse");
            assert!(
                !contient(&octets, &fichier_cle),
                "les octets du fichier-clé ont fuité sur {kind:?} vers {classe:?}"
            );
            assert!(
                !contient(&octets, recuperation.as_bytes()),
                "la clé de récupération a fuité sur {kind:?} vers {classe:?}"
            );
        }
    }
}

/// P3 : dans **tout état autre que déverrouillé**, tout message exigeant le
/// déverrouillage reçoit `VaultLocked` sur le fil, sans jamais distinguer les
/// quatre états.
#[tokio::test]
async fn p3_les_quatre_etats_non_deverrouilles_sont_indistinguables() {
    // `NoVault` : agent neuf. `PendingCreation` : après `CreateVault`.
    // `Locked` : après confirmation puis `Lock`. `SessionLocked` : après un
    // déclencheur automatique injecté.
    for etat in [
        VaultState::NoVault,
        VaultState::PendingCreation,
        VaultState::Locked,
        VaultState::SessionLocked,
    ] {
        let agent = AgentPartage::nouveau();
        let mut terminal = ConnexionDeTest::avec_agent(&agent, TrustClass::Terminal);
        terminal.poignee_de_main().await;

        match etat {
            VaultState::NoVault => {}
            VaultState::PendingCreation => {
                terminal
                    .appel(Request::CreateVault(CreateVaultArgs {
                        master_password: SecretText::new(MDP.to_owned()),
                    }))
                    .await;
            }
            VaultState::Locked | VaultState::SessionLocked => {
                terminal
                    .appel(Request::CreateVault(CreateVaultArgs {
                        master_password: SecretText::new(MDP.to_owned()),
                    }))
                    .await;
                terminal.appel(Request::ConfirmVaultCreation).await;
                if etat == VaultState::Locked {
                    terminal.appel(Request::Lock).await;
                } else {
                    // Un déclencheur automatique mène à `Verrouillé-session`.
                    agent
                        .handle
                        .lock_events
                        .send(LockEvent::IdleTimeout)
                        .await
                        .unwrap();
                    // L'acteur traite en FIFO : un `Status` prouve que
                    // l'événement est appliqué.
                    let Response::Status(info) = terminal.appel(Request::Status).await else {
                        panic!("Status attendu");
                    };
                    assert_eq!(info.state, VaultState::SessionLocked);
                }
            }
            VaultState::Unlocked => unreachable!(),
        }

        for kind in RequestKind::ALL {
            if required_state(kind) != RequiredState::Unlocked || !is_allowed(kind, TrustClass::Terminal)
            {
                continue;
            }
            // Les trois messages que J2a ne sert pas répondent
            // `NotYetSupported` avant tout examen d'état : ils sont hors
            // périmètre de cette propriété.
            if matches!(
                kind,
                RequestKind::CopyToClipboard | RequestKind::RenewRecoveryKey
            ) {
                continue;
            }
            let reponse = connexion_reponse(&mut terminal, kind).await;
            assert_eq!(
                reponse,
                Response::Error(ErrorKind::VaultLocked),
                "{kind:?} en {etat:?}"
            );
        }
    }
}

async fn connexion_reponse(connexion: &mut ConnexionDeTest, kind: RequestKind) -> Response {
    connexion.appel(requete_pour(kind, false)).await
}

/// P20 : pour les trois classes croisées avec `Création en attente`, un `Lock`
/// détruit le coffre en attente **si et seulement si** la classe est
/// `Terminal` ; pour les deux autres, l'état est inchangé et aucun
/// `StateChanged` n'est émis. Trois cas, sur le fil.
#[tokio::test]
async fn p20_seule_la_classe_terminal_detruit_un_coffre_en_attente() {
    for classe in TrustClass::ALL {
        let agent = AgentPartage::nouveau();

        let mut terminal = ConnexionDeTest::avec_agent(&agent, TrustClass::Terminal);
        terminal.poignee_de_main().await;
        assert!(matches!(
            terminal
                .appel(Request::CreateVault(CreateVaultArgs {
                    master_password: SecretText::new(MDP.to_owned()),
                }))
                .await,
            Response::VaultCreated(_)
        ));

        // Un observateur qui écoute les événements : c'est lui qui prouve
        // l'absence d'émission.
        let mut observateur = ConnexionDeTest::avec_agent(&agent, TrustClass::Renderer);
        observateur.poignee_de_main().await;

        let mut emetteur = ConnexionDeTest::avec_agent(&agent, classe);
        emetteur.poignee_de_main().await;
        assert_eq!(emetteur.appel(Request::Lock).await, Response::Ok);

        let Response::Status(info) = terminal.appel(Request::Status).await else {
            panic!("Status attendu");
        };
        if classe == TrustClass::Terminal {
            assert_eq!(info.state, VaultState::NoVault, "{classe:?}");
            // La confirmation n'est plus possible : rien n'a été écrit.
            assert_eq!(
                terminal.appel(Request::ConfirmVaultCreation).await,
                Response::Error(ErrorKind::NoPendingVault)
            );
            assert!(!agent.racine.path().join("vault.svault").exists());
        } else {
            assert_eq!(info.state, VaultState::PendingCreation, "{classe:?}");
            // Et la création reste confirmable : la clé de coffre et la clé de
            // récupération sont intactes.
            assert!(matches!(
                terminal.appel(Request::ConfirmVaultCreation).await,
                Response::EntrySaved { .. }
            ));
        }

        // Aucun `StateChanged` inattendu chez l'observateur : le seul
        // événement admissible est celui de la confirmation ou de la
        // destruction, jamais une auto-boucle.
        let mut etats = Vec::new();
        while let Ok(Some(trame)) =
            tokio::time::timeout(std::time::Duration::from_millis(200), observateur.recevoir())
                .await
        {
            if trame.correlation_id == 0 {
                if let Ok(Event::StateChanged { state }) = Event::decode(&trame.body) {
                    etats.push(state);
                }
            }
        }
        if classe == TrustClass::Terminal {
            assert_eq!(etats, vec![VaultState::NoVault], "{classe:?} : {etats:?}");
        } else {
            assert_eq!(etats, vec![VaultState::Unlocked], "{classe:?} : {etats:?}");
        }
    }
}

fn contient(foin: &[u8], aiguille: &[u8]) -> bool {
    !aiguille.is_empty() && foin.windows(aiguille.len()).any(|f| f == aiguille)
}
```

> **Deux détails qui feraient échouer ces tests pour une mauvaise raison si on les omettait.** Le `Lock` de P20 est envoyé par une connexion **de la classe testée**, jamais par celle qui a créé le coffre : c'est la classe de la connexion émettrice qui décide, et la réutiliser masquerait la propriété. Et l'observateur est ouvert **après** la création, pour que le `StateChanged` de `CreateVault` ne compte pas dans les événements observés.

- [ ] **Step 3: Vérifier**

Run: `cargo test -p sidvault-agent --test properties_wire`
Expected: PASS, 5 tests.

Run: `cargo test --workspace`
Expected: PASS.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

- [ ] **Step 4: Commit**

```bash
git add crates/sidvault-agent/tests/
git commit -m "test: prove the authorisation properties on the wire

These properties are about what is observable on the wire, not about
what compiles. Checking that a reveal is refused while locked because
the code would not compile otherwise is a real guarantee but says
nothing about the observable contract, so these tests send the bytes and
read the answer back.

Twenty-one messages times three classes is a finite product, so it is
enumerated rather than sampled, and the same goes for the four
non-unlocked states and the three classes against pending creation.

The refusal-before-decoding half of P17 sends a deliberately undecodable
payload on each of the seven reserved messages: if the refusal depended
on decoding it, the answer would be MalformedFrame instead of
ClientNotAllowed.

P18 has a Terminal client create the vault, keeps the key file bytes and
the recovery key, then replays the whole catalogue as Renderer and as
Browser and asserts neither appears as a byte subsequence in any encoded
response.

No latency invariance is claimed anywhere: a timing measurement on
shared CI is too noisy to be evidence, and pretending otherwise would
repeat a mistake this project already made once."
```

---

### Task 31: fuzzing des séquences et harnais de terminaison brutale

**Files:**
- Create: `fuzz/fuzz_targets/dispatch_decision.rs`
- Modify: `fuzz/Cargo.toml`
- Create: `crates/sidvault-agent/tests/crash_harness.rs`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes : `sidvault-proto` (cible de fuzzing), les binaires compilés (harnais).
- Produces : la seconde cible de fuzzing et le harnais de niveau 2.

**Pourquoi la seconde cible porte sur la couche pure et non sur le binaire.** Le §8.4 demande deux cibles : le décodeur de trame — fait à la tâche 4 — et « des séquences de messages métier dérivées puis rejouées contre un agent de test sur flux en mémoire ». Or `cargo-fuzz` ne prend en charge que Linux et macOS, et l'agent est Windows uniquement. Ce plan fuzze donc la **décision** de traitement d'une requête, qui est pure et vit dans `sidvault-proto` — décodage de l'enveloppe, décodage de la charge utile, table d'autorisation, examen d'état — et fait rejouer les **séquences** contre un vrai agent sur flux en mémoire par les tests de la tâche 30 et le test `proptest` ci-dessous. P11 est ainsi couverte deux fois plutôt qu'à moitié, et la divergence avec la lettre du §8.4 est signalée plutôt que masquée.

**Ce que cette tâche ne fait pas :**
- Le harnais de niveau 2 **ne tue pas** un processus au hasard : il tue l'agent, c'est-à-dire le seul écrivain du fichier, à des instants tirés aléatoirement pendant qu'il écrit.
- Il ne prétend **pas** couvrir une vraie coupure d'alimentation. Dans les deux niveaux, le système d'exploitation reste vivant et termine les entrées-sorties déjà soumises. Vérifier ce cas exigerait une machine virtuelle avec cache d'écriture différé et arrêt brutal programmé, ou un banc physique : **ce n'est ni un objectif de J2a ni de J2b**, c'est une limite de plateforme, à documenter avec la même honnêteté que le document liant documente l'absence de compteur monotone.
- Il ne tourne **pas** à chaque exécution de la suite : il est marqué `#[ignore]`, parce qu'il prend des minutes.

- [ ] **Step 1: Écrire la cible de fuzzing**

`fuzz/fuzz_targets/dispatch_decision.rs` :

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use sidvault_proto::policy::{is_allowed, required_state, state_verdict};
use sidvault_proto::{FrameDecoder, Request, RequestKind, TrustClass, VaultState};

// P11 : une valeur parfaitement décodable peut provoquer un accès hors bornes
// plus loin. Cette cible éprouve la **substance** là où `decode_frame` éprouve
// la forme : pour chaque trame extraite d'octets arbitraires, elle décode
// l'enveloppe, décode la charge utile, et confronte le résultat à chaque
// classe et à chaque état — le produit fini que l'agent traverse à chaque
// requête.
fuzz_target!(|data: &[u8]| {
    let mut decodeur = FrameDecoder::new();
    decodeur.push(data);

    while let Ok(Some(trame)) = decodeur.next_frame() {
        let Ok(enveloppe) = Request::decode_envelope(&trame.body) else {
            continue;
        };

        // La décision d'autorisation ne dépend que du type : elle est prise
        // avant tout décodage de charge utile, et doit être totale.
        for classe in TrustClass::ALL {
            let _ = is_allowed(enveloppe.kind, classe);
        }
        let _ = required_state(enveloppe.kind);
        for etat in VaultState::ALL {
            let _ = state_verdict(enveloppe.kind, etat);
        }

        // Puis le décodage de la charge utile, sur le type annoncé **et** sur
        // tous les autres : un client hostile peut annoncer un type et
        // fournir la charge utile d'un autre.
        let _ = Request::decode_payload(enveloppe.kind, &enveloppe.payload);
        for kind in RequestKind::ALL {
            let _ = Request::decode_payload(kind, &enveloppe.payload);
        }
    }
});
```

Ajouter à `fuzz/Cargo.toml` :

```toml
[[bin]]
name = "dispatch_decision"
path = "fuzz_targets/dispatch_decision.rs"
test = false
doc = false
```

- [ ] **Step 2: Écrire le rejeu de séquences en mémoire**

Ajouter à `crates/sidvault-agent/tests/properties_wire.rs` :

```rust
/// P11, volet séquences : une suite arbitraire de requêtes bien formées,
/// tirée par `proptest` et rejouée contre un vrai agent sur flux en mémoire,
/// ne provoque jamais de panique et laisse toujours l'agent capable de
/// répondre.
#[test]
fn p11_une_sequence_arbitraire_ne_met_jamais_l_agent_par_terre() {
    use proptest::prelude::*;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    proptest!(ProptestConfig::with_cases(24), |(
        indices in prop::collection::vec(0usize..RequestKind::ALL.len(), 1..12),
        classe_index in 0usize..3,
    )| {
        runtime.block_on(async {
            let classe = TrustClass::ALL[classe_index];
            let agent = AgentPartage::nouveau();
            let mut connexion = ConnexionDeTest::avec_agent(&agent, classe);
            connexion.poignee_de_main().await;

            for i in &indices {
                let kind = RequestKind::ALL[*i];
                if kind == RequestKind::Hello {
                    continue;
                }
                // Chaque appel doit rendre **une** réponse : ni panique, ni
                // silence, quel que soit l'ordre des requêtes.
                let _ = connexion.appel(requete_pour(kind, classe == TrustClass::Browser)).await;
            }

            // L'agent répond encore après la séquence.
            assert!(matches!(
                connexion.appel(Request::Status).await,
                Response::Status(_)
            ));
        });
    });
}
```

- [ ] **Step 3: Écrire le harnais de terminaison brutale**

`crates/sidvault-agent/tests/crash_harness.rs` :

```rust
//! Niveau 2 du §8.3 : terminaison brutale réelle, en boucle.
//!
//! Le harnais lance un agent, le fait écrire, et le **tue sans arrêt propre**
//! à des instants tirés aléatoirement. Après chaque coupure, le fichier
//! survivant doit être soit l'ancien, soit le nouveau, et doit s'analyser et
//! se déverrouiller.
//!
//! Ce niveau capture ce que la panne injectée ne modélise pas : le
//! comportement réel du tampon du runtime et de l'allocateur au moment exact
//! où le processus meurt.
//!
//! **Ce qu'il n'atteint pas** : une vraie coupure d'alimentation. Le système
//! d'exploitation reste vivant et termine les entrées-sorties déjà soumises.
//! Vérifier ce cas exigerait une machine virtuelle avec cache d'écriture
//! différé, ou un banc physique — ce n'est ni un objectif de J2a ni de J2b.
//!
//! ```text
//! cargo test -p sidvault-agent --test crash_harness -- --ignored --nocapture
//! ```
//! Le nombre d'itérations se règle par `SIDVAULT_CRASH_ITERATIONS`
//! (défaut : 20).

mod harness;

use std::io::Write;
use std::process::{Command, Stdio};

use harness::{binaire, AgentDeTest};
use sidvault_core::keyslot::Credentials;
use sidvault_core::LockedVault;

const MDP: &str = "un mot de passe maitre de test";

#[test]
#[ignore = "prend plusieurs minutes : à lancer explicitement"]
fn aucune_coupure_ne_produit_un_coffre_illisible() {
    let iterations: usize = std::env::var("SIDVAULT_CRASH_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);

    let agent = AgentDeTest::demarrer("crash");
    let racine = agent.racine.path().to_path_buf();
    let fichier_cle = racine.join("test.keyfile");
    let chemin_cle = fichier_cle.display().to_string();

    // Un coffre de départ, écrit proprement.
    let lignes = agent.script(&[&format!("create {chemin_cle} {MDP}"), "confirm"]);
    assert!(lignes[0].starts_with("ok recovery="));
    let octets_cle = std::fs::read(&fichier_cle).unwrap();

    let mut derniere_generation = 1u32;
    let mut agent = agent;

    for iteration in 0..iterations {
        // Un client qui écrit en boucle, sur la connexion courante.
        let mut ecrivain = Command::new(binaire("sidvault-testclient"))
            .arg("--pipe")
            .arg(&agent.pipe)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("client écrivain");
        {
            let entree = ecrivain.stdin.as_mut().unwrap();
            let _ = writeln!(entree, "unlock {chemin_cle} {MDP}");
            for i in 0..200 {
                let _ = writeln!(entree, "add entree-{iteration}-{i} mot-de-passe-{i}");
            }
        }

        // Coupure à un instant tiré : la source d'aléa est le CSPRNG système,
        // par le même chemin que le reste du projet.
        let delai: [u8; 1] = sidvault_core::rng::random_array(&mut sidvault_core::rng::OsRng);
        std::thread::sleep(std::time::Duration::from_millis(5 + u64::from(delai[0])));
        let _ = ecrivain.kill();
        let _ = ecrivain.wait();
        drop(agent);

        // Le fichier survivant doit s'analyser et se déverrouiller.
        let chemin_coffre = racine.join("vault.svault");
        let contenu = std::fs::read(&chemin_coffre)
            .unwrap_or_else(|e| panic!("itération {iteration} : coffre absent : {e}"));
        let verrouille = LockedVault::parse(&contenu)
            .unwrap_or_else(|e| panic!("itération {iteration} : analyse refusée : {e}"));
        let generation = verrouille.generation();
        assert!(
            generation >= derniere_generation,
            "itération {iteration} : génération {generation} inférieure à {derniere_generation}"
        );
        derniere_generation = generation;
        verrouille
            .unlock(&Credentials::PasswordKeyfile {
                password: MDP.as_bytes(),
                keyfile: &octets_cle,
            })
            .unwrap_or_else(|e| panic!("itération {iteration} : déverrouillage refusé : {e}"));

        // Aucun temporaire ne doit avoir survécu au balayage du redémarrage.
        agent = AgentDeTest::reprendre("crash", racine.clone());
        let restants: Vec<String> = std::fs::read_dir(&racine)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| sidvault_agent::paths::is_orphan_temp(n))
            .collect();
        assert!(
            restants.is_empty(),
            "itération {iteration} : temporaires non balayés : {restants:?}"
        );
    }
}
```

Ajouter au harnais de la tâche 29, dans `crates/sidvault-agent/tests/harness/mod.rs` :

```rust
impl AgentDeTest {
    /// Redémarre un agent sur une racine **existante**, dont le test garde la
    /// propriété. Sert au harnais de terminaison brutale, qui doit relancer
    /// l'agent sur le même coffre après l'avoir tué.
    pub fn reprendre(etiquette: &str, racine: std::path::PathBuf) -> Self {
        let installee = racine.join("aucune-installation");
        let processus = Command::new(binaire("sidvault-agent"))
            .arg("--vault-root")
            .arg(&racine)
            .arg("--instance-tag")
            .arg(etiquette)
            .arg("--installed-root")
            .arg(&installee)
            .arg("--argon2-fixed")
            .arg("8192,1,1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("agent redémarré");

        // La racine est déjà détenue par l'appelant : on en crée une seconde
        // poignée temporaire qui ne la supprime pas.
        let sid = sid_courant();
        let pipe = format!(r"\\.\pipe\sidvault-{sid}-{etiquette}");
        let agent = Self {
            processus,
            pipe,
            racine: tempfile::TempDir::new().expect("répertoire temporaire factice"),
        };
        agent.attendre_le_pipe();
        agent
    }
}
```

> **Le champ `racine` de la poignée rendue par `reprendre` n'est pas la racine servie.** Le coffre vit dans le chemin passé en argument, dont le test garde la propriété ; le `TempDir` du champ n'existe que pour satisfaire le type et sera supprimé sans conséquence. C'est laid, et c'est préférable à faire de `racine` un `Option` que tous les autres tests devraient déballer.

- [ ] **Step 4: Ajouter les cibles à l'intégration continue**

Dans `.github/workflows/ci.yml`, job `fuzz-smoke`, à la suite des cibles existantes :

```yaml
      - run: cargo +nightly fuzz run dispatch_decision -- -max_total_time=60
```

- [ ] **Step 5: Vérifier**

Run: `cargo +nightly fuzz run dispatch_decision -- -max_total_time=180`
Expected: aucun plantage.

Run: `cargo test -p sidvault-agent --test properties_wire`
Expected: PASS, 6 tests.

Run: `cargo test -p sidvault-agent --test crash_harness -- --ignored --nocapture`
Expected: PASS. Toute itération qui échoue est un défaut réel du pipeline d'écriture, pas un aléa du harnais : le fichier survivant doit **toujours** s'analyser.

- [ ] **Step 6: Commit**

```bash
git add fuzz/ crates/sidvault-agent/tests/ .github/
git commit -m "test: fuzz the request decision and kill the agent mid-write

The second fuzz target covers the decision layer — envelope decoding,
payload decoding under every announced kind, the authorisation table and
the state examination — because cargo-fuzz supports Linux and macOS
while the agent is Windows-only. The sequence half of P11 is covered
instead by a proptest replaying arbitrary request orders against a real
agent over an in-memory stream, so the property is covered twice rather
than half.

It also decodes each payload under every other announced kind: a hostile
client can claim one type and supply another's fields.

The crash harness kills the agent — the only writer — at random instants
while it writes, then requires the surviving file to parse, to unlock
and to carry a generation no lower than the last confirmed one, and the
restarted agent to leave no orphan temporary behind.

Neither level reaches a real power cut: the operating system stays alive
and completes I/O already submitted. That would need a VM with deferred
write caching or a physical bench, and it is not a goal of J2a or J2b.
It is a platform limit, recorded with the same honesty the design
document uses for the absent monotonic counter."
```

---

### Task 32: clôture du jalon

**Files:**
- Create: `docs/j2a-manual-validation.md`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes : tout ce qui précède.
- Produces : la procédure de validation manuelle et la vérification finale.

**Ce que cette tâche ne fait pas :** elle n'ajoute aucun code de production. Elle ne prétend pas qu'une suite automatisée couvre l'invite masquée : celle-ci exige un terminal réel par construction, et **aucun mécanisme d'injection de console n'est spécifié, ni ne le sera** — ouvrir un chemin par lequel un script pourrait alimenter l'invite du CLI reviendrait à créer exactement la convenance que le modèle de menace P2 interdit, pour la commodité d'un test.

- [ ] **Step 1: Écrire la procédure de validation manuelle**

`docs/j2a-manual-validation.md` :

```markdown
# J2a — procédure de validation manuelle

**À exécuter une fois avant la clôture du jalon, sur une machine Windows 11
avec une session de bureau interactive.** Elle couvre ce qu'aucun exécuteur
sans clavier ne peut atteindre : l'invite masquée du CLI (`docs/j2a-spec.md`
§6.1, §6.3, §9.1).

Consigner, pour chaque point, la date, la version du binaire
(`sidvault --version`) et le résultat observé.

## Préparation

1. `cargo build --workspace`
2. Lancer l'agent dans une console dédiée, sur une racine jetable :
   `target\debug\sidvault-agent.exe --vault-root %TEMP%\sidvault-manuel --instance-tag manuel --argon2-fixed 8192,1,1`
3. Noter le nom du pipe affiché par l'agent.

## Points à vérifier

| # | Geste | Attendu |
|---|---|---|
| 1 | `sidvault --pipe <pipe> status` | État « aucun coffre ». Aucune invite. |
| 2 | `sidvault --pipe <pipe> init --keyfile-out %TEMP%\manuel.keyfile` | Invite « Nouveau mot de passe maître : ». **Rien ne s'affiche pendant la frappe** — ni caractères, ni astérisques. |
| 3 | Taper deux mots de passe différents | Refus explicite, rien de créé, code de sortie 2. |
| 4 | Recommencer avec deux saisies identiques | Le fichier-clé est écrit, l'avertissement du kit s'affiche **en entier**, la clé de récupération s'affiche, et la confirmation attend le mot `transcrite`. |
| 5 | Taper autre chose que `transcrite` | Création abandonnée, aucun `vault.svault` sur disque. |
| 6 | Recommencer et taper `transcrite` | « coffre créé et déverrouillé », `vault.svault` présent. |
| 7 | Fermer la console, en ouvrir une neuve, `sidvault --pipe <pipe> lock` puis `unlock --keyfile %TEMP%\manuel.keyfile` | Invite masquée, déverrouillage réussi. |
| 8 | Même geste avec un mauvais mot de passe | « identifiants refusés », code 10. Réessayer aussitôt : « trop de tentatives », code 11. |
| 9 | `echo mot-de-passe \| sidvault --pipe <pipe> unlock --keyfile %TEMP%\manuel.keyfile` | **Échec immédiat** avec un message clair. Le mot de passe n'est **jamais** lu depuis l'entrée standard. |
| 10 | `sidvault --pipe <pipe> unlock --keyfile ...` avec l'entrée standard redirigée depuis `NUL` | Échec immédiat, aucune attente. |
| 11 | Chercher le mot de passe dans l'historique de la console (`doskey /history`) et dans la liste des processus pendant la saisie (`tasklist /v`) | Absent des deux. |
| 12 | Interrompre par Ctrl+C pendant l'invite | La console retrouve son écho normal. |

## Ce que cette procédure ne couvre pas

- L'effacement effectif du tampon de saisie en mémoire, qui n'est pas
  observable de l'extérieur. Il est garanti par le type — `Zeroizing<String>` —
  et non par cette procédure.
- Tout ce qui exige Windows Hello, le presse-papiers, la barre système ou la
  fenêtre native : c'est J2b, avec sa propre procédure.
```

- [ ] **Step 2: Vérifier la chaîne complète**

Run: `cargo fmt --all --check`
Expected: aucune différence.

Run: `cargo clippy --all-targets --all-features -- -D warnings`
Expected: aucun avertissement.

Run: `cargo test --workspace`
Expected: PASS.

Run: `cargo deny check`
Expected: aucune alerte. Toute nouvelle licence apparue avec `tokio`, `clap`, `windows-sys`, `serde_bytes` ou `tempfile` doit être ajoutée à la liste `allow` de `deny.toml` **après revue**, jamais par réflexe.

- [ ] **Step 3: Exécuter et consigner la procédure manuelle**

Suivre `docs/j2a-manual-validation.md` de bout en bout et consigner le résultat dans ce même fichier, sous un titre `## Exécution du <date>`.

- [ ] **Step 4: Commit**

```bash
git add docs/j2a-manual-validation.md .github/ deny.toml
git commit -m "docs(j2a): add the manual validation procedure for the CLI prompt

The masked prompt needs a real terminal by construction, and no console
injection mechanism is specified or ever will be: opening a path for a
script to feed the CLI's prompt would create exactly the convenience the
threat model forbids, for the convenience of a test.

Saying so and writing the procedure down beats letting a reader assume
an automated suite covers a prompt no keyboard-less runner can reach.
The procedure also checks the two negatives that matter most — that a
piped password is refused rather than accepted, and that the password
appears in neither the console history nor the process list."
```

---

## Critère de fin

J2a est terminé quand, **sur un exécuteur Windows sans session de bureau interactive**, la suite de commandes ci-dessous passe entièrement. C'est un critère qui se **lance**, pas qui se juge.

```bash
# 1. Tout compile, sans avertissement, avec le formatage attendu.
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings

# 2. La suite complète, scénario de bout en bout et rejet de l'imposteur
#    compris : agent réel démarré verrouillé, `sidvault-testclient` réel sur
#    un vrai named pipe, création avec confirmation, déverrouillage par mot de
#    passe et fichier-clé, listage, révélation nominative, verrouillage
#    manuel, et panne injectée pendant une écriture.
cargo test --workspace

# 3. Le vrai CLI, lancé comme un vrai processus, accepté en classe Terminal,
#    exécutant ses commandes sans saisie contre un coffre déverrouillé par le
#    client de test.
cargo test -p sidvault-agent --test end_to_end

# 4. Un binaire imposteur — hors de la racine de confiance retenue au
#    démarrage, ou dans cette racine mais absent du manifeste — est rejeté
#    par un vrai serveur de pipe.
cargo test -p sidvault-agent --test impostor

# 5. Les deux cibles de fuzzing tournent sans plantage.
cargo +nightly fuzz run decode_frame -- -max_total_time=300
cargo +nightly fuzz run dispatch_decision -- -max_total_time=300

# 6. Le harnais de terminaison brutale ne produit aucun coffre qui échoue à
#    l'analyse.
SIDVAULT_CRASH_ITERATIONS=200 cargo test -p sidvault-agent --test crash_harness -- --ignored

# 7. Chaîne d'approvisionnement.
cargo deny check
```

Plus un point qui ne se lance pas et qui doit être **consigné** : la procédure manuelle de `docs/j2a-manual-validation.md` a été exécutée et son résultat écrit dans ce fichier.

---

## Fin du jalon J2a

À l'issue de la tâche 32, l'agent est complet et vérifié pour tout ce qui n'exige pas de session de bureau interactive :

- `sidvault-proto` : vingt-et-une requêtes, vingt-et-une erreurs, un événement, un codec total prouvé par fuzzing, un corpus de messages de référence versionné ;
- `sidvault-agent` : cycle de vie du fichier avec écritures atomiques et contrôle de concurrence optimiste, rotation des sauvegardes, machine à états pure testée exhaustivement, serveur de pipe avec ACL et vérification d'empreinte, un acteur unique possesseur de l'état ;
- `sidvault` : un client en ligne de commande qui rend l'agent vérifiable de bout en bout ;
- `sidvault-testclient` : le pilote du scénario automatisé, jamais livré.

**Ce que J2b consommera :** `AgentHandle::lock_events` pour y injecter les vrais événements de station, de session et d'alimentation ; le point d'extension unique de `SessionLocked`, dont le calcul de sortie devient une consultation du blob scellé avec repli automatique sur le comportement J2a ; `Effect::SealVaultKeyIfAvailable`, dont l'exécuteur cesse d'être un non-effet ; `Effect::ClearClipboard`, de même ; et les trois messages qui répondent `NotYetSupported` — `RequestUnlockWindow`, `CopyToClipboard`, et `AddKeyslot` sur un slot `Machine`.

**Ce qui reste explicitement hors de J2a**, et n'a pas été livré à moitié : Windows Hello et le scellement TPM, l'icône de barre système, la fenêtre de déverrouillage native, le rendu et l'impression du kit de récupération, la production réelle des événements système, le presse-papiers, la tâche planifiée de démarrage, le manifeste installé et sa racine protégée, les règles d'origine anti-phishing, le renouvellement de la clé de récupération, la modification de configuration par le pipe, la restauration guidée d'une sauvegarde et le déverrouillage par la clé de récupération du keyslot 1.

**Trois limites consignées, à ne pas présenter comme résolues :** `VirtualLock` ne couvre pas la clé de coffre (tâche 15) ; aucune invariance de latence n'est vérifiée (tâche 30) ; aucun des deux niveaux de test de coupure n'atteint une vraie coupure d'alimentation (tâche 31).
