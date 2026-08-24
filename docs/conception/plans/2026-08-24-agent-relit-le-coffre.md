# L'agent relit le coffre à chaque déverrouillage — Plan d'implémentation


**Goal:** `handle_unlock` relit le fichier coffre depuis le disque à chaque tentative, et `Status` vérifie l'existence du fichier en direct — au lieu qu'une copie figée depuis le démarrage de l'agent gouverne les deux — pour qu'une écriture externe (fenêtre native de portefeuille, `change-mot-de-passe`, restauration de sauvegarde) devienne visible au prochain déverrouillage sans redémarrer l'agent.

**Architecture:** Un seul fichier modifié, `crates/sidvault-agent/src/actor.rs` : `store::vault_exists`/`store::read_vault_bytes` (déjà existants) remplacent `self.vault_bytes.is_some()`/`self.vault_bytes.clone()` aux deux points d'usage, sans changer l'ordre des contrôles ni aucune signature.

**Tech Stack:** Rust, workspace existant (`sidvault-agent`).

**Spec:** `docs/conception/specs/2026-08-24-agent-relit-le-coffre-design.md`

## Global Constraints

- L'ordre des contrôles dans `handle_unlock` ne change pas : existence, puis temporisation, puis lecture complète + déchiffrement (dans cet ordre précis — voir le commentaire de tête de la fonction, qui explique pourquoi un refus par temporisation ne doit jamais coûter de dérivation Argon2id).
- Aucun nouveau message protocolaire, aucune signature publique changée.
- Un coffre déjà déverrouillé (`self.unlocked`) ne se met pas à jour tout seul en cours de session — seul un nouveau `Unlock` relit le disque.
- Un échec de lecture (hors absence du fichier) reste indistinguable d'un mot de passe refusé pour le demandeur — seul le journal local porte la vraie raison.
- Identifiants et commentaires en français, dans le style déjà en place.

---

### Task 1 : Relecture du coffre à chaque `Unlock`, `Status` vérifie le disque

**Files:**
- Modify: `crates/sidvault-agent/src/actor.rs`
- Modify: `crates/sidvault-agent/tests/wire.rs`

**Interfaces:**
- Consumes: `store::vault_exists(&VaultPaths) -> bool`, `store::read_vault_bytes(&VaultPaths) -> io::Result<Vec<u8>>` (tous deux déjà existants dans `crates/sidvault-agent/src/store.rs`, déjà utilisés ailleurs dans `actor.rs`).
- Produces: aucun changement d'interface publique — `handle_unlock` et `status()` gardent leur signature.

- [ ] **Step 1 : Écrire le test qui prouve le symptôme, et vérifier qu'il échoue**

Dans `crates/sidvault-agent/tests/wire.rs`, trouver la fonction `ecrire_un_coffre` (déjà existante, utilisée par les tests actuels — sert de modèle) et `spawn_actor`/`connecter` (déjà existants). Ajouter :

```rust
/// **Le test qui prouve le symptôme constaté en usage réel** : une écriture
/// externe du fichier coffre (ici simulée par une seconde écriture directe,
/// comme le ferait `wallet_window::ajout` en mode direct) doit devenir
/// visible au déverrouillage suivant, sans redémarrer l'agent.
#[tokio::test]
async fn un_deverrouillage_relit_le_coffre_modifie_depuis_le_demarrage_de_l_agent() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);

    let handle = spawn_actor(dir.path());

    // Le coffre est modifié sur disque *après* le démarrage de l'agent —
    // exactement la situation d'une fenêtre native qui écrit en mode direct
    // pendant que l'agent tourne déjà.
    let ajoutee = preparer_une_entree_rangee(&handle, "Ajoutée après coup", &[], None, &[]).await;

    // Le coffre est reverrouillé (l'ajout ci-dessus l'a laissé déverrouillé),
    // puis redéverrouillé : c'est ce second déverrouillage qui doit relire
    // le fichier.
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    terminal.call(&Request::Lock).await;
    assert_eq!(
        terminal
            .call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
                keyfile: SecretBlob::new(KEYFILE.to_vec()),
            }))
            .await,
        Response::Unlocked
    );

    let entrees = match terminal.call(&lister("")).await {
        Response::Entries(e) => e,
        autre => panic!("réponse inattendue : {autre:?}"),
    };
    assert!(
        entrees.iter().any(|e| e.id == ajoutee),
        "l'entrée ajoutée après le démarrage de l'agent devrait apparaître après un nouveau \
         déverrouillage"
    );
}
```

(Adapter les noms exacts de `preparer_une_entree_rangee`/`lister` à ce qui existe réellement dans `wire.rs` — repérés via `grep -n "fn preparer_une_entree_rangee\|fn lister" crates/sidvault-agent/tests/wire.rs`, déjà utilisés par les tests de tri par origine sur `ListEntries` récemment ajoutés à ce même fichier.)

Run: `cargo test -p sidvault-agent --test wire un_deverrouillage_relit_le_coffre 2>&1 | tail -40`
Expected: **FAIL** — l'entrée ajoutée après le démarrage de l'agent n'apparaît pas, parce que `handle_unlock` réutilise encore `self.vault_bytes` figé au démarrage.

- [ ] **Step 2 : Modifier `handle_unlock`**

Dans `crates/sidvault-agent/src/actor.rs`, remplacer :

```rust
    fn handle_unlock(
        &mut self,
        args: sidvault_proto::message::UnlockArgs,
        correlation_id: u64,
        state_tx: &broadcast::Sender<VaultState>,
    ) -> Response {
        let Some(bytes) = self.vault_bytes.clone() else {
            return Response::Error(ErrorKind::NoVault);
        };

        let maintenant_ms = self.clock.now_ms();
        if let ThrottleVerdict::Temporisee { reste_ms } =
            self.unlock_throttle.verdict(maintenant_ms)
        {
            journal::unlock_attempt(
                correlation_id,
                "refusée sans dérivation : temporisation en cours",
                self.unlock_throttle.failures(),
                reste_ms,
            );
            return Response::Error(ErrorKind::InvalidCredentials);
        }
```

par :

```rust
    fn handle_unlock(
        &mut self,
        args: sidvault_proto::message::UnlockArgs,
        correlation_id: u64,
        state_tx: &broadcast::Sender<VaultState>,
    ) -> Response {
        // 1. Le coffre existe-t-il ? Un simple test de présence, pas une
        //    lecture — l'ordre documenté ci-dessous reste inchangé.
        if !store::vault_exists(&self.paths) {
            return Response::Error(ErrorKind::NoVault);
        }

        // 2. La temporisation est-elle écoulée ? Toujours avant la lecture
        //    complète du fichier : un refus ici ne doit coûter ni dérivation
        //    Argon2id, ni le coût — minime, mais réel — de lire le fichier
        //    entier.
        let maintenant_ms = self.clock.now_ms();
        if let ThrottleVerdict::Temporisee { reste_ms } =
            self.unlock_throttle.verdict(maintenant_ms)
        {
            journal::unlock_attempt(
                correlation_id,
                "refusée sans dérivation : temporisation en cours",
                self.unlock_throttle.failures(),
                reste_ms,
            );
            return Response::Error(ErrorKind::InvalidCredentials);
        }

        // 3. Lecture **à jour** du fichier, pas la copie mise en cache au
        //    démarrage de l'agent : une écriture externe (fenêtre native de
        //    portefeuille, `change-mot-de-passe`, restauration d'une
        //    sauvegarde) doit devenir visible ici, sans redémarrer l'agent
        //    (`docs/conception/specs/2026-08-24-agent-relit-le-coffre-design.md`).
        //    Un échec de lecture au-delà de l'absence déjà écartée ci-dessus
        //    — permission refusée, disque défaillant — est traité comme un
        //    refus d'identifiants ordinaire : le demandeur n'apprend jamais
        //    la cause exacte d'un refus de déverrouillage, seul le journal
        //    local la porte.
        let bytes = match store::read_vault_bytes(&self.paths) {
            Ok(bytes) => bytes,
            Err(erreur) => {
                journal::error_correlated(
                    correlation_id,
                    &format!("Unlock : relecture du coffre impossible : {erreur}"),
                );
                journal::unlock_attempt(
                    correlation_id,
                    "refusée : relecture du coffre impossible",
                    self.unlock_throttle.failures(),
                    0,
                );
                return Response::Error(ErrorKind::InvalidCredentials);
            }
        };
        self.vault_bytes = Some(bytes.clone());
```

**Attention** : la ligne `let resultat = LockedVault::parse(&bytes).and_then(|locked| locked.unlock(&credentials));` qui suit déjà dans le fichier continue de fonctionner telle quelle — `bytes` porte maintenant la valeur fraîchement lue plutôt que le clone de `self.vault_bytes`, donc aucune autre ligne de la fonction n'a besoin de changer. Vérifier après l'édition que la fonction compile sans avertissement de variable inutilisée.

- [ ] **Step 3 : Modifier `status()`**

Remplacer :

```rust
    fn status(&self) -> StatusInfo {
        StatusInfo {
            state: self.lock_state,
            protocol_version: sidvault_proto::PROTOCOL_VERSION,
            manifest_mode: self.manifest_mode,
            vault_present: self.vault_bytes.is_some(),
        }
    }
```

par :

```rust
    fn status(&self) -> StatusInfo {
        StatusInfo {
            state: self.lock_state,
            protocol_version: sidvault_proto::PROTOCOL_VERSION,
            manifest_mode: self.manifest_mode,
            // Vérifié en direct, pas déduit de `self.vault_bytes` : ce champ
            // ne reflète plus fidèlement l'état du disque une fois `Unlock`
            // capable de le rafraîchir en cours de vie du processus, et
            // `Status` doit dire vrai même sans qu'un déverrouillage n'ait
            // eu lieu depuis qu'un coffre a été créé après le démarrage de
            // l'agent.
            vault_present: store::vault_exists(&self.paths),
        }
    }
```

- [ ] **Step 4 : Lancer le test de la Step 1 et vérifier qu'il passe**

Run: `cargo test -p sidvault-agent --test wire un_deverrouillage_relit_le_coffre 2>&1 | tail -40`
Expected: **PASS**.

- [ ] **Step 5 : Ajouter le test `Status` reflète un coffre créé après coup**

Dans `crates/sidvault-agent/tests/wire.rs` :

```rust
/// `Status` doit dire vrai sur l'existence du fichier même quand aucun
/// déverrouillage n'a eu lieu depuis que le coffre a été créé après le
/// démarrage de l'agent.
#[tokio::test]
async fn status_reflete_un_coffre_cree_apres_le_demarrage_de_l_agent() {
    let dir = tempfile::tempdir().unwrap();
    let handle = spawn_actor(dir.path());

    let mut client = connecter(handle.clone(), TrustClass::Terminal).await;
    match client.call(&Request::Status).await {
        Response::Status(info) => assert!(!info.vault_present, "aucun coffre ne devrait exister"),
        autre => panic!("réponse inattendue : {autre:?}"),
    }

    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);

    match client.call(&Request::Status).await {
        Response::Status(info) => assert!(
            info.vault_present,
            "le coffre créé après le démarrage de l'agent devrait être signalé présent"
        ),
        autre => panic!("réponse inattendue : {autre:?}"),
    }
}
```

Run: `cargo test -p sidvault-agent --test wire status_reflete_un_coffre_cree 2>&1 | tail -40`
Expected: **PASS**.

- [ ] **Step 6 : Ajouter le test « un coffre déjà déverrouillé ne se met pas à jour tout seul »**

```rust
/// Propriété inverse de celle du Step 1 : une session **déjà déverrouillée**
/// ne doit pas se mettre à jour toute seule quand le fichier change sous
/// elle — seul un nouveau déverrouillage relit le disque.
#[tokio::test]
async fn un_coffre_deja_deverrouille_ne_se_met_pas_a_jour_tout_seul() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);
    let handle = spawn_actor(dir.path());

    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    assert_eq!(
        terminal
            .call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
                keyfile: SecretBlob::new(KEYFILE.to_vec()),
            }))
            .await,
        Response::Unlocked
    );

    // Un second client, en mode direct, écrit une nouvelle entrée pendant
    // que la session ci-dessus reste ouverte — sans passer par `terminal`.
    preparer_une_entree_rangee(&handle, "Écrite pendant la session", &[], None, &[]).await;

    let entrees = match terminal.call(&lister("")).await {
        Response::Entries(e) => e,
        autre => panic!("réponse inattendue : {autre:?}"),
    };
    assert!(
        !entrees.iter().any(|e| e.title == "Écrite pendant la session"),
        "une session déjà déverrouillée ne doit pas voir une écriture externe sans se reverrouiller"
    );
}
```

Run: `cargo test -p sidvault-agent --test wire un_coffre_deja_deverrouille_ne_se_met_pas_a_jour 2>&1 | tail -40`
Expected: **PASS** dès l'écriture (cette propriété était déjà vraie avant ce plan — `self.unlocked` n'a jamais été concerné — ce test la rend explicite plutôt que supposée, comme demandé par la spec §5).

- [ ] **Step 7 : Lancer toute la suite de l'agent, en particulier la temporisation**

Run: `cargo test -p sidvault-agent 2>&1 | tail -60`
Expected: `test result: ok` partout, 0 échec — en particulier tout test de temporisation/refus d'identifiants existant doit rester vert sans avoir été modifié.

- [ ] **Step 8 : `cargo fmt`/`cargo clippy`**

Run: `cargo fmt -p sidvault-agent --check && cargo clippy -p sidvault-agent --all-targets --all-features -- -D warnings`
Expected: aucune sortie, aucune erreur.

- [ ] **Step 9 : Commit**

```bash
git add crates/sidvault-agent/src/actor.rs crates/sidvault-agent/tests/wire.rs
git commit -m "fix(agent): relit le coffre à chaque déverrouillage, Status vérifie le disque"
```

---

### Task 2 : Vérification finale du workspace

**Files:** aucun.

- [ ] **Step 1** : `cargo fmt --all --check` — aucune sortie.
- [ ] **Step 2** : `cargo clippy --all-targets --all-features -- -D warnings` — aucune sortie.
- [ ] **Step 3** : `cargo test --workspace --all-features 2>&1 | grep -E "test result:|FAILED"` — chaque ligne `ok`, aucun `FAILED`.
- [ ] **Step 4** : Rien à committer à cette étape — tâche de vérification seule.

---

## Self-Review

**Couverture de la spec** (`docs/conception/specs/2026-08-24-agent-relit-le-coffre-design.md`) :
- §4.1 (ordre des contrôles inchangé, relecture insérée au bon endroit) → Task 1, Step 2, avec le commentaire numéroté 1/2/3 recopié dans le code lui-même.
- §4.2 (`Status` vérifie le disque) → Task 1, Step 3.
- §4.3 (gestion d'erreurs de la relecture) → Task 1, Step 2, branche `Err(erreur)`.
- §5 (tests) → chacun des quatre tests listés dans la spec a son étape dédiée (Step 1/5/6, plus la non-régression couverte par le Step 7 déjà existant).
- §6 note 3 (vérifier les autres lecteurs de `vault_bytes`) → déjà vérifié avant l'écriture de ce plan : seuls `handle_unlock`, `status()`, la construction de l'`Actor` (lecture initiale, inchangée) et `handle_upsert`/l'équivalent (écriture après une modification faite par l'agent lui-même, inchangée) touchent ce champ — aucun autre lecteur.

**Aucun placeholder** : chaque étape porte le code exact à écrire, y compris les trois nouveaux tests en entier.

**Cohérence des types** : `store::vault_exists`/`store::read_vault_bytes` sont utilisés avec leurs signatures réelles, déjà vérifiées dans le code existant avant l'écriture de ce plan — aucune nouvelle fonction, aucun nouveau type.
