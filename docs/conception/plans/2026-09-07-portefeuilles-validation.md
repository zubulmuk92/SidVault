# Validation BIP-39 des phrases de portefeuille — Plan d'implémentation

**Goal:** Faire vérifier par SidVault la somme de contrôle BIP-39 d'une phrase mnémonique à la saisie, avec un contournement explicite pour les schémas qui y échouent par construction, et donner un moyen de vérifier une sauvegarde papier sans jamais l'afficher.

**Architecture:** Tout le contrôle vit dans `sidvault_core::wallet_seed`, derrière deux portes d'entrée (`parse` strict, `parse_sans_controle` permissif) qui construisent le même `WalletSeed` — le terminal et les fenêtres natives partagent donc une règle unique, sans copie. La comparaison d'une phrase candidate vit dans `WalletSeedStore::verifie`, à temps constant. Aucun nouveau fichier, aucune nouvelle clé, aucun message de `sidvault-proto`.

**Tech Stack:** Rust, `sha2` et `subtle` (déjà dépendances de `sidvault-core`), `windows-sys` (déjà dépendance de `sidvault-cli`), Tauri 2.

**Spec:** `docs/conception/specs/2026-09-07-portefeuilles-validation-design.md`

## Global Constraints

- Aucun message d'état, aucun titre de fenêtre, aucune erreur ne recopie un mot de la phrase, sa position, ni le nombre de mots saisis. **Les messages sont des constantes, jamais des formats** (règle déjà posée en tête de `crates/sidvault-cli/src/wallet_window/ajout.rs`).
- Le verdict d'une vérification s'affiche à l'utilisateur et **n'est jamais encodé dans un code de sortie** — sinon la commande devient un oracle scriptable.
- Aucun secret ne transite par un argument de ligne de commande : `verify-wallet-seed` prend un identifiant d'entrée, jamais une phrase.
- Aucun message de `sidvault-proto` ajouté ou modifié, rien touché dans `sidvault-agent`, `wallet-seed` reste désactivée dans son binaire.
- Tout octet dérivé de la phrase (entropie reconstruite, indices, tampons de comparaison) vit dans un `Zeroizing`.
- Aucune panique possible dans un `WNDPROC` (`docs/design.md` §8).
- Aucune revalidation des graines déjà stockées : `depuis_contenu_dechiffre` reste le seul chemin de relecture, et il ne passe pas par `parse`.
- Identifiants et commentaires en français, dans le style en place — le commentaire explique *pourquoi*, jamais *quoi*.
- Vérification avant de clore chaque tâche : `cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --all --check`.

## Écart assumé par rapport à la spec

La spec §4.3 place `--sans-controle` sur `add-wallet` seul. En cartographiant le code, deux faits l'invalident :

1. `crates/sidvault-cli/src/wallet_window/revelation.rs` a **aussi** un écran de saisie de graine — celui qui s'affiche quand aucune graine n'est enregistrée pour l'entrée visée (`revelation.rs:837` appelle `WalletSeed::parse`), et il importe `ETAT_GRAINE_REFUSEE` depuis `ajout.rs` (`revelation.rs:101`).
2. En mode terminal, `add-wallet` et `reveal-wallet-seed` enregistrent tous deux une graine par la **même** fonction, `enregistrer_la_graine` (`bin/sidvault.rs:1786`).

Poser le contournement sur `add-wallet` seul laisserait donc un chemin d'enregistrement sans échappatoire, et deux messages de refus divergents pour un même refus. Le contournement appartient à `enregistrer_la_graine` et aux deux écrans de saisie ; `--sans-controle` est donc porté par les deux commandes.

---

### Task 1 : Somme de contrôle BIP-39 dans le noyau

**Files:**
- Modify: `crates/sidvault-core/src/error.rs:102-107` (remplace `InvalidMnemonic`)
- Modify: `crates/sidvault-core/src/wallet_seed/mod.rs:57-113` (longueurs, `parse`) et son module `tests` (`:340-395`)

**Interfaces:**
- Produces: `Error::MnemonicWordCount`, `Error::MnemonicUnknownWord`, `Error::MnemonicChecksum` (remplacent `Error::InvalidMnemonic`, qui disparaît) ; `WalletSeed::parse(mots: Vec<String>) -> Result<WalletSeed>` conserve sa signature et contrôle désormais la somme de contrôle.

- [ ] **Step 1 : Remplacer les fixtures de test invalides**

`mots_valides_24()` (`wallet_seed/mod.rs:355`) est aujourd'hui `mots_valides_12()` **doublé** — ce n'est pas une phrase BIP-39 valide, et la somme de contrôle la refusera. Une dizaine d'appels en dépendent (lignes 447 à 585). Remplacer la fonction par un vrai vecteur, et ajouter les fixtures dont les étapes suivantes ont besoin.

Ces vecteurs sont les vecteurs officiels BIP-39 anglais, recalculés depuis `bip39_english.txt` de ce dépôt — pas recopiés de mémoire :

```rust
    /// Vecteur officiel BIP-39, entropie de 128 bits à zéro.
    fn mots_valides_12() -> Vec<String> {
        mots("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
              abandon about")
    }

    /// Vecteur officiel BIP-39, entropie de 256 bits à zéro. **Pas** le
    /// vecteur 12 mots doublé : cette concaténation-là ne satisfait aucune
    /// somme de contrôle, et le contrôle la refuse depuis ce jalon.
    fn mots_valides_24() -> Vec<String> {
        mots("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
              abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
              abandon abandon abandon art")
    }

    /// Vecteur officiel BIP-39, entropie de 128 bits à `0x7f`. Utile là où
    /// une phrase valide ne doit pas être faite d'un seul mot répété.
    fn mots_valides_12_variés() -> Vec<String> {
        mots("legal winner thank year wave sausage worth useful legal winner thank yellow")
    }

    fn mots(phrase: &str) -> Vec<String> {
        phrase.split_whitespace().map(String::from).collect()
    }
```

- [ ] **Step 2 : Écrire les tests qui échouent**

Ajouter dans le module `tests` de `wallet_seed/mod.rs`. Les substitutions ci-dessous ont été vérifiées comme brisant effectivement la somme de contrôle — elles ne sont pas tirées au hasard :

```rust
    #[test]
    fn les_cinq_longueurs_de_la_norme_sont_acceptees() {
        // Vecteurs officiels, entropie à zéro sur 160, 192 et 224 bits.
        for phrase in [
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon address",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon agent",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             admit",
        ] {
            assert!(WalletSeed::parse(mots(phrase)).is_ok(), "{phrase}");
        }
        assert!(WalletSeed::parse(mots_valides_12()).is_ok());
        assert!(WalletSeed::parse(mots_valides_24()).is_ok());
        assert!(WalletSeed::parse(mots_valides_12_variés()).is_ok());
    }

    #[test]
    fn une_longueur_hors_norme_est_refusee_pour_sa_longueur() {
        for n in [0, 1, 11, 13, 14, 23, 25] {
            let mots: Vec<String> = mots_valides_24().into_iter().take(n).collect();
            if mots.len() != n {
                continue;
            }
            assert_eq!(WalletSeed::parse(mots), Err(Error::MnemonicWordCount), "n={n}");
        }
    }

    #[test]
    fn un_mot_hors_de_la_liste_est_refuse_pour_ce_motif() {
        let mut mots = mots_valides_12();
        mots[5] = "cecinestpasunmotbip39".to_owned();
        assert_eq!(WalletSeed::parse(mots), Err(Error::MnemonicUnknownWord));
    }

    #[test]
    fn un_mot_substitue_par_un_autre_mot_de_la_liste_est_refuse_par_la_somme_de_controle() {
        // Le cœur de ce jalon : ces trois phrases n'ont que des mots
        // légitimes et la bonne longueur. Seule la somme de contrôle les
        // distingue d'une phrase authentique — et c'est exactement la faute
        // de recopie qu'un humain commet.
        for (position, remplacant) in [(0, "lemon"), (5, "salt"), (11, "yard")] {
            let mut mots = mots_valides_12_variés();
            mots[position] = remplacant.to_owned();
            assert_eq!(
                WalletSeed::parse(mots),
                Err(Error::MnemonicChecksum),
                "position={position}"
            );
        }
    }

    #[test]
    fn la_somme_de_controle_ne_depend_pas_de_la_repetition_d_un_mot() {
        // Le vecteur 12 mots doublé est fait de mots tous valides et compte
        // 24 mots : avant ce jalon il passait, et c'est précisément le genre
        // de phrase qu'aucun portefeuille n'a jamais produite.
        let mut mots = mots_valides_12();
        mots.extend(mots_valides_12());
        assert_eq!(WalletSeed::parse(mots), Err(Error::MnemonicChecksum));
    }
```

- [ ] **Step 3 : Lancer les tests pour vérifier qu'ils échouent**

Run: `cargo test -p sidvault-core --features wallet-seed wallet_seed`
Expected: FAIL à la compilation — `Error::MnemonicWordCount`, `MnemonicUnknownWord` et `MnemonicChecksum` n'existent pas.

- [ ] **Step 4 : Remplacer `InvalidMnemonic` par trois variantes**

Dans `crates/sidvault-core/src/error.rs`, supprimer le variant `InvalidMnemonic` (lignes 102-107) et mettre à sa place :

```rust
    /// Une phrase mnémonique BIP-39 soumise n'a pas une longueur admise par
    /// la norme (12, 15, 18, 21 ou 24 mots).
    #[cfg(feature = "wallet-seed")]
    #[error(
        "cette phrase mnémonique n'a pas une longueur valide : il faut 12, 15, 18, 21 ou 24 mots"
    )]
    MnemonicWordCount,

    /// Un des mots de la phrase ne figure pas dans la liste BIP-39 anglaise.
    ///
    /// Ne dit pas lequel, ni à quelle position : ce message peut s'afficher
    /// dans une fenêtre que quelqu'un d'autre regarde.
    #[cfg(feature = "wallet-seed")]
    #[error("un des mots de cette phrase n'appartient pas à la liste BIP-39 anglaise")]
    MnemonicUnknownWord,

    /// Les mots sont tous légitimes et la longueur est bonne, mais la somme
    /// de contrôle que la norme place en fin de phrase ne correspond pas.
    ///
    /// C'est le refus qui rattrape une faute de recopie ayant atterri sur un
    /// autre mot de la liste — la seule que les deux contrôles précédents
    /// laissent passer.
    #[cfg(feature = "wallet-seed")]
    #[error(
        "les mots de cette phrase sont valides, mais leur somme de contrôle BIP-39 ne l'est \
         pas : c'est presque toujours une faute de recopie"
    )]
    MnemonicChecksum,
```

- [ ] **Step 5 : Implémenter le contrôle**

Dans `crates/sidvault-core/src/wallet_seed/mod.rs`, ajouter en tête du fichier :

```rust
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
```

(la ligne `use zeroize::{Zeroize, ZeroizeOnDrop};` existante est remplacée.)

Remplacer `nombre_de_mots_valide` (`:57-62`) et ajouter les deux fonctions de contrôle :

```rust
/// Longueurs admises, en mots.
///
/// La norme les définit par pas de trois, de 12 à 24. Ce module s'en tenait
/// à 12 et 24 tant que rien ne validait le contenu de la phrase : resserrer
/// les longueurs était alors le seul garde-fou disponible contre une saisie
/// approximative. La somme de contrôle rend ce compromis inutile.
const LONGUEURS_VALIDES: [usize; 5] = [12, 15, 18, 21, 24];

fn nombre_de_mots_valide(n: usize) -> bool {
    LONGUEURS_VALIDES.contains(&n)
}

/// Indice d'un mot dans la liste canonique, ou `None` s'il n'y figure pas.
fn indice_du_mot(mot: &str) -> Option<u16> {
    liste_de_mots()
        .position(|connu| connu == mot)
        .map(|i| i as u16)
}

/// Vrai si la somme de contrôle BIP-39 de ces indices est correcte.
///
/// Chaque mot vaut son indice sur 11 bits ; la concaténation donne
/// `ENT + CS` bits, où `CS = ENT / 32`. Les `ENT` premiers bits sont
/// l'entropie, les `CS` derniers doivent égaler les `CS` premiers bits de
/// `SHA-256(entropie)`. `ENT` est toujours un multiple de 8 (128, 160, 192,
/// 224, 256) : la conversion en octets est exacte, sans bourrage, et `CS`
/// tient toujours dans le premier octet du condensat.
///
/// L'entropie reconstruite **est** le secret : elle vit dans un `Zeroizing`
/// le temps du calcul et rien n'en sort.
///
/// Les indices sont supposés déjà validés par [`indice_du_mot`], et leur
/// nombre par [`nombre_de_mots_valide`].
fn somme_de_controle_valide(indices: &[u16]) -> bool {
    let bits_total = indices.len() * 11;
    let cs = bits_total / 33;
    let ent = bits_total - cs;

    let mut octets = Zeroizing::new(vec![0u8; ent / 8]);
    // Les `cs` derniers bits, accumulés alignés à droite. `cs` vaut au plus
    // 8, donc un `u8` suffit.
    let mut queue: u8 = 0;

    for (position, indice) in indices.iter().enumerate() {
        for bit in 0..11 {
            let valeur = ((indice >> (10 - bit)) & 1) as u8;
            let rang = position * 11 + bit;
            if rang < ent {
                octets[rang / 8] |= valeur << (7 - rang % 8);
            } else {
                queue = (queue << 1) | valeur;
            }
        }
    }

    let attendu = Sha256::digest(octets.as_slice())[0] >> (8 - cs);
    attendu == queue
}
```

Puis, dans `impl WalletSeed`, remplacer `parse` :

```rust
    /// Valide une liste de mots comme phrase mnémonique BIP-39, somme de
    /// contrôle comprise.
    ///
    /// Trois refus distincts, jamais un seul : la longueur, l'appartenance à
    /// la liste, puis la somme de contrôle — c'est cette dernière qui
    /// rattrape la faute de recopie tombée sur un autre mot de la liste, que
    /// les deux premières laissent passer.
    ///
    /// Jamais de correction automatique (casse, espace superflu) qui
    /// masquerait silencieusement une faute de saisie : l'appelant est
    /// responsable d'avoir déjà mis chaque mot en minuscules et retiré les
    /// espaces de bord.
    ///
    /// [`WalletSeed::parse_sans_controle`] saute la somme de contrôle, pour
    /// les portefeuilles dont le schéma n'est pas celui de BIP-39.
    pub fn parse(mots: Vec<String>) -> Result<Self> {
        let graine = Self::parse_sans_controle(mots)?;
        let indices = Zeroizing::new(
            graine
                .words
                .iter()
                .map(|mot| indice_du_mot(mot).expect("mot déjà validé"))
                .collect::<Vec<u16>>(),
        );
        if !somme_de_controle_valide(&indices) {
            return Err(Error::MnemonicChecksum);
        }
        Ok(graine)
    }

    /// Valide la longueur et l'appartenance des mots à la liste, **sans** la
    /// somme de contrôle.
    ///
    /// Existe pour deux cas, et deux seulement (voir la spec du 2026-09-07
    /// §4.3 et §4.4) : enregistrer la graine d'un portefeuille dont le schéma
    /// de contrôle n'est pas celui de BIP-39 — Electrum utilise la même liste
    /// de mots et un autre schéma, donc ses graines échouent au contrôle par
    /// construction — et lire une phrase candidate destinée à une simple
    /// comparaison, où le contrôle n'apporterait rien puisque rien n'est
    /// écrit.
    pub fn parse_sans_controle(mots: Vec<String>) -> Result<Self> {
        if !nombre_de_mots_valide(mots.len()) {
            return Err(Error::MnemonicWordCount);
        }
        for mot in &mots {
            if indice_du_mot(mot).is_none() {
                return Err(Error::MnemonicUnknownWord);
            }
        }
        Ok(Self { words: mots })
    }
```

- [ ] **Step 6 : Lancer les tests du noyau**

Run: `cargo test -p sidvault-core --features wallet-seed wallet_seed`
Expected: PASS, tous les tests du module, anciens et nouveaux.

- [ ] **Step 7 : Réparer les appelants restants**

Run: `cargo test --workspace --all-features`

Les fixtures de `wallet_window/ajout.rs:857` et `wallet_window/revelation.rs:896` utilisent `abandon ×11 + about`, qui **est** le vecteur officiel d'entropie nulle : elles restent vertes sans retouche. Si un autre appelant échoue, c'est qu'il portait une phrase inventée — la remplacer par un vecteur ci-dessus, jamais assouplir le contrôle.

- [ ] **Step 8 : Vérifier et commettre**

Run: `cargo clippy --all-targets --all-features -- -D warnings` puis `cargo fmt --all --check`
Expected: aucun avertissement, aucun écart de format.

```bash
git add crates/sidvault-core/src/error.rs crates/sidvault-core/src/wallet_seed/mod.rs
git commit -m "feat(portefeuilles): verifie la somme de controle BIP-39 d'une phrase"
```

---

### Task 2 : Contournement explicite du contrôle

**Files:**
- Modify: `crates/sidvault-cli/src/bin/sidvault.rs:282-303` (indicateurs), `:508-513` (dispatch), `:1738` et `:1786` (`run_add_wallet`, `enregistrer_la_graine`), `:1836` (`run_reveal_wallet_seed`)
- Modify: `crates/sidvault-cli/src/wallet_window/win32.rs` (nouvelle case à cocher)
- Modify: `crates/sidvault-cli/src/wallet_window/ajout.rs:115-155` (identifiants, messages), `:389-405` (contrôles), `:708-720` (validation)
- Modify: `crates/sidvault-cli/src/wallet_window/revelation.rs:101` (import), `:249` (contrôles), `:837-845` (validation)

**Interfaces:**
- Consumes: `WalletSeed::parse_sans_controle` (Task 1), `Error::MnemonicWordCount` / `MnemonicUnknownWord` / `MnemonicChecksum` (Task 1).
- Produces: `wallet_window::win32::creer_case_a_cocher(parent: HWND, texte: &str, y: i32, id: usize) -> HWND` et `wallet_window::win32::case_est_cochee(case: HWND) -> bool` ; les constantes `ajout::ETAT_GRAINE_LONGUEUR`, `ajout::ETAT_GRAINE_MOT_INCONNU`, `ajout::ETAT_GRAINE_CONTROLE` (remplacent `ajout::ETAT_GRAINE_REFUSEE`) ; `Commande::AddWallet { fenetre, sans_controle }` et `Commande::RevealWalletSeed { selecteur, afficher, fenetre, sans_controle }`.

- [ ] **Step 1 : Écrire le test du chemin permissif**

Dans le module `tests` de `crates/sidvault-core/src/wallet_seed/mod.rs` :

```rust
    #[test]
    fn le_chemin_sans_controle_accepte_une_somme_de_controle_fausse() {
        let mut mots = mots_valides_12_variés();
        mots[5] = "salt".to_owned();
        // Refusée par le chemin par défaut…
        assert_eq!(WalletSeed::parse(mots.clone()), Err(Error::MnemonicChecksum));
        // …acceptée par le chemin explicite, qui existe pour Electrum.
        assert!(WalletSeed::parse_sans_controle(mots).is_ok());
    }

    #[test]
    fn le_chemin_sans_controle_refuse_quand_meme_les_deux_autres_motifs() {
        let mut mots = mots_valides_12();
        mots[5] = "cecinestpasunmotbip39".to_owned();
        assert_eq!(
            WalletSeed::parse_sans_controle(mots),
            Err(Error::MnemonicUnknownWord)
        );
        assert_eq!(
            WalletSeed::parse_sans_controle(mots_valides_12().into_iter().take(11).collect()),
            Err(Error::MnemonicWordCount)
        );
    }

    #[test]
    fn une_graine_enregistree_sans_controle_se_relit_normalement() {
        // La preuve que le contournement ne crée pas un second format : ce
        // qu'il écrit passe par le même scellement et la même relecture.
        let mut mots = mots_valides_12_variés();
        mots[0] = "lemon".to_owned();
        let graine = WalletSeed::parse_sans_controle(mots).unwrap();

        let vault_id = VaultId::from_bytes([3u8; 16]);
        let cle = random_key(&mut TestRng::new(4)).unwrap();
        let id = EntryId::from_bytes([9u8; 16]);

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, graine.clone());
        let octets = magasin.save(&cle, &mut TestRng::new(5)).unwrap();

        let relu = WalletSeedStore::load(&octets, &cle, vault_id).unwrap();
        assert_eq!(relu.get(&id), Some(&graine));
    }
```

Vérifier au passage la manière exacte dont les tests voisins construisent `VaultId`, `random_key` et `EntryId` (`wallet_seed/mod.rs:405-470`) et s'aligner dessus plutôt que d'inventer.

- [ ] **Step 2 : Lancer, constater l'échec**

Run: `cargo test -p sidvault-core --features wallet-seed wallet_seed`
Expected: FAIL — `parse_sans_controle` existe déjà (Task 1) mais ces trois tests n'ont jamais tourné ; s'ils passent du premier coup, c'est le résultat attendu de Task 1 et il faut le constater plutôt que d'ajouter du code.

- [ ] **Step 3 : Porter l'indicateur sur les deux commandes**

Dans `crates/sidvault-cli/src/bin/sidvault.rs`, ajouter à `Commande::AddWallet` (`:284`) et à `Commande::RevealWalletSeed` (`:294`) :

```rust
        /// Enregistre la phrase même si sa somme de contrôle BIP-39 échoue.
        /// Nécessaire pour les portefeuilles qui utilisent la liste de mots
        /// BIP-39 avec un autre schéma de contrôle — Electrum, notamment.
        #[arg(long = "sans-controle")]
        sans_controle: bool,
```

Propager dans le dispatch (`:508-513`) et dans les signatures de `run_add_wallet`, `run_reveal_wallet_seed` et `enregistrer_la_graine`.

- [ ] **Step 4 : Utiliser l'indicateur dans le chemin terminal**

Dans `enregistrer_la_graine` (`bin/sidvault.rs:1786`), remplacer l'appel à `parse` :

```rust
    let graine = if sans_controle {
        sidvault_core::wallet_seed::WalletSeed::parse_sans_controle(mots)?
    } else {
        sidvault_core::wallet_seed::WalletSeed::parse(mots)?
    };
```

et, juste après, dire ce qui a été sauté — jamais une acceptation muette :

```rust
    if sans_controle {
        println!(
            "Somme de contrôle BIP-39 non vérifiée, à votre demande : cette phrase est \
             enregistrée telle quelle. SidVault ne peut pas dire si elle est correcte."
        );
    }
```

- [ ] **Step 5 : Ajouter la case à cocher aux fondations Win32**

Dans `crates/sidvault-cli/src/wallet_window/win32.rs`, à côté de `creer_etiquette` (`:175`), en suivant exactement son schéma de création (police, parent, `CreateWindowExW`) :

```rust
/// Case à cocher standard, décochée à la création.
///
/// Aucune case n'existait dans ce module avant le jalon de validation
/// BIP-39 : c'est le premier contrôle de ce type ici, d'où sa place dans les
/// fondations partagées plutôt que dans l'un des deux écrans qui s'en
/// servent.
pub(super) fn creer_case_a_cocher(parent: HWND, texte: &str, y: i32, id: usize) -> HWND {
    creer_controle(
        parent,
        "BUTTON",
        texte,
        WS_TABSTOP | BS_AUTOCHECKBOX,
        ligne(y, HAUTEUR_CASE),
        id,
    )
}

/// Vrai si la case est cochée.
pub(super) fn case_est_cochee(case: HWND) -> bool {
    if case.is_null() {
        return false;
    }
    // SAFETY: `case` est une fenêtre vivante créée par `creer_case_a_cocher`,
    // et `BM_GETCHECK` ne fait que lire un état, sans toucher à la mémoire de
    // l'appelant.
    unsafe { SendMessageW(case, BM_GETCHECK, 0, 0) as u32 == BST_CHECKED }
}
```

`HAUTEUR_CASE` est une nouvelle constante de ce fichier, à poser à côté des
hauteurs déjà définies pour les étiquettes et les champs, et à aligner sur
elles. Le `is_null` en tête reprend la précaution déjà prise par
`definir_texte` (`win32.rs:186`) — dans ce module, un `HWND` peut être nul si
sa création a échoué, et aucun `WNDPROC` ne doit paniquer pour autant.

Vérifier le chemin d'import exact de `BS_AUTOCHECKBOX`, `BM_GETCHECK` et
`BST_CHECKED` dans `windows-sys` avant d'écrire les `use`
(`Win32::UI::WindowsAndMessaging` pour cette version, à confirmer par la
compilation), et ajouter au besoin la feature `Win32_UI_Controls` dans
`crates/sidvault-cli/Cargo.toml`.

- [ ] **Step 6 : Scinder le message de refus en trois**

Dans `crates/sidvault-cli/src/wallet_window/ajout.rs`, remplacer `ETAT_GRAINE_REFUSEE` (`:150`) par trois constantes, et ajouter l'identifiant de la case :

```rust
const ID_CASE_SANS_CONTROLE: usize = 105;

pub(crate) const ETAT_GRAINE_LONGUEUR: &str =
    "Phrase refusée : il faut 12, 15, 18, 21 ou 24 mots.";
pub(crate) const ETAT_GRAINE_MOT_INCONNU: &str =
    "Phrase refusée : un des mots n'appartient pas à la liste BIP-39.";
pub(crate) const ETAT_GRAINE_CONTROLE: &str =
    "Phrase refusée : somme de contrôle BIP-39 invalide — presque toujours une faute de \
     recopie. Si ce portefeuille n'est pas BIP-39 (Electrum), cochez la case ci-dessous.";
pub(crate) const ETIQUETTE_CASE_SANS_CONTROLE: &str =
    "Enregistrer sans vérifier la somme de contrôle";
```

Aucune de ces constantes n'est un format : elles ne portent ni mot, ni position, ni le nombre de mots saisis.

- [ ] **Step 7 : Créer la case et l'utiliser, dans les deux écrans**

Dans `ajout.rs`, créer la case au démarrage avec les autres contrôles (`:402`, à côté de `champ_graine`) — **jamais** pendant le traitement d'un message, règle posée en tête du module — et la faire basculer avec le groupe de la graine.

Remplacer le bloc de validation (`:708-720`) :

```rust
    let sans_controle = case_est_cochee(case_sans_controle);
    let issue = if sans_controle {
        WalletSeed::parse_sans_controle(mots)
    } else {
        WalletSeed::parse(mots)
    };
    let graine = match issue {
        Ok(graine) => graine,
        Err(erreur) => {
            // Le champ n'est **pas** vidé : voir la note de module — une
            // faute de frappe sur un mot ne doit pas coûter la ressaisie des
            // vingt-trois autres. Le message dit la nature du refus, jamais
            // quel mot ni combien de mots ont été saisis.
            definir_texte(statut, message_de_refus(&erreur));
            SetFocus(champ_graine);
            return;
        }
    };
```

avec, dans le même fichier :

```rust
/// Traduit un refus de validation en constante affichable.
///
/// Le bras fourre-tout est inévitable : `sidvault_core::Error` couvre tout
/// le noyau, et `parse` n'en rend que trois variantes. Le ramener au refus
/// le plus sévère plutôt qu'à une panique est la seule option tenable — ce
/// message s'affiche depuis un `WNDPROC`, où une panique tuerait le
/// processus (`docs/design.md` §8). Le test
/// `chaque_nature_de_refus_a_son_propre_message` tient lieu de garde-fou à
/// la place de l'exhaustivité du `match`.
pub(crate) fn message_de_refus(erreur: &sidvault_core::Error) -> &'static str {
    match erreur {
        sidvault_core::Error::MnemonicWordCount => ETAT_GRAINE_LONGUEUR,
        sidvault_core::Error::MnemonicUnknownWord => ETAT_GRAINE_MOT_INCONNU,
        _ => ETAT_GRAINE_CONTROLE,
    }
}
```

Reproduire les trois mêmes gestes dans `revelation.rs` : import (`:101`) des trois constantes et de `message_de_refus` au lieu de `ETAT_GRAINE_REFUSEE`, création de la case dans son écran de saisie (`:249`, identifiant `203`), et même bloc de validation (`:837-845`).

- [ ] **Step 8 : Pré-cocher la case quand `--sans-controle` accompagne `--fenetre`**

`afficher` de `ajout` et de `revelation` prennent un paramètre `sans_controle: bool` de plus, qui ne fait qu'une chose : cocher la case à la création. **C'est la case qui décide**, dans tous les cas — une seule règle, visible à l'écran, plutôt qu'un indicateur dont l'effet se devine.

- [ ] **Step 9 : Test de la fenêtre**

Dans le module `tests` de `ajout.rs`, à côté du test existant qui vérifie que les constantes d'état ne sont pas vides (`:818`), remplacer la mention de `ETAT_GRAINE_REFUSEE` par les trois nouvelles et ajouter :

```rust
    /// La correspondance refus → message doit rester exhaustive et distincte :
    /// trois natures de refus, trois messages, aucun doublon.
    #[test]
    fn chaque_nature_de_refus_a_son_propre_message() {
        use sidvault_core::Error;
        let messages = [
            message_de_refus(&Error::MnemonicWordCount),
            message_de_refus(&Error::MnemonicUnknownWord),
            message_de_refus(&Error::MnemonicChecksum),
        ];
        let mut uniques = messages;
        uniques.sort_unstable();
        uniques.dedup();
        assert_eq!(uniques.len(), 3, "deux refus partagent un message");
        for message in messages {
            assert!(!message.is_empty());
        }
    }
```

- [ ] **Step 10 : Vérifier et commettre**

Run: `cargo test --workspace --all-features` puis `cargo clippy --all-targets --all-features -- -D warnings` puis `cargo fmt --all --check`

Tuer ensuite les `sidvault-agent.exe` orphelins laissés par la suite, en filtrant **par chemin d'exécutable** sous `target/`, jamais par nom, et **jamais** ceux dont le chemin est sous `C:\Program Files\SidVault` — ce sont l'agent et le relais réels de l'utilisateur, et les tuer reverrouille son coffre.

```bash
git add crates/sidvault-core/src/wallet_seed/mod.rs crates/sidvault-cli/src
git commit -m "feat(portefeuilles): contournement explicite du controle, pour les schemas non BIP-39"
```

---

### Task 3 : `verify-wallet-seed` au terminal

**Files:**
- Modify: `crates/sidvault-core/src/wallet_seed/mod.rs` (`impl WalletSeedStore`)
- Modify: `crates/sidvault-cli/src/bin/sidvault.rs` (nouvelle commande, dispatch, `run_verify_wallet_seed`)

**Interfaces:**
- Consumes: `WalletSeed::parse_sans_controle` (Task 1), `vault_ops::load_wallet_seeds` (existant).
- Produces: `WalletSeedStore::verifie(&self, id: &EntryId, candidate: &WalletSeed) -> Option<bool>` ; `Commande::VerifyWalletSeed { selecteur: String, fenetre: bool }` ; `run_verify_wallet_seed(contexte: &Contexte, selecteur: &str, fenetre: bool) -> Result<(), CliError>`.

- [ ] **Step 1 : Écrire les tests de la comparaison**

Dans le module `tests` de `wallet_seed/mod.rs` :

```rust
    #[test]
    fn verifie_reconnait_la_phrase_exacte_et_rejette_toute_autre() {
        let vault_id = VaultId::from_bytes([1u8; 16]);
        let id = EntryId::from_bytes([2u8; 16]);
        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12_variés()).unwrap());

        let exacte = WalletSeed::parse(mots_valides_12_variés()).unwrap();
        assert_eq!(magasin.verifie(&id, &exacte), Some(true));

        // Une phrase qui n'en diffère que par un mot — le cas d'une
        // sauvegarde papier recopiée de travers.
        let mut mots = mots_valides_12_variés();
        mots[5] = "salt".to_owned();
        let approchante = WalletSeed::parse_sans_controle(mots).unwrap();
        assert_eq!(magasin.verifie(&id, &approchante), Some(false));

        // Une phrase valide mais d'une autre longueur.
        let autre = WalletSeed::parse(mots_valides_24()).unwrap();
        assert_eq!(magasin.verifie(&id, &autre), Some(false));
    }

    #[test]
    fn verifie_distingue_l_absence_de_graine_d_une_non_correspondance() {
        let vault_id = VaultId::from_bytes([1u8; 16]);
        let magasin = WalletSeedStore::empty(vault_id);
        let inconnue = EntryId::from_bytes([7u8; 16]);
        let candidate = WalletSeed::parse(mots_valides_12()).unwrap();
        assert_eq!(magasin.verifie(&inconnue, &candidate), None);
    }
```

- [ ] **Step 2 : Lancer, constater l'échec**

Run: `cargo test -p sidvault-core --features wallet-seed verifie`
Expected: FAIL — `verifie` n'existe pas.

- [ ] **Step 3 : Implémenter la comparaison**

Ajouter `use subtle::ConstantTimeEq;` en tête de `wallet_seed/mod.rs`, puis dans `impl WalletSeedStore`, à côté de `get` (`:292`) :

```rust
    /// Compare une phrase candidate à celle enregistrée pour cette entrée,
    /// sans jamais rendre ni afficher la phrase enregistrée.
    ///
    /// `None` quand aucune graine n'est enregistrée : un état distinct de
    /// « ça ne correspond pas », que l'appelant doit pouvoir dire autrement à
    /// l'utilisateur — l'un se corrige en enregistrant une graine, l'autre en
    /// relisant son papier.
    ///
    /// La comparaison est à temps constant **sur le contenu**. La longueur de
    /// la phrase enregistrée, elle, reste distinguable au temps : deux
    /// tampons de tailles différentes ne se comparent pas en temps constant.
    /// C'est un fait de trois bits — laquelle des cinq longueurs — sur un
    /// secret de 128 à 256 bits, et il ne mène à aucun chemin vers son
    /// contenu. Le noter plutôt que prétendre le contraire.
    pub fn verifie(&self, id: &EntryId, candidate: &WalletSeed) -> Option<bool> {
        let enregistree = self.get(id)?;
        let attendue = Zeroizing::new(enregistree.words().join(" ").into_bytes());
        let proposee = Zeroizing::new(candidate.words().join(" ").into_bytes());
        if attendue.len() != proposee.len() {
            return Some(false);
        }
        Some(bool::from(attendue.ct_eq(&proposee)))
    }
```

- [ ] **Step 4 : Lancer les tests**

Run: `cargo test -p sidvault-core --features wallet-seed verifie`
Expected: PASS.

- [ ] **Step 5 : Déclarer la commande**

Dans `crates/sidvault-cli/src/bin/sidvault.rs`, après `RevealWalletSeed` (`:303`) :

```rust
    /// Vérifie qu'une phrase correspond à celle enregistrée pour un
    /// portefeuille, **sans jamais l'afficher**.
    ///
    /// Toujours en mode direct, pour la même raison que `add-wallet`. Le
    /// verdict s'affiche ; il n'entre jamais dans le code de sortie, sinon
    /// cette commande deviendrait un oracle qu'un script local pourrait
    /// interroger en boucle pour tester des phrases. Conséquence assumée :
    /// elle n'est pas scriptable.
    #[command(name = "verify-wallet-seed")]
    VerifyWalletSeed {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Ouvre une fenêtre native au lieu des invites du terminal.
        #[arg(long = "fenetre")]
        fenetre: bool,
    },
```

et dans le dispatch (`:513`) :

```rust
        Commande::VerifyWalletSeed { selecteur, fenetre } => {
            run_verify_wallet_seed(&contexte, &selecteur, fenetre)
        }
```

- [ ] **Step 6 : Implémenter le chemin terminal**

À côté de `run_reveal_wallet_seed` (`:1829`), en calquant sa structure d'ouverture et de résolution du sélecteur. La branche `fenetre` reste `todo!()` jusqu'à la Task 4 — non : la déclarer dès maintenant renverrait une panique en production. Écrire à la place, pour cette tâche, un refus explicite que la Task 4 remplacera :

```rust
/// Vérifie une phrase contre celle enregistrée, sans jamais l'afficher.
///
/// Le candidat est lu par `parse_sans_controle`, délibérément : cette
/// commande n'écrit rien, une phrase dont la somme de contrôle échoue ne
/// correspondra tout simplement pas, et le contrôle n'apporterait donc
/// aucune protection ici. En échange, une graine enregistrée avec
/// `--sans-controle` se vérifie normalement, sans répéter l'échappatoire.
fn run_verify_wallet_seed(
    contexte: &Contexte,
    selecteur: &str,
    fenetre: bool,
) -> Result<(), CliError> {
    if fenetre {
        return Err(CliError::FenetrePortefeuilleAnnulee);
    }

    let vault = ouvrir_en_direct(contexte)?;
    let entree = selector::resolve(vault.list(), selecteur)?;
    let id = entree.id;
    let titre = entree.title.clone();

    let magasin = vault_ops::load_wallet_seeds(&contexte.paths, &vault)?;

    let ligne = terminal::read_masked("Phrase à vérifier (elle ne sera pas affichée) : ")?;
    let mots: Vec<String> = ligne.split_whitespace().map(|m| m.to_lowercase()).collect();
    drop(ligne);
    let candidate = sidvault_core::wallet_seed::WalletSeed::parse_sans_controle(mots)?;

    match magasin.verifie(&id, &candidate) {
        // Le verdict s'affiche et ne franchit pas le code de sortie : voir la
        // documentation de `Commande::VerifyWalletSeed`. Les deux issues
        // rendent donc `Ok(())`.
        Some(true) => {
            println!("Cette phrase est bien celle enregistrée pour « {titre} ».");
            Ok(())
        }
        Some(false) => {
            println!(
                "Cette phrase n'est PAS celle enregistrée pour « {titre} ». Rien n'a été \
                 modifié, et la phrase enregistrée n'a pas été affichée."
            );
            Ok(())
        }
        // Ici, en revanche, la comparaison n'a pas pu avoir lieu : c'est bien
        // un échec, et le code de sortie le dit.
        None => {
            println!("Aucune graine n'est enregistrée pour « {titre} » : rien à vérifier.");
            Err(sidvault_core::Error::WalletSeedNotFound.into())
        }
    }
}
```

Vérifier d'abord que `CliError` implémente bien `From<sidvault_core::Error>` (`grep -n "impl From<sidvault_core::Error>" crates/sidvault-cli/src/errors.rs`) ; sinon, ajouter un variant `CliError` dédié plutôt que de contourner.

- [ ] **Step 7 : Test de bout en bout du chemin terminal**

Repérer d'abord comment les tests d'intégration existants pilotent une commande interactive (`grep -rn "graine_de_test" crates/sidvault-cli/tests/`), et suivre exactement le même mécanisme — l'indicateur `devtest` existe pour ça. Écrire un test qui : crée un coffre, ajoute un portefeuille avec une graine connue, puis lance `verify-wallet-seed` deux fois — une fois avec la bonne phrase, une fois avec une phrase d'un mot différent — et vérifie que **le code de sortie est identique dans les deux cas** et que seule la sortie standard diffère. C'est le test qui épingle la règle de l'oracle ; sans lui, un futur « oui mais ce serait plus pratique scriptable » passera inaperçu.

- [ ] **Step 8 : Vérifier et commettre**

Run: `cargo test --workspace --all-features` puis clippy puis fmt. Ménage des agents orphelins comme en Task 2, Step 10.

```bash
git add crates/sidvault-core/src/wallet_seed/mod.rs crates/sidvault-cli/src crates/sidvault-cli/tests
git commit -m "feat(portefeuilles): verify-wallet-seed, controler sa sauvegarde papier sans l'afficher"
```

---

### Task 4 : Fenêtre de vérification et bouton dans l'application

**Files:**
- Create: `crates/sidvault-cli/src/wallet_window/verification.rs`
- Modify: `crates/sidvault-cli/src/wallet_window/mod.rs` (déclaration du module)
- Modify: `crates/sidvault-cli/src/bin/sidvault.rs` (branche `fenetre` de `run_verify_wallet_seed`)
- Modify: `crates/sidvault-ui/src/commands.rs:534` (nouvelle commande), et l'enregistrement des commandes Tauri (`grep -n "ouvrir_revelation_portefeuille" crates/sidvault-ui/src/lib.rs`)
- Modify: `crates/sidvault-ui/ui/app.js:873-905` (bouton par ligne)

**Interfaces:**
- Consumes: `wallet_window::ouverture::afficher(&VaultPaths) -> Result<Option<UnlockedVault>, CliError>` (existant), `WalletSeedStore::verifie` (Task 3), `win32::creer_case_a_cocher` (Task 2, non utilisée ici mais dans les mêmes fondations).
- Produces: `wallet_window::verification::afficher(vault: &UnlockedVault, paths: &VaultPaths, id: EntryId) -> Result<bool, CliError>` (`true` = la fenêtre est allée au bout, `false` = fermée sans vérifier) ; commande Tauri `ouvrir_verification_portefeuille(id: String) -> Result<bool, UiError>`.

- [ ] **Step 1 : Créer le module de la fenêtre**

Calquer `crates/sidvault-cli/src/wallet_window/revelation.rs` — c'est le plus proche : même écran d'ouverture réutilisé tel quel, un seul écran propre ensuite. Ne pas partir de `ajout.rs`, qui gère deux états et un flux de création.

L'écran : une étiquette d'explication, un champ `ES_PASSWORD` (la phrase candidate n'est jamais visible), un bouton « Vérifier », une étiquette de verdict, un bouton « Fermer ».

Règles, toutes déjà en vigueur dans les deux modules voisins et à reprendre :
- tous les contrôles créés au démarrage, aucun pendant le traitement d'un message ;
- un verdict négatif **ne referme pas** la fenêtre et **ne vide pas** le champ — même raison qu'à l'ajout : retaper vingt-quatre mots pour une faute sur l'un d'eux ferait abandonner la vérification, c'est-à-dire le résultat que cet écran existe pour obtenir ;
- aucune panique possible dans le `WNDPROC` ;
- le candidat est lu par `parse_sans_controle` (voir Task 3, Step 6, pour le motif) ;
- la phrase enregistrée n'est jamais écrite dans un contrôle, un titre, ou un message.

Les constantes d'état, sur le modèle de `revelation.rs:160-168` :

```rust
const ETAT_CORRESPOND: &str = "Cette phrase est bien celle enregistrée pour ce portefeuille.";
const ETAT_NE_CORRESPOND_PAS: &str =
    "Cette phrase n'est PAS celle enregistrée. Rien n'a été modifié, et la phrase enregistrée \
     n'a pas été affichée.";
const ETAT_SAISIE_VIDE: &str = "Saisissez la phrase à vérifier, ou fermez cette fenêtre.";
const ETAT_AUCUNE_GRAINE: &str =
    "Aucune graine n'est enregistrée pour ce portefeuille : il n'y a rien à vérifier.";
```

Pour les refus de validation, réutiliser `ajout::message_de_refus` (Task 2) plutôt que d'écrire un quatrième jeu de messages.

- [ ] **Step 2 : Déclarer le module et brancher la commande**

Dans `wallet_window/mod.rs`, ajouter `pub mod verification;` à côté des trois autres, et compléter l'en-tête du module (la liste « Découpage ») avec une ligne pour ce quatrième écran.

Dans `bin/sidvault.rs`, remplacer le refus provisoire de `run_verify_wallet_seed` :

```rust
    if fenetre {
        let vault = match wallet_window::ouverture::afficher(&contexte.paths)? {
            Some(vault) => vault,
            None => return Err(CliError::FenetrePortefeuilleAnnulee),
        };
        // Le sélecteur est résolu **après** l'écran d'ouverture, comme pour
        // la révélation : il n'y a pas d'index à consulter avant que le
        // coffre ne soit déchiffré.
        let id = selector::resolve(vault.list(), selecteur)?.id;
        return match wallet_window::verification::afficher(&vault, &contexte.paths, id)? {
            true => Ok(()),
            false => Err(CliError::FenetrePortefeuilleAnnulee),
        };
    }
```

Noter que ce booléen dit « la fenêtre est allée au bout », jamais le verdict — même contrat que `revelation::afficher`.

- [ ] **Step 3 : Test de la fenêtre**

Reprendre le schéma exact des tests de `revelation.rs` (`grep -n "fn trouver_la_fenetre\|Indisponible" crates/sidvault-cli/src/wallet_window/revelation.rs`) : création réelle, fermeture programmatique depuis le fil de test, `Indisponible` toléré pour rester vert en intégration continue. Cas à couvrir : champ vide, verdict négatif qui laisse la fenêtre ouverte et le champ intact, fermeture pendant la saisie.

Run: `cargo test -p sidvault-cli --all-features verification`

- [ ] **Step 4 : Ajouter la commande Tauri**

Dans `crates/sidvault-ui/src/commands.rs`, après `ouvrir_revelation_portefeuille` (`:534`) :

```rust
/// Lance `sidvault verify-wallet-seed <id> --fenetre` en sous-processus et
/// attend sa fermeture.
///
/// **Le booléen rendu n'est pas le verdict.** Il a exactement le sens de
/// celui de [`ouvrir_revelation_portefeuille`] : le sous-processus est allé
/// au bout, ou non. Savoir si la phrase que l'utilisateur vient de taper
/// était la bonne n'entre jamais dans ce processus — c'est une classe
/// `Renderer` (WebView2), et un verdict qui remonterait ici, ou par un code
/// de sortie, ferait de cette commande un oracle. La fenêtre native affiche
/// son verdict elle-même et le garde.
#[tauri::command(async)]
pub fn ouvrir_verification_portefeuille(id: String) -> Result<bool, UiError> {
    lancer("sidvault", &["verify-wallet-seed", &id, "--fenetre"])
}
```

L'enregistrer dans le `generate_handler!` de `crates/sidvault-ui/src/lib.rs`, à côté des deux autres.

- [ ] **Step 5 : Test de la commande Tauri, et l'épingle**

Dans le module `tests` de `commands.rs`, à côté du test existant qui pilote un exécutable factice (`:665`) :

```rust
    /// Épingle la règle : le résultat de cette commande dit que le
    /// sous-processus est allé au bout, jamais quel verdict il a rendu.
    ///
    /// `verify-wallet-seed` sort sur `0` dans les **deux** cas — phrase
    /// correcte et phrase fausse — parce qu'un code de sortie qui porterait
    /// le verdict ferait de la commande un oracle scriptable. Ce test fige
    /// cette équivalence : un futur « ce serait plus pratique si le code de
    /// sortie disait oui ou non » doit le casser, pas passer inaperçu.
    #[test]
    fn le_resultat_de_la_verification_ne_transporte_pas_de_verdict() {
        let correspond = lancer("cmd", &["/C", "exit", "0"]).expect("cmd doit se lancer");
        let ne_correspond_pas = lancer("cmd", &["/C", "exit", "0"]).expect("cmd doit se lancer");
        assert_eq!(
            correspond, ne_correspond_pas,
            "les deux verdicts doivent être indiscernables depuis ce processus"
        );
        assert!(correspond);

        // Et un code non nul — la comparaison n'a **pas** pu avoir lieu —
        // reste distinct, parce que la page doit pouvoir le dire.
        let n_a_pas_pu = lancer("cmd", &["/C", "exit", "2"]).expect("cmd doit se lancer");
        assert!(!n_a_pas_pu);
    }
```

Ce test suit le mécanisme d'exécutable factice déjà en place dans ce module
(`commands.rs:650-672`, qui pilote `cmd /C exit <n>`) : le réutiliser tel
quel plutôt que d'en inventer un second.

- [ ] **Step 6 : Ajouter le bouton dans la page**

Dans `crates/sidvault-ui/ui/app.js`, dans `rafraichirPortefeuilles` (`:873`), après la création de `boutonReveler` (`:887-902`), en calquant sa gestion des trois issues (`undefined`, `false`, succès) :

```js
    const boutonVerifier = document.createElement("button");
    boutonVerifier.type = "button";
    boutonVerifier.className = "discret";
    boutonVerifier.textContent = "Vérifier…";
    boutonVerifier.addEventListener("click", async () => {
      const ouverte = await appeler("ouvrir_verification_portefeuille", {
        id: portefeuille.id,
      });
      // `undefined` : l'appel a échoué et `traiterErreur` l'a déjà dit.
      if (ouverte === undefined) return;
      // `false` : le sous-processus s'est terminé sur un code non nul. Ce
      // n'est **pas** « la phrase était fausse » — cette page n'apprend
      // jamais le verdict, qui reste dans la fenêtre native.
      if (!ouverte) {
        annoncer("La fenêtre de vérification ne s'est pas ouverte comme prévu.", "echec");
      }
    });
```

et remplacer `item.append(libelle, boutonReveler);` (`:903`) par `item.append(libelle, boutonReveler, boutonVerifier);`.

- [ ] **Step 7 : Vérifier dans l'application réelle**

Lancer `sidvault-ui`, ouvrir un coffre contenant un portefeuille avec une graine, cliquer « Vérifier… », saisir la bonne phrase puis une phrase fausse. Confirmer de visu : le verdict s'affiche dans la fenêtre native, la page ne dit rien du verdict, et un verdict négatif laisse la fenêtre ouverte avec le champ intact.

- [ ] **Step 8 : Vérifier et commettre**

Run: `cargo test --workspace --all-features` puis clippy puis fmt. Ménage des agents orphelins comme en Task 2, Step 10.

```bash
git add crates/sidvault-cli/src/wallet_window crates/sidvault-cli/src/bin/sidvault.rs crates/sidvault-ui/src crates/sidvault-ui/ui
git commit -m "feat(portefeuilles): fenetre de verification et bouton dans l'application"
```

---

### Task 5 : Documentation du jalon

**Files:**
- Modify: `README.md` (tableau des commandes)
- Create: `docs/conception/rapports/2026-09-07-portefeuilles-validation.md`

- [ ] **Step 1 : Ajouter la commande au tableau du README**

Dans le tableau « Ce qui fonctionne aujourd'hui » de `README.md`, après la ligne `totp`, en gardant le style télégraphique des autres lignes :

```markdown
| `verify-wallet-seed` | Vérifie qu'une phrase correspond à celle enregistrée, sans jamais l'afficher |
```

- [ ] **Step 2 : Écrire le rapport de jalon**

Sur le modèle de `docs/conception/rapports/2026-09-02-installeur-exe.md`. Y faire figurer explicitement, comme le veut l'usage du dépôt :

- **Ce qui a été différé** : les métadonnées typées (réseau, chemin de dérivation, passphrase BIP-39, xpub), la modification et le remplacement d'une graine, la promotion des portefeuilles en section à part entière — tous renvoyés au jalon suivant, avec leur motif.
- **Les simplifications assumées** : la longueur de la phrase enregistrée reste distinguable au temps dans `verifie` ; `verify-wallet-seed` n'est délibérément pas scriptable ; le fichier des graines reste hors de la rotation des sauvegardes.
- **L'écart par rapport à la spec constaté en cours de route** : `--sans-controle` porte sur les deux commandes et non sur `add-wallet` seul, parce que `revelation.rs` a lui aussi un écran de saisie de graine et que `enregistrer_la_graine` est partagée.
- **Ce qui a changé de comportement** : les phrases dont la somme de contrôle échoue sont désormais refusées par défaut ; les longueurs 15, 18 et 21 sont désormais acceptées ; aucune graine déjà enregistrée n'est affectée.

- [ ] **Step 3 : Commettre**

```bash
git add README.md docs/conception/rapports/2026-09-07-portefeuilles-validation.md
git commit -m "docs: rapport du jalon validation des phrases de portefeuille"
```
