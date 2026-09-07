//! Bout en bout : `verify-wallet-seed` ne doit jamais coder son verdict dans
//! le code de sortie du **processus**.
//!
//! Ce n'est pas une propriété qu'un test de bibliothèque peut épingler : elle
//! porte sur ce que `main` fait de l'erreur, donc sur un vrai binaire lancé
//! deux fois — une bonne phrase, une mauvaise — dont on compare les codes de
//! sortie du système d'exploitation. `sidvault_cli::errors::CliError` a beau
//! avoir la bonne forme, seul un processus réel prouve que rien ne l'a
//! réencodée en route.
//!
//! `#![cfg(feature = "devtest")]` : sans cette fonctionnalité, `clap` refuse
//! `--mot-de-passe-de-test` et `--graine-de-test`, sur lesquels ce fichier
//! repose entièrement pour piloter un binaire sans terminal réel. Sans ce
//! garde, l'échec serait « add-wallet a échoué » sans dire pourquoi ; avec
//! lui, `cargo test` sans `--all-features` saute ce fichier proprement.

#![cfg(feature = "devtest")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sidvault_cli::paths::VaultPaths;
use sidvault_cli::vault_ops;
use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::rng::TestRng;
use sidvault_core::UnlockedVault;

const MDP: &[u8] = b"mot de passe maitre de test bout en bout verify-wallet-seed";
const KEYFILE: &[u8] = &[0x22; 32];

/// Vecteur officiel BIP-39, entropie de 128 bits à `0x7f` — le même que
/// `sidvault_core::wallet_seed::tests::mots_valides_12_variés`, repris ici
/// pour ne pas dépendre d'une fonction privée d'un autre crate.
const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn params() -> Argon2Params {
    Argon2Params {
        m_kib: 8192,
        t: 1,
        p: 1,
    }
}

/// Chemin du binaire `sidvault` déjà construit par `cargo build
/// --workspace --all-features`.
///
/// Ce test ne le compile pas lui-même : un `cargo build` lancé depuis un test
/// exécuté par `cargo test` attendrait le verrou du répertoire `target` que
/// le cargo extérieur détient déjà, ce qui bloquerait indéfiniment plutôt que
/// d'échouer proprement (même piège que documenté dans
/// `crates/sidvault-agent/tests/support/mod.rs`).
fn binaire_sidvault() -> PathBuf {
    let exe = std::env::current_exe().expect("chemin de l'exécutable de test");
    // `.../target/debug/deps/verify_wallet_seed-<hachage>.exe` -> `.../target/debug`.
    let target_dir = exe
        .parent()
        .and_then(|p| p.parent())
        .expect("structure de répertoire de cargo inattendue");
    let chemin = target_dir.join("sidvault.exe");
    assert!(
        chemin.exists(),
        "{} est absent : ce test exécute le vrai binaire du CLI et ne le compile pas \
         lui-même. Lancez d'abord :\n    cargo build --workspace --all-features",
        chemin.display()
    );
    chemin
}

/// Crée un coffre neuf, vide, sur disque — sans passer par `sidvault init`,
/// qui ouvre une fenêtre native de kit de récupération : rien à voir avec ce
/// que ce test vérifie, et rien qu'un processus de test doive piloter.
fn vault_neuf(dir: &Path) -> VaultPaths {
    let paths = VaultPaths::resolve(
        Some(dir.join("vault.svault")),
        Some(dir.join("vault.keyfile")),
    )
    .unwrap();
    std::fs::write(paths.keyfile(), KEYFILE).unwrap();

    let mut rng = TestRng::new(200);
    let (mut vault, _recuperation) = UnlockedVault::create(MDP, KEYFILE, params(), 0, &mut rng)
        .expect("création du coffre de test");
    vault_ops::save_new(paths.vault(), &paths.backups_dir(), &mut vault, &mut rng)
        .expect("écriture du coffre de test");
    paths
}

/// Commande `sidvault` préconfigurée avec ce coffre et son mot de passe
/// maître, fourni par `--mot-de-passe-de-test` : le seul moyen de piloter une
/// invite qui exige normalement un vrai terminal (`terminal::read_masked`
/// vérifie `is_terminal()`), donc de lancer ce binaire depuis un test.
fn sidvault(paths: &VaultPaths) -> Command {
    let mut cmd = Command::new(binaire_sidvault());
    cmd.arg("--coffre")
        .arg(paths.vault())
        .arg("--fichier-cle")
        .arg(paths.keyfile())
        .arg("--mot-de-passe-de-test")
        .arg(std::str::from_utf8(MDP).unwrap());
    cmd
}

/// Ajoute un portefeuille nommé `titre` et enregistre `phrase` comme graine,
/// via `add-wallet`. Titre, adresse et note passent par un tube (aucun n'est
/// un secret masqué) ; la phrase, elle, passe par `--graine-de-test` — le
/// même mécanisme que `--mot-de-passe-de-test`, puisque `read_masked` exige
/// lui aussi un vrai terminal.
fn ajouter_portefeuille(paths: &VaultPaths, titre: &str, phrase: &str) {
    let mut enfant = sidvault(paths)
        .arg("add-wallet")
        .arg("--graine-de-test")
        .arg(phrase)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("lancement de add-wallet");
    {
        let mut entree = enfant.stdin.take().expect("stdin du processus fils");
        // Titre, adresse (optionnelle), note (optionnelle), puis la
        // confirmation d'enregistrer la graine — vide vaut "oui" ici.
        write!(entree, "{titre}\n\n\nO\n").expect("écriture sur l'entrée standard du fils");
    }
    let sortie = enfant.wait_with_output().expect("attente de add-wallet");
    assert!(
        sortie.status.success(),
        "add-wallet a échoué : stdout={} stderr={}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    );
}

/// Lance `verify-wallet-seed` avec `phrase` comme candidate, et rend la
/// sortie complète du processus.
fn verifier(paths: &VaultPaths, selecteur: &str, phrase: &str) -> std::process::Output {
    sidvault(paths)
        .arg("verify-wallet-seed")
        .arg(selecteur)
        .arg("--graine-de-test")
        .arg(phrase)
        .output()
        .expect("lancement de verify-wallet-seed")
}

#[test]
fn le_code_de_sortie_ne_distingue_jamais_les_deux_verdicts() {
    let dir = tempfile::tempdir().unwrap();
    let paths = vault_neuf(dir.path());
    ajouter_portefeuille(&paths, "Portefeuille de vérification", PHRASE);

    let bonne = verifier(&paths, "Portefeuille de vérification", PHRASE);

    // Une phrase qui ne diffère de l'originale que par un seul mot — la
    // faute de recopie qu'une vérification de sauvegarde papier existe pour
    // attraper. Un mot de même longueur que l'original ("sausage" →
    // "satisfy", sept caractères chacun), comme dans
    // `sidvault_core::wallet_seed::tests`, pour la même raison : la longueur
    // ne doit rien décider ici, seul le contenu doit.
    let mut mots: Vec<&str> = PHRASE.split_whitespace().collect();
    mots[5] = "satisfy";
    let mauvaise_phrase = mots.join(" ");
    let mauvaise = verifier(&paths, "Portefeuille de vérification", &mauvaise_phrase);

    // Le cœur de ce test : le code de sortie du processus ne doit jamais
    // révéler lequel des deux verdicts est tombé. Sans cette assertion, un
    // futur « ce serait plus pratique scriptable » pourrait faire de cette
    // commande un oracle interrogeable en boucle sans qu'aucun autre test ne
    // s'en aperçoive.
    assert_eq!(
        bonne.status.code(),
        mauvaise.status.code(),
        "le code de sortie ne doit pas dépendre du verdict (bonne : {:?} / stdout={} ; \
         mauvaise : {:?} / stdout={})",
        bonne.status.code(),
        String::from_utf8_lossy(&bonne.stdout),
        mauvaise.status.code(),
        String::from_utf8_lossy(&mauvaise.stdout)
    );
    // Les deux issues sont un succès du point de vue du processus : la
    // comparaison a bien pu avoir lieu dans les deux cas.
    assert_eq!(bonne.status.code(), Some(0));

    let bonne_stdout = String::from_utf8_lossy(&bonne.stdout);
    let mauvaise_stdout = String::from_utf8_lossy(&mauvaise.stdout);
    assert!(
        bonne_stdout.contains("est bien celle enregistrée"),
        "stdout inattendu pour la bonne phrase : {bonne_stdout}"
    );
    assert!(
        mauvaise_stdout.contains("n'est PAS celle enregistrée"),
        "stdout inattendu pour la mauvaise phrase : {mauvaise_stdout}"
    );
    // Seule la sortie standard doit distinguer les deux issues.
    assert_ne!(bonne_stdout, mauvaise_stdout);
}

#[test]
fn l_absence_de_graine_enregistree_rend_un_code_de_sortie_non_nul() {
    // Distinct du cas ci-dessus : ici la comparaison elle-même est
    // impossible, ce qui est un véritable échec et doit le rester dans le
    // code de sortie (voir `WalletSeedStore::verifie`, cas `None`).
    let dir = tempfile::tempdir().unwrap();
    let paths = vault_neuf(dir.path());

    // Un portefeuille sans graine : on répond "non" à la proposition d'en
    // enregistrer une.
    let mut enfant = sidvault(&paths)
        .arg("add-wallet")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("lancement de add-wallet");
    {
        let mut entree = enfant.stdin.take().expect("stdin du processus fils");
        write!(entree, "Portefeuille sans graine\n\n\nN\n")
            .expect("écriture sur l'entrée standard du fils");
    }
    let sortie = enfant.wait_with_output().expect("attente de add-wallet");
    assert!(sortie.status.success(), "add-wallet a échoué");

    let resultat = verifier(&paths, "Portefeuille sans graine", PHRASE);
    assert_ne!(resultat.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&resultat.stdout).contains("Aucune graine n'est enregistrée"));
}
