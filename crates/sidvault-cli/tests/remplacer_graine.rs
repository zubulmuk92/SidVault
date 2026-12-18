//! Bout en bout : `remplacer-graine` garde l'ancienne phrase dans
//! l'historique du portefeuille, `verify-wallet-seed` ne compare qu'à la
//! nouvelle, et `reveal-wallet-seed --ancienne 1` rend l'ancienne
//! (`docs/conception/specs/2026-12-18-portefeuilles-historique-design.md`).
//!
//! `#![cfg(feature = "devtest")]` pour la même raison que
//! `verify_wallet_seed.rs` : `--mot-de-passe-de-test` et `--graine-de-test`
//! n'existent qu'avec cette fonctionnalité.

#![cfg(feature = "devtest")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sidvault_cli::paths::VaultPaths;
use sidvault_cli::vault_ops;
use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::rng::TestRng;
use sidvault_core::UnlockedVault;

const MDP: &[u8] = b"mot de passe maitre de test bout en bout remplacer-graine";
const KEYFILE: &[u8] = &[0x22; 32];

/// Vecteur officiel BIP-39, entropie de 128 bits à `0x7f` (le même que
/// `sidvault_core::wallet_seed::tests::mots_valides_12_variés`), repris ici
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
    // `.../target/debug/deps/remplacer_graine-<hachage>.exe` -> `.../target/debug`.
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

/// Crée un coffre neuf, vide, sur disque, sans passer par `sidvault init`,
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
/// un secret masqué) ; la phrase, elle, passe par `--graine-de-test` : le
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
        // confirmation d'enregistrer la graine ; vide vaut "oui" ici.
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

/// Vecteur officiel BIP-39, entropie de 128 bits à zéro : la nouvelle phrase.
const NOUVELLE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn lancer(paths: &VaultPaths, args: &[&str], entree: &str) -> std::process::Output {
    let mut enfant = sidvault(paths)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("lancement de sidvault");
    {
        let mut stdin = enfant.stdin.take().expect("stdin du processus fils");
        stdin
            .write_all(entree.as_bytes())
            .expect("écriture sur stdin");
    }
    enfant.wait_with_output().expect("attente de sidvault")
}

#[test]
fn remplacer_garde_l_ancienne_et_verifier_ne_compare_qu_a_la_nouvelle() {
    let dir = tempfile::tempdir().unwrap();
    let paths = vault_neuf(dir.path());
    ajouter_portefeuille(&paths, "Portefeuille historique", PHRASE);

    let remplacement = lancer(
        &paths,
        &[
            "remplacer-graine",
            "Portefeuille historique",
            "--graine-de-test",
            NOUVELLE,
        ],
        "O\n",
    );
    assert!(
        remplacement.status.success(),
        "remplacer-graine a échoué : stdout={} stderr={}",
        String::from_utf8_lossy(&remplacement.stdout),
        String::from_utf8_lossy(&remplacement.stderr)
    );

    let verifier = |phrase: &str| {
        let sortie = lancer(
            &paths,
            &[
                "verify-wallet-seed",
                "Portefeuille historique",
                "--graine-de-test",
                phrase,
            ],
            "",
        );
        String::from_utf8_lossy(&sortie.stdout).into_owned()
    };
    assert!(verifier(NOUVELLE).contains("est bien celle enregistrée"));
    assert!(verifier(PHRASE).contains("n'est PAS celle enregistrée"));

    let actuelle = lancer(
        &paths,
        &[
            "reveal-wallet-seed",
            "Portefeuille historique",
            "--afficher",
        ],
        "",
    );
    let actuelle = String::from_utf8_lossy(&actuelle.stdout);
    assert!(
        actuelle.contains("about"),
        "phrase actuelle inattendue : {actuelle}"
    );
    assert!(
        actuelle.contains("1. remplacée le"),
        "historique non listé : {actuelle}"
    );

    let ancienne = lancer(
        &paths,
        &[
            "reveal-wallet-seed",
            "Portefeuille historique",
            "--afficher",
            "--ancienne",
            "1",
        ],
        "",
    );
    let ancienne = String::from_utf8_lossy(&ancienne.stdout);
    assert!(
        ancienne.contains("sausage"),
        "ancienne phrase inattendue : {ancienne}"
    );

    let hors_rang = lancer(
        &paths,
        &[
            "reveal-wallet-seed",
            "Portefeuille historique",
            "--afficher",
            "--ancienne",
            "2",
        ],
        "",
    );
    assert!(!hors_rang.status.success());
}
