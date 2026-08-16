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
    Argon2Params {
        m_kib: 8192,
        t: 1,
        p: 1,
    }
}

fn creds() -> Credentials<'static> {
    Credentials::PasswordKeyfile {
        password: MDP,
        keyfile: KEYFILE,
    }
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

    coffre
        .add_keyslot(
            &Credentials::Machine {
                password: MDP,
                machine_secret: &[0xAB; 32],
            },
            params(),
            4242,
            &mut rng,
        )
        .unwrap();

    let identifiant = EntryMeta {
        id: EntryId::from_bytes([1u8; 16]),
        kind: EntryKind::Login,
        title: "Banque — accents, émojis 🔐".to_owned(),
        urls: vec![
            "https://banque.example".to_owned(),
            "https://m.banque.example".to_owned(),
        ],
        username: Some("chris".to_owned()),
        folder: Some("Finance".to_owned()),
        tags: vec!["important".to_owned(), "2fa".to_owned()],
        created_at: T0,
        updated_at: T0 + 5_000,
    };
    coffre
        .upsert(
            identifiant,
            &EntrySecret {
                password: Some("correct-cheval-batterie-agrafe".to_owned()),
                note: None,
                totp: Some(TotpConfig {
                    secret: b"12345678901234567890".to_vec(),
                    digits: 6,
                    period_secs: 30,
                    algorithm: TotpAlgorithm::Sha1,
                }),
            },
            T0 + 5_000,
            &mut rng,
        )
        .unwrap();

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
    coffre
        .upsert(
            note,
            &EntrySecret {
                password: None,
                note: Some("ligne 1\nligne 2\tavec tabulation".to_owned()),
                totp: None,
            },
            T0,
            &mut rng,
        )
        .unwrap();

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
            assert_eq!(
                secret.password.as_deref(),
                Some("correct-cheval-batterie-agrafe")
            );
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
