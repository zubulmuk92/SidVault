//! Bout en bout : importer chaque format dans un vrai coffre sur disque, le
//! rouvrir dans un déverrouillage neuf, et vérifier que les entrées et leurs
//! secrets ont fait l'aller-retour — pas seulement que le code n'a pas
//! paniqué.
//!
//! `TestRng` (déterministe) tient lieu d'aléa partout ici : il n'y a rien à
//! prouver sur la qualité de l'aléa dans ce test, seulement sur le contenu
//! du coffre après import.

use std::path::Path;

use sidvault_cli::commands::import::{self, GenericColumns, ImportFormat};
use sidvault_cli::{paths::VaultPaths, vault_ops};
use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::rng::TestRng;
use sidvault_core::totp::totp_code;
use sidvault_core::UnlockedVault;

const MDP: &[u8] = b"mot de passe maitre de test bout en bout";
const KEYFILE: &[u8] = &[0x11; 32];

fn params() -> Argon2Params {
    Argon2Params {
        m_kib: 8192,
        t: 1,
        p: 1,
    }
}

fn fixture(nom: &str) -> Vec<u8> {
    let chemin = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(nom);
    std::fs::read(&chemin).unwrap_or_else(|e| panic!("lecture de {} : {e}", chemin.display()))
}

/// Crée un coffre neuf, vide, sur disque dans `dir`, et renvoie ses chemins.
fn vault_neuf(dir: &Path, rng: &mut TestRng) -> VaultPaths {
    let paths = VaultPaths::resolve(
        Some(dir.join("vault.svault")),
        Some(dir.join("vault.keyfile")),
    )
    .unwrap();
    std::fs::write(paths.keyfile(), KEYFILE).unwrap();

    let (mut vault, _recuperation) = UnlockedVault::create(MDP, KEYFILE, params(), 0, rng).unwrap();
    vault_ops::save_new(paths.vault(), &paths.backups_dir(), &mut vault, rng).unwrap();
    paths
}

/// Importe `parsed` (déjà analysé) dans le coffre à `paths`, sauvegarde,
/// puis rouvre le fichier depuis zéro pour vérifier que le contenu a
/// vraiment traversé le disque.
fn importer_et_rouvrir(
    paths: &VaultPaths,
    format: ImportFormat,
    octets: &[u8],
    columns: Option<&GenericColumns>,
    rng: &mut TestRng,
) -> UnlockedVault {
    let parsed = import::parse(format, octets, columns).unwrap();

    let mut vault = vault_ops::open(paths, MDP).unwrap();
    let plan = import::plan_import(vault.list(), parsed.records);
    let resume = import::apply_import(&mut vault, plan, false, 5_000, rng).unwrap();
    assert!(resume.added > 0, "rien n'a été importé");
    vault_ops::save(paths, &mut vault, rng).unwrap();

    // Rouverture indépendante : preuve que l'écriture sur disque, pas
    // seulement l'état en mémoire, porte les entrées importées.
    vault_ops::open(paths, MDP).unwrap()
}

#[test]
fn import_bitwarden_aller_retour() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = TestRng::new(100);
    let paths = vault_neuf(dir.path(), &mut rng);

    let octets = fixture("bitwarden.json");
    let relu = importer_et_rouvrir(&paths, ImportFormat::Bitwarden, &octets, None, &mut rng);

    assert_eq!(
        relu.list().len(),
        2,
        "les 2 entrées valides doivent être présentes"
    );
    let banque = relu
        .list()
        .iter()
        .find(|m| m.title == "Banque Alpha")
        .expect("Banque Alpha attendue");
    assert_eq!(banque.username.as_deref(), Some("chris@exemple.test"));
    assert_eq!(banque.folder.as_deref(), Some("Finances"));

    let secret = relu.reveal(&banque.id).unwrap();
    assert_eq!(
        secret.password.as_deref(),
        Some("correct-cheval-batterie-agrafe")
    );
    let totp = secret.totp.clone().expect("TOTP attendu");
    // Le code doit pouvoir se calculer : preuve que le secret a bien
    // traversé le décodage Base32 puis le chiffrement/déchiffrement du
    // coffre sans corruption.
    assert!(totp_code(&totp, 59).is_ok());
}

#[test]
fn import_1password_aller_retour() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = TestRng::new(101);
    let paths = vault_neuf(dir.path(), &mut rng);

    let octets = fixture("onepassword.csv");
    let relu = importer_et_rouvrir(&paths, ImportFormat::OnePassword, &octets, None, &mut rng);

    let deux = relu
        .list()
        .iter()
        .find(|m| m.title == "Site Deux")
        .expect("Site Deux attendue");
    let secret = relu.reveal(&deux.id).unwrap();
    assert_eq!(secret.password.as_deref(), Some("mot-de-passe-deux"));
    assert!(secret.note.as_deref().unwrap().contains("virgule"));
    assert!(secret.totp.is_some());
}

#[test]
fn import_keepass_aller_retour() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = TestRng::new(102);
    let paths = vault_neuf(dir.path(), &mut rng);

    let octets = fixture("keepass.csv");
    let relu = importer_et_rouvrir(&paths, ImportFormat::KeePass, &octets, None, &mut rng);

    let un = relu
        .list()
        .iter()
        .find(|m| m.title == "Site Un")
        .expect("Site Un attendue");
    assert_eq!(un.folder.as_deref(), Some("Personnel"));
    assert_eq!(
        relu.reveal(&un.id).unwrap().password.as_deref(),
        Some("mdp-un")
    );
}

#[test]
fn import_chrome_aller_retour() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = TestRng::new(103);
    let paths = vault_neuf(dir.path(), &mut rng);

    let octets = fixture("chrome.csv");
    let relu = importer_et_rouvrir(&paths, ImportFormat::Chrome, &octets, None, &mut rng);

    let un = relu
        .list()
        .iter()
        .find(|m| m.title == "Site Un")
        .expect("Site Un attendue");
    assert_eq!(
        relu.reveal(&un.id).unwrap().password.as_deref(),
        Some("mdp-un")
    );
}

#[test]
fn import_generique_aller_retour() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = TestRng::new(104);
    let paths = vault_neuf(dir.path(), &mut rng);

    let colonnes = import::parse_column_mapping(
        "titre=Nom,utilisateur=Identifiant,mot-de-passe=SecretMDP,url=Site,note=Commentaire,\
         totp=CodeOTP,dossier=Classeur",
    )
    .unwrap();
    let octets = fixture("generic.csv");
    let relu = importer_et_rouvrir(
        &paths,
        ImportFormat::Generic,
        &octets,
        Some(&colonnes),
        &mut rng,
    );

    let un = relu
        .list()
        .iter()
        .find(|m| m.title == "Service Un")
        .expect("Service Un attendue");
    assert_eq!(un.folder.as_deref(), Some("Perso"));
    let secret = relu.reveal(&un.id).unwrap();
    assert_eq!(secret.password.as_deref(), Some("mdp-un"));
    assert!(secret.totp.is_some());
}

#[test]
fn reimporter_le_meme_fichier_ne_duplique_rien() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = TestRng::new(105);
    let paths = vault_neuf(dir.path(), &mut rng);
    let octets = fixture("chrome.csv");

    let _ = importer_et_rouvrir(&paths, ImportFormat::Chrome, &octets, None, &mut rng);

    // Second import du même fichier : tout doit désormais être détecté
    // comme doublon, et le coffre ne doit pas grossir.
    let mut vault = vault_ops::open(&paths, MDP).unwrap();
    let avant = vault.list().len();
    let parsed = import::parse(ImportFormat::Chrome, &octets, None).unwrap();
    let plan = import::plan_import(vault.list(), parsed.records);
    assert!(
        plan.to_add.is_empty(),
        "tout devrait être en doublon au second passage"
    );
    let resume = import::apply_import(&mut vault, plan, false, 6_000, &mut rng).unwrap();
    assert_eq!(resume.added, 0);
    assert!(resume.skipped_duplicates > 0);
    assert_eq!(vault.list().len(), avant, "le coffre a grossi au réimport");
}
