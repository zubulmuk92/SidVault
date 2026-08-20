//! Contrat de format entre `scripts/install.ps1` (le producteur du manifeste
//! installé, `docs/j2a-spec.md` §4.2.1, jalon J5) et
//! `sidvault_agent::manifest::ClientManifest::load_installed` (son seul
//! lecteur). Les deux ne partagent aucun code — l'un est PowerShell, l'autre
//! Rust — donc rien d'autre qu'un test ne garantit qu'ils s'accordent sur le
//! format une fois `install.ps1` modifié.
//!
//! Le texte ci-dessous est la sortie **exacte**, octet pour octet, de la
//! fonction `Get-ManifesteEmpreintesToml` du script, extraite et exécutée en
//! dehors du script complet (qui exige `#Requires -RunAsAdministrator` et ne
//! peut donc pas tourner en CI) pour une entrée à trois clients :
//! `sidvault.exe` → `terminal`, `sidvault-ui.exe` → `renderer`,
//! `sidvault-proxy.exe` → `browser`. Si ce texte change de forme,
//! régénère-le en exécutant la fonction isolément plutôt qu'en l'ajustant à
//! la main : c'est le point du test.

use sha2::{Digest, Sha256};
use sidvault_agent::manifest::ClientManifest;

const MANIFESTE_TOML_TEL_QU_ECRIT_PAR_LE_SCRIPT: &str = "[[client]]\n\
filename = \"sidvault.exe\"\n\
fingerprint = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\
class = \"terminal\"\n\
\n\
[[client]]\n\
filename = \"sidvault-ui.exe\"\n\
fingerprint = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n\
class = \"renderer\"\n\
\n\
[[client]]\n\
filename = \"sidvault-proxy.exe\"\n\
fingerprint = \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"\n\
class = \"browser\"\n\
\n";

#[test]
fn le_toml_produit_par_le_script_d_installation_se_lit_correctement() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("clients.manifest.toml"),
        MANIFESTE_TOML_TEL_QU_ECRIT_PAR_LE_SCRIPT,
    )
    .unwrap();

    let manifeste = ClientManifest::load_installed(dir.path())
        .expect("le TOML produit par install.ps1 doit être accepté")
        .expect("le fichier existe, ce doit être Some");

    assert_eq!(manifeste.accepted_count(), 3);

    let empreinte_de = |octets: &str| -> [u8; 32] {
        data_encoding::HEXLOWER
            .decode(octets.as_bytes())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let terminal = empreinte_de("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let renderer = empreinte_de("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let browser = empreinte_de("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");

    assert_eq!(
        manifeste.class_for(&terminal),
        Some(sidvault_proto::TrustClass::Terminal)
    );
    assert_eq!(
        manifeste.class_for(&renderer),
        Some(sidvault_proto::TrustClass::Renderer)
    );
    assert_eq!(
        manifeste.class_for(&browser),
        Some(sidvault_proto::TrustClass::Browser)
    );

    // L'empreinte réelle d'un fichier quelconque ne s'y trouve pas — ce
    // test fixe le format, pas une empreinte de complaisance qui
    // correspondrait à tout.
    let empreinte_ailleurs: [u8; 32] = Sha256::digest(b"autre chose").into();
    assert_eq!(manifeste.class_for(&empreinte_ailleurs), None);
}
