//! P14 (`docs/j2a-spec.md` §8.2) : les quatre combinaisons
//! (chemin sous la racine de confiance : oui/non) × (empreinte présente au
//! manifeste : oui/non), testées exhaustivement avec de vrais processus.
//! Seule (oui, oui) est acceptée.
//!
//! « Un test serait du théâtre » ici s'il simulait la vérification
//! d'empreinte : ce fichier lance de vrais binaires (des copies de
//! `cmd.exe`, de longue durée grâce à `ping`) depuis de vrais répertoires,
//! et interroge la vraie vérification Win32 (`docs/j2a-spec.md` §8.1).

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use sidvault_agent::manifest::ClientManifest;
use sidvault_agent::verify::{verify_client_pid, VerifyError};
use sidvault_proto::TrustClass;

fn cmd_exe() -> PathBuf {
    std::env::var("SystemRoot")
        .map(|racine| PathBuf::from(racine).join("System32").join("cmd.exe"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\Windows\System32\cmd.exe"))
}

/// Copie `cmd.exe` sous `nom` dans `dir`, et le lance en tâche de fond
/// longue (`ping`), pour laisser le temps à la vérification de s'exécuter.
fn lancer_copie(dir: &Path, nom: &str) -> (PathBuf, Child) {
    let cible = dir.join(nom);
    std::fs::copy(cmd_exe(), &cible).expect("copie de cmd.exe");
    let enfant = Command::new(&cible)
        .args(["/c", "ping -n 30 127.0.0.1 >NUL"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("le binaire copié doit démarrer");
    (cible, enfant)
}

struct EnfantGarde(Child);
impl Drop for EnfantGarde {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn oui_oui_chemin_sous_racine_et_empreinte_presente_est_accepte() {
    let racine = tempfile::tempdir().unwrap();
    let (_chemin, enfant) = lancer_copie(racine.path(), "sidvault.exe");
    let enfant = EnfantGarde(enfant);

    let manifeste = ClientManifest::scan_development(racine.path()).unwrap();
    let resultat = verify_client_pid(enfant.0.id(), &manifeste);
    assert_eq!(resultat.unwrap().class, TrustClass::Terminal);
}

#[test]
fn oui_non_chemin_sous_racine_mais_nom_inconnu_est_refuse() {
    let racine = tempfile::tempdir().unwrap();
    // Nom de la forme que cargo produit pour un exécutable de test : ce
    // second cas n'est pas artificiel, c'est précisément ce que la racine
    // de développement contient réellement à chaque compilation
    // (`docs/j2a-spec.md` §4.2.1, §8.1).
    let (_chemin, enfant) = lancer_copie(racine.path(), "sidvault_core-3f2a91c4e0b7d5a8.exe");
    let enfant = EnfantGarde(enfant);

    let manifeste = ClientManifest::scan_development(racine.path()).unwrap();
    assert_eq!(
        manifeste.accepted_count(),
        0,
        "un nom non reconnu ne doit jamais entrer au manifeste"
    );
    let resultat = verify_client_pid(enfant.0.id(), &manifeste);
    assert!(
        matches!(resultat, Err(VerifyError::UnknownFingerprint)),
        "résultat obtenu : {resultat:?}"
    );
}

#[test]
fn non_oui_empreinte_identique_mais_chemin_hors_racine_est_refuse() {
    // Une empreinte présente au manifeste (le même exécutable, octet pour
    // octet) mais lancée depuis un répertoire distinct de la racine de
    // confiance : le chemin canonisé n'est pas sous cette racine, donc
    // refusé — la seule des quatre combinaisons où empreinte et chemin
    // divergent.
    let racine = tempfile::tempdir().unwrap();
    let ailleurs = tempfile::tempdir().unwrap();

    std::fs::copy(cmd_exe(), racine.path().join("sidvault.exe")).unwrap();
    let manifeste = ClientManifest::scan_development(racine.path()).unwrap();

    let (_chemin, enfant) = lancer_copie(ailleurs.path(), "sidvault.exe");
    let enfant = EnfantGarde(enfant);

    let resultat = verify_client_pid(enfant.0.id(), &manifeste);
    assert!(
        matches!(resultat, Err(VerifyError::OutsideTrustRoot)),
        "résultat obtenu : {resultat:?}"
    );
}

#[test]
fn non_non_chemin_hors_racine_et_empreinte_absente_est_refuse() {
    let racine = tempfile::tempdir().unwrap();
    let ailleurs = tempfile::tempdir().unwrap();
    let manifeste = ClientManifest::scan_development(racine.path()).unwrap();

    let (_chemin, enfant) = lancer_copie(ailleurs.path(), "sidvault.exe");
    let enfant = EnfantGarde(enfant);

    let resultat = verify_client_pid(enfant.0.id(), &manifeste);
    assert!(
        matches!(resultat, Err(VerifyError::OutsideTrustRoot)),
        "résultat obtenu : {resultat:?}"
    );
}
