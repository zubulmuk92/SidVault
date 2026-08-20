//! `sidvault reinitialiser-mot-de-passe` — remplace un mot de passe maître
//! perdu, par la clé de récupération.
//!
//! # Le trou que cette commande ferme
//!
//! Le kit de récupération promet, dès sa remise, d'ouvrir le coffre **à lui
//! seul** (`docs/design.md` §4.2, §4.8). Avant cette commande, rien dans le
//! CLI ne tenait cette promesse : `change-mot-de-passe` exige le mot de passe
//! maître **actuel**, ce qui est précisément ce qu'un propriétaire qui a
//! perdu son mot de passe n'a plus. Le seul recours documenté restait de
//! réécrire le fichier à la main avec `sidvault-devtest`, un binaire de
//! développement jamais livré. Entre la perte du mot de passe et cette
//! commande, un coffre par ailleurs intact — fichier-clé présent, clé de
//! récupération en main — n'avait donc, en pratique, aucune porte de sortie
//! par le CLI.
//!
//! # Pourquoi le fichier-clé reste exigé
//!
//! La clé de récupération ouvre le coffre à elle seule — elle n'a besoin
//! d'aucun autre facteur pour ça (`docs/design.md` §4.2). Mais le nouveau
//! keyslot mot de passe + fichier-clé, lui, a besoin du fichier-clé comme
//! poivre Argon2id (`docs/design.md` §4.4) : c'est la même exigence que
//! `change-mot-de-passe` déjà, transposée à un point d'entrée différent.
//! Cette commande ne recrée donc pas un accès si le fichier-clé est **aussi**
//! perdu — dans ce cas-là, tout ce qu'elle peut prouver, c'est que
//! l'exemplaire trouvé sur cette machine correspond bien au kit papier
//! (`docs/design.md` §4.2 : « le vol du fichier-clé et du mot de passe
//! maître » ouvre le coffre, ce n'est pas une faille, c'est le fonctionnement
//! voulu — et la perte des deux à la fois se comporte symétriquement).
//!
//! # Autorisation
//!
//! **Ouvrir le coffre avec la clé de récupération est la preuve d'accès.**
//! Aucun autre facteur n'est demandé avant : c'est exactement la propriété
//! que le kit promet, appliquée ici plutôt que contournée. Un attaquant qui
//! n'aurait que le fichier coffre et le fichier-clé, sans la clé de
//! récupération, ne peut donc rien réinitialiser.

use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::keyslot::Credentials;
use sidvault_core::model::VaultId;
use sidvault_core::recovery::RecoveryKey;
use sidvault_core::rng::Rng;
use sidvault_core::{LockedVault, UnlockedVault};
use zeroize::Zeroizing;

use crate::atomic_write::WriteReport;
use crate::errors::CliError;
use crate::keyfile;
use crate::paths::VaultPaths;
use crate::vault_ops;

/// Coffre ouvert par la clé de récupération, prêt à recevoir un nouveau mot
/// de passe maître.
///
/// Obtenir cette valeur est la preuve d'accès : le coffre a réellement été
/// déverrouillé par la clé de récupération (voir l'en-tête de ce module).
pub struct ReinitialisationPrepare {
    vault: UnlockedVault,
    keyfile_bytes: Zeroizing<Vec<u8>>,
}

impl ReinitialisationPrepare {
    /// Identifiant du coffre concerné, pour l'afficher avant de demander le
    /// nouveau mot de passe.
    pub fn vault_id(&self) -> &VaultId {
        self.vault.vault_id()
    }
}

impl core::fmt::Debug for ReinitialisationPrepare {
    /// Masque le fichier-clé : ce type le porte en clair.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReinitialisationPrepare")
            .field("vault_id", self.vault.vault_id())
            .field("keyfile_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Ouvre le coffre avec la clé de récupération, et lit le fichier-clé
/// nécessaire au nouveau keyslot mot de passe.
///
/// Rien n'est écrit ici. Une clé de récupération erronée rend l'erreur du
/// noyau (`IntegrityFailure` / `NoMatchingKeyslot`), traduite en
/// [`CliError::BadCredentials`] comme partout ailleurs dans ce CLI — jamais
/// de distinction observable entre « clé de récupération fausse » et
/// « coffre corrompu », pour ne pas offrir d'oracle.
pub fn preparer_reinitialisation(
    paths: &VaultPaths,
    recovery_key: &RecoveryKey,
) -> Result<ReinitialisationPrepare, CliError> {
    if !paths.vault().exists() {
        return Err(CliError::VaultNotFound(paths.vault().to_path_buf()));
    }
    let octets = std::fs::read(paths.vault())?;
    let locked = LockedVault::parse(&octets)?;
    let vault = locked.unlock(&Credentials::Recovery { key: recovery_key })?;
    let keyfile_bytes: Zeroizing<Vec<u8>> = keyfile::read(paths.keyfile())?;
    Ok(ReinitialisationPrepare {
        vault,
        keyfile_bytes,
    })
}

/// Réemballe le keyslot mot de passe + fichier-clé autour du nouveau mot de
/// passe, puis écrit — vérification faite.
///
/// Même séquence de sûreté que `commands::rotation::appliquer_changement` :
/// le keyslot fabriqué est rouvert avant d'être installé, le fichier candidat
/// est rouvert avec le nouveau facteur avant de prendre la place de
/// l'ancien, et l'ancien fichier est sauvegardé au passage
/// (`vault_ops::save_verified`). Rien n'est écrit avant que tout ait
/// réussi : un échec à n'importe quel point laisse le coffre sur disque
/// intact, ouvrable par la clé de récupération comme avant.
///
/// La clé de récupération n'est **pas** renouvelée par cette opération : elle
/// continue d'ouvrir le coffre après comme avant. Un propriétaire qui a dû
/// s'en servir sait déjà qu'il détient un secret capable d'ouvrir son coffre
/// à lui seul ; lui suggérer d'en tirer une nouvelle relève de
/// `renouveler-cle-de-recuperation`, une décision séparée.
pub fn appliquer_reinitialisation(
    paths: &VaultPaths,
    prepare: ReinitialisationPrepare,
    nouveau_mot_de_passe: &[u8],
    argon2: Argon2Params,
    rng: &mut impl Rng,
) -> Result<WriteReport, CliError> {
    let ReinitialisationPrepare {
        mut vault,
        keyfile_bytes,
    } = prepare;

    vault.change_master_password(nouveau_mot_de_passe, &keyfile_bytes, argon2, rng)?;

    let rapport = vault_ops::save_verified(
        paths,
        &mut vault,
        &Credentials::PasswordKeyfile {
            password: nouveau_mot_de_passe,
            keyfile: &keyfile_bytes,
        },
        rng,
    )?;
    Ok(rapport)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::rng::TestRng;

    use crate::commands;
    use crate::entry_input::EntryFields;

    const MDP_INITIAL: &str = "le mot de passe maitre oublie";
    const MDP_NOUVEAU: &str = "le mot de passe maitre de rechange";

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    struct Bac {
        _dir: tempfile::TempDir,
        paths: VaultPaths,
        recovery_key: RecoveryKey,
    }

    fn bac(graine: u8) -> Bac {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::resolve(
            Some(dir.path().join("vault.svault")),
            Some(dir.path().join("vault.keyfile")),
        )
        .unwrap();
        let mut rng = TestRng::new(graine);

        let prepared =
            commands::init::prepare(MDP_INITIAL.as_bytes(), params(), 0, &mut rng).unwrap();
        let recovery_key = prepared.recovery_key.clone();
        commands::init::commit(&paths, prepared, &mut rng).unwrap();

        let mut vault = vault_ops::open(&paths, MDP_INITIAL.as_bytes()).unwrap();
        commands::add::add(
            &mut vault,
            EntryFields {
                title: "Banque".to_owned(),
                username: "chris".to_owned(),
                url: "https://banque.example".to_owned(),
                password: "correct-cheval-batterie".to_owned(),
                note: String::new(),
                totp_secret: String::new(),
            },
            0,
            &mut rng,
        )
        .unwrap();
        vault_ops::save(&paths, &mut vault, &mut rng).unwrap();

        Bac {
            _dir: dir,
            paths,
            recovery_key,
        }
    }

    fn secret_de_l_entree(vault: &UnlockedVault) -> String {
        let id = vault.list()[0].id;
        vault.reveal(&id).unwrap().password.clone().unwrap()
    }

    #[test]
    fn la_cle_de_recuperation_ouvre_et_le_nouveau_mot_de_passe_fonctionne_ensuite() {
        let bac = bac(1);
        let mut rng = TestRng::new(201);

        let prepare = preparer_reinitialisation(&bac.paths, &bac.recovery_key).unwrap();
        let id_avant = *prepare.vault_id();

        appliquer_reinitialisation(
            &bac.paths,
            prepare,
            MDP_NOUVEAU.as_bytes(),
            params(),
            &mut rng,
        )
        .unwrap();

        let rouvert = vault_ops::open(&bac.paths, MDP_NOUVEAU.as_bytes()).unwrap();
        assert_eq!(secret_de_l_entree(&rouvert), "correct-cheval-batterie");
        assert_eq!(rouvert.vault_id(), &id_avant);

        assert!(matches!(
            vault_ops::open(&bac.paths, MDP_INITIAL.as_bytes()),
            Err(CliError::BadCredentials)
        ));
    }

    #[test]
    fn la_cle_de_coffre_et_l_identifiant_survivent_a_la_reinitialisation() {
        let bac = bac(2);
        let mut rng = TestRng::new(202);

        let avant = vault_ops::open(&bac.paths, MDP_INITIAL.as_bytes()).unwrap();
        let id_avant = *avant.vault_id();
        let secret_avant = secret_de_l_entree(&avant);
        drop(avant);

        let prepare = preparer_reinitialisation(&bac.paths, &bac.recovery_key).unwrap();
        appliquer_reinitialisation(
            &bac.paths,
            prepare,
            MDP_NOUVEAU.as_bytes(),
            params(),
            &mut rng,
        )
        .unwrap();

        let apres = vault_ops::open(&bac.paths, MDP_NOUVEAU.as_bytes()).unwrap();
        assert_eq!(apres.vault_id(), &id_avant);
        assert_eq!(secret_de_l_entree(&apres), secret_avant);
    }

    #[test]
    fn la_cle_de_recuperation_continue_d_ouvrir_apres_la_reinitialisation() {
        let bac = bac(3);
        let mut rng = TestRng::new(203);

        let prepare = preparer_reinitialisation(&bac.paths, &bac.recovery_key).unwrap();
        appliquer_reinitialisation(
            &bac.paths,
            prepare,
            MDP_NOUVEAU.as_bytes(),
            params(),
            &mut rng,
        )
        .unwrap();

        let octets = std::fs::read(bac.paths.vault()).unwrap();
        let par_recuperation = LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::Recovery {
                key: &bac.recovery_key,
            })
            .unwrap();
        assert_eq!(
            secret_de_l_entree(&par_recuperation),
            "correct-cheval-batterie"
        );
    }

    #[test]
    fn une_mauvaise_cle_de_recuperation_est_refusee_et_rien_n_est_ecrit() {
        let bac = bac(4);
        let avant = std::fs::read(bac.paths.vault()).unwrap();
        let mut rng_fausse_cle = TestRng::new(9);
        let fausse_cle = sidvault_core::recovery::generate_recovery_key(&mut rng_fausse_cle);

        let resultat = preparer_reinitialisation(&bac.paths, &fausse_cle);
        assert!(matches!(resultat, Err(CliError::BadCredentials)));
        assert_eq!(std::fs::read(bac.paths.vault()).unwrap(), avant);
    }

    #[test]
    fn un_fichier_cle_absent_est_signale_sans_rien_ecrire() {
        let bac = bac(5);
        let avant = std::fs::read(bac.paths.vault()).unwrap();
        std::fs::remove_file(bac.paths.keyfile()).unwrap();

        assert!(matches!(
            preparer_reinitialisation(&bac.paths, &bac.recovery_key),
            Err(CliError::KeyfileUnreadable(_))
        ));
        assert_eq!(std::fs::read(bac.paths.vault()).unwrap(), avant);
    }

    #[test]
    fn debug_ne_revele_pas_le_fichier_cle() {
        let bac = bac(6);
        let prepare = preparer_reinitialisation(&bac.paths, &bac.recovery_key).unwrap();
        let rendu = format!("{prepare:?}");
        assert!(rendu.contains("REDACTED"), "rendu : {rendu}");

        let octets_cle = keyfile::read(bac.paths.keyfile()).unwrap();
        let hex: String = octets_cle.iter().map(|o| format!("{o:02x}")).collect();
        assert!(!rendu.contains(&hex), "le fichier-clé a fuité dans Debug");
    }

    #[test]
    fn une_rotation_reussie_laisse_une_sauvegarde_ouvrable_avec_l_ancien_mot_de_passe() {
        let bac = bac(7);
        let avant = std::fs::read(bac.paths.vault()).unwrap();
        let mut rng = TestRng::new(207);

        let prepare = preparer_reinitialisation(&bac.paths, &bac.recovery_key).unwrap();
        let rapport = appliquer_reinitialisation(
            &bac.paths,
            prepare,
            MDP_NOUVEAU.as_bytes(),
            params(),
            &mut rng,
        )
        .unwrap();
        assert!(rapport.had_previous);
        assert!(rapport.backup_ok);

        let octets_cle = keyfile::read(bac.paths.keyfile()).unwrap();
        let contenu = std::fs::read_dir(bac.paths.backups_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| std::fs::read(e.path()).ok())
            .find(|octets| *octets == avant)
            .expect("aucune sauvegarde ne porte le coffre d'avant l'opération");
        assert!(LockedVault::parse(&contenu)
            .unwrap()
            .unlock(&Credentials::PasswordKeyfile {
                password: MDP_INITIAL.as_bytes(),
                keyfile: &octets_cle,
            })
            .is_ok());
    }
}
