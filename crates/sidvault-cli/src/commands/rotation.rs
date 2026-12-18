//! Rotation d'un facteur de déverrouillage : `sidvault change-mot-de-passe` et
//! `sidvault renouveler-cle-de-recuperation`.
//!
//! # Ce que ces deux commandes réécrivent, et ce qu'elles ne touchent pas
//!
//! Le coffre est bâti sur des keyslots façon LUKS (`docs/design.md` §4.2) : la
//! clé de coffre est tirée **une seule fois** à la création et enveloppée
//! séparément par chaque méthode de déverrouillage. Changer un facteur ne
//! réécrit donc que les 128 octets de son enregistrement de keyslot
//! (`docs/format-svault.md` §3) — jamais l'index, jamais un corps d'entrée.
//! C'est ce qui rend ces deux opérations instantanées quelle que soit la
//! taille du coffre, et c'est aussi ce qui garantit qu'aucun secret d'entrée
//! n'est rechiffré, donc qu'aucun ne peut être perdu en route.
//!
//! # Pourquoi ces commandes sont **toujours en mode direct**
//!
//! Elles ne cherchent pas l'agent et ne lui envoient aucun message, comme
//! `init` (voir l'en-tête de `src/bin/sidvault.rs`). Trois raisons, dans
//! l'ordre de poids :
//!
//! 1. **Changer le mot de passe maître exige de détenir le mot de passe
//!    maître.** C'est une capacité de classe `Terminal`, que ce binaire a
//!    déjà : il sait le lire dans une invite masquée d'un vrai terminal
//!    (`crate::master_password`) et il lie `sidvault-core`, donc il peut
//!    ouvrir le coffre et réécrire le keyslot lui-même. Router l'opération par
//!    l'agent n'apporterait rien de plus.
//! 2. **Cela ajouterait une surface de protocole pour rien.** Il faudrait de
//!    nouveaux messages portant le mot de passe **actuel et nouveau** dans le
//!    pipe, et une clé de récupération neuve dans le sens du retour. Chaque
//!    message est une surface à autoriser, à versionner et à auditer ; aucun
//!    besoin actuel ne la justifie.
//! 3. **L'agent détiendrait ensuite un coffre périmé.** Il ne relit le fichier
//!    qu'à son démarrage : après une rotation, il faut le redémarrer, ce que
//!    ces commandes disent explicitement — exactement comme `init` et
//!    `import`.
//!
//! # L'autorisation, et où elle est tranchée
//!
//! `sidvault-core` ne décide pas qui a le droit de faire tourner un keyslot
//! (voir la documentation de `UnlockedVault::verify_credentials`). Ici, la
//! politique est simple et n'a pas de trou : **les deux commandes commencent
//! par ouvrir le coffre avec le mot de passe maître courant et le
//! fichier-clé.** Un attaquant qui n'aurait que l'accès au fichier ne peut
//! donc rien faire tourner : il n'obtiendrait même pas la clé de coffre à
//! réemballer.

use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::keyslot::{Credentials, KeyslotKind};
use sidvault_core::model::VaultId;
use sidvault_core::recovery::RecoveryKey;
use sidvault_core::rng::Rng;
use sidvault_core::UnlockedVault;
use zeroize::Zeroizing;

use crate::atomic_write::WriteReport;
use crate::errors::CliError;
use crate::keyfile;
use crate::paths::VaultPaths;
use crate::vault_ops;

/// Issue d'un changement de mot de passe maître réussi.
///
/// Ne porte aucun secret : des paramètres de coût, un identifiant de coffre
/// déjà en clair dans l'en-tête du fichier, et le rapport d'écriture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangementReussi {
    /// Paramètres Argon2id qui étaient inscrits dans le keyslot avant le
    /// changement, s'ils étaient lisibles.
    pub argon2_avant: Option<Argon2Params>,
    /// Paramètres Argon2id désormais inscrits dans le keyslot.
    pub argon2_apres: Argon2Params,
    /// Identifiant du coffre, inchangé par construction — rendu pour que
    /// l'appelant puisse le montrer et que l'utilisateur constate qu'il s'agit
    /// bien du même coffre.
    pub vault_id: VaultId,
    /// Ce que l'écriture atomique a rapporté (sauvegarde de l'ancien fichier).
    pub rapport: WriteReport,
}

/// Coffre ouvert par le mot de passe **courant**, prêt à recevoir le nouveau.
///
/// Obtenir cette valeur est la preuve d'accès qui autorise le changement : le
/// coffre a réellement été déverrouillé (`docs/design.md` §4.2). Elle est
/// séparée de [`appliquer_changement`] pour que la couche interactive puisse
/// refuser un mot de passe courant erroné **avant** de faire saisir deux fois
/// un nouveau mot de passe et de dépenser une calibration.
pub struct ChangementPrepare {
    vault: UnlockedVault,
    keyfile_bytes: Zeroizing<Vec<u8>>,
    argon2_avant: Option<Argon2Params>,
}

impl ChangementPrepare {
    /// Prépare un changement à partir d'un coffre **déjà ouvert** avec le mot
    /// de passe courant et ce fichier-clé : c'est le cas de la fenêtre native
    /// (`crate::wallet_window::ouverture::afficher_avec_cle`), qui a fait la
    /// preuve d'accès elle-même. Même autorisation que [`preparer_changement`],
    /// sans redemander le mot de passe.
    pub fn depuis_coffre_ouvert(vault: UnlockedVault, keyfile_bytes: Zeroizing<Vec<u8>>) -> Self {
        let argon2_avant = argon2_du_slot_mot_de_passe(&vault);
        Self {
            vault,
            keyfile_bytes,
            argon2_avant,
        }
    }

    /// Paramètres Argon2id actuellement inscrits dans le keyslot mot de passe,
    /// pour les comparer à ceux que la machine sait payer aujourd'hui.
    pub fn argon2_actuel(&self) -> Option<Argon2Params> {
        self.argon2_avant
    }

    /// Identifiant du coffre, déjà en clair dans l'en-tête du fichier.
    pub fn vault_id(&self) -> &VaultId {
        self.vault.vault_id()
    }
}

impl core::fmt::Debug for ChangementPrepare {
    /// Masque le fichier-clé : ce type le porte en clair.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChangementPrepare")
            .field("vault_id", self.vault.vault_id())
            .field("argon2_avant", &self.argon2_avant)
            .field("keyfile_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Ouvre le coffre avec le mot de passe maître **courant** et le fichier-clé.
///
/// C'est l'étape d'autorisation : sans ces deux facteurs, la clé de coffre à
/// réemballer n'est même pas obtenue. Un attaquant qui ne détiendrait que
/// l'accès au fichier ne peut donc rien faire tourner.
pub fn preparer_changement(
    paths: &VaultPaths,
    mot_de_passe_actuel: &[u8],
) -> Result<ChangementPrepare, CliError> {
    // Lu une fois, ici : l'ouverture et le réemballage en ont tous les deux
    // besoin, et le relire ferait vivre deux tampons du même secret. Le
    // `Zeroizing` l'efface à la destruction de cette structure, y compris si
    // l'appelant abandonne en route.
    let keyfile_bytes: Zeroizing<Vec<u8>> = keyfile::read(paths.keyfile())?;
    let vault = vault_ops::open_with_keyfile(paths, mot_de_passe_actuel, &keyfile_bytes)?;
    let argon2_avant = argon2_du_slot_mot_de_passe(&vault);
    Ok(ChangementPrepare {
        vault,
        keyfile_bytes,
        argon2_avant,
    })
}

/// Réemballe le keyslot mot de passe + fichier-clé autour du nouveau mot de
/// passe, puis écrit — vérification faite.
///
/// `argon2` est **réinscrit** dans le keyslot. C'est délibéré, et c'est un
/// bénéfice de plus de cette commande : l'appelant y passe des paramètres
/// recalibrés sur la machine courante, de sorte qu'un coffre créé jadis sur
/// une machine plus modeste — ou avant une mise à niveau de matériel —
/// récupère un coût de dérivation à la hauteur de ce que la machine sait payer
/// aujourd'hui. Un changement de mot de passe rafraîchit donc aussi le coût,
/// sans qu'il y ait une opération séparée à connaître pour cela.
///
/// Le fichier-clé n'est pas remplacé : il reste le même poivre, et le kit de
/// récupération déjà imprimé continue de le reproduire fidèlement. Un
/// changement de mot de passe maître ne périme donc pas le kit.
///
/// # Ordre des opérations, qui est la sûreté même
///
/// 1. Le coffre est déjà ouvert par le mot de passe courant
///    ([`preparer_changement`]) — la preuve d'accès est acquise.
/// 2. Réemballer le keyslot en mémoire ; `sidvault-core` vérifie à ce stade
///    que le slot fabriqué rend bien la clé de coffre tenue, et ne l'installe
///    qu'à cette condition.
/// 3. Sérialiser, **rouvrir les octets candidats avec le nouveau mot de
///    passe**, et n'écrire qu'ensuite ([`vault_ops::save_verified`]).
///
/// Rien n'est écrit avant l'étape 3 : un échec à n'importe quel point laisse le
/// coffre sur disque intact, ouvrable par l'ancien mot de passe.
pub fn appliquer_changement(
    paths: &VaultPaths,
    prepare: ChangementPrepare,
    nouveau_mot_de_passe: &[u8],
    argon2: Argon2Params,
    rng: &mut impl Rng,
) -> Result<ChangementReussi, CliError> {
    let ChangementPrepare {
        mut vault,
        keyfile_bytes,
        argon2_avant,
    } = prepare;
    let vault_id = *vault.vault_id();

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
    // `keyfile_bytes` sort de portée ici — succès comme échec — et s'efface.

    Ok(ChangementReussi {
        argon2_avant,
        argon2_apres: argon2,
        vault_id,
        rapport,
    })
}

/// Les deux étapes d'un changement de mot de passe d'affilée.
///
/// Commodité pour un appelant qui détient déjà les deux mots de passe et n'a
/// donc rien à demander entre les deux étapes — les tests de ce module et
/// `sidvault-devtest`. `sidvault` lui-même appelle les deux séparément, pour
/// pouvoir refuser un mot de passe courant erroné avant d'en faire saisir un
/// nouveau.
pub fn changer_mot_de_passe(
    paths: &VaultPaths,
    mot_de_passe_actuel: &[u8],
    nouveau_mot_de_passe: &[u8],
    argon2: Argon2Params,
    rng: &mut impl Rng,
) -> Result<ChangementReussi, CliError> {
    let prepare = preparer_changement(paths, mot_de_passe_actuel)?;
    appliquer_changement(paths, prepare, nouveau_mot_de_passe, argon2, rng)
}

/// Renouvellement préparé en mémoire, en attente de la confirmation tapée.
///
/// Rien de ceci n'a touché le disque : tant que
/// [`valider_renouvellement`] n'est pas appelé, la clé de récupération
/// actuelle de l'utilisateur reste la bonne.
pub struct RenouvellementPrepare {
    /// Coffre déverrouillé, keyslot de récupération déjà réemballé en mémoire.
    vault: UnlockedVault,
    /// La **nouvelle** clé de récupération. Comme à la création, elle n'est
    /// conservée nulle part ailleurs : le coffre n'en garde que le keyslot
    /// qu'elle ouvre (`docs/design.md` §4.2). C'est à l'appelant de la
    /// présenter immédiatement.
    recovery_key: RecoveryKey,
    /// Octets du fichier-clé, que le kit reproduit en code QR. Inchangés par
    /// cette opération.
    keyfile_bytes: Zeroizing<Vec<u8>>,
}

impl RenouvellementPrepare {
    /// Prépare un renouvellement à partir d'un coffre **déjà ouvert** avec le
    /// mot de passe courant et ce fichier-clé, comme
    /// [`ChangementPrepare::depuis_coffre_ouvert`]. Tire la nouvelle clé de
    /// récupération ; rien n'est écrit avant [`valider_renouvellement`].
    pub fn depuis_coffre_ouvert(
        mut vault: UnlockedVault,
        keyfile_bytes: Zeroizing<Vec<u8>>,
        rng: &mut impl Rng,
    ) -> Result<Self, CliError> {
        let recovery_key = vault.renew_recovery_key(rng)?;
        Ok(Self {
            vault,
            recovery_key,
            keyfile_bytes,
        })
    }

    /// La nouvelle clé de récupération, à présenter avant toute écriture.
    pub fn recovery_key(&self) -> &RecoveryKey {
        &self.recovery_key
    }

    /// Les octets du fichier-clé, pour le code QR du kit.
    pub fn keyfile_bytes(&self) -> &[u8] {
        &self.keyfile_bytes
    }

    /// Identifiant du coffre concerné, pour que le kit dise ce qu'il ouvre.
    pub fn vault_id(&self) -> &VaultId {
        self.vault.vault_id()
    }
}

impl core::fmt::Debug for RenouvellementPrepare {
    /// Masque tout : ce type porte une clé de récupération, c'est-à-dire de
    /// quoi ouvrir le coffre à lui seul (`docs/design.md` §7.1).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RenouvellementPrepare")
            .field("vault_id", self.vault.vault_id())
            .field("recovery_key", &"[REDACTED]")
            .field("keyfile_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Tire une nouvelle clé de récupération et réemballe son keyslot **en
/// mémoire**, sans rien écrire.
///
/// Exige le mot de passe maître courant et le fichier-clé : c'est la preuve
/// d'accès qui autorise l'opération (voir l'en-tête de ce module).
pub fn preparer_renouvellement(
    paths: &VaultPaths,
    mot_de_passe_actuel: &[u8],
    rng: &mut impl Rng,
) -> Result<RenouvellementPrepare, CliError> {
    let keyfile_bytes: Zeroizing<Vec<u8>> = keyfile::read(paths.keyfile())?;
    let mut vault = vault_ops::open_with_keyfile(paths, mot_de_passe_actuel, &keyfile_bytes)?;
    // `renew_recovery_key` vérifie déjà que le slot fabriqué rend la clé de
    // coffre tenue ; en cas d'échec, `vault` est détruit ici même sans qu'un
    // seul octet n'ait été écrit.
    let recovery_key = vault.renew_recovery_key(rng)?;
    Ok(RenouvellementPrepare {
        vault,
        recovery_key,
        keyfile_bytes,
    })
}

/// Écrit le coffre réécrit, une fois la confirmation obtenue.
///
/// **C'est l'instant où l'ancienne clé de récupération cesse de fonctionner.**
/// Le fichier candidat est rouvert avec la nouvelle clé avant de prendre la
/// place de l'ancien ([`vault_ops::save_verified`]), et l'ancien fichier est
/// sauvegardé dans `backups\` au passage (`crate::atomic_write`).
pub fn valider_renouvellement(
    paths: &VaultPaths,
    prepare: RenouvellementPrepare,
    rng: &mut impl Rng,
) -> Result<WriteReport, CliError> {
    let RenouvellementPrepare {
        mut vault,
        recovery_key,
        keyfile_bytes,
    } = prepare;
    // Le fichier-clé n'a plus rien à faire ici : le keyslot de récupération ne
    // dérive pas d'un poivre (HKDF-SHA256, `docs/design.md` §4.4).
    drop(keyfile_bytes);

    let rapport = vault_ops::save_verified(
        paths,
        &mut vault,
        &Credentials::Recovery { key: &recovery_key },
        rng,
    )?;
    // `recovery_key` est un `SecretBytes<32>` : elle s'efface en sortant de
    // portée ici, succès comme échec.
    Ok(rapport)
}

/// Paramètres Argon2id inscrits dans le keyslot mot de passe + fichier-clé.
///
/// `None` si ce coffre n'en porte aucun — état atteignable par un coffre dont
/// ce keyslot a été retiré, où `change_master_password` échouera de toute
/// façon avec une erreur explicite.
fn argon2_du_slot_mot_de_passe(vault: &UnlockedVault) -> Option<Argon2Params> {
    vault
        .keyslots()
        .into_iter()
        .find(|k| k.kind == KeyslotKind::PasswordKeyfile)
        .and_then(|k| k.argon2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::rng::TestRng;
    use sidvault_core::{Error, LockedVault};

    use crate::commands;
    use crate::entry_input::EntryFields;

    const MDP: &str = "le mot de passe maitre initial";
    const NOUVEAU: &str = "le mot de passe maitre suivant";

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    /// Paramètres plus coûteux, pour tenir le rôle de « recalibrés sur une
    /// machine plus capable » sans faire durer les tests.
    fn params_recalibres() -> Argon2Params {
        Argon2Params {
            m_kib: 16_384,
            t: 2,
            p: 1,
        }
    }

    struct Bac {
        _dir: tempfile::TempDir,
        paths: VaultPaths,
        recovery_initiale: RecoveryKey,
    }

    /// Crée un coffre réel sur disque, avec une entrée, comme `init` le ferait.
    fn bac(graine: u8) -> Bac {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::resolve(
            Some(dir.path().join("vault.svault")),
            Some(dir.path().join("vault.keyfile")),
        )
        .unwrap();
        let mut rng = TestRng::new(graine);

        let prepared = commands::init::prepare(MDP.as_bytes(), params(), 0, &mut rng).unwrap();
        let recovery_initiale = prepared.recovery_key.clone();
        commands::init::commit(&paths, prepared, &mut rng).unwrap();

        let mut vault = vault_ops::open(&paths, MDP.as_bytes()).unwrap();
        commands::add::add(
            &mut vault,
            EntryFields {
                title: "Banque".to_owned(),
                username: "chris".to_owned(),
                url: "https://banque.example".to_owned(),
                password: "correct-cheval-batterie".to_owned(),
                note: "une note".to_owned(),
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
            recovery_initiale,
        }
    }

    fn secret_de_l_entree(vault: &UnlockedVault) -> String {
        let id = vault.list()[0].id;
        vault.reveal(&id).unwrap().password.clone().unwrap()
    }

    #[test]
    fn le_nouveau_mot_de_passe_ouvre_et_l_ancien_ne_marche_plus() {
        let bac = bac(1);
        let mut rng = TestRng::new(101);

        let issue = changer_mot_de_passe(
            &bac.paths,
            MDP.as_bytes(),
            NOUVEAU.as_bytes(),
            params_recalibres(),
            &mut rng,
        )
        .unwrap();
        assert_eq!(issue.argon2_avant, Some(params()));
        assert_eq!(issue.argon2_apres, params_recalibres());

        let rouvert = vault_ops::open(&bac.paths, NOUVEAU.as_bytes()).unwrap();
        assert_eq!(secret_de_l_entree(&rouvert), "correct-cheval-batterie");

        assert!(matches!(
            vault_ops::open(&bac.paths, MDP.as_bytes()),
            Err(CliError::BadCredentials)
        ));
    }

    /// La propriété que la consigne du jalon impose d'affirmer par un test :
    /// **la clé de coffre ne change pas**. On le constate par ses deux
    /// conséquences observables — l'identifiant du coffre est inchangé, et
    /// l'entrée se déchiffre à l'identique.
    #[test]
    fn la_cle_de_coffre_et_l_identifiant_survivent_aux_deux_rotations() {
        let bac = bac(2);
        let mut rng = TestRng::new(102);

        let avant = vault_ops::open(&bac.paths, MDP.as_bytes()).unwrap();
        let id_avant = *avant.vault_id();
        let secret_avant = secret_de_l_entree(&avant);
        drop(avant);

        let issue = changer_mot_de_passe(
            &bac.paths,
            MDP.as_bytes(),
            NOUVEAU.as_bytes(),
            params(),
            &mut rng,
        )
        .unwrap();
        assert_eq!(issue.vault_id, id_avant);

        let prepare = preparer_renouvellement(&bac.paths, NOUVEAU.as_bytes(), &mut rng).unwrap();
        let nouvelle_cle = prepare.recovery_key().clone();
        valider_renouvellement(&bac.paths, prepare, &mut rng).unwrap();

        let apres = vault_ops::open(&bac.paths, NOUVEAU.as_bytes()).unwrap();
        assert_eq!(
            apres.vault_id(),
            &id_avant,
            "l'identifiant du coffre a changé"
        );
        assert_eq!(secret_de_l_entree(&apres), secret_avant);

        // Et la nouvelle clé de récupération ouvre le coffre à elle seule.
        let octets = std::fs::read(bac.paths.vault()).unwrap();
        let par_recuperation = LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::Recovery { key: &nouvelle_cle })
            .unwrap();
        assert_eq!(secret_de_l_entree(&par_recuperation), secret_avant);
    }

    #[test]
    fn un_mauvais_mot_de_passe_courant_est_refuse_et_rien_n_est_ecrit() {
        let bac = bac(3);
        let mut rng = TestRng::new(103);
        let avant = std::fs::read(bac.paths.vault()).unwrap();

        assert!(matches!(
            changer_mot_de_passe(
                &bac.paths,
                b"un mot de passe qui n'est pas le bon",
                NOUVEAU.as_bytes(),
                params(),
                &mut rng,
            ),
            Err(CliError::BadCredentials)
        ));
        assert_eq!(
            std::fs::read(bac.paths.vault()).unwrap(),
            avant,
            "le fichier coffre a été touché par un changement refusé"
        );

        assert!(matches!(
            preparer_renouvellement(&bac.paths, b"toujours pas le bon", &mut rng),
            Err(CliError::BadCredentials)
        ));
        assert_eq!(
            std::fs::read(bac.paths.vault()).unwrap(),
            avant,
            "le fichier coffre a été touché par un renouvellement refusé"
        );
        // L'ancien mot de passe ouvre toujours : rien n'a bougé.
        assert!(vault_ops::open(&bac.paths, MDP.as_bytes()).is_ok());
    }

    #[test]
    fn un_renouvellement_prepare_puis_abandonne_ne_touche_pas_le_coffre() {
        let bac = bac(4);
        let mut rng = TestRng::new(104);
        let avant = std::fs::read(bac.paths.vault()).unwrap();

        let prepare = preparer_renouvellement(&bac.paths, MDP.as_bytes(), &mut rng).unwrap();
        let nouvelle = prepare.recovery_key().clone();
        // Confirmation refusée : le préparé est simplement détruit, comme le
        // ferait `sidvault` en renvoyant `RenewalNotConfirmed`.
        drop(prepare);

        assert_eq!(
            std::fs::read(bac.paths.vault()).unwrap(),
            avant,
            "un renouvellement abandonné a tout de même écrit"
        );
        // L'ancienne clé fonctionne encore, la nouvelle n'a jamais existé pour
        // ce fichier.
        let octets = std::fs::read(bac.paths.vault()).unwrap();
        assert!(LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::Recovery {
                key: &bac.recovery_initiale
            })
            .is_ok());
        assert_eq!(
            LockedVault::parse(&octets)
                .unwrap()
                .unlock(&Credentials::Recovery { key: &nouvelle })
                .unwrap_err(),
            Error::IntegrityFailure
        );
    }

    #[test]
    fn le_renouvellement_invalide_l_ancienne_cle_et_laisse_le_mot_de_passe_intact() {
        let bac = bac(5);
        let mut rng = TestRng::new(105);

        let prepare = preparer_renouvellement(&bac.paths, MDP.as_bytes(), &mut rng).unwrap();
        let nouvelle = prepare.recovery_key().clone();
        assert_eq!(prepare.keyfile_bytes().len(), keyfile::KEYFILE_LEN);
        valider_renouvellement(&bac.paths, prepare, &mut rng).unwrap();

        let octets = std::fs::read(bac.paths.vault()).unwrap();
        assert_eq!(
            LockedVault::parse(&octets)
                .unwrap()
                .unlock(&Credentials::Recovery {
                    key: &bac.recovery_initiale
                })
                .unwrap_err(),
            Error::IntegrityFailure,
            "l'ancienne clé de récupération ouvre encore le coffre"
        );
        assert!(LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::Recovery { key: &nouvelle })
            .is_ok());
        // Le mot de passe maître n'a pas été touché.
        assert!(vault_ops::open(&bac.paths, MDP.as_bytes()).is_ok());
    }

    #[test]
    fn une_rotation_reussie_laisse_une_sauvegarde_de_l_ancien_fichier() {
        let bac = bac(6);
        let mut rng = TestRng::new(106);
        let avant = std::fs::read(bac.paths.vault()).unwrap();

        let issue = changer_mot_de_passe(
            &bac.paths,
            MDP.as_bytes(),
            NOUVEAU.as_bytes(),
            params(),
            &mut rng,
        )
        .unwrap();
        assert!(issue.rapport.had_previous);
        assert!(issue.rapport.backup_ok, "aucune sauvegarde n'a été écrite");

        // Le bac d'essai a déjà écrit une fois (l'ajout de l'entrée) : ce qui
        // compte n'est pas le nombre de sauvegardes, mais qu'il en existe une
        // portant exactement le coffre d'avant la rotation.
        let contenu = std::fs::read_dir(bac.paths.backups_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| std::fs::read(e.path()).ok())
            .find(|octets| *octets == avant)
            .expect("aucune sauvegarde ne porte le coffre d'avant la rotation");
        // Et cette sauvegarde s'ouvre avec l'**ancien** mot de passe : c'est
        // ce qui en fait une porte de sortie utilisable.
        let octets_cle = keyfile::read(bac.paths.keyfile()).unwrap();
        assert!(LockedVault::parse(&contenu)
            .unwrap()
            .unlock(&Credentials::PasswordKeyfile {
                password: MDP.as_bytes(),
                keyfile: &octets_cle,
            })
            .is_ok());
    }

    #[test]
    fn un_fichier_cle_absent_est_signale_sans_rien_ecrire() {
        let bac = bac(7);
        let mut rng = TestRng::new(107);
        let avant = std::fs::read(bac.paths.vault()).unwrap();
        std::fs::remove_file(bac.paths.keyfile()).unwrap();

        assert!(matches!(
            changer_mot_de_passe(
                &bac.paths,
                MDP.as_bytes(),
                NOUVEAU.as_bytes(),
                params(),
                &mut rng,
            ),
            Err(CliError::KeyfileUnreadable(_))
        ));
        assert_eq!(std::fs::read(bac.paths.vault()).unwrap(), avant);
    }

    #[test]
    fn un_changement_prepare_puis_abandonne_ne_touche_pas_le_coffre() {
        let bac = bac(9);
        let avant = std::fs::read(bac.paths.vault()).unwrap();

        let prepare = preparer_changement(&bac.paths, MDP.as_bytes()).unwrap();
        assert_eq!(prepare.argon2_actuel(), Some(params()));
        // Abandon : l'appelant n'appelle jamais `appliquer_changement`.
        drop(prepare);

        assert_eq!(
            std::fs::read(bac.paths.vault()).unwrap(),
            avant,
            "un changement abandonné a tout de même écrit"
        );
        assert!(vault_ops::open(&bac.paths, MDP.as_bytes()).is_ok());
    }

    #[test]
    fn debug_de_changement_prepare_ne_revele_pas_le_fichier_cle() {
        let bac = bac(10);
        let prepare = preparer_changement(&bac.paths, MDP.as_bytes()).unwrap();
        let rendu = format!("{prepare:?}");
        assert!(rendu.contains("REDACTED"), "rendu : {rendu}");

        let octets_cle = keyfile::read(bac.paths.keyfile()).unwrap();
        let hex: String = octets_cle.iter().map(|o| format!("{o:02x}")).collect();
        assert!(!rendu.contains(&hex), "le fichier-clé a fuité dans Debug");
    }

    #[test]
    fn debug_de_renouvellement_prepare_ne_revele_aucun_secret() {
        let bac = bac(8);
        let mut rng = TestRng::new(108);
        let prepare = preparer_renouvellement(&bac.paths, MDP.as_bytes(), &mut rng).unwrap();

        let rendu = format!("{prepare:?}");
        assert!(rendu.contains("REDACTED"), "rendu : {rendu}");
        let encodee = sidvault_core::encode_recovery_key(prepare.recovery_key());
        assert!(
            !rendu.contains(&*encodee as &str),
            "la clé de récupération a fuité dans Debug"
        );
        let hex_cle: String = prepare
            .keyfile_bytes()
            .iter()
            .map(|o| format!("{o:02x}"))
            .collect();
        assert!(
            !rendu.contains(&hex_cle),
            "le fichier-clé a fuité dans Debug"
        );
    }
}
