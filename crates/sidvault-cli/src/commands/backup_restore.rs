//! `sidvault lister-sauvegardes` et `sidvault restaurer-sauvegarde` — la
//! restauration guidée que `docs/design.md` §13 renvoyait à une interface qui
//! n'existe pas encore, rendue accessible ici en ligne de commande.
//!
//! # Ce que la rotation des sauvegardes promettait sans le tenir
//!
//! `sidvault_core::vault::backup` écrit une copie horodatée du coffre avant
//! chaque changement, et la rotation bornée protège cette réserve depuis le
//! premier jalon. Mais rien, avant ce module, ne permettait à un propriétaire
//! de **lister** ces copies ni d'en **appliquer** une : `CliError::VaultCorrupted`
//! se contentait de dire qu'elles existaient et où les trouver, en laissant
//! la restauration à un `Copy-Item` manuel — sans validation, sans
//! sauvegarde préalable du fichier qu'on écrase, et sans dire au propriétaire
//! quels facteurs ouvrent la copie qu'il s'apprête à choisir.
//!
//! # Ce que « restaurer » signifie ici, précisément
//!
//! Remplacer `vault.svault` par une copie tirée de `backups/`, **après avoir
//! sauvegardé le fichier courant** — la restauration n'est jamais un aller
//! simple, elle laisse aussi une trace de ce qu'elle a remplacé, retrouvable
//! par cette même commande. Le fichier candidat est vérifié structurellement
//! (`LockedVault::parse`) avant d'être installé : un fichier de sauvegarde
//! tronqué ou étranger au motif de nommage attendu est refusé plutôt
//! qu'installé à l'aveugle.
//!
//! Cette commande ne demande **aucun** facteur de déverrouillage : elle ne
//! déchiffre rien, elle ne fait que remplacer un fichier chiffré par un
//! autre, tout aussi inexploitable sans un secret. L'autorisation réelle est
//! ailleurs — quiconque peut écrire dans le répertoire du coffre peut de
//! toute façon y écrire n'importe quel contenu directement, restaurer une
//! sauvegarde ne change rien à cette surface.

use std::path::{Path, PathBuf};

use sidvault_core::vault::backup::BackupName;
use sidvault_core::LockedVault;

use crate::atomic_write::{self, WriteReport};
use crate::errors::CliError;
use crate::paths::VaultPaths;

/// Une sauvegarde reconnue, avec ce qu'il faut pour la présenter et la
/// désigner sans ambiguïté. Ne porte aucun secret : un nom de fichier et les
/// champs que ce nom encode déjà en clair (`docs/j2a-spec.md` §2.3).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InfoSauvegarde {
    /// Nom de fichier exact, à repasser à [`restaurer_sauvegarde`].
    pub nom_fichier: String,
    /// Horodatage compact `AAAAMMJJThhmmssZ` du moment de l'écriture.
    pub horodatage: String,
    /// Génération du coffre au moment de cette sauvegarde — un confort de
    /// lecture, jamais une source de vérité (`docs/design.md` §4.6).
    pub generation: u32,
    /// Taille du fichier en octets, pour repérer d'un coup d'œil une copie
    /// manifestement tronquée.
    pub taille_octets: u64,
}

/// Liste les sauvegardes reconnues dans `paths.backups_dir()`, de la plus
/// récente à la plus ancienne.
///
/// Un fichier étranger au motif exact de nommage (`BackupName::parse`) est
/// silencieusement ignoré, jamais proposé à la restauration — la même
/// discipline que la purge bornée applique déjà pour ne jamais agir sur ce
/// qu'elle n'a pas elle-même écrit.
///
/// Un dossier de sauvegardes absent rend une liste vide, pas une erreur :
/// c'est l'état normal d'un coffre qui vient d'être créé et jamais réécrit.
pub fn lister_sauvegardes(paths: &VaultPaths) -> Result<Vec<InfoSauvegarde>, CliError> {
    let dossier = paths.backups_dir();
    let entrees = match std::fs::read_dir(&dossier) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };

    let mut trouvees: Vec<(BackupName, InfoSauvegarde)> = Vec::new();
    for entree in entrees {
        let entree = entree?;
        let Some(nom_os) = entree.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(analyse) = BackupName::parse(&nom_os) else {
            continue;
        };
        let taille_octets = entree.metadata().map(|m| m.len()).unwrap_or(0);
        trouvees.push((
            analyse.clone(),
            InfoSauvegarde {
                nom_fichier: nom_os,
                horodatage: analyse.timestamp().to_owned(),
                generation: analyse.generation(),
                taille_octets,
            },
        ));
    }

    // Plus récente en premier : tri sur les champs analysés du nom, jamais
    // sur l'ordre du répertoire ni les métadonnées du système de fichiers,
    // pour la même raison que la purge bornée l'exige déjà
    // (`sidvault_core::vault::backup`).
    trouvees.sort_by(|(a, _), (b, _)| {
        (b.timestamp(), b.generation(), b.rank()).cmp(&(a.timestamp(), a.generation(), a.rank()))
    });

    Ok(trouvees.into_iter().map(|(_, info)| info).collect())
}

/// Restaure `nom_fichier` (tel que rendu par [`lister_sauvegardes`]) comme
/// coffre courant.
///
/// # Garanties, dans l'ordre où elles s'appliquent
///
/// 1. `nom_fichier` doit correspondre au motif exact d'un nom de sauvegarde
///    et désigner un fichier réellement présent dans `backups/` — jamais un
///    chemin arbitraire, jamais une traversée de répertoire.
/// 2. Le contenu doit se **parser** comme un coffre structurellement valide
///    (`LockedVault::parse`) avant d'être installé. Ça ne prouve pas qu'un
///    quelconque facteur l'ouvre — ce module n'en détient aucun pour le
///    vérifier — seulement que ce n'est pas un fichier tronqué ou étranger.
/// 3. Le fichier courant est sauvegardé **avant** d'être remplacé
///    (`atomic_write::write_vault_atomically`, la même séquence que toute
///    autre écriture de ce CLI) : une restauration reste elle-même
///    réversible par une restauration suivante.
pub fn restaurer_sauvegarde(
    paths: &VaultPaths,
    nom_fichier: &str,
) -> Result<WriteReport, CliError> {
    if BackupName::parse(nom_fichier).is_none() {
        return Err(CliError::BackupNotFound(nom_fichier.to_owned()));
    }

    let chemin_source = chemin_sauvegarde(paths, nom_fichier)?;
    let octets = std::fs::read(&chemin_source)
        .map_err(|_| CliError::BackupNotFound(nom_fichier.to_owned()))?;

    // Vérification structurelle avant d'écrire quoi que ce soit : un fichier
    // de sauvegarde tronqué ou corrompu ne doit jamais devenir le coffre
    // courant à l'aveugle.
    LockedVault::parse(&octets)?;

    let rapport =
        atomic_write::write_vault_atomically(paths.vault(), &paths.backups_dir(), &octets)?;
    Ok(rapport)
}

/// Résout `nom_fichier` sous `backups_dir()`, en refusant toute forme qui
/// sortirait de ce répertoire.
///
/// `BackupName::parse` a déjà rejeté ce qui ne suit pas le motif exact
/// (`vault-<horodatage>-g<génération>[-<rang>].svault`) avant l'appel de
/// cette fonction — aucun séparateur de chemin n'y survit — mais la
/// composition explicite du chemin, plutôt qu'une concaténation de chaîne,
/// est ce qui rend cette garantie vérifiable ici même, sans dépendre de ce
/// que l'appelant a déjà fait.
fn chemin_sauvegarde(paths: &VaultPaths, nom_fichier: &str) -> Result<PathBuf, CliError> {
    let dossier = paths.backups_dir();
    let candidat = dossier.join(nom_fichier);
    match candidat.parent() {
        Some(parent) if parent == Path::new(&dossier) => Ok(candidat),
        _ => Err(CliError::BackupNotFound(nom_fichier.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::rng::TestRng;
    use sidvault_core::UnlockedVault;

    use crate::commands;
    use crate::entry_input::EntryFields;
    use crate::vault_ops;

    const MDP: &str = "le mot de passe maitre";

    fn params() -> sidvault_core::crypto::kdf::Argon2Params {
        sidvault_core::crypto::kdf::Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    struct Bac {
        _dir: tempfile::TempDir,
        paths: VaultPaths,
    }

    fn bac(graine: u8) -> Bac {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::resolve(
            Some(dir.path().join("vault.svault")),
            Some(dir.path().join("vault.keyfile")),
        )
        .unwrap();
        let mut rng = TestRng::new(graine);
        let prepared = commands::init::prepare(MDP.as_bytes(), params(), 0, &mut rng).unwrap();
        commands::init::commit(&paths, prepared, &mut rng).unwrap();
        Bac { _dir: dir, paths }
    }

    fn ecrire_une_version_de_plus(paths: &VaultPaths, titre: &str, graine: u8) {
        let mut rng = TestRng::new(graine);
        let mut vault = vault_ops::open(paths, MDP.as_bytes()).unwrap();
        commands::add::add(
            &mut vault,
            EntryFields {
                title: titre.to_owned(),
                username: String::new(),
                url: String::new(),
                password: "x".to_owned(),
                note: String::new(),
                totp_secret: String::new(),
            },
            0,
            &mut rng,
        )
        .unwrap();
        vault_ops::save(paths, &mut vault, &mut rng).unwrap();
    }

    fn titres(vault: &UnlockedVault) -> Vec<String> {
        vault.list().iter().map(|e| e.title.clone()).collect()
    }

    #[test]
    fn aucun_dossier_de_sauvegardes_rend_une_liste_vide() {
        let bac = bac(1);
        assert_eq!(lister_sauvegardes(&bac.paths).unwrap(), Vec::new());
    }

    /// La forme que `lister-sauvegardes --json` imprime et que `sidvault-ui`
    /// relit (`crates/sidvault-ui/src/sauvegardes.rs`) : renommer un champ
    /// ici sans l'y renommer casserait la fenêtre sans bruit.
    #[test]
    fn la_forme_json_est_celle_que_la_fenetre_relit() {
        let info = InfoSauvegarde {
            nom_fichier: "vault-20261201T101500Z-g3.svault".to_owned(),
            horodatage: "20261201T101500Z".to_owned(),
            generation: 3,
            taille_octets: 2048,
        };
        let valeur: serde_json::Value = serde_json::to_value(&info).unwrap();
        assert_eq!(
            valeur,
            serde_json::json!({
                "nom_fichier": "vault-20261201T101500Z-g3.svault",
                "horodatage": "20261201T101500Z",
                "generation": 3,
                "taille_octets": 2048
            })
        );
    }

    #[test]
    fn les_sauvegardes_sont_listees_de_la_plus_recente_a_la_plus_ancienne() {
        let bac = bac(2);
        ecrire_une_version_de_plus(&bac.paths, "Un", 20);
        ecrire_une_version_de_plus(&bac.paths, "Deux", 21);
        ecrire_une_version_de_plus(&bac.paths, "Trois", 22);

        let liste = lister_sauvegardes(&bac.paths).unwrap();
        assert_eq!(
            liste.len(),
            3,
            "trois écritures après la création doivent laisser trois sauvegardes"
        );
        for fenetre in liste.windows(2) {
            assert!(
                fenetre[0].generation >= fenetre[1].generation,
                "pas trié du plus récent au plus ancien : {liste:?}"
            );
        }
    }

    #[test]
    fn restaurer_une_sauvegarde_ramene_l_etat_qu_elle_portait() {
        let bac = bac(3);
        ecrire_une_version_de_plus(&bac.paths, "Un", 30);
        // La sauvegarde la plus récente porte l'état d'avant cette écriture,
        // c'est-à-dire le coffre vide de la création.
        ecrire_une_version_de_plus(&bac.paths, "Deux", 31);

        let liste = lister_sauvegardes(&bac.paths).unwrap();
        let plus_recente = &liste[0].nom_fichier;

        let rapport = restaurer_sauvegarde(&bac.paths, plus_recente).unwrap();
        assert!(rapport.had_previous);
        assert!(
            rapport.backup_ok,
            "la restauration doit elle-même se sauvegarder"
        );

        let restaure = vault_ops::open(&bac.paths, MDP.as_bytes()).unwrap();
        assert_eq!(titres(&restaure), vec!["Un".to_owned()]);
    }

    #[test]
    fn restaurer_sauvegarde_elle_meme_le_fichier_qu_elle_remplace() {
        let bac = bac(4);
        ecrire_une_version_de_plus(&bac.paths, "Un", 40);
        ecrire_une_version_de_plus(&bac.paths, "Deux", 41);

        let avant_restauration = std::fs::read(bac.paths.vault()).unwrap();
        let cible = lister_sauvegardes(&bac.paths).unwrap()[0]
            .nom_fichier
            .clone();
        restaurer_sauvegarde(&bac.paths, &cible).unwrap();

        let apres = lister_sauvegardes(&bac.paths).unwrap();
        let retrouvee = apres.iter().any(|_| {
            std::fs::read_dir(bac.paths.backups_dir())
                .unwrap()
                .filter_map(|e| e.ok())
                .any(|e| {
                    std::fs::read(e.path()).ok().as_deref() == Some(avant_restauration.as_slice())
                })
        });
        assert!(
            retrouvee,
            "le fichier remplacé par la restauration n'a pas été sauvegardé"
        );
    }

    #[test]
    fn un_nom_hors_motif_est_refuse_avant_toute_lecture() {
        let bac = bac(5);
        let avant = std::fs::read(bac.paths.vault()).unwrap();

        for nom in [
            "../../etc/passwd",
            "..\\..\\vault.svault",
            "n_importe_quoi.txt",
            "",
        ] {
            assert!(matches!(
                restaurer_sauvegarde(&bac.paths, nom),
                Err(CliError::BackupNotFound(_))
            ));
        }
        assert_eq!(std::fs::read(bac.paths.vault()).unwrap(), avant);
    }

    #[test]
    fn un_nom_bien_forme_mais_absent_est_refuse() {
        let bac = bac(6);
        assert!(matches!(
            restaurer_sauvegarde(&bac.paths, "vault-20260101T000000Z-g1.svault"),
            Err(CliError::BackupNotFound(_))
        ));
    }

    #[test]
    fn un_fichier_de_sauvegarde_tronque_est_refuse_sans_rien_ecraser() {
        let bac = bac(7);
        ecrire_une_version_de_plus(&bac.paths, "Un", 70);
        let avant = std::fs::read(bac.paths.vault()).unwrap();

        let cible = lister_sauvegardes(&bac.paths).unwrap()[0]
            .nom_fichier
            .clone();
        let chemin = bac.paths.backups_dir().join(&cible);
        let octets = std::fs::read(&chemin).unwrap();
        std::fs::write(&chemin, &octets[..octets.len() / 2]).unwrap();

        assert!(restaurer_sauvegarde(&bac.paths, &cible).is_err());
        assert_eq!(std::fs::read(bac.paths.vault()).unwrap(), avant);
    }
}
