//! Manifeste d'empreintes de développement (`docs/j2a-spec.md` §4.2.1).
//!
//! **Ce que ce module n'est pas.** Il n'existe en J2a aucun installeur, donc
//! aucun manifeste écrit à l'installation dans `%ProgramFiles%` : le mode
//! `Installed` de [`sidvault_proto::ManifestMode`] n'a ici aucun producteur.
//! Ce module produit exclusivement le mode `Development` : il balaie, à
//! **chaque démarrage** de l'agent, le répertoire de son propre exécutable,
//! calcule l'empreinte SHA-256 de chaque binaire dont le nom de fichier est
//! l'un des quatre noms connus, et lui attribue la classe codée en dur en
//! face de ce nom. Le manifeste ainsi construit **reste en mémoire** — il
//! n'est jamais écrit sur disque.
//!
//! **Le nom de fichier ne sert qu'au balayage, jamais à la vérification.**
//! Les quatre noms connus décident quels fichiers entrent dans le manifeste
//! au démarrage et quelle classe leur est attribuée. Passé ce balayage, le
//! manifeste est indexé par **empreinte seule** : une connexion est acceptée
//! si l'exécutable du client est sous la racine de confiance *et* que son
//! empreinte y figure — quel que soit son nom de fichier. Une copie octet
//! pour octet d'un client connu, renommée, est donc acceptée, ce qui est
//! correct : une empreinte identique désigne le même code, et le renommer
//! n'en fait pas un autre programme. À l'inverse, un binaire **modifié**,
//! même portant l'un des quatre noms connus, a une autre empreinte et est
//! refusé.
//!
//! **Ce que ce mode garantit, et ce qu'il ne garantit pas.** En mode
//! développement, le répertoire de l'agent est inscriptible par le compte
//! qui l'exécute : tout ce que l'utilisateur peut y écrire sous l'un des
//! quatre noms connus entre au prochain démarrage dans le manifeste avec la
//! classe correspondante. La vérification ne défend alors plus contre un
//! attaquant — elle garantit seulement la **cohérence** entre les binaires
//! présents et les connexions acceptées.
//! `crate::journal::warn_development_manifest` le journalise en tête de
//! journal à chaque démarrage, pour que cette limite ne reste jamais
//! implicite.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use sidvault_proto::TrustClass;

/// Empreinte SHA-256, 32 octets.
pub type Fingerprint = [u8; 32];

/// Noms de fichier connus et leur classe, codés en dur.
///
/// **Correspondance par égalité stricte de nom de fichier, jamais par
/// préfixe** : un préfixe `sidvault-` classerait par erreur un exécutable de
/// test de cargo (`sidvault_core-<hachage>.exe`) parmi les clients de
/// confiance (`docs/j2a-spec.md` §4.2.1).
pub const KNOWN_CLIENTS: &[(&str, TrustClass)] = &[
    ("sidvault.exe", TrustClass::Terminal),
    ("sidvault-ui.exe", TrustClass::Renderer),
    ("sidvault-proxy.exe", TrustClass::Browser),
    // N'existe qu'en mode développement : voir la documentation du module,
    // et `docs/j2a-spec.md` §4.2.1, §9.1. Jamais présent dans un manifeste
    // écrit par un futur installeur.
    ("sidvault-testclient.exe", TrustClass::Terminal),
];

/// Erreur de construction du manifeste.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// Deux binaires dont l'empreinte est identique se sont vu attribuer des
    /// classes différentes par leur nom de fichier — une contradiction dans
    /// le seul document qui fonde les décisions d'autorisation. L'agent
    /// refuse de démarrer plutôt que d'en choisir une (P19).
    #[error(
        "manifeste incohérent : l'empreinte {0} est associée à la fois à la classe {1:?} et à \
         la classe {2:?}"
    )]
    ConflictingClass(String, TrustClass, TrustClass),

    /// Le répertoire de l'agent n'a pas pu être énuméré.
    #[error("impossible de lire le répertoire de l'agent : {0}")]
    Unreadable(String),
}

/// Manifeste d'empreintes, tel que retenu en mémoire par l'agent.
#[derive(Debug, Clone)]
pub struct DevManifest {
    root: PathBuf,
    par_empreinte: HashMap<Fingerprint, TrustClass>,
}

impl DevManifest {
    /// Construit le manifeste de développement en balayant `root` — le
    /// répertoire de l'exécutable de l'agent.
    ///
    /// `root` est re-canonisé ici même si l'appelant l'a déjà fait : c'est
    /// ce qui garantit que [`DevManifest::root`] est comparable, terme à
    /// terme, au chemin que `crate::verify` obtient pour un client via
    /// `GetFinalPathNameByHandleW` — les deux passent par la même forme de
    /// chemin étendu sur Windows. Sans cette re-canonisation, un appelant de
    /// test passant un chemin ordinaire produirait un préfixe qui ne
    /// correspondrait jamais à celui, préfixé `\\?\`, que `crate::verify`
    /// obtient pour un vrai processus.
    pub fn scan(root: &Path) -> Result<Self, ManifestError> {
        let root_canonique = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut par_empreinte: HashMap<Fingerprint, TrustClass> = HashMap::new();

        let entries = std::fs::read_dir(&root_canonique).map_err(|e| {
            ManifestError::Unreadable(format!("{} : {e}", root_canonique.display()))
        })?;

        for entree in entries.flatten() {
            let nom = entree.file_name();
            let Some(nom) = nom.to_str() else { continue };

            // Égalité stricte, jamais un préfixe : voir la documentation du
            // module.
            let Some(&(_, classe)) = KNOWN_CLIENTS.iter().find(|(connu, _)| *connu == nom) else {
                continue;
            };

            let chemin = entree.path();
            let Ok(octets) = std::fs::read(&chemin) else {
                continue;
            };
            let empreinte: Fingerprint = Sha256::digest(&octets).into();

            match par_empreinte.get(&empreinte) {
                Some(&existante) if existante != classe => {
                    return Err(ManifestError::ConflictingClass(
                        data_encoding::HEXLOWER.encode(&empreinte),
                        existante,
                        classe,
                    ));
                }
                _ => {
                    par_empreinte.insert(empreinte, classe);
                }
            }
        }

        Ok(Self {
            root: root_canonique,
            par_empreinte,
        })
    }

    /// Répertoire retenu comme racine de confiance.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Nombre de binaires distincts acceptés dans ce manifeste.
    pub fn accepted_count(&self) -> usize {
        self.par_empreinte.len()
    }

    /// Classe associée à une empreinte, s'il en existe une.
    ///
    /// **Aucun repli** : une empreinte absente est un rejet, jamais une
    /// classe par défaut (`docs/j2a-spec.md` §4.2.1).
    pub fn class_for(&self, empreinte: &Fingerprint) -> Option<TrustClass> {
        self.par_empreinte.get(empreinte).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_repertoire_vide_produit_un_manifeste_vide() {
        let dir = tempfile::tempdir().unwrap();
        let manifeste = DevManifest::scan(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), 0);
    }

    #[test]
    fn un_nom_connu_obtient_sa_classe() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sidvault.exe"), b"contenu du cli").unwrap();
        let manifeste = DevManifest::scan(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), 1);

        let empreinte: Fingerprint = Sha256::digest(b"contenu du cli").into();
        assert_eq!(manifeste.class_for(&empreinte), Some(TrustClass::Terminal));
    }

    #[test]
    fn un_nom_inconnu_n_obtient_aucune_classe() {
        let dir = tempfile::tempdir().unwrap();
        // Simule un exécutable de test cargo, suffixé d'un hachage.
        std::fs::write(dir.path().join("sidvault_core-3f2a91c4e0b7d5a8.exe"), b"x").unwrap();
        // Simule un préfixe qui pourrait abuser une correspondance par
        // préfixe : ce nom ne doit recevoir aucune classe.
        std::fs::write(dir.path().join("sidvault-quelquechose.exe"), b"y").unwrap();
        let manifeste = DevManifest::scan(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), 0);
    }

    #[test]
    fn les_quatre_noms_connus_obtiennent_leur_classe() {
        let dir = tempfile::tempdir().unwrap();
        for (nom, _) in KNOWN_CLIENTS {
            std::fs::write(dir.path().join(nom), nom.as_bytes()).unwrap();
        }
        let manifeste = DevManifest::scan(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), KNOWN_CLIENTS.len());
        for (nom, classe) in KNOWN_CLIENTS {
            let empreinte: Fingerprint = Sha256::digest(nom.as_bytes()).into();
            assert_eq!(manifeste.class_for(&empreinte), Some(*classe), "{nom}");
        }
    }

    #[test]
    fn deux_fichiers_identiques_sous_deux_noms_de_classes_differentes_est_un_conflit() {
        // P19 : un manifeste associant une même empreinte à deux classes
        // différentes fait échouer le démarrage plutôt que d'en choisir une.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sidvault.exe"), b"memes octets").unwrap();
        std::fs::write(dir.path().join("sidvault-ui.exe"), b"memes octets").unwrap();
        assert!(matches!(
            DevManifest::scan(dir.path()),
            Err(ManifestError::ConflictingClass(_, _, _))
        ));
    }

    #[test]
    fn le_meme_nom_de_classe_deux_fois_n_est_pas_un_conflit() {
        // `sidvault.exe` et `sidvault-testclient.exe` portent tous deux la
        // classe `Terminal` : des octets identiques entre les deux (cas
        // dégénéré, improbable) ne doivent pas être signalés comme un
        // conflit puisque la classe résultante est la même.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sidvault.exe"), b"memes octets").unwrap();
        std::fs::write(dir.path().join("sidvault-testclient.exe"), b"memes octets").unwrap();
        let manifeste = DevManifest::scan(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), 1);
    }
}
