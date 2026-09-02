//! Manifeste d'empreintes, modes installé et développement
//! (`docs/j2a-spec.md` §4.2.1, jalon J5).
//!
//! **Un seul format, deux producteurs.** Le format — nom de fichier,
//! empreinte SHA-256, classe de confiance — est identique dans les deux
//! modes, et le code de vérification (`crate::verify`) ne sait même pas
//! lequel des deux a produit le [`ClientManifest`] qu'il consulte. Seule
//! l'origine du manifeste change :
//!
//! - **Mode développement** ([`ClientManifest::scan_development`]) : à
//!   **chaque démarrage**, l'agent balaie le répertoire de son propre
//!   exécutable et calcule l'empreinte de chaque binaire dont le nom de
//!   fichier est l'un des quatre noms connus. Le manifeste reste en
//!   mémoire, n'est jamais écrit sur disque, et **ne défend contre rien** :
//!   tout ce qu'un attaquant peut écrire à côté de l'agent sous un nom
//!   connu obtient la classe correspondante.
//! - **Mode installé** ([`ClientManifest::load_installed`]) : lu depuis
//!   `clients.manifest.toml`, écrit une fois par l'installeur élevé dans
//!   `%ProgramFiles%\SidVault`. Ce qui protège ce manifeste n'est **aucun**
//!   mécanisme de ce module : ce sont les ACL de `%ProgramFiles%`,
//!   inscriptible par les seuls administrateurs.
//!
//! **Le choix du mode, fait par [`resolve`], est le point qui compte.** Dès
//! qu'un manifeste installé existe **et** que l'agent tourne lui-même
//! depuis la racine installée, il prévaut — jamais un agent situé ailleurs,
//! même sur une machine qui possède par ailleurs une installation réelle.
//! Un manifeste installé absent ou un agent qui tourne d'ailleurs retombe en
//! mode développement, exactement le mode que J2a et J2b ont toujours
//! connu.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use sidvault_proto::TrustClass;

/// Empreinte SHA-256, 32 octets.
pub type Fingerprint = [u8; 32];

/// Noms de fichier connus en mode développement, et leur classe, codés en
/// dur.
///
/// **Correspondance par égalité stricte de nom de fichier, jamais par
/// préfixe** : un préfixe `sidvault-` classerait par erreur un exécutable de
/// test de cargo (`sidvault_core-<hachage>.exe`) parmi les clients de
/// confiance (`docs/j2a-spec.md` §4.2.1).
pub const KNOWN_CLIENTS: &[(&str, TrustClass)] = &[
    ("sidvault.exe", TrustClass::Terminal),
    ("sidvault-ui.exe", TrustClass::Renderer),
    ("sidvault-proxy.exe", TrustClass::Browser),
    // N'existe qu'en mode développement : voir `docs/j2a-spec.md` §4.2.1,
    // §9.1. Absent de `INSTALLED_CLIENTS` et donc de tout manifeste écrit
    // par l'installeur.
    ("sidvault-testclient.exe", TrustClass::Terminal),
];

/// Les trois clients qu'un manifeste **installé** peut connaître — jamais le
/// client de test (`docs/j2a-spec.md` §4.2.1 : « le mode installé n'a pas de
/// "quatrième client" à connaître ; il en a trois, comme avant »).
///
/// Sert de validation croisée à la lecture d'un manifeste installé : le
/// fichier TOML porte sa propre classe par entrée (§4.2.1, même format que
/// le mode développement), mais une entrée dont le nom est inconnu ou dont
/// la classe ne correspond pas à celle attendue pour ce nom est un manifeste
/// malformé, jamais une classe que ce module choisirait de son propre chef.
const INSTALLED_CLIENTS: &[(&str, TrustClass)] = &[
    ("sidvault.exe", TrustClass::Terminal),
    ("sidvault-ui.exe", TrustClass::Renderer),
    ("sidvault-proxy.exe", TrustClass::Browser),
];

/// Nom du fichier manifeste, à la racine de confiance.
pub const INSTALLED_MANIFEST_FILENAME: &str = "clients.manifest.toml";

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

    /// Le répertoire de l'agent, ou le fichier manifeste installé, n'a pas
    /// pu être lu.
    #[error("impossible de lire le manifeste : {0}")]
    Unreadable(String),

    /// Le manifeste installé existe mais son contenu est invalide : TOML
    /// malformé, nom de client inconnu, classe qui ne correspond pas au nom,
    /// ou empreinte qui n'est pas 64 caractères hexadécimaux minuscules.
    /// **Volontairement fatal** : un manifeste installé illisible doit faire
    /// échouer le démarrage plutôt que de dégrader silencieusement l'agent
    /// vers le mode développement, qui balaierait alors la même racine
    /// installée sans aucune des garanties que ce mode est censé apporter.
    #[error("manifeste installé invalide : {0}")]
    Malformed(String),
}

/// Manifeste d'empreintes, tel que retenu en mémoire par l'agent — qu'il ait
/// été balayé (développement) ou lu depuis disque (installé).
#[derive(Debug, Clone)]
pub struct ClientManifest {
    root: PathBuf,
    par_empreinte: HashMap<Fingerprint, TrustClass>,
}

impl ClientManifest {
    /// Construit le manifeste de développement en balayant `root` — le
    /// répertoire de l'exécutable de l'agent.
    ///
    /// `root` est re-canonisé ici même si l'appelant l'a déjà fait : c'est
    /// ce qui garantit que [`ClientManifest::root`] est comparable, terme à
    /// terme, au chemin que `crate::verify` obtient pour un client via
    /// `GetFinalPathNameByHandleW` — les deux passent par la même forme de
    /// chemin étendu sur Windows. Sans cette re-canonisation, un appelant de
    /// test passant un chemin ordinaire produirait un préfixe qui ne
    /// correspondrait jamais à celui, préfixé `\\?\`, que `crate::verify`
    /// obtient pour un vrai processus.
    pub fn scan_development(root: &Path) -> Result<Self, ManifestError> {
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

            Self::inserer(&mut par_empreinte, empreinte, classe)?;
        }

        Ok(Self {
            root: root_canonique,
            par_empreinte,
        })
    }

    /// Charge le manifeste installé depuis `root/clients.manifest.toml`.
    ///
    /// `Ok(None)` si le fichier n'existe pas : ce n'est pas une erreur, c'est
    /// le signal ordinaire pour [`resolve`] de retomber en mode
    /// développement (aucune installation à cette racine, ou racine pas
    /// encore migrée). Toute autre anomalie — fichier illisible, TOML
    /// malformé, entrée incohérente — est [`ManifestError::Malformed`] ou
    /// [`ManifestError::Unreadable`], délibérément fatale : voir la
    /// documentation de [`ManifestError::Malformed`].
    pub fn load_installed(root: &Path) -> Result<Option<Self>, ManifestError> {
        let root_canonique = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let chemin = root_canonique.join(INSTALLED_MANIFEST_FILENAME);

        let contenu = match std::fs::read_to_string(&chemin) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ManifestError::Unreadable(format!(
                    "{} : {e}",
                    chemin.display()
                )))
            }
        };

        let brut: ManifesteTomlBrut = toml::from_str(&contenu).map_err(|e| {
            ManifestError::Malformed(format!("{} : TOML invalide : {e}", chemin.display()))
        })?;

        let mut par_empreinte: HashMap<Fingerprint, TrustClass> = HashMap::new();
        for entree in &brut.client {
            let Some(&(_, classe_attendue)) = INSTALLED_CLIENTS
                .iter()
                .find(|(connu, _)| *connu == entree.filename)
            else {
                return Err(ManifestError::Malformed(format!(
                    "nom de client inconnu d'un manifeste installé : « {} »",
                    entree.filename
                )));
            };

            let classe = match entree.class.as_str() {
                "terminal" => TrustClass::Terminal,
                "renderer" => TrustClass::Renderer,
                "browser" => TrustClass::Browser,
                autre => {
                    return Err(ManifestError::Malformed(format!(
                        "classe inconnue « {autre} » pour {}",
                        entree.filename
                    )))
                }
            };
            if classe != classe_attendue {
                return Err(ManifestError::Malformed(format!(
                    "{} porte la classe {classe:?} dans le manifeste, {classe_attendue:?} attendue",
                    entree.filename
                )));
            }

            if entree.fingerprint.len() != 64
                || !entree.fingerprint.bytes().all(|o| o.is_ascii_hexdigit())
                || entree
                    .fingerprint
                    .contains(|c: char| c.is_ascii_uppercase())
            {
                return Err(ManifestError::Malformed(format!(
                    "empreinte invalide pour {} : doit être 64 caractères hexadécimaux minuscules",
                    entree.filename
                )));
            }
            let octets = data_encoding::HEXLOWER
                .decode(entree.fingerprint.as_bytes())
                .map_err(|_| {
                    ManifestError::Malformed(format!("empreinte invalide pour {}", entree.filename))
                })?;
            let empreinte: Fingerprint = octets.try_into().map_err(|_| {
                ManifestError::Malformed(format!(
                    "empreinte de mauvaise longueur pour {}",
                    entree.filename
                ))
            })?;

            Self::inserer(&mut par_empreinte, empreinte, classe)?;
        }

        Ok(Some(Self {
            root: root_canonique,
            par_empreinte,
        }))
    }

    /// Insère une empreinte, en détectant le même conflit de classe (P19)
    /// que le manifeste vienne d'un balayage ou d'un fichier TOML.
    fn inserer(
        par_empreinte: &mut HashMap<Fingerprint, TrustClass>,
        empreinte: Fingerprint,
        classe: TrustClass,
    ) -> Result<(), ManifestError> {
        match par_empreinte.get(&empreinte) {
            Some(&existante) if existante != classe => Err(ManifestError::ConflictingClass(
                data_encoding::HEXLOWER.encode(&empreinte),
                existante,
                classe,
            )),
            _ => {
                par_empreinte.insert(empreinte, classe);
                Ok(())
            }
        }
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

/// Forme TOML brute d'un manifeste installé, avant validation.
#[derive(Debug, Deserialize)]
struct ManifesteTomlBrut {
    #[serde(default)]
    client: Vec<EntreeTomlBrute>,
}

/// Une entrée `[[client]]`, telle qu'écrite par `scripts/install.ps1` — trois
/// champs et rien d'autre, comme le fixe `docs/j2a-spec.md` §4.2.1.
#[derive(Debug, Deserialize)]
struct EntreeTomlBrute {
    filename: String,
    fingerprint: String,
    class: String,
}

/// Racine `%ProgramFiles%\SidVault`, obtenue par l'API de dossiers connus de
/// Windows plutôt que par la variable d'environnement `ProgramFiles`.
///
/// La différence compte pour une décision de confiance : un processus qui
/// lance l'agent choisit librement les variables d'environnement de son
/// enfant, y compris `ProgramFiles`. `SHGetKnownFolderPath` interroge le
/// système directement (le registre, au fond) et ne peut donc pas être
/// détourné par l'environnement du processus courant. `None` si l'appel
/// échoue — l'appelant retombe alors sur le mode développement, jamais sur
/// une racine devinée.
#[cfg(windows)]
fn racine_programfiles() -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
    };

    // SAFETY : `ppszpath` reçoit un pointeur alloué par le système
    // (`CoTaskMem`), libéré ci-dessous par `CoTaskMemFree` sur tout chemin
    // de sortie où l'appel a réussi. `hToken = 0` demande le dossier de
    // l'utilisateur courant, ce que documente `SHGetKnownFolderPath` comme
    // valeur explicitement admise à la place d'un jeton.
    unsafe {
        let mut ptr: windows_sys::core::PWSTR = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(
            &FOLDERID_ProgramFiles,
            KF_FLAG_DEFAULT as u32,
            std::ptr::null_mut(),
            &mut ptr,
        );
        if hr != 0 || ptr.is_null() {
            return None;
        }

        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let tranche = std::slice::from_raw_parts(ptr, len);
        let chemin = String::from_utf16_lossy(tranche);
        CoTaskMemFree(ptr as *const core::ffi::c_void);

        Some(PathBuf::from(chemin))
    }
}

#[cfg(not(windows))]
fn racine_programfiles() -> Option<PathBuf> {
    None
}

/// Racine installée `%ProgramFiles%\SidVault`, si `%ProgramFiles%` a pu être
/// résolu.
pub fn racine_installee() -> Option<PathBuf> {
    racine_programfiles().map(|pf| pf.join("SidVault"))
}

/// Mode retenu avec le manifeste qui l'accompagne.
pub struct Resolution {
    /// Le manifeste retenu, quel que soit son mode.
    pub manifest: ClientManifest,
    /// D'où vient ce manifeste — à relayer tel quel dans `Status`.
    pub mode: sidvault_proto::ManifestMode,
}

/// Résout le manifeste et son mode au démarrage (`docs/j2a-spec.md` §4.2.1) :
///
/// > Choix du mode : présence d'un manifeste dans la racine installée **et**
/// > agent lui-même situé sous cette racine. Tout autre cas : développement.
///
/// `repertoire_agent` doit être déjà canonisé (celui que `crate::run`
/// obtient de son propre exécutable) : c'est ce qui rend la comparaison à la
/// racine installée, elle-même canonisée ici, insensible à une jonction NTFS
/// — la même exigence que `crate::verify::chemin_est_sous`, dont cette
/// fonction réutilise directement la logique plutôt que d'en écrire une
/// seconde version.
///
/// Un agent de développement qui tournerait par accident depuis
/// `%ProgramFiles%\SidVault` sans y avoir été installé ne peut pas se
/// produire ici : ce cas exigerait qu'il ait aussi été *compilé* à cet
/// endroit, auquel cas il n'y a plus de différence observable entre « agent
/// de développement » et « agent installé » — les deux sont alors le même
/// binaire au même endroit.
pub fn resolve(repertoire_agent: &Path) -> Result<Resolution, ManifestError> {
    if let Some(racine) = racine_installee() {
        let racine_canonique = std::fs::canonicalize(&racine).unwrap_or_else(|_| racine.clone());
        if crate::verify::chemin_est_sous(repertoire_agent, &racine_canonique) {
            if let Some(manifest) = ClientManifest::load_installed(&racine_canonique)? {
                return Ok(Resolution {
                    manifest,
                    mode: sidvault_proto::ManifestMode::Installed,
                });
            }
        }
    }

    let manifest = ClientManifest::scan_development(repertoire_agent)?;
    Ok(Resolution {
        manifest,
        mode: sidvault_proto::ManifestMode::Development,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_repertoire_vide_produit_un_manifeste_vide() {
        let dir = tempfile::tempdir().unwrap();
        let manifeste = ClientManifest::scan_development(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), 0);
    }

    #[test]
    fn un_nom_connu_obtient_sa_classe() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sidvault.exe"), b"contenu du cli").unwrap();
        let manifeste = ClientManifest::scan_development(dir.path()).unwrap();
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
        let manifeste = ClientManifest::scan_development(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), 0);
    }

    #[test]
    fn les_quatre_noms_connus_obtiennent_leur_classe() {
        let dir = tempfile::tempdir().unwrap();
        for (nom, _) in KNOWN_CLIENTS {
            std::fs::write(dir.path().join(nom), nom.as_bytes()).unwrap();
        }
        let manifeste = ClientManifest::scan_development(dir.path()).unwrap();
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
            ClientManifest::scan_development(dir.path()),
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
        let manifeste = ClientManifest::scan_development(dir.path()).unwrap();
        assert_eq!(manifeste.accepted_count(), 1);
    }

    #[test]
    fn resolve_retombe_en_developpement_hors_de_la_racine_installee() {
        // Le répertoire de sortie de cargo (celui de ce binaire de test)
        // n'est jamais sous `%ProgramFiles%\SidVault` en environnement de
        // test ou de CI : `resolve` doit donc toujours retomber en mode
        // développement ici, quel que soit l'état réel de la machine —
        // exactement le cas que `docs/j2a-spec.md` §4.2.1 nomme « tout autre
        // cas ».
        let repertoire_agent = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let resolution = resolve(&repertoire_agent).unwrap();
        assert_eq!(resolution.mode, sidvault_proto::ManifestMode::Development);
    }

    #[test]
    fn le_toml_que_l_installeur_exe_ecrit_est_accepte_tel_quel() {
        // Reproduit **octet pour octet** ce que `EcrireManifesteEmpreintes`
        // de `packaging/sidvault.iss` produit : trois entrées de quatre
        // champs séparées par une ligne vide, et des fins de ligne **CRLF**,
        // puisque `SaveStringsToUTF8FileWithoutBOM` termine chaque chaîne du
        // tableau par un retour chariot et un saut de ligne.
        //
        // Le seul contrôle qui manquait au chemin `.exe` : que le format
        // écrit soit bien celui que ce module lit. Un test qui vérifie le
        // texte du script (`crates/sidvault-ui/tests/accord_installeur.rs`)
        // dit que l'installeur émet ces littéraux ; celui-ci dit qu'ils se
        // relisent. Sans les deux, une virgule de format en trop se
        // découvrirait sur le poste d'un utilisateur, en refus de tous les
        // clients.
        let dir = tempfile::tempdir().unwrap();
        let mut corps = String::new();
        for (nom, classe) in INSTALLED_CLIENTS {
            let empreinte = data_encoding::HEXLOWER.encode(&Sha256::digest(nom.as_bytes()));
            let nom_classe = match classe {
                TrustClass::Terminal => "terminal",
                TrustClass::Renderer => "renderer",
                TrustClass::Browser => "browser",
            };
            corps.push_str("[[client]]\r\n");
            corps.push_str(&format!("filename = \"{nom}\"\r\n"));
            corps.push_str(&format!("fingerprint = \"{empreinte}\"\r\n"));
            corps.push_str(&format!("class = \"{nom_classe}\"\r\n"));
            corps.push_str("\r\n");
        }
        ecrire_manifeste_installe(dir.path(), &corps);

        let manifeste = ClientManifest::load_installed(dir.path()).unwrap().unwrap();
        assert_eq!(manifeste.accepted_count(), INSTALLED_CLIENTS.len());
        for (nom, classe) in INSTALLED_CLIENTS {
            let empreinte: Fingerprint = Sha256::digest(nom.as_bytes()).into();
            assert_eq!(manifeste.class_for(&empreinte), Some(*classe), "{nom}");
        }
    }

    #[test]
    fn les_noms_et_classes_du_mode_installe_sont_epingles() {
        // Trois producteurs écrivent ce fichier, et aucun ne partage de code
        // avec ce module : `scripts/install.ps1`
        // (`Get-ManifesteEmpreintesToml`), `packaging/sidvault.iss`
        // (`EcrireManifesteEmpreintes`), et les tests ci-dessus. Le lecteur,
        // lui, rejette **tout** le fichier sur un nom inconnu ou une classe
        // qui ne correspond pas au nom — un installeur qui dériverait d'un
        // seul côté produirait donc un agent qui refuse de démarrer, ou, sans
        // fichier du tout, un agent en mode développement sans épinglage.
        //
        // D'où cet épinglage aux littéraux : c'est lui que
        // `crates/sidvault-ui/tests/accord_installeur.rs` reprend pour
        // vérifier `sidvault.iss` sans que `sidvault-ui` dépende de ce crate.
        assert_eq!(INSTALLED_MANIFEST_FILENAME, "clients.manifest.toml");
        assert_eq!(
            INSTALLED_CLIENTS,
            [
                ("sidvault.exe", TrustClass::Terminal),
                ("sidvault-ui.exe", TrustClass::Renderer),
                ("sidvault-proxy.exe", TrustClass::Browser),
            ]
        );
        // Le nom que le mode installé ne doit jamais connaître, et qui
        // n'existe qu'en mode développement (§4.2.1).
        assert!(
            !INSTALLED_CLIENTS
                .iter()
                .any(|(nom, _)| *nom == "sidvault-testclient.exe"),
            "un manifeste installé n'a pas de quatrième client à connaître"
        );
    }

    fn ecrire_manifeste_installe(dir: &Path, corps: &str) {
        std::fs::write(dir.join(INSTALLED_MANIFEST_FILENAME), corps).unwrap();
    }

    #[test]
    fn aucun_fichier_manifeste_est_none_pas_une_erreur() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ClientManifest::load_installed(dir.path())
            .unwrap()
            .is_none());
    }

    #[test]
    fn un_manifeste_installe_valide_fait_un_aller_retour() {
        let dir = tempfile::tempdir().unwrap();
        let empreinte_cli: Fingerprint = Sha256::digest(b"cli").into();
        ecrire_manifeste_installe(
            dir.path(),
            &format!(
                "[[client]]\nfilename = \"sidvault.exe\"\nfingerprint = \"{}\"\nclass = \"terminal\"\n",
                data_encoding::HEXLOWER.encode(&empreinte_cli)
            ),
        );
        let manifeste = ClientManifest::load_installed(dir.path()).unwrap().unwrap();
        assert_eq!(manifeste.accepted_count(), 1);
        assert_eq!(
            manifeste.class_for(&empreinte_cli),
            Some(TrustClass::Terminal)
        );
    }

    #[test]
    fn les_trois_clients_installes_font_un_aller_retour() {
        let dir = tempfile::tempdir().unwrap();
        let mut corps = String::new();
        for (nom, classe) in INSTALLED_CLIENTS {
            let empreinte: Fingerprint = Sha256::digest(nom.as_bytes()).into();
            let nom_classe = match classe {
                TrustClass::Terminal => "terminal",
                TrustClass::Renderer => "renderer",
                TrustClass::Browser => "browser",
            };
            corps.push_str(&format!(
                "[[client]]\nfilename = \"{nom}\"\nfingerprint = \"{}\"\nclass = \"{nom_classe}\"\n",
                data_encoding::HEXLOWER.encode(&empreinte)
            ));
        }
        ecrire_manifeste_installe(dir.path(), &corps);
        let manifeste = ClientManifest::load_installed(dir.path()).unwrap().unwrap();
        assert_eq!(manifeste.accepted_count(), INSTALLED_CLIENTS.len());
    }

    #[test]
    fn un_nom_de_client_de_test_est_refuse_en_manifeste_installe() {
        // `sidvault-testclient.exe` n'existe qu'en mode développement
        // (§4.2.1) : un manifeste installé qui le porterait est malformé,
        // jamais silencieusement ignoré.
        let dir = tempfile::tempdir().unwrap();
        ecrire_manifeste_installe(
            dir.path(),
            "[[client]]\nfilename = \"sidvault-testclient.exe\"\n\
             fingerprint = \"00000000000000000000000000000000000000000000000000000000000000\"\n\
             class = \"terminal\"\n",
        );
        assert!(matches!(
            ClientManifest::load_installed(dir.path()),
            Err(ManifestError::Malformed(_))
        ));
    }

    #[test]
    fn une_classe_incoherente_avec_le_nom_est_refusee() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_manifeste_installe(
            dir.path(),
            "[[client]]\nfilename = \"sidvault.exe\"\n\
             fingerprint = \"00000000000000000000000000000000000000000000000000000000000000\"\n\
             class = \"browser\"\n",
        );
        assert!(matches!(
            ClientManifest::load_installed(dir.path()),
            Err(ManifestError::Malformed(_))
        ));
    }

    #[test]
    fn une_empreinte_en_majuscules_est_refusee() {
        // Le format exige du hexadécimal minuscule (§4.2.1, comme le reste
        // du projet) : une empreinte techniquement valide mais en majuscules
        // doit être un manifeste malformé, pas acceptée en silence.
        let dir = tempfile::tempdir().unwrap();
        ecrire_manifeste_installe(
            dir.path(),
            "[[client]]\nfilename = \"sidvault.exe\"\n\
             fingerprint = \"0000000000000000000000000000000000000000000000000000000000000A\"\n\
             class = \"terminal\"\n",
        );
        assert!(matches!(
            ClientManifest::load_installed(dir.path()),
            Err(ManifestError::Malformed(_))
        ));
    }

    #[test]
    fn une_empreinte_de_mauvaise_longueur_est_refusee() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_manifeste_installe(
            dir.path(),
            "[[client]]\nfilename = \"sidvault.exe\"\nfingerprint = \"deadbeef\"\nclass = \"terminal\"\n",
        );
        assert!(matches!(
            ClientManifest::load_installed(dir.path()),
            Err(ManifestError::Malformed(_))
        ));
    }

    #[test]
    fn un_toml_illisible_est_refuse() {
        let dir = tempfile::tempdir().unwrap();
        ecrire_manifeste_installe(dir.path(), "ceci n'est pas du toml valide {{{");
        assert!(matches!(
            ClientManifest::load_installed(dir.path()),
            Err(ManifestError::Malformed(_))
        ));
    }

    #[test]
    fn deux_entrees_installees_de_meme_empreinte_et_classes_differentes_est_un_conflit() {
        let dir = tempfile::tempdir().unwrap();
        let empreinte = data_encoding::HEXLOWER.encode(&Sha256::digest(b"x"));
        ecrire_manifeste_installe(
            dir.path(),
            &format!(
                "[[client]]\nfilename = \"sidvault.exe\"\nfingerprint = \"{empreinte}\"\nclass = \"terminal\"\n\
                 [[client]]\nfilename = \"sidvault-ui.exe\"\nfingerprint = \"{empreinte}\"\nclass = \"renderer\"\n"
            ),
        );
        assert!(matches!(
            ClientManifest::load_installed(dir.path()),
            Err(ManifestError::ConflictingClass(_, _, _))
        ));
    }
}
