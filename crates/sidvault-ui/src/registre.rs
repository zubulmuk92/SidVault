//! Réparation de l'hôte de native messaging du relais navigateur, et rien
//! d'autre : ce module n'écrit qu'aux deux clés ci-dessous.
//!
//! # Pourquoi ce module existe
//!
//! `scripts/install.ps1` §6 pose ces mêmes clés à l'installation
//! (`Set-CleHoteNatif`) et n'y retouche plus ensuite ; rien d'autre dans ce
//! projet n'écrit à cet endroit du registre. Constaté en usage : un outil
//! tiers, ou une installation antérieure pointée vers un préfixe temporaire
//! depuis effacé, peut laisser l'une de ces clés désigner un manifeste qui
//! n'existe plus. L'agent tourne, le relais tourne, mais
//! `chrome.runtime.connectNative` échoue avant même de lancer
//! `sidvault-proxy.exe` — l'extension affiche alors « agent injoignable »
//! sans que rien côté agent ne l'explique. Ce module republie les deux clés
//! vers le manifeste réellement installé, pour que ce diagnostic prenne dix
//! secondes au lieu d'une inspection du registre à la main.
//!
//! windows-sys plutôt qu'un crate tiers (`winreg`), par cohérence avec le
//! reste du crate (`agent::sid`, `clipboard`) : une seule bibliothèque
//! d'appels Win32 bruts pour ce genre d'opération.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
};

use serde::Serialize;

use crate::errors::UiError;

/// Sous-clés HKCU déclarant l'hôte natif `ch.sidvault.proxy`, une par
/// navigateur pris en charge. Doivent rester synchronisées avec
/// `scripts/install.ps1` (`$RacinesHoteNatif`) et avec le nom que
/// l'extension appelle (`extension/src/commun/protocole.js`, `HOTE_NATIF`).
///
/// `pub` : `crate::diagnostic` relit ces mêmes clés pour dire, avant toute
/// réparation, laquelle est en cause — et `tests/accord_installeur.rs` les
/// compare à celles que `packaging/sidvault.iss` écrit.
///
/// Le troisième champ est l'identifiant stable du constat correspondant, que
/// la page emploie pour distinguer les lignes sans comparer de texte
/// français. Il vit ici plutôt que dérivé du libellé dans `crate::diagnostic`
/// : dérivé, l'ajout d'un troisième navigateur donnerait silencieusement deux
/// constats du même identifiant.
///
/// Opera n'a pas d'entrée à lui : constaté en usage, il relit la clé de
/// Chrome (`crates/sidvault-proxy/src/parent.rs`, `NAVIGATEURS_CONNUS`), d'où
/// le libellé qui le nomme.
pub const SOUS_CLES: [(&str, &str, &str); 2] = [
    (
        "Chrome et Opera",
        r"Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy",
        "registre-chrome",
    ),
    (
        "Edge",
        r"Software\Microsoft\Edge\NativeMessagingHosts\ch.sidvault.proxy",
        "registre-edge",
    ),
];

/// Ruche du registre dans laquelle une déclaration d'hôte natif peut vivre.
///
/// **Les deux existent, et pour de bonnes raisons.** Chrome et Edge consultent
/// `HKEY_CURRENT_USER` puis `HKEY_LOCAL_MACHINE` : une déclaration vaut donc
/// dans l'une comme dans l'autre. Or les deux chemins d'installation de ce
/// projet n'écrivent pas au même endroit, et cette divergence est délibérée
/// (spec §4.3) : l'installeur `.exe`, élevé, écrit la ruche **machine** —
/// écrire HKCU sous élévation configurerait le compte de l'administrateur qui
/// a validé l'invite UAC, pas celui de l'utilisateur qui installe. À
/// l'inverse, `scripts/install.ps1` et [`reparer`] ci-dessus écrivent la ruche
/// **utilisateur**, seule que cette fenêtre non élevée puisse toucher.
///
/// Un diagnostic qui ne regarderait qu'une seule des deux rapporterait « Clé
/// absente » après une installation `.exe` parfaitement saine — et pousserait
/// l'utilisateur à écrire la clé utilisateur que
/// `docs/installation.md` range précisément parmi les résidus assumés.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ruche {
    /// `HKEY_CURRENT_USER` : `install.ps1`, et la réparation de cette fenêtre.
    Utilisateur,
    /// `HKEY_LOCAL_MACHINE` : l'installeur `.exe`.
    Machine,
}

impl Ruche {
    fn racine(self) -> HKEY {
        match self {
            Self::Utilisateur => HKEY_CURRENT_USER,
            Self::Machine => HKEY_LOCAL_MACHINE,
        }
    }

    /// Nom de la ruche, tel qu'un constat du diagnostic l'affiche.
    ///
    /// Le sigle accompagne les mots : c'est lui qu'on tape dans `regedit` pour
    /// vérifier soi-même, et le propos du diagnostic est de rendre ce
    /// contrôle inutile sans le rendre impossible.
    pub(crate) fn libelle(self) -> &'static str {
        match self {
            Self::Utilisateur => "ruche utilisateur (HKCU)",
            Self::Machine => "ruche machine (HKLM), celle de l'installeur .exe",
        }
    }
}

/// Ce qu'une réparation a réellement obtenu, clé par clé.
///
/// Les deux listes plutôt qu'une seule : une écriture peut réussir pour un
/// navigateur et échouer pour l'autre, et annoncer « la réparation a échoué »
/// alors que le registre **a** été modifié envoie chercher la panne au
/// mauvais endroit.
#[derive(Debug, Clone, Serialize)]
pub struct Reparation {
    /// Navigateurs dont la clé pointe désormais vers le bon manifeste.
    pub corriges: Vec<&'static str>,
    /// Navigateurs restés en panne, avec la cause, en français.
    pub echecs: Vec<String>,
}

/// Nom du fichier manifeste, posé par l'installeur à côté des exécutables.
///
/// `pub` et non `pub(crate)` : `tests/accord_installeur.rs` la relit pour
/// vérifier que `packaging/sidvault.iss` pose le manifeste sous ce nom.
pub const NOM_MANIFESTE: &str = "ch.sidvault.proxy.json";

/// Réécrit les deux clés pour qu'elles pointent vers le manifeste installé à
/// côté de l'exécutable de cette fenêtre, et rend la liste des navigateurs
/// corrigés.
///
/// Le manifeste doit exister à cet endroit précis avant toute écriture :
/// pointer une clé vers un fichier absent ne ferait que déplacer la panne
/// plutôt que la réparer.
pub fn reparer() -> Result<Reparation, UiError> {
    let manifeste = chemin_manifeste()?;
    if !manifeste.is_file() {
        return Err(UiError::Reparation(format!(
            "manifeste introuvable à {} — réinstallez avec scripts/install.ps1",
            manifeste.display()
        )));
    }
    let chemin = manifeste.to_str().ok_or_else(|| {
        UiError::Reparation(
            "le chemin d'installation contient des caractères non Unicode".to_owned(),
        )
    })?;

    let mut corriges = Vec::with_capacity(SOUS_CLES.len());
    let mut echecs = Vec::new();
    for (navigateur, sous_cle, _) in SOUS_CLES {
        match ecrire_valeur_par_defaut_hkcu(sous_cle, chemin) {
            Ok(()) => corriges.push(navigateur),
            Err(e) => echecs.push(format!("{navigateur} : {e}")),
        }
    }

    // Aucune écriture : c'est bien une panne de la commande, pas un constat.
    if corriges.is_empty() {
        return Err(UiError::Reparation(format!(
            "aucune clé n'a pu être écrite — {}",
            echecs.join(" ; ")
        )));
    }
    Ok(Reparation { corriges, echecs })
}

/// Répertoire de l'exécutable courant, joint au nom du manifeste.
///
/// C'est le même répertoire que `sidvault-proxy.exe` : les deux sont copiés
/// ensemble par l'installeur (`scripts/install.ps1`, commentaire au-dessus de
/// `$BinairesInstalles`), et le manifeste de confiance de l'agent n'accorde
/// la classe `Renderer` qu'aux binaires situés sous cette même racine —
/// cette fenêtre ne peut de toute façon tourner qu'installée au bon endroit.
///
/// `pub(crate)` pour la même raison que `SOUS_CLES` : `crate::diagnostic` a
/// besoin du même chemin attendu pour dire si le registre s'y accorde.
pub(crate) fn chemin_manifeste() -> Result<PathBuf, UiError> {
    let executable = std::env::current_exe()
        .map_err(|e| UiError::Reparation(format!("exécutable introuvable : {e}")))?;
    let dossier = executable
        .parent()
        .ok_or_else(|| UiError::Reparation("répertoire d'installation introuvable".to_owned()))?;
    Ok(dossier.join(NOM_MANIFESTE))
}

fn wide_null(valeur: &str) -> Vec<u16> {
    OsStr::new(valeur)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Crée (au besoin) `sous_cle` sous `HKEY_CURRENT_USER` et fixe sa valeur par
/// défaut à `valeur` — exactement ce que fait `Set-CleHoteNatif` dans
/// `scripts/install.ps1`, en Win32 brut.
fn ecrire_valeur_par_defaut_hkcu(sous_cle: &str, valeur: &str) -> io::Result<()> {
    let sous_cle_w = wide_null(sous_cle);
    let mut handle: HKEY = std::ptr::null_mut();
    // SAFETY: `sous_cle_w` est une chaîne large valide, terminée par un zéro,
    // et vit jusqu'à la fin de cet appel ; `handle` est un pointeur valide où
    // écrire le résultat. Les paramètres facultatifs nuls (classe, sécurité)
    // sont acceptés tels quels par cette API.
    let statut = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sous_cle_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut handle,
            std::ptr::null_mut(),
        )
    };
    if statut != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(statut as i32));
    }

    let resultat = ecrire_valeur(handle, valeur);
    // SAFETY: `handle` vient d'être ouverte avec succès ci-dessus et n'est
    // fermée qu'ici, sur tout chemin de sortie.
    unsafe { RegCloseKey(handle) };
    resultat
}

/// Pose la valeur par défaut (nom nul) de `handle`, déjà ouverte avec
/// `KEY_SET_VALUE`.
fn ecrire_valeur(handle: HKEY, valeur: &str) -> io::Result<()> {
    let valeur_w = wide_null(valeur);
    let octets = valeur_w.len() * std::mem::size_of::<u16>();
    // SAFETY: `handle` est une clé ouverte avec `KEY_SET_VALUE` par
    // l'appelant ; `valeur_w` est une chaîne large valide de `octets` octets,
    // vivant jusqu'à la fin de cet appel.
    let statut = unsafe {
        RegSetValueExW(
            handle,
            std::ptr::null(),
            0,
            REG_SZ,
            valeur_w.as_ptr().cast(),
            octets as u32,
        )
    };
    if statut != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(statut as i32));
    }
    Ok(())
}

/// Relit la valeur par défaut de `sous_cle` dans la ruche demandée.
///
/// Une clé absente rend une erreur de nature `NotFound` (le code Win32
/// `ERROR_FILE_NOT_FOUND` s'y traduit directement) : `crate::diagnostic` s'en
/// sert pour distinguer « la clé n'existe pas du tout » de « la clé existe
/// mais est illisible pour une autre raison », et pour enchaîner sur la
/// seconde ruche quand la première ne l'a pas.
///
/// La lecture porte sur les deux ruches, là où l'écriture de [`reparer`] ne
/// touche que celle de l'utilisateur : voir [`Ruche`] pour la raison de cette
/// asymétrie, qui est un choix et non un oubli.
pub(crate) fn lire_valeur_par_defaut(ruche: Ruche, sous_cle: &str) -> io::Result<String> {
    const LARGEUR: usize = std::mem::size_of::<u16>();
    let sous_cle_w = wide_null(sous_cle);
    let mut tampon = vec![0u16; 512];

    loop {
        let mut taille = (tampon.len() * LARGEUR) as u32;
        // SAFETY: `sous_cle_w` vit jusqu'à la fin de l'appel ; `tampon` et
        // `taille` sont des tampons valides que l'API remplit, `taille`
        // portant leur capacité en octets en entrée.
        let statut = unsafe {
            RegGetValueW(
                ruche.racine(),
                sous_cle_w.as_ptr(),
                std::ptr::null(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                tampon.as_mut_ptr().cast(),
                &mut taille,
            )
        };

        // Un chemin d'installation long dépasse le tampon initial ; l'API dit
        // alors combien d'octets il lui faut. Sans cette reprise, ce cas
        // ressortirait en « clé illisible » — exactement le verdict vague que
        // `crate::diagnostic` existe pour éviter.
        if statut == ERROR_MORE_DATA {
            let voulu = taille as usize / LARGEUR + 1;
            if voulu <= tampon.len() {
                return Err(io::Error::from_raw_os_error(statut as i32));
            }
            tampon.resize(voulu, 0);
            continue;
        }
        if statut != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(statut as i32));
        }

        // `taille` compte le zéro terminal ; on ne le garde pas dans la
        // chaîne rendue.
        let len_u16 = (taille as usize / LARGEUR).saturating_sub(1);
        return Ok(String::from_utf16_lossy(&tampon[..len_u16]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::RegDeleteTreeW;

    /// Sous-clé de test, hors de tout chemin que ce module écrit en usage
    /// normal : le round-trip ci-dessous ne doit jamais pouvoir toucher une
    /// installation réelle.
    const SOUS_CLE_TEST: &str = r"Software\SidVaultTestReparation\ch.sidvault.proxy";
    const RACINE_TEST: &str = r"Software\SidVaultTestReparation";

    /// Écrit, relit et nettoie une vraie clé HKCU — round-trip réel plutôt
    /// qu'une simulation, dans une sous-clé de test dédiée.
    #[test]
    fn ecrire_puis_relire_rend_la_meme_valeur() {
        let attendu = r"C:\ou\que\ce\soit\ch.sidvault.proxy.json";
        ecrire_valeur_par_defaut_hkcu(SOUS_CLE_TEST, attendu).expect("écriture");
        let lu = lire_valeur_par_defaut(Ruche::Utilisateur, SOUS_CLE_TEST).expect("lecture");
        assert_eq!(lu, attendu);

        let racine_w = wide_null(RACINE_TEST);
        // SAFETY: nettoyage best-effort de la clé de test créée ci-dessus ;
        // `racine_w` vit jusqu'à la fin de cet appel.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, racine_w.as_ptr()) };
    }

    /// `current_exe()` en contexte de test pointe vers le binaire de test,
    /// dont le répertoire ne contient jamais `ch.sidvault.proxy.json` :
    /// exactement le cas qui doit produire un message actionnable plutôt que
    /// d'écrire une clé vers un fichier qui n'existe pas.
    #[test]
    fn reparer_echoue_proprement_si_le_manifeste_est_absent() {
        let erreur = reparer().expect_err("le manifeste ne doit pas exister ici");
        assert!(matches!(erreur, UiError::Reparation(_)));
    }

    #[test]
    fn lire_une_cle_absente_rend_notfound_dans_les_deux_ruches() {
        // `NotFound` est ce qui fait enchaîner `crate::diagnostic` de la ruche
        // utilisateur vers la ruche machine : si la lecture d'une clé absente
        // rendait un autre genre d'erreur, le diagnostic s'arrêterait sur la
        // première ruche et rapporterait « clé illisible » là où il n'y a
        // qu'une clé posée ailleurs.
        //
        // La ruche machine est **lue** sans élévation, ce que ce test
        // établit accessoirement : la lecture de HKLM n'exige aucun droit
        // particulier, seule son écriture en demanderait — d'où le fait que
        // cette fenêtre non élevée puisse constater la clé de l'installeur
        // `.exe` sans pouvoir l'écrire.
        for ruche in [Ruche::Utilisateur, Ruche::Machine] {
            let erreur = lire_valeur_par_defaut(
                ruche,
                r"Software\SidVaultTestReparation\cle-qui-n-existe-pas",
            )
            .expect_err("cette clé n'a jamais été créée");
            assert_eq!(erreur.kind(), io::ErrorKind::NotFound, "{ruche:?}");
        }
    }

    #[test]
    fn les_deux_ruches_se_nomment_distinctement() {
        // Le libellé sert à dire *où* la clé a été trouvée : deux libellés
        // identiques rendraient le constat inutile, et c'est précisément
        // l'information qui manquait au diagnostic.
        assert_ne!(
            Ruche::Utilisateur.libelle(),
            Ruche::Machine.libelle(),
            "un constat doit dire dans quelle ruche il a trouvé la clé"
        );
    }
}
