//! Durcissement du processus contre l'injection de code (P2, `docs/design.md`
//! §2 et §10 : « protection contre l'injection de DLL », explicitement
//! reportée à un jalon ultérieur).
//!
//! # Ce que ceci ne prétend pas être
//!
//! Le modèle de menace du projet exclut explicitement le code hostile
//! s'exécutant déjà sous le compte de l'utilisateur pendant que le coffre est
//! déverrouillé (`docs/design.md` §2, `SECURITY.md`) : un tel code peut lire
//! la mémoire de l'agent, et rien ici n'y change quoi que ce soit. Ce module
//! ne relève pas cette frontière — il rétrécit une seule chose : la facilité
//! avec laquelle du code tiers **s'installe dans le processus de l'agent
//! lui-même**, par les mécanismes ordinaires (DLL déposée dans un chemin de
//! recherche, crochet d'extension globale, hameçon de police non système).
//! C'est une réduction de surface, pas une frontière de sécurité nouvelle.
//!
//! # Pourquoi en meilleur effort, jamais fatal
//!
//! Chaque politique est posée indépendamment des autres, et un échec est
//! journalisé sans jamais empêcher le démarrage. Trois raisons, dans l'ordre
//! d'importance :
//!
//! 1. Ces politiques ne sont pas honorées de façon identique sur toutes les
//!    versions de Windows 11 ; refuser de démarrer sur une machine où l'une
//!    d'elles manque priverait son propriétaire de son coffre pour un gain de
//!    défense en profondeur, ce que `docs/design.md` refuse déjà ailleurs
//!    (compteur de génération, débit de déverrouillage).
//! 2. Une politique mal comprise ne doit jamais devenir un déni de service :
//!    voir `SECURITY.md`, qui range explicitement ce cas dans le périmètre de
//!    signalement.
//! 3. Ce sont des appels `kernel32` ordinaires, sans allocation ni logique
//!    métier : l'échec n'a pas de conséquence en cascade à absorber ailleurs.
//!
//! # Pourquoi pas `ProcessChildProcessPolicy`
//!
//! `NoChildProcessCreation` interdirait à l'agent de créer le moindre
//! processus enfant — or l'icône de barre système lance légitimement
//! `sidvault-ui.exe` sur demande de l'utilisateur (`crate::tray`), à un
//! moment qui ne peut pas être connu au démarrage. Cette politique n'est donc
//! pas posée : elle casserait une fonctionnalité livrée pour une protection
//! que `ProcessExtensionPointDisablePolicy` et `ProcessImageLoadPolicy`
//! couvrent déjà en bonne partie (une DLL injectée n'a pas besoin de créer un
//! processus enfant pour lire la mémoire de l'agent).
//!
//! # Pourquoi `ProcessSignaturePolicy` est posée en dernier et séparément
//!
//! `MicrosoftSignedOnly` est la plus susceptible d'interagir mal avec un
//! logiciel tiers déjà présent sur la machine (un antivirus ou un outil
//! d'accessibilité qui s'injecte légitimement, par exemple) — c'est
//! d'ailleurs précisément le genre d'injection que cette politique referme.
//! Elle est pesée et appliquée indépendamment des autres pour qu'un refus
//! isolé de celle-ci n'empêche pas les autres de s'appliquer.

use std::ffi::c_void;
use std::mem::size_of;

use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_FONT_DISABLE_POLICY,
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
};
use windows_sys::Win32::System::Threading::{
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy,
    ProcessImageLoadPolicy, ProcessSignaturePolicy, SetProcessMitigationPolicy,
};

/// Ce qu'une politique nomme, pour le seul usage du journal — jamais une
/// donnée sensible.
struct Politique {
    nom: &'static str,
    id: i32,
    tampon: *const c_void,
    taille: usize,
}

/// Pose les politiques d'atténuation retenues, en meilleur effort. Rend le
/// nombre posées avec succès, pour un seul message de journal groupé plutôt
/// qu'une ligne par politique.
///
/// À appeler **au tout début** du démarrage, avant que quoi que ce soit
/// d'autre n'ait pu charger une DLL ou une police : une politique posée après
/// coup ne défait pas ce qui est déjà chargé.
pub fn appliquer_les_politiques_de_durcissement() -> DurcissementIssue {
    // Bit 0 de chaque union `Flags`, tel que documenté par
    // `PROCESS_MITIGATION_*_POLICY` dans le SDK Windows. `windows-sys`
    // n'expose que le champ `Flags` brut pour ces structures : pas
    // d'accesseur de bit généré, donc les constantes sont posées à la main,
    // une par ligne, avec le nom du bit qu'elles allument en commentaire.
    let extension_points = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
        Anonymous: windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 {
            Flags: 0b1, // DisableExtensionPoints
        },
    };
    let chargement_image = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
        Anonymous:
            windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 {
                // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
                Flags: 0b111,
            },
    };
    let polices = PROCESS_MITIGATION_FONT_DISABLE_POLICY {
        Anonymous:
            windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_FONT_DISABLE_POLICY_0 {
                Flags: 0b1, // DisableNonSystemFonts
            },
    };
    let code_dynamique = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
        Anonymous:
            windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0 {
                Flags: 0b1, // ProhibitDynamicCode
            },
    };
    let signature = PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY {
        Anonymous: windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY_0 {
            Flags: 0b1, // MicrosoftSignedOnly
        },
    };

    let politiques = [
        Politique {
            nom: "points d'extension (AppInit_DLLs, crochets globaux)",
            id: ProcessExtensionPointDisablePolicy,
            tampon: (&raw const extension_points).cast(),
            taille: size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
        },
        Politique {
            nom: "chargement d'image (distant, étiquette basse, hors System32)",
            id: ProcessImageLoadPolicy,
            tampon: (&raw const chargement_image).cast(),
            taille: size_of::<PROCESS_MITIGATION_IMAGE_LOAD_POLICY>(),
        },
        Politique {
            nom: "chargement de polices non système",
            id: ProcessFontDisablePolicy,
            tampon: (&raw const polices).cast(),
            taille: size_of::<PROCESS_MITIGATION_FONT_DISABLE_POLICY>(),
        },
        Politique {
            nom: "génération de code dynamique",
            id: ProcessDynamicCodePolicy,
            tampon: (&raw const code_dynamique).cast(),
            taille: size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
        },
        Politique {
            nom: "signature binaire (Microsoft uniquement)",
            id: ProcessSignaturePolicy,
            tampon: (&raw const signature).cast(),
            taille: size_of::<PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY>(),
        },
    ];

    let mut echecs = Vec::new();
    let mut reussies = 0u32;
    for politique in &politiques {
        // SAFETY: `tampon` pointe vers une structure `#[repr(C)]` locale,
        // vivante pour la durée de cet appel synchrone, et `taille` est
        // exactement `size_of` de cette même structure — la précondition
        // que `SetProcessMitigationPolicy` documente pour `lpBuffer` et
        // `dwLength`.
        let ok =
            unsafe { SetProcessMitigationPolicy(politique.id, politique.tampon, politique.taille) };
        if ok == 0 {
            echecs.push(politique.nom);
        } else {
            reussies += 1;
        }
    }

    DurcissementIssue {
        reussies,
        total: politiques.len() as u32,
        echecs,
    }
}

/// Résultat de [`appliquer_les_politiques_de_durcissement`] — ne porte aucun
/// secret, uniquement des noms de politiques fixes.
pub struct DurcissementIssue {
    /// Nombre de politiques posées avec succès.
    pub reussies: u32,
    /// Nombre total de politiques tentées.
    pub total: u32,
    /// Noms des politiques que le système a refusées, dans l'ordre où elles
    /// ont été tentées.
    pub echecs: Vec<&'static str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_politiques_s_appliquent_ou_echouent_sans_paniquer() {
        // Pas d'assertion sur le résultat : selon la version de Windows et
        // les droits du compte qui exécute la suite de tests, une politique
        // donnée peut être honorée ou non. Ce test garantit seulement que
        // l'appel ne panique jamais et rend un compte cohérent.
        let issue = appliquer_les_politiques_de_durcissement();
        assert_eq!(issue.total, 5);
        assert_eq!(
            issue.reussies as usize + issue.echecs.len(),
            issue.total as usize
        );
    }
}
