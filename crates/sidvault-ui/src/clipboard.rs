//! Presse-papiers : copie d'un secret, exclue de l'historique et de la
//! synchronisation cloud, effacée après un délai (`docs/design.md` §7.4).
//!
//! # Pourquoi ce code existe ici et pas dans la page
//!
//! Un moteur de rendu web sait copier : `navigator.clipboard.writeText` tient en
//! une ligne. Ce que cette API ne sait pas faire est poser les formats
//! `ExcludeClipboardContentFromMonitorProcessing` et
//! `CanIncludeInClipboardHistory=0`. Sans eux, l'historique du presse-papiers de
//! Windows archive le mot de passe en clair et sa synchronisation cloud
//! l'envoie chez Microsoft — c'est-à-dire précisément le contraire de ce que
//! l'utilisateur demande en cliquant « copier ». La copie passe donc par les
//! appels Win32 de ce module, et **le secret ne traverse jamais la page** :
//! l'arrière-plan le demande à l'agent puis le dépose lui-même, la fenêtre ne
//! lui envoyant qu'un identifiant d'entrée.
//!
//! # Pourquoi ces appels sont réécrits plutôt qu'importés
//!
//! `sidvault-cli` contient le même code (`src/clipboard.rs`), et il est bon
//! qu'il y reste : en dépendre ferait entrer tout le client terminal —
//! `sidvault-core`, la lecture du fichier-clé, l'invite de mot de passe
//! maître — dans l'image d'un processus qui héberge WebView2, alors que la
//! classe `Renderer` existe pour que ces capacités n'y soient pas
//! (`docs/design.md` §5.2 point 3). Les deux copies sont volontaires ; ce qu'elles
//! partagent est une séquence d'appels Win32 imposée par le système, pas une
//! règle métier susceptible de diverger.
//!
//! # Effacement : sur le contenu, et sans processus détaché
//!
//! La décision d'effacer se prend en comparant le **contenu réel** du
//! presse-papiers au texte déposé, jamais sur `GetClipboardSequenceNumber` : ce
//! compteur avance dès qu'un moniteur observe le presse-papiers, à contenu
//! inchangé, et une garde posée sur lui ne se déclencherait presque jamais
//! (`docs/design.md` §7.4, et le même constat mesuré dans `sidvault-cli`).
//!
//! Là où le client en ligne de commande doit détacher un processus pour survivre
//! à sa propre fin, cette fenêtre vit : un fil suffit. Deux conséquences, toutes
//! deux voulues :
//!
//! - le secret attendu reste en mémoire de ce processus pendant le délai, dans
//!   une enveloppe qui s'efface à sa destruction — il n'a donc jamais à
//!   traverser une ligne de commande, lisible par tout processus du même
//!   utilisateur ;
//! - si la fenêtre se ferme avant l'échéance, l'effacement n'est pas abandonné :
//!   il est exécuté **immédiatement** à l'extinction ([`Clipboard::flush_now`]),
//!   plutôt que de laisser un mot de passe dans le presse-papiers parce que
//!   l'utilisateur a été plus rapide que le minuteur.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HANDLE, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW,
    SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GHND};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use zeroize::Zeroizing;

use crate::errors::UiError;

/// Délai avant effacement automatique, en secondes (`docs/design.md` §7.4).
pub const CLEAR_AFTER_SECS: u64 = 20;

/// Nombre d'essais d'ouverture du presse-papiers avant abandon.
///
/// `OpenClipboard` est une ressource à propriétaire unique pour toute la
/// session : un gestionnaire de presse-papiers réveillé par notre propre
/// écriture le détient quelques millisecondes, et un unique essai échouerait
/// alors — silencieusement, en laissant le secret en place.
const TENTATIVES_OUVERTURE: u32 = 8;

/// Attente élémentaire entre deux essais, multipliée par le numéro d'essai
/// (30, 60, 90… ms — environ une seconde en tout).
const ATTENTE_ENTRE_TENTATIVES_MS: u64 = 30;

/// Plafond de lecture du presse-papiers, en unités UTF-16.
///
/// Le texte attendu est un mot de passe : au-delà, le presse-papiers ne contient
/// certainement pas ce que nous y avons mis. Une lecture tronquée ne peut
/// qu'échouer à la comparaison, donc ne rien effacer : ce plafond ne crée aucun
/// risque d'effacement abusif.
const UNITES_MAX_LUES: usize = 64 * 1024;

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Ce qu'une copie réussie annonce à la fenêtre. **Ne porte pas le secret.**
#[derive(Debug, Clone, Copy)]
pub struct CopyReport {
    /// Délai avant effacement automatique, en secondes.
    pub clear_after_secs: u64,
}

/// Copie `text` dans le presse-papiers, marqué exclu de l'historique du
/// presse-papiers Windows et du traitement par les moniteurs.
pub fn copy_excluded(text: &str) -> Result<(), UiError> {
    // SAFETY: `OpenClipboard(0)` associe le presse-papiers au thread courant
    // sans fenêtre propriétaire. Chaque appel Win32 ci-dessous est vérifié et
    // l'échec remonte une erreur ; `CloseClipboard` est appelé sur tous les
    // chemins de sortie.
    unsafe {
        if !ouvrir_le_presse_papiers() {
            return Err(UiError::PressePapiers(
                "le presse-papiers de Windows n'a pas pu être ouvert".to_owned(),
            ));
        }

        let resultat = copier_le_texte(text).and_then(|()| exclure_de_l_historique());

        // Échec **fermé**. Si les marqueurs d'exclusion n'ont pas pu être
        // posés, le texte est déjà dans le presse-papiers mais sans aucune
        // protection : l'historique de Windows l'archiverait et la
        // synchronisation cloud l'enverrait chez Microsoft. Un secret copié sans
        // ses marqueurs est pire qu'un secret non copié, donc on le retire avant
        // de rendre la main.
        if resultat.is_err() {
            EmptyClipboard();
        }
        CloseClipboard();
        resultat
    }
}

/// Ouvre le presse-papiers, avec quelques réessais espacés. L'appelant doit
/// appeler `CloseClipboard` sur tous ses chemins de sortie.
unsafe fn ouvrir_le_presse_papiers() -> bool {
    for tentative in 1..=TENTATIVES_OUVERTURE {
        if OpenClipboard(0 as HWND) != 0 {
            return true;
        }
        if tentative < TENTATIVES_OUVERTURE {
            std::thread::sleep(Duration::from_millis(
                ATTENTE_ENTRE_TENTATIVES_MS * u64::from(tentative),
            ));
        }
    }
    false
}

/// Place le texte en `CF_UNICODETEXT`. Appelant : presse-papiers déjà ouvert.
unsafe fn copier_le_texte(text: &str) -> Result<(), UiError> {
    let large = Zeroizing::new(to_wide_null(text));
    let taille_octets = large.len() * std::mem::size_of::<u16>();

    let hmem = GlobalAlloc(GHND, taille_octets);
    if hmem.is_null() {
        return Err(UiError::PressePapiers(
            "allocation mémoire du presse-papiers échouée".to_owned(),
        ));
    }

    let dest = GlobalLock(hmem);
    if dest.is_null() {
        GlobalFree(hmem);
        return Err(UiError::PressePapiers(
            "verrouillage mémoire du presse-papiers échoué".to_owned(),
        ));
    }
    std::ptr::copy_nonoverlapping(large.as_ptr() as *const c_void, dest, taille_octets);
    GlobalUnlock(hmem);

    if EmptyClipboard() == 0 {
        GlobalFree(hmem);
        return Err(UiError::PressePapiers(
            "vidage du presse-papiers échoué".to_owned(),
        ));
    }

    // À partir d'ici, en cas de succès, le système possède `hmem` : il ne faut
    // plus jamais le libérer nous-mêmes.
    if SetClipboardData(CF_UNICODETEXT as u32, hmem as HANDLE).is_null() {
        GlobalFree(hmem);
        return Err(UiError::PressePapiers(
            "dépôt du texte dans le presse-papiers échoué".to_owned(),
        ));
    }
    Ok(())
}

/// Pose les trois formats d'exclusion (`docs/design.md` §7.4).
unsafe fn exclure_de_l_historique() -> Result<(), UiError> {
    poser_format_marqueur("ExcludeClipboardContentFromMonitorProcessing")?;
    poser_format_dword_zero("CanIncludeInClipboardHistory")?;
    poser_format_dword_zero("CanUploadToCloudClipboard")?;
    Ok(())
}

/// Enregistre un format d'exclusion et y dépose un handle non nul, sans contenu
/// significatif : seule la présence du format compte pour ces moniteurs.
unsafe fn poser_format_marqueur(nom: &str) -> Result<(), UiError> {
    let format = RegisterClipboardFormatW(to_wide_null(nom).as_ptr());
    if format == 0 {
        return Err(UiError::PressePapiers(format!(
            "format « {nom} » non enregistré"
        )));
    }
    let hmem = GlobalAlloc(GHND, 1);
    if hmem.is_null() {
        return Err(UiError::PressePapiers(format!(
            "allocation pour le format « {nom} » échouée"
        )));
    }
    if SetClipboardData(format, hmem as HANDLE).is_null() {
        let code = GetLastError();
        GlobalFree(hmem);
        return Err(UiError::PressePapiers(format!(
            "dépôt du format « {nom} » échoué (erreur Win32 {code})"
        )));
    }
    Ok(())
}

/// Enregistre un format et y dépose un `DWORD` à zéro — convention Windows pour
/// `CanIncludeInClipboardHistory` / `CanUploadToCloudClipboard`.
unsafe fn poser_format_dword_zero(nom: &str) -> Result<(), UiError> {
    let format = RegisterClipboardFormatW(to_wide_null(nom).as_ptr());
    if format == 0 {
        return Err(UiError::PressePapiers(format!(
            "format « {nom} » non enregistré"
        )));
    }
    let hmem = GlobalAlloc(GHND, std::mem::size_of::<u32>());
    if hmem.is_null() {
        return Err(UiError::PressePapiers(format!(
            "allocation pour le format « {nom} » échouée"
        )));
    }
    let dest = GlobalLock(hmem);
    if dest.is_null() {
        GlobalFree(hmem);
        return Err(UiError::PressePapiers(format!(
            "verrouillage mémoire pour le format « {nom} » échoué"
        )));
    }
    std::ptr::write(dest as *mut u32, 0u32);
    GlobalUnlock(hmem);

    if SetClipboardData(format, hmem as HANDLE).is_null() {
        let code = GetLastError();
        GlobalFree(hmem);
        return Err(UiError::PressePapiers(format!(
            "dépôt du format « {nom} » échoué (erreur Win32 {code})"
        )));
    }
    Ok(())
}

/// Lit le texte `CF_UNICODETEXT` du presse-papiers. Appelant : presse-papiers
/// déjà ouvert.
///
/// `None` si le presse-papiers ne contient pas de texte, si son bloc mémoire ne
/// peut pas être verrouillé, ou si ce texte n'est pas de l'UTF-16 valide — trois
/// cas qui veulent tous dire « ce n'est pas ce que nous avons déposé », donc « ne
/// rien effacer ».
///
/// Le handle rendu par `GetClipboardData` appartient au **système** : il est
/// verrouillé puis déverrouillé, jamais libéré.
unsafe fn lire_le_texte() -> Option<Zeroizing<String>> {
    let handle = GetClipboardData(CF_UNICODETEXT as u32);
    if handle.is_null() {
        return None;
    }
    let bloc = handle;
    let unites_disponibles = (GlobalSize(bloc) / std::mem::size_of::<u16>()).min(UNITES_MAX_LUES);
    if unites_disponibles == 0 {
        return None;
    }

    let source = GlobalLock(bloc);
    if source.is_null() {
        return None;
    }
    // Recopie sous verrou, décodage hors verrou : `GlobalUnlock` est appelé
    // avant tout retour. Le bloc du presse-papiers n'est pas garanti aligné pour
    // `u16`, d'où `read_unaligned`.
    let mut unites = Zeroizing::new(Vec::with_capacity(unites_disponibles));
    for i in 0..unites_disponibles {
        let unite = std::ptr::read_unaligned((source as *const u16).add(i));
        if unite == 0 {
            break;
        }
        unites.push(unite);
    }
    GlobalUnlock(bloc);

    String::from_utf16(&unites).ok().map(Zeroizing::new)
}

/// Décide, seule, si l'effacement doit avoir lieu : le presse-papiers
/// contient-il encore exactement le texte que nous y avons déposé ?
///
/// Fonction pure, séparée de tout appel Win32 pour que la décision — le seul
/// endroit où une erreur laisserait un secret exposé ou détruirait le travail de
/// l'utilisateur — soit testable sans dépendre du presse-papiers réel de la
/// machine.
///
/// Un texte attendu vide n'autorise jamais l'effacement : ce serait vider le
/// presse-papiers sur la foi d'aucune information.
///
/// Pas de comparaison en temps constant : les deux valeurs sont déjà en clair
/// dans le presse-papiers de la session, que n'importe quel processus du même
/// utilisateur peut lire directement. Il n'y a pas d'oracle à protéger ici.
fn doit_effacer(attendu: &str, actuel: &str) -> bool {
    !attendu.is_empty() && attendu == actuel
}

/// Vide le presse-papiers **si et seulement si** il contient encore exactement
/// `expected`. Renvoie si l'effacement a eu lieu.
///
/// Ni `expected` ni le contenu lu n'apparaissent dans la valeur de retour ou
/// dans une erreur.
pub fn clear_if_content_unchanged(expected: &str) -> Result<bool, UiError> {
    // SAFETY: mêmes règles que `copy_excluded` — chaque handle rendu par Win32
    // est vérifié, le bloc verrouillé est déverrouillé sur tous les chemins
    // (`lire_le_texte`), le handle du presse-papiers n'est jamais libéré, et
    // `CloseClipboard` est appelé avant chaque retour.
    unsafe {
        if !ouvrir_le_presse_papiers() {
            return Err(UiError::PressePapiers(
                "le presse-papiers de Windows n'a pas pu être ouvert pour l'effacement".to_owned(),
            ));
        }
        let actuel = lire_le_texte();
        let efface = match &actuel {
            Some(contenu) if doit_effacer(expected, contenu) => EmptyClipboard() != 0,
            _ => false,
        };
        drop(actuel);
        CloseClipboard();
        Ok(efface)
    }
}

/// Ce qui reste à effacer, et le numéro de la copie qui l'a déposé.
///
/// **Aucun `Debug` dérivé sur ce type ni sur [`Clipboard`]** : il porte un
/// secret, et `Zeroizing<String>` affiche son contenu si on le lui demande. Le
/// seul moyen sûr est qu'aucun `Debug` n'existe (`docs/design.md` §8 : jamais de
/// secret dans une sortie de diagnostic).
struct EnAttente {
    texte: Zeroizing<String>,
    generation: u64,
}

/// Presse-papiers de cette fenêtre : la dernière copie et son effacement
/// programmé.
#[derive(Clone)]
pub struct Clipboard {
    en_attente: Arc<Mutex<Option<EnAttente>>>,
    generation: Arc<AtomicU64>,
}

impl Default for Clipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl Clipboard {
    /// Nouveau presse-papiers, sans copie en attente.
    pub fn new() -> Self {
        Self {
            en_attente: Arc::new(Mutex::new(None)),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Copie un secret et programme son effacement.
    ///
    /// L'annonce n'est rendue qu'une fois l'effacement **programmé** : rien
    /// n'est promis à l'utilisateur avant que le fil qui l'exécutera existe
    /// (`docs/design.md` §7.4).
    pub fn copy_secret(&self, secret: &str) -> Result<CopyReport, UiError> {
        copy_excluded(secret)?;

        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        *verrou(&self.en_attente) = Some(EnAttente {
            texte: Zeroizing::new(secret.to_owned()),
            generation,
        });

        let copie = self.clone();
        // Un fil par copie, qui dort puis meurt. Le compte de générations fait
        // qu'un fil réveillé après une copie plus récente ne touche à rien : sans
        // lui, la copie n° 1 effacerait le secret de la copie n° 2 vingt
        // secondes trop tôt.
        let programme = std::thread::Builder::new()
            .name("sidvault-presse-papiers".to_owned())
            .spawn(move || {
                std::thread::sleep(Duration::from_secs(CLEAR_AFTER_SECS));
                copie.clear_generation(generation);
            });
        if programme.is_err() {
            // Rien n'est laissé dans le presse-papiers sur la foi d'une promesse
            // qui n'a pas pu être tenue : l'annonce de copie n'est émise
            // qu'après la programmation réussie (`docs/design.md` §7.4).
            self.flush_now();
            return Err(UiError::PressePapiers(
                "l'effacement automatique n'a pas pu être programmé, la copie a donc été annulée"
                    .to_owned(),
            ));
        }

        Ok(CopyReport {
            clear_after_secs: CLEAR_AFTER_SECS,
        })
    }

    /// Efface si la copie n° `generation` est toujours la dernière et que le
    /// presse-papiers la contient encore.
    fn clear_generation(&self, generation: u64) {
        let attendu = {
            let mut en_attente = verrou(&self.en_attente);
            match en_attente.as_ref() {
                Some(pending) if pending.generation == generation => en_attente.take(),
                // Une copie plus récente a pris la place : son propre fil s'en
                // occupera, et effacer maintenant détruirait ce que
                // l'utilisateur vient de copier.
                _ => None,
            }
        };
        if let Some(pending) = attendu {
            // Une erreur d'effacement n'a personne à prévenir à cet instant :
            // le fil est détaché et l'utilisateur est ailleurs. Elle est
            // ignorée, jamais journalisée — le texte attendu s'y retrouverait.
            let _ = clear_if_content_unchanged(&pending.texte);
        }
    }

    /// Exécute immédiatement l'effacement en attente, s'il y en a un.
    ///
    /// Appelée à l'extinction de la fenêtre : le minuteur de vingt secondes n'a
    /// alors plus de processus où courir, et abandonner l'effacement laisserait
    /// le secret dans le presse-papiers.
    pub fn flush_now(&self) {
        let attendu = verrou(&self.en_attente).take();
        if let Some(pending) = attendu {
            let _ = clear_if_content_unchanged(&pending.texte);
        }
    }

    /// Y a-t-il une copie dont l'effacement reste à faire ?
    pub fn has_pending(&self) -> bool {
        verrou(&self.en_attente).is_some()
    }
}

/// Prend un verrou en se moquant de l'empoisonnement.
///
/// Un fil qui panique en tenant ce verrou empoisonne le `Mutex`, mais ne rend
/// pas le presse-papiers inutilisable : refuser de continuer laisserait un
/// secret exposé, ce qui est strictement pire que de reprendre un état dont on
/// sait qu'il n'est pas corrompu — il ne contient qu'un texte et un compteur.
fn verrou<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    /// Le presse-papiers est une ressource **unique pour toute la session
    /// Windows**, et `cargo test` exécute les tests en parallèle. Sans ce
    /// verrou, deux tests s'écrasent mutuellement le contenu qu'ils viennent de
    /// déposer et échouent de façon non reproductible — un défaut du harnais,
    /// jamais du code testé.
    static VERROU_PRESSE_PAPIERS: Mutex<()> = Mutex::new(());

    fn serialiser() -> MutexGuard<'static, ()> {
        VERROU_PRESSE_PAPIERS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// `OpenClipboard` exige une station de fenêtrage interactive
    /// (`WinSta0\Default`) ; un exécuteur entièrement détaché de toute session
    /// n'en a pas et échoue systématiquement. Ce n'est pas le comportement à
    /// vérifier : ces tests s'auto-ignorent dans ce cas précis, et échouent fort
    /// sur n'importe quel autre échec.
    fn presse_papiers_disponible() -> bool {
        match copy_excluded("sidvault-ui-sonde-presse-papiers") {
            Ok(()) => true,
            Err(UiError::PressePapiers(detail)) if detail.contains("n'a pas pu être ouvert") => {
                eprintln!(
                    "presse-papiers indisponible dans cet environnement (pas de station de \
                     fenêtrage interactive) : test ignoré"
                );
                false
            }
            Err(e) => panic!("échec inattendu du presse-papiers : {}", e.message()),
        }
    }

    fn contenu_actuel() -> Option<Zeroizing<String>> {
        unsafe {
            assert!(
                ouvrir_le_presse_papiers(),
                "le presse-papiers s'ouvrait à la sonde et ne s'ouvre plus"
            );
            let texte = lire_le_texte();
            CloseClipboard();
            texte
        }
    }

    // --- La décision, en fonction pure : aucun presse-papiers impliqué. ---

    #[test]
    fn efface_si_le_contenu_est_exactement_celui_attendu() {
        assert!(doit_effacer("mot-de-passe-42", "mot-de-passe-42"));
    }

    #[test]
    fn n_efface_pas_un_contenu_different() {
        assert!(!doit_effacer("mot-de-passe-42", "la liste de courses"));
    }

    #[test]
    fn n_efface_pas_sur_un_simple_prefixe_ou_suffixe() {
        assert!(!doit_effacer("mot-de-passe-42", "mot-de-passe-42 "));
        assert!(!doit_effacer("mot-de-passe-42", "mot-de-passe-4"));
        assert!(!doit_effacer("mot-de-passe-42", "\r\nmot-de-passe-42"));
    }

    #[test]
    fn n_efface_jamais_sans_texte_attendu() {
        assert!(!doit_effacer("", ""));
        assert!(!doit_effacer("", "la liste de courses"));
    }

    #[test]
    fn n_efface_pas_un_presse_papiers_vide() {
        assert!(!doit_effacer("mot-de-passe-42", ""));
    }

    #[test]
    fn compare_le_texte_hors_ascii_sans_le_normaliser() {
        assert!(doit_effacer("clé-privée-éàü", "clé-privée-éàü"));
        assert!(!doit_effacer("clé-privée-éàü", "cle-privee-eau"));
    }

    // --- L'aller-retour Win32, sur le presse-papiers réel de la session. ---

    #[test]
    fn copier_puis_relire_rend_le_meme_texte() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        let texte = "sidvault-ui-test-presse-papiers";
        copy_excluded(texte).unwrap();
        assert_eq!(contenu_actuel().as_deref().map(String::as_str), Some(texte));
    }

    #[test]
    fn effacement_refuse_si_le_contenu_a_change() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        let secret = "sidvault-ui-test-a-effacer";
        copy_excluded(secret).unwrap();
        let apres = "autre-chose-a-ete-copie";
        copy_excluded(apres).unwrap();

        assert!(
            !clear_if_content_unchanged(secret).unwrap(),
            "l'effacement n'aurait pas dû avoir lieu"
        );
        assert_eq!(
            contenu_actuel().as_deref().map(String::as_str),
            Some(apres),
            "le contenu copié par l'utilisateur a été détruit"
        );
    }

    #[test]
    fn effacement_a_lieu_si_le_secret_est_toujours_la() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        let secret = "sidvault-ui-test-encore-a-effacer";
        copy_excluded(secret).unwrap();
        assert!(
            clear_if_content_unchanged(secret).unwrap(),
            "l'effacement aurait dû avoir lieu"
        );
        assert_ne!(
            contenu_actuel().as_deref().map(String::as_str),
            Some(secret),
            "le secret est encore dans le presse-papiers après effacement"
        );
    }

    // --- Le minuteur et son compte de générations. ---

    #[test]
    fn l_extinction_efface_immediatement_ce_qui_restait() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        let presse_papiers = Clipboard::new();
        let secret = "sidvault-ui-test-extinction";
        let rapport = presse_papiers.copy_secret(secret).unwrap();
        assert_eq!(rapport.clear_after_secs, CLEAR_AFTER_SECS);
        assert!(presse_papiers.has_pending());

        // Ce que fait la fermeture de la fenêtre : ne pas attendre les vingt
        // secondes que le processus ne vivra pas.
        presse_papiers.flush_now();
        assert!(!presse_papiers.has_pending());
        assert_ne!(
            contenu_actuel().as_deref().map(String::as_str),
            Some(secret),
            "le secret survit à l'extinction de la fenêtre"
        );
    }

    #[test]
    fn un_minuteur_perime_ne_detruit_pas_la_copie_suivante() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        let presse_papiers = Clipboard::new();
        presse_papiers
            .copy_secret("sidvault-ui-premier-secret")
            .unwrap();
        let second = "sidvault-ui-second-secret";
        presse_papiers.copy_secret(second).unwrap();

        // Le fil de la première copie se réveille : sa génération n'est plus la
        // dernière, il ne doit rien toucher.
        presse_papiers.clear_generation(1);
        assert_eq!(
            contenu_actuel().as_deref().map(String::as_str),
            Some(second),
            "la seconde copie a été effacée par le minuteur de la première"
        );
        assert!(presse_papiers.has_pending());

        presse_papiers.flush_now();
    }

    #[test]
    fn effacer_deux_fois_la_meme_generation_est_sans_effet() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        let presse_papiers = Clipboard::new();
        presse_papiers
            .copy_secret("sidvault-ui-idempotent")
            .unwrap();
        presse_papiers.clear_generation(1);
        // Le second appel ne trouve plus rien en attente : il ne doit pas
        // vider un presse-papiers que l'utilisateur a rempli depuis.
        copy_excluded("contenu-de-l-utilisateur").unwrap();
        presse_papiers.clear_generation(1);
        assert_eq!(
            contenu_actuel().as_deref().map(String::as_str),
            Some("contenu-de-l-utilisateur")
        );
    }
}
