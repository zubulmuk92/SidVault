//! Écran d'ajout d'un portefeuille crypto — second temps du flux
//! `sidvault add-wallet --fenetre`, après [`super::ouverture`].
//!
//! # Ce que cet écran fait
//!
//! Exactement ce que fait `run_add_wallet` en mode terminal, avec des
//! contrôles natifs à la place des invites : un titre (obligatoire), une
//! adresse publique (facultative), une note (facultative) ; puis, l'entrée
//! une fois créée et le coffre réécrit, la proposition d'enregistrer la
//! phrase mnémonique. Aucune logique n'est réimplémentée ici :
//! [`crate::commands::wallet::add_wallet`] assemble l'entrée,
//! [`crate::vault_ops::save`] réécrit le coffre,
//! [`sidvault_core::wallet_seed::WalletSeed::parse`] valide la phrase, et
//! [`crate::vault_ops::save_wallet_seeds`] la scelle dans son fichier séparé.
//!
//! # Une seule fenêtre, deux états — et pourquoi
//!
//! Le formulaire et la saisie de la graine sont deux **états** de la même
//! fenêtre, pas deux fenêtres successives. Deux raisons :
//!
//! 1. La graine n'est proposée qu'**après** la création réussie de l'entrée,
//!    parce qu'elle est indexée par l'identifiant que cette création vient
//!    d'attribuer. Un second `CreateWindowExW` n'apporterait rien à ce
//!    séquencement qu'un basculement de contrôles n'apporte déjà.
//! 2. [`super::ouverture::afficher`] est bâtie autour d'une fenêtre unique,
//!    d'une seule boucle de messages et d'un `Etat` unique atteint par
//!    `GWLP_USERDATA` ; une seconde fenêtre demanderait une seconde boucle
//!    imbriquée, ou un second appel bloquant depuis un `WNDPROC` — deux
//!    complications que rien ici ne justifie.
//!
//! Le basculement est un simple `ShowWindow` sur deux groupes de contrôles,
//! tous créés au démarrage : aucune création de contrôle ne se produit donc
//! pendant le traitement d'un message.
//!
//! # Traitement de la phrase mnémonique
//!
//! Le champ de saisie porte `ES_PASSWORD` : la phrase n'est jamais visible.
//! Elle est lue dans un tampon `Zeroizing`, découpée en mots, remise à
//! [`sidvault_core::wallet_seed::WalletSeed`] — qui est `ZeroizeOnDrop` — et
//! le champ est vidé dès l'enregistrement réussi. **Aucun message d'état,
//! aucun titre de fenêtre, aucune erreur rendue à l'appelant ne recopie un
//! mot de la phrase** : les messages sont des constantes, jamais des formats.
//!
//! Deux limites connues, les mêmes que dans [`super::ouverture`] : le tampon
//! interne du contrôle `EDIT` appartient à `user32` et rien ne permet de
//! l'effacer soi-même (`EM_SETLIMITTEXT` en borne au moins la taille), et les
//! `String` de mots refusés par `parse` sont libérées sans être écrasées —
//! exactement comme sur le chemin terminal (`enregistrer_la_graine`).
//!
//! # Un refus ne referme pas la fenêtre
//!
//! Titre vide, phrase mal saisie : la fenêtre reste ouverte, le verdict
//! s'affiche dans l'étiquette d'état, l'utilisateur corrige. Seuls
//! l'enregistrement réussi de la graine, l'abandon (bouton, Échap, Alt+F4) et
//! un vrai échec d'écriture ferment la fenêtre.
//!
//! Une phrase refusée n'efface **pas** le champ, contrairement au mot de
//! passe de [`super::ouverture`] : retaper un mot de passe coûte quelques
//! secondes, retaper vingt-quatre mots pour une faute de frappe sur l'un
//! d'eux ferait abandonner l'enregistrement — c'est-à-dire le résultat que
//! cet écran existe pour éviter.

use std::ffi::c_void;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, GetStockObject, UpdateWindow, COLOR_BTNFACE,
    DEFAULT_GUI_FONT, HBRUSH, HFONT, HGDIOBJ,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::Controls::EM_SETLIMITTEXT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, SetActiveWindow, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, FlashWindowEx, GetForegroundWindow, GetMessageW, GetSystemMetrics,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    IsDialogMessageW, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    SystemParametersInfoW, TranslateMessage, CW_USEDEFAULT, ES_AUTOHSCROLL, ES_LEFT, ES_PASSWORD,
    FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG, GWLP_USERDATA, HWND_NOTOPMOST, HWND_TOPMOST,
    IDCANCEL, IDC_ARROW, IDOK, MSG, NONCLIENTMETRICSW, SM_CXSCREEN, SM_CYSCREEN,
    SPI_GETNONCLIENTMETRICS, SWP_NOMOVE, SWP_NOSIZE, SW_HIDE, SW_SHOW, WM_CLOSE, WM_COMMAND,
    WM_DESTROY, WM_KEYDOWN, WM_SETFOCUS, WM_SETFONT, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD,
    WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};
use zeroize::Zeroizing;

use sidvault_core::model::EntryId;
use sidvault_core::rng::OsRng;
use sidvault_core::wallet_seed::WalletSeed;
use sidvault_core::UnlockedVault;

use crate::commands;
use crate::entry_input::WalletFields;
use crate::errors::CliError;
use crate::paths::VaultPaths;
use crate::time_fmt;
use crate::vault_ops;

/// Nom de classe de fenêtre, propre à cet écran. Distinct de celui de
/// l'écran d'ouverture (`SidVaultFenetrePortefeuilleOuverture`), de celui de
/// l'écran de révélation (`SidVaultFenetrePortefeuilleRevelation`), des deux
/// que ce binaire enregistre déjà (`SidVaultFenetreKitRecuperation`,
/// `SidVaultFenetreExportTotp`) et de celui de l'agent
/// (`SidVaultFenetreDeverrouillage`) : deux `RegisterClassW` du même nom dans
/// un même processus, le second échoue et la fenêtre ne s'affiche jamais.
const CLASSE: &str = "SidVaultFenetrePortefeuilleAjout";

/// Titre de la fenêtre. Constante : un titre est lisible par tout le monde
/// dans la barre des tâches et par `EnumWindows` — ni le titre du
/// portefeuille saisi, ni a fortiori un mot de la phrase, n'y entrent jamais.
const TITRE: &str = "SidVault — ajouter un portefeuille";

/// Identifiants des contrôles. `IDOK` et `IDCANCEL` (1 et 2) restent ceux des
/// deux boutons, dont le libellé change d'un état à l'autre mais dont le rôle
/// — valider, abandonner — ne change pas.
const ID_CHAMP_TITRE: usize = 101;
const ID_CHAMP_ADRESSE: usize = 102;
const ID_CHAMP_NOTE: usize = 103;
const ID_CHAMP_GRAINE: usize = 104;

/// Bornes de saisie. Généreuses pour un titre et une adresse ; au-delà, c'est
/// un collage accidentel, pas une saisie. La borne de la phrase couvre
/// largement 24 mots BIP-39 (le plus long fait 8 caractères).
const MAX_TITRE: usize = 256;
const MAX_ADRESSE: usize = 256;
const MAX_NOTE: usize = 1_024;
/// `pub(crate)` : [`super::revelation`] borne son propre champ de phrase à la
/// même valeur — voir [`ETIQUETTE_GRAINE`] pour la raison de ce partage.
pub(crate) const MAX_GRAINE: usize = 1_024;

/// Disposition, en pixels de la zone client.
const MARGE: i32 = 16;
const LARGEUR_CLIENT: i32 = 468;
const HAUTEUR_CLIENT: i32 = 306;
const LARGEUR_CHAMP: i32 = LARGEUR_CLIENT - 2 * MARGE;

/// Libellés des deux boutons, selon l'état affiché.
const BOUTON_CREER: &str = "Enregistrer";
const BOUTON_ANNULER: &str = "Annuler";
const BOUTON_GRAINE: &str = "Enregistrer la phrase";
const BOUTON_TERMINER: &str = "Terminer sans graine";

/// Messages d'état : des constantes, jamais un format. Aucun ne porte de
/// secret, aucun ne recopie une valeur saisie — ni un mot de la phrase, ni
/// même le titre du portefeuille, qu'il serait inutile de réafficher à qui
/// vient de le taper et qui regarde son écran.
const ETAT_TITRE_VIDE: &str = "Le titre est obligatoire : donnez-en un pour enregistrer.";
const ETAT_CREATION: &str = "Enregistrement en cours…";
const ETAT_CREE: &str = "Portefeuille enregistré. La phrase mnémonique est facultative : \
                         saisissez-la maintenant, ou terminez sans elle.";
const ETAT_GRAINE_VIDE: &str = "Saisissez la phrase, ou terminez sans elle.";
/// `pub(crate)` : voir [`ETIQUETTE_GRAINE`].
pub(crate) const ETAT_GRAINE_REFUSEE: &str =
    "Phrase refusée : 12 ou 24 mots de la liste BIP-39 anglaise, séparés par des espaces. \
     Rien n'a été enregistré.";
/// `pub(crate)` : voir [`ETIQUETTE_GRAINE`].
pub(crate) const ETAT_GRAINE_EN_COURS: &str = "Enregistrement de la phrase…";

/// Vocabulaire de la saisie d'une phrase mnémonique, **partagé** avec
/// [`super::revelation`], qui propose la même saisie quand aucune graine n'est
/// encore enregistrée pour l'entrée consultée.
///
/// Ce qui est mis en commun ici est le **contenu** — ce que la fenêtre dit du
/// format attendu, de ce qu'un refus signifie, de l'endroit où la phrase
/// finit —, pas la disposition : chaque écran place ses contrôles lui-même,
/// comme [`super::ouverture`] et ce module le font déjà chacun de leur côté.
/// La raison est étroite et vérifiable : deux écrans qui valident la même
/// chose par le même `WalletSeed::parse` ne doivent pas décrire deux formats
/// différents, sans quoi l'un des deux finirait par mentir.
pub(crate) const ETIQUETTE_GRAINE: &str =
    "Phrase mnémonique (12 ou 24 mots séparés par des espaces)";
/// `pub(crate)` : voir [`ETIQUETTE_GRAINE`].
pub(crate) const ETIQUETTE_AVERTISSEMENT_GRAINE: &str =
    "La saisie reste masquée. La phrase est scellée dans un fichier distinct du coffre, \
     que ni l'agent ni sidvault-ui ne savent lire.";

/// État affiché par la fenêtre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Etape {
    /// Titre, adresse, note — avant toute création.
    Formulaire,
    /// Saisie facultative de la phrase, l'entrée étant déjà créée.
    Graine,
}

/// État d'une fenêtre ouverte, atteint par le `WNDPROC` via `GWLP_USERDATA`.
///
/// **Jamais emprunté durablement**, pour la même raison que dans
/// [`super::ouverture`] : `UpdateWindow` et `SendMessageW` réentrent dans le
/// `WNDPROC`, et un `&mut` vivant pendant ces appels serait un alias mutable.
struct Etat {
    champ_titre: HWND,
    champ_adresse: HWND,
    champ_note: HWND,
    champ_graine: HWND,
    /// Contrôles visibles à l'étape [`Etape::Formulaire`] seulement.
    groupe_formulaire: [HWND; 6],
    /// Contrôles visibles à l'étape [`Etape::Graine`] seulement.
    groupe_graine: [HWND; 3],
    etiquette_statut: HWND,
    bouton_ok: HWND,
    bouton_annuler: HWND,
    /// Copie possédée plutôt qu'un emprunt : `Etat` transite par un pointeur
    /// brut, et une durée de vie ne survit pas à ce voyage. Ce ne sont que
    /// des chemins de fichier, jamais un secret.
    paths: VaultPaths,
    /// Coffre déjà ouvert par [`super::ouverture::afficher`], atteint par
    /// pointeur brut pour la même raison. Le pointeur vient du `&mut` reçu
    /// par [`afficher`], qui **bloque** jusqu'à la destruction de la fenêtre :
    /// l'emprunt d'origine vit donc plus longtemps que le dernier message
    /// susceptible de lire ce pointeur.
    coffre: *mut UnlockedVault,
    etape: Etape,
    /// Identifiant de l'entrée créée, `None` tant qu'aucune ne l'a été.
    id: Option<EntryId>,
    /// Vrai dès qu'une entrée a été créée **et** écrite sur le disque.
    cree: bool,
    /// Vrai échec d'écriture, rendu tel quel à l'appelant. Jamais un refus de
    /// saisie, qui laisse la fenêtre ouverte.
    erreur: Option<CliError>,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| {
        let nom = to_wide_null(CLASSE);
        // SAFETY: `GetModuleHandleW(null)` rend le module de l'exécutable
        // courant, toujours valide ; `IDC_ARROW` est un curseur système, à
        // charger avec une instance nulle comme le documente `LoadCursorW` ;
        // `classe` et les tampons qu'elle pointe vivent pour la durée de
        // l'appel, `RegisterClassW` recopiant ce dont il a besoin.
        unsafe {
            let classe = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: GetModuleHandleW(ptr::null()),
                hIcon: ptr::null_mut(),
                hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
                hbrBackground: ((COLOR_BTNFACE + 1) as isize) as HBRUSH,
                lpszMenuName: ptr::null(),
                lpszClassName: nom.as_ptr(),
            };
            RegisterClassW(&classe) != 0
        }
    })
}

/// Police de message du système — Segoe UI sur Windows 11 — plutôt que la
/// police bitmap par défaut des contrôles.
fn police_systeme() -> HFONT {
    let mut metriques = std::mem::MaybeUninit::<NONCLIENTMETRICSW>::zeroed();
    let taille = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
    // SAFETY: le champ `cbSize` est renseigné avant l'appel, comme l'exige
    // `SystemParametersInfoW` ; le tampon est de la taille annoncée.
    unsafe {
        (*metriques.as_mut_ptr()).cbSize = taille;
        if SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            taille,
            metriques.as_mut_ptr() as *mut c_void,
            0,
        ) != 0
        {
            let police = CreateFontIndirectW(&(*metriques.as_ptr()).lfMessageFont);
            if !police.is_null() {
                return police;
            }
        }
        // Repli : une police est toujours mieux qu'aucune, et ce chemin ne
        // change rien à la sécurité de la saisie.
        GetStockObject(DEFAULT_GUI_FONT) as HFONT
    }
}

/// Emplacement d'un contrôle dans la zone client, en pixels.
#[derive(Debug, Clone, Copy)]
struct Place {
    x: i32,
    y: i32,
    largeur: i32,
    hauteur: i32,
}

fn creer_controle(
    parent: HWND,
    classe: &str,
    texte: &str,
    style: u32,
    place: Place,
    id: usize,
) -> HWND {
    let classe_large = to_wide_null(classe);
    let texte_large = to_wide_null(texte);
    // SAFETY: les deux chaînes larges restent vivantes pour la durée de
    // l'appel ; `parent` est une fenêtre valide ; `id` transite comme
    // identifiant de contrôle, usage documenté du paramètre `hMenu` pour une
    // fenêtre fille.
    unsafe {
        CreateWindowExW(
            0,
            classe_large.as_ptr(),
            texte_large.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            place.x,
            place.y,
            place.largeur,
            place.hauteur,
            parent,
            id as *mut c_void,
            GetModuleHandleW(ptr::null()),
            ptr::null(),
        )
    }
}

/// Emplacement d'une ligne pleine largeur, à l'ordonnée donnée.
fn ligne(y: i32, hauteur: i32) -> Place {
    Place {
        x: MARGE,
        y,
        largeur: LARGEUR_CHAMP,
        hauteur,
    }
}

/// Étiquette au-dessus d'un champ.
fn creer_etiquette(parent: HWND, texte: &str, y: i32, hauteur: i32) -> HWND {
    creer_controle(parent, "STATIC", texte, 0, ligne(y, hauteur), 0)
}

/// Champ de saisie d'une ligne. `masque` ajoute `ES_PASSWORD`.
fn creer_champ(parent: HWND, y: i32, id: usize, masque: bool, borne: usize) -> HWND {
    let mut style = ES_LEFT | ES_AUTOHSCROLL;
    if masque {
        style |= ES_PASSWORD;
    }
    let champ = creer_controle(
        parent,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | style as u32,
        ligne(y, 24),
        id,
    );
    if !champ.is_null() {
        // SAFETY: `champ` vient d'être créé et est une fenêtre valide ;
        // `EM_SETLIMITTEXT` borne la longueur acceptée sans toucher au
        // contenu.
        unsafe {
            SendMessageW(champ, EM_SETLIMITTEXT, borne as WPARAM, 0);
        }
    }
    champ
}

fn appliquer_police(controle: HWND, police: HFONT) {
    // SAFETY: `controle` est une fenêtre valide et `police` un HFONT valide ;
    // `WM_SETFONT` avec `lParam = 1` demande un redessin immédiat.
    unsafe {
        SendMessageW(controle, WM_SETFONT, police as WPARAM, 1);
    }
}

fn definir_texte(controle: HWND, texte: &str) {
    if controle.is_null() {
        return;
    }
    let large = to_wide_null(texte);
    // SAFETY: chaîne large valide et vivante pour la durée de l'appel.
    unsafe {
        SetWindowTextW(controle, large.as_ptr());
    }
}

/// Montre ou masque un groupe de contrôles.
fn montrer(controles: &[HWND], visible: bool) {
    for controle in controles {
        if controle.is_null() {
            continue;
        }
        // SAFETY: fenêtre valide, message standard sans effet de bord sur la
        // mémoire de l'appelant.
        unsafe {
            ShowWindow(*controle, if visible { SW_SHOW } else { SW_HIDE });
        }
    }
}

/// Lit le texte d'un contrôle dans un tampon qui s'effacera à sa destruction.
fn lire_texte(controle: HWND) -> Zeroizing<Vec<u16>> {
    if controle.is_null() {
        return Zeroizing::new(Vec::new());
    }
    // SAFETY: `controle` est une fenêtre valide.
    let longueur = unsafe { GetWindowTextLengthW(controle) };
    if longueur <= 0 {
        return Zeroizing::new(Vec::new());
    }
    let mut tampon = vec![0u16; longueur as usize + 1];
    // SAFETY: le tampon a la capacité annoncée, `GetWindowTextW` écrit au plus
    // `nmaxcount` unités, zéro final compris.
    let ecrits = unsafe { GetWindowTextW(controle, tampon.as_mut_ptr(), tampon.len() as i32) };
    tampon.truncate(ecrits.max(0) as usize);
    Zeroizing::new(tampon)
}

/// Lit un champ **non secret** (titre, adresse, note) en `String`.
fn lire_champ_ordinaire(controle: HWND) -> String {
    String::from_utf16_lossy(&lire_texte(controle))
}

/// Vrai si le titre saisi est utilisable — c'est-à-dire non vide une fois les
/// espaces de bord retirés, exactement le critère de
/// `entry_input::assemble_wallet`, qui rendrait sinon `CliError::EmptyTitle`.
/// Cette fenêtre contrôle la saisie en amont : cette erreur ne peut donc pas
/// s'y produire.
fn titre_utilisable(brut: &str) -> bool {
    !brut.trim().is_empty()
}

/// Découpe une phrase saisie en mots, comme le fait `enregistrer_la_graine`
/// sur le chemin terminal : séparation sur les espaces (quels qu'ils soient,
/// y compris multiples) et passage en minuscules, `WalletSeed::parse`
/// n'admettant aucune correction automatique.
///
/// `pub(crate)` : [`super::revelation`] découpe la sienne exactement pareil —
/// c'est la même saisie, remise au même validateur (voir
/// [`ETIQUETTE_GRAINE`]).
pub(crate) fn mots_de_la_phrase(phrase: &str) -> Vec<String> {
    phrase
        .split_whitespace()
        .map(|mot| mot.to_lowercase())
        .collect()
}

/// Ramène la fenêtre au premier plan et donne le focus clavier au champ
/// indiqué. Portée telle quelle de [`super::ouverture`], mêmes raisons.
fn amener_au_premier_plan(fenetre: HWND, focus: HWND) {
    // SAFETY: tous les appels ci-dessous prennent des fenêtres valides et des
    // identifiants de fil obtenus juste avant ; aucun ne déréférence de
    // pointeur fourni par nous.
    unsafe {
        let precedente = GetForegroundWindow();
        let tid_precedent = if precedente.is_null() {
            0
        } else {
            GetWindowThreadProcessId(precedente, ptr::null_mut())
        };
        let tid_nous = GetCurrentThreadId();
        let attache = tid_precedent != 0
            && tid_precedent != tid_nous
            && AttachThreadInput(tid_nous, tid_precedent, 1) != 0;

        // Deux `ShowWindow`, et le premier n'est pas redondant : Windows
        // ignore le `nCmdShow` du tout premier appel d'un processus.
        ShowWindow(fenetre, SW_SHOW);
        ShowWindow(fenetre, SW_SHOW);
        SetWindowPos(fenetre, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        SetWindowPos(fenetre, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        BringWindowToTop(fenetre);
        SetForegroundWindow(fenetre);
        SetActiveWindow(fenetre);
        SetFocus(focus);

        if attache {
            AttachThreadInput(tid_nous, tid_precedent, 0);
        }

        if GetForegroundWindow() != fenetre {
            let clignotement = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd: fenetre,
                dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            FlashWindowEx(&clignotement);
        }
    }
}

/// Affiche l'écran d'ajout et **bloque** jusqu'à sa fermeture.
///
/// - `Ok(true)` : une entrée de portefeuille a été créée et le coffre
///   réécrit — que la phrase mnémonique ait été enregistrée ensuite ou non,
///   les deux étant des issues normales (une entrée peut exister sans
///   graine, et `sidvault reveal-wallet-seed` sait en ajouter une plus tard).
/// - `Ok(false)` : l'utilisateur a renoncé avant d'avoir rien créé (bouton
///   Annuler, Échap, Alt+F4, croix). Ce n'est pas une erreur.
/// - `Err(_)` : soit aucune fenêtre n'a pu être affichée, soit une écriture
///   sur le disque a échoué. Jamais un titre vide ni une phrase refusée, qui
///   laissent la fenêtre ouverte pour une correction.
pub fn afficher(vault: &mut UnlockedVault, paths: &VaultPaths) -> Result<bool, CliError> {
    if !register_class() {
        return Err(CliError::Io(
            "impossible d'enregistrer la classe de la fenêtre d'ajout de portefeuille".to_owned(),
        ));
    }

    // Taille extérieure déduite de la zone client voulue : les bordures et la
    // barre de titre ne doivent pas manger la disposition.
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: LARGEUR_CLIENT,
        bottom: HAUTEUR_CLIENT,
    };
    // SAFETY: `rect` est une structure valide et mutable pour la durée de
    // l'appel.
    unsafe {
        AdjustWindowRect(&mut rect, style, 0);
    }
    let largeur = rect.right - rect.left;
    let hauteur = rect.bottom - rect.top;
    // SAFETY: aucune précondition — deux métriques système entières.
    let (ecran_l, ecran_h) =
        unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    let (x, y) = if ecran_l > 0 && ecran_h > 0 {
        ((ecran_l - largeur) / 2, (ecran_h - hauteur) / 3)
    } else {
        (CW_USEDEFAULT, CW_USEDEFAULT)
    };

    let nom_classe = to_wide_null(CLASSE);
    let titre = to_wide_null(TITRE);
    // SAFETY: les deux chaînes larges restent vivantes pour la durée de
    // l'appel ; la classe a été enregistrée juste avant ; aucun paramètre de
    // création n'est transmis, l'état étant installé après coup.
    let fenetre = unsafe {
        CreateWindowExW(
            0,
            nom_classe.as_ptr(),
            titre.as_ptr(),
            style,
            x,
            y,
            largeur,
            hauteur,
            ptr::null_mut(),
            ptr::null_mut(),
            GetModuleHandleW(ptr::null()),
            ptr::null(),
        )
    };
    if fenetre.is_null() {
        return Err(CliError::Io(
            "impossible de créer la fenêtre d'ajout de portefeuille".to_owned(),
        ));
    }

    let police = police_systeme();

    // Les contrôles sont créés **après** `CreateWindowExW` plutôt que dans un
    // `WM_CREATE` : le `WNDPROC` n'a alors jamais à traiter de message avant
    // que son état ne soit installé.
    let etiquette_intro = creer_etiquette(
        fenetre,
        "Fenêtre native de SidVault : ce que vous saisissez ici ne quitte pas ce processus.",
        14,
        32,
    );

    // Étape 1 — le formulaire.
    let etiquette_titre = creer_etiquette(fenetre, "Titre (obligatoire)", 52, 18);
    let champ_titre = creer_champ(fenetre, 72, ID_CHAMP_TITRE, false, MAX_TITRE);
    let etiquette_adresse = creer_etiquette(
        fenetre,
        "Adresse publique (facultative — ce n'est pas un secret)",
        104,
        18,
    );
    let champ_adresse = creer_champ(fenetre, 124, ID_CHAMP_ADRESSE, false, MAX_ADRESSE);
    let etiquette_note = creer_etiquette(fenetre, "Note (facultative)", 156, 18);
    let champ_note = creer_champ(fenetre, 176, ID_CHAMP_NOTE, false, MAX_NOTE);

    // Étape 2 — la phrase mnémonique, créée masquée.
    let etiquette_graine = creer_etiquette(fenetre, ETIQUETTE_GRAINE, 52, 18);
    let champ_graine = creer_champ(fenetre, 72, ID_CHAMP_GRAINE, true, MAX_GRAINE);
    let etiquette_avertissement = creer_etiquette(fenetre, ETIQUETTE_AVERTISSEMENT_GRAINE, 104, 48);

    let etiquette_statut = creer_etiquette(fenetre, "", 212, 44);
    let bouton_ok = creer_controle(
        fenetre,
        "BUTTON",
        BOUTON_CREER,
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 160,
            y: 266,
            largeur: 160,
            hauteur: 28,
        },
        IDOK as usize,
    );
    let bouton_annuler = creer_controle(
        fenetre,
        "BUTTON",
        BOUTON_ANNULER,
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 160 - 8 - 160,
            y: 266,
            largeur: 160,
            hauteur: 28,
        },
        IDCANCEL as usize,
    );

    let groupe_formulaire = [
        etiquette_titre,
        champ_titre,
        etiquette_adresse,
        champ_adresse,
        etiquette_note,
        champ_note,
    ];
    let groupe_graine = [etiquette_graine, champ_graine, etiquette_avertissement];

    for controle in groupe_formulaire.iter().chain(groupe_graine.iter()).chain([
        &etiquette_intro,
        &etiquette_statut,
        &bouton_ok,
        &bouton_annuler,
    ]) {
        if !controle.is_null() {
            appliquer_police(*controle, police);
        }
    }
    montrer(&groupe_graine, false);

    let mut etat = Box::new(Etat {
        champ_titre,
        champ_adresse,
        champ_note,
        champ_graine,
        groupe_formulaire,
        groupe_graine,
        etiquette_statut,
        bouton_ok,
        bouton_annuler,
        paths: paths.clone(),
        coffre: vault as *mut UnlockedVault,
        etape: Etape::Formulaire,
        id: None,
        // Par défaut : une fenêtre fermée sans rien faire est une annulation.
        cree: false,
        erreur: None,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — c'est-à-dire après la destruction de la fenêtre, donc après
    // le dernier message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }

    amener_au_premier_plan(fenetre, champ_titre);
    pomper_les_messages(fenetre);

    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite qu'un
    // message tardif ne le lise après la libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }

    // Un échec d'écriture prime sur la création : l'entrée a beau avoir été
    // assemblée en mémoire, l'appelant doit savoir que le disque n'a pas
    // suivi.
    if let Some(erreur) = etat.erreur.take() {
        return Err(erreur);
    }
    Ok(etat.cree)
}

fn pomper_les_messages(fenetre: HWND) {
    // SAFETY: `MSG` est une structure POD ; la remplir de zéros est un état
    // initial valide, `GetMessageW` l'écrit entièrement avant tout usage.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: `msg` est valide et mutable pour la durée de l'appel.
        let resultat = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
        // `0` : `WM_QUIT`. Négatif : erreur — dans les deux cas on sort, sans
        // jamais interpréter le contenu d'un `MSG` non renseigné.
        if resultat <= 0 {
            return;
        }

        // Entrée et Échap traitées explicitement, comme dans
        // `super::ouverture` : `IsDialogMessageW` ne les traduit en `IDOK` /
        // `IDCANCEL` que pour une vraie boîte de dialogue, qui seule répond à
        // `DM_GETDEFID`. Cette fenêtre n'en est pas une.
        if msg.message == WM_KEYDOWN {
            let touche = (msg.wParam & 0xFFFF) as u16;
            if touche == VK_RETURN || touche == VK_ESCAPE {
                let commande = if touche == VK_RETURN { IDOK } else { IDCANCEL };
                // SAFETY: fenêtre valide, message standard.
                unsafe {
                    PostMessageW(fenetre, WM_COMMAND, commande as WPARAM, 0);
                }
                continue;
            }
        }

        // SAFETY: `msg` est renseignée par `GetMessageW` ; `IsDialogMessageW`
        // assure la navigation au clavier (tabulation) entre les contrôles.
        unsafe {
            if IsDialogMessageW(fenetre, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

/// Récupère le pointeur d'état d'une fenêtre. Nul avant son installation, ce
/// qui est un cas normal : les premiers messages arrivent pendant
/// `CreateWindowExW`.
///
/// # Safety
///
/// `fenetre` doit être une fenêtre de cette classe.
unsafe fn etat_de(fenetre: HWND) -> *mut Etat {
    GetWindowLongPtrW(fenetre, GWLP_USERDATA) as *mut Etat
}

unsafe extern "system" fn wnd_proc(
    fenetre: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // Aucun `unwrap`, aucune indexation, aucune arithmétique susceptible de
    // déborder dans ce corps : `panic = "abort"` (`docs/design.md` §8)
    // transformerait la moindre panique en arrêt du processus, et une panique
    // traversant une frontière `extern "system"` n'est de toute façon pas
    // définie.
    let etat = etat_de(fenetre);

    match message {
        WM_COMMAND => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let identifiant = (wparam & 0xFFFF) as u32;

            if identifiant == IDOK as u32 {
                match (*etat).etape {
                    Etape::Formulaire => tenter_creation(fenetre, etat),
                    Etape::Graine => tenter_enregistrement_graine(fenetre, etat),
                }
                return 0;
            }
            if identifiant == IDCANCEL as u32 {
                // À l'étape de la graine, « Terminer sans graine » ferme la
                // fenêtre sans rien annuler : l'entrée est déjà écrite, et
                // `cree` reste vrai.
                DestroyWindow(fenetre);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_SETFOCUS => {
            if !etat.is_null() {
                let cible = match (*etat).etape {
                    Etape::Formulaire => (*etat).champ_titre,
                    Etape::Graine => (*etat).champ_graine,
                };
                SetFocus(cible);
            }
            0
        }

        WM_CLOSE => {
            // Ni `cree` ni `erreur` ne sont touchés ici : ils portent déjà
            // l'issue exacte, et une fermeture tardive ne doit pas la
            // réécrire.
            DestroyWindow(fenetre);
            0
        }

        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(fenetre, message, wparam, lparam),
    }
}

/// Active ou désactive les contrôles pendant une écriture sur le disque.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul d'une fenêtre vivante.
unsafe fn basculer_saisie(etat: *mut Etat, actif: bool) {
    let actif = i32::from(actif);
    EnableWindow((*etat).bouton_ok, actif);
    EnableWindow((*etat).bouton_annuler, actif);
    EnableWindow((*etat).champ_titre, actif);
    EnableWindow((*etat).champ_adresse, actif);
    EnableWindow((*etat).champ_note, actif);
    EnableWindow((*etat).champ_graine, actif);
}

/// Crée l'entrée de portefeuille, réécrit le coffre, puis bascule vers
/// l'étape de la phrase mnémonique.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_creation(fenetre: HWND, etat: *mut Etat) {
    // Les champs sont recopiés dans des locales : aucun emprunt de `*etat` ne
    // reste vivant pendant les appels qui réentrent dans le `WNDPROC`
    // (`UpdateWindow`, `SendMessageW`) ni pendant l'écriture du coffre.
    let champ_titre = (*etat).champ_titre;
    let statut = (*etat).etiquette_statut;
    let paths = (*etat).paths.clone();
    let coffre = (*etat).coffre;

    let titre = lire_champ_ordinaire(champ_titre);
    if !titre_utilisable(&titre) {
        // Refus non fermant, comme un formulaire HTML `required` : la fenêtre
        // reste ouverte et la saisie déjà faite est conservée.
        definir_texte(statut, ETAT_TITRE_VIDE);
        SetFocus(champ_titre);
        return;
    }
    let adresse = lire_champ_ordinaire((*etat).champ_adresse);
    let note = lire_champ_ordinaire((*etat).champ_note);

    definir_texte(statut, ETAT_CREATION);
    basculer_saisie(etat, false);
    UpdateWindow(fenetre);

    let champs = WalletFields {
        title: titre,
        address: adresse,
        note,
    };
    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let issue = commands::wallet::add_wallet(&mut *coffre, champs, maintenant, &mut rng)
        .and_then(|id| vault_ops::save(&paths, &mut *coffre, &mut rng).map(|_| id));

    basculer_saisie(etat, true);

    match issue {
        Ok(id) => {
            (*etat).id = Some(id);
            (*etat).cree = true;
            passer_a_l_etape_graine(etat);
        }
        Err(erreur) => {
            // Un vrai échec d'écriture, pas un refus de saisie : la fenêtre se
            // ferme et l'appelant rend l'erreur telle quelle, avec son message
            // complet — sur la sortie d'erreur du terminal, jamais dans un
            // contrôle visible de loin.
            (*etat).erreur = Some(erreur);
            DestroyWindow(fenetre);
        }
    }
}

/// Bascule la fenêtre de l'étape du formulaire à celle de la graine.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul d'une fenêtre vivante.
unsafe fn passer_a_l_etape_graine(etat: *mut Etat) {
    let groupe_formulaire = (*etat).groupe_formulaire;
    let groupe_graine = (*etat).groupe_graine;
    let champ_graine = (*etat).champ_graine;

    montrer(&groupe_formulaire, false);
    montrer(&groupe_graine, true);
    definir_texte((*etat).bouton_ok, BOUTON_GRAINE);
    definir_texte((*etat).bouton_annuler, BOUTON_TERMINER);
    definir_texte((*etat).etiquette_statut, ETAT_CREE);
    (*etat).etape = Etape::Graine;
    SetFocus(champ_graine);
}

/// Valide la phrase saisie et la scelle dans le fichier des graines.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_enregistrement_graine(fenetre: HWND, etat: *mut Etat) {
    let champ_graine = (*etat).champ_graine;
    let statut = (*etat).etiquette_statut;
    let paths = (*etat).paths.clone();
    let coffre = (*etat).coffre;
    // Aucune indexation ni `unwrap` : à l'étape de la graine `id` est
    // toujours renseigné, mais un `None` inattendu se contente de ne rien
    // faire plutôt que de paniquer dans un `WNDPROC`.
    let Some(id) = (*etat).id else {
        return;
    };

    let saisie = lire_texte(champ_graine);
    if saisie.is_empty() {
        definir_texte(statut, ETAT_GRAINE_VIDE);
        SetFocus(champ_graine);
        return;
    }

    let phrase = Zeroizing::new(String::from_utf16_lossy(&saisie));
    drop(saisie);
    let mots = mots_de_la_phrase(&phrase);
    drop(phrase);

    let graine = match WalletSeed::parse(mots) {
        Ok(graine) => graine,
        Err(_) => {
            // Le champ n'est **pas** vidé : voir la note de module — une faute
            // de frappe sur un mot ne doit pas coûter la ressaisie des vingt-
            // trois autres. Le message ne dit ni quel mot ni combien de mots
            // ont été saisis.
            definir_texte(statut, ETAT_GRAINE_REFUSEE);
            SetFocus(champ_graine);
            return;
        }
    };

    definir_texte(statut, ETAT_GRAINE_EN_COURS);
    basculer_saisie(etat, false);
    UpdateWindow(fenetre);

    let mut rng = OsRng;
    let issue = vault_ops::load_wallet_seeds(&paths, &*coffre).and_then(|mut magasin| {
        magasin.set(id, graine);
        vault_ops::save_wallet_seeds(&paths, &*coffre, &magasin, &mut rng)
    });

    basculer_saisie(etat, true);

    match issue {
        Ok(()) => {
            // Le champ est vidé avant la fermeture : rien ne reste dans le
            // contrôle une fois la phrase scellée.
            definir_texte(champ_graine, "");
            DestroyWindow(fenetre);
        }
        Err(erreur) => {
            // Fichier de graines illisible ou disque en échec : un vrai
            // échec, rendu à l'appelant. L'entrée, elle, est bien créée —
            // `cree` reste vrai, mais l'erreur prime dans `afficher`.
            definir_texte(champ_graine, "");
            (*etat).erreur = Some(erreur);
            DestroyWindow(fenetre);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;

    const MDP: &[u8] = b"mot de passe de test pour la fenetre d'ajout";
    const CLE: &[u8] = &[0x22; 32];

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    /// Un vrai coffre sur disque, dans un répertoire temporaire, avec son
    /// fichier-clé à côté — et le coffre ouvert correspondant, tel que
    /// `super::ouverture::afficher` l'aurait rendu.
    fn coffre_de_test(dossier: &std::path::Path) -> (UnlockedVault, VaultPaths) {
        let paths = VaultPaths::resolve(Some(dossier.join("vault.svault")), None).unwrap();
        let mut rng = TestRng::new(5);
        let (mut coffre, _) = UnlockedVault::create(MDP, CLE, params(), 0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        std::fs::write(paths.vault(), &octets).unwrap();
        std::fs::write(paths.keyfile(), CLE).unwrap();
        (coffre, paths)
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class(), "classe de fenêtre non enregistrable");
        // Second appel : le `OnceLock` doit rendre le même verdict sans
        // réenregistrer, ce que Windows refuserait.
        assert!(register_class());
    }

    /// Le nom de classe ne doit heurter aucune de celles que ce binaire
    /// enregistre déjà, ni celle que la fenêtre de révélation prendra :
    /// deux `RegisterClassW` du même nom dans un même processus, le second
    /// échoue et la fenêtre ne s'affiche jamais.
    #[test]
    fn le_nom_de_classe_ne_heurte_pas_celles_du_binaire() {
        for autre in [
            "SidVaultFenetrePortefeuilleOuverture",
            "SidVaultFenetrePortefeuilleRevelation",
            "SidVaultFenetreKitRecuperation",
            "SidVaultFenetreExportTotp",
            "SidVaultFenetreDeverrouillage",
        ] {
            assert_ne!(CLASSE, autre);
        }
    }

    /// Aucun message d'état ni libellé ne porte de secret ni de valeur
    /// interpolée : ce sont des constantes, et ce test épingle qu'elles le
    /// restent.
    #[test]
    fn aucun_message_d_etat_ne_porte_de_secret() {
        for message in [
            ETAT_TITRE_VIDE,
            ETAT_CREATION,
            ETAT_CREE,
            ETAT_GRAINE_VIDE,
            ETAT_GRAINE_REFUSEE,
            ETAT_GRAINE_EN_COURS,
            BOUTON_CREER,
            BOUTON_ANNULER,
            BOUTON_GRAINE,
            BOUTON_TERMINER,
            ETIQUETTE_GRAINE,
            ETIQUETTE_AVERTISSEMENT_GRAINE,
            TITRE,
        ] {
            assert!(!message.contains('{'), "message paramétré : {message}");
        }
    }

    #[test]
    fn un_titre_vide_ou_blanc_est_refuse() {
        assert!(!titre_utilisable(""));
        assert!(!titre_utilisable("   "));
        assert!(!titre_utilisable("\t \r\n"));
        assert!(titre_utilisable("Portefeuille froid"));
        // Le critère est exactement celui de `assemble_wallet`, qui rendrait
        // sinon `CliError::EmptyTitle`.
        assert!(titre_utilisable("  bordé d'espaces  "));
    }

    #[test]
    fn la_phrase_est_decoupee_et_mise_en_minuscules() {
        let mots = mots_de_la_phrase("  ABANDON   abandon\tAbOuT \n");
        assert_eq!(mots, vec!["abandon", "abandon", "about"]);
        assert!(mots_de_la_phrase("   ").is_empty());
    }

    /// Le découpage doit produire une liste que `WalletSeed::parse` accepte,
    /// depuis une saisie telle qu'un humain la tape (casse mêlée, espaces
    /// multiples) — c'est le seul lien entre cette fenêtre et la validation.
    #[test]
    fn une_phrase_saisie_a_la_main_est_acceptee_par_parse() {
        let phrase = "ABANDON abandon  Abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon ABOUT";
        let graine = WalletSeed::parse(mots_de_la_phrase(phrase)).expect("phrase valide");
        assert_eq!(graine.words().len(), 12);

        // Et une phrase invalide est bien refusée, sans que la fenêtre n'ait
        // à s'en mêler.
        assert!(WalletSeed::parse(mots_de_la_phrase("abandon about")).is_err());
    }

    /// Retrouve la fenêtre de cette classe, depuis le fil du test.
    fn trouver_la_fenetre() -> HWND {
        let nom = to_wide_null(CLASSE);
        // SAFETY: chaîne large valide et vivante pour la durée de l'appel ; un
        // titre nul demande « n'importe quelle fenêtre de cette classe ».
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW(nom.as_ptr(), ptr::null())
        }
    }

    /// Fait apparaître la **vraie** fenêtre sur son propre fil — `afficher`
    /// étant bloquante —, lui poste un `WM_CLOSE`, et vérifie qu'elle rend
    /// `Ok(false)` sans paniquer ni avoir rien écrit. Exerce d'un coup la
    /// création de la fenêtre, sa disposition, sa boucle de messages et son
    /// démontage.
    ///
    /// **Une erreur est acceptée comme un saut de ce test**, exactement comme
    /// dans `super::ouverture` : une machine d'intégration continue sans
    /// station de fenêtre utilisable ne peut pas créer de fenêtre du tout.
    #[test]
    fn une_vraie_fenetre_s_affiche_puis_se_ferme_sur_demande() {
        let dossier = tempfile::tempdir().unwrap();
        let (mut coffre, paths) = coffre_de_test(dossier.path());
        let chemin_graines = paths.wallet_seeds();

        let fil = std::thread::spawn(move || {
            let issue = afficher(&mut coffre, &paths);
            // Le coffre est rendu au fil du test pour vérifier qu'aucune
            // entrée n'y a été ajoutée.
            (issue, coffre)
        });

        // Attend l'apparition, sans attendre indéfiniment : sur une machine
        // sans station de fenêtre, le fil a déjà rendu son erreur.
        let mut fenetre = ptr::null_mut();
        for _ in 0..500 {
            fenetre = trouver_la_fenetre();
            if !fenetre.is_null() || fil.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        if fenetre.is_null() {
            let (issue, _) = fil.join().expect("le fil de la fenêtre a paniqué");
            assert!(
                issue.is_err(),
                "aucune fenêtre trouvée, mais `afficher` n'a pas rendu d'erreur"
            );
            return;
        }

        // Demandée plusieurs fois : un unique message perdu ne doit pas faire
        // attendre ce test indéfiniment.
        for _ in 0..250 {
            // SAFETY: `PostMessageW` est appelable depuis n'importe quel fil ;
            // sur une fenêtre déjà détruite il échoue proprement, sans effet.
            unsafe {
                PostMessageW(fenetre, WM_CLOSE, 0, 0);
            }
            if fil.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let (issue, coffre) = fil.join().expect("le fil de la fenêtre a paniqué");
        match issue {
            Ok(false) => {}
            Ok(true) => panic!("la fenêtre a créé une entrée sans qu'on ait rien saisi"),
            Err(erreur) => panic!("issue inattendue : {erreur}"),
        }
        // Une annulation n'écrit rien : ni entrée dans le coffre, ni fichier
        // de graines sur le disque.
        assert!(
            coffre.list().is_empty(),
            "une entrée a été créée malgré tout"
        );
        assert!(
            !chemin_graines.exists(),
            "un fichier de graines a été écrit malgré l'annulation"
        );
    }

    #[test]
    fn la_police_systeme_est_obtenue_ou_remplacee() {
        let police = police_systeme();
        assert!(!police.is_null(), "aucune police obtenue");
        // SAFETY: `police` vient d'être créée par ce processus et n'est
        // utilisée par aucune fenêtre.
        unsafe {
            DeleteObject(police as HGDIOBJ);
        }
    }
}
