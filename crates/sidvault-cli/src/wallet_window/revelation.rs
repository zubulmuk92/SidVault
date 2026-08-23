//! Écran de révélation de la phrase mnémonique — second temps du flux
//! `sidvault reveal-wallet-seed --fenetre`, après [`super::ouverture`].
//!
//! # Le moment le plus exposé de tout le programme
//!
//! Cet écran affiche une phrase mnémonique **en clair**, un mot par ligne.
//! C'est le seul endroit de SidVault où un secret de cette gravité est rendu
//! lisible plutôt que masqué, et c'est délibéré : recopier vingt-quatre mots
//! sur du papier est la seule sauvegarde qu'un portefeuille froid accepte, et
//! le chemin terminal le fait déjà (`sidvault reveal-wallet-seed --afficher`).
//! Une fenêtre native le fait mieux que le terminal sur un point précis :
//! l'historique de défilement d'une console conserve la phrase indéfiniment,
//! une fenêtre ne la garde que le temps où elle est ouverte.
//!
//! Trois conséquences dans le code ci-dessous :
//!
//! 1. **La phrase ne sort jamais de la zone d'affichage.** Ni le titre de la
//!    fenêtre — lisible par `EnumWindows` depuis n'importe quel processus de
//!    la session —, ni l'étiquette d'état, ni un message d'erreur rendu à
//!    l'appelant n'en recopient un mot. Tous les messages sont des constantes,
//!    jamais des formats.
//! 2. **Le presse-papiers est celui du reste du CLI**, sans exception :
//!    [`crate::clipboard::copy_excluded`] puis
//!    [`crate::clipboard::schedule_clear`] — les mêmes fonctions, dans le même
//!    ordre, que `run_reveal_wallet_seed` en mode texte. Un second mécanisme
//!    de copie serait un second endroit où oublier les marqueurs d'exclusion
//!    de l'historique Windows. Ceci vaut aussi pour Ctrl+C et le « Copier » du
//!    menu contextuel du contrôle `EDIT` de la zone d'affichage : sans
//!    intervention, ce contrôle standard les traiterait lui-même en
//!    contournant `copy_excluded`. La zone de phrase est donc **sous-classée**
//!    (`SetWindowSubclass`) pour intercepter `WM_COPY` et `WM_CUT` et les
//!    rediriger vers [`copier_la_phrase`], le même chemin que le bouton
//!    « Copier » — voir [`sous_classe_zone_phrase`].
//! 3. **Les contrôles sont vidés avant la destruction de la fenêtre.** Le
//!    tampon interne d'un contrôle `EDIT` appartient à `user32` et rien ne
//!    permet de l'effacer soi-même ; lui réécrire une chaîne vide est le seul
//!    levier disponible, et il est actionné sur tous les chemins de sortie.
//!    Côté Rust, la phrase ne vit que dans des `Zeroizing`.
//!
//! # Une fenêtre, deux états
//!
//! Comme [`super::ajout`], et pour les mêmes raisons (une seule boucle de
//! messages, un seul `Etat` atteint par `GWLP_USERDATA`), les deux cas sont
//! deux **états** d'une même fenêtre dont tous les contrôles sont créés au
//! démarrage :
//!
//! - [`Etape::Phrase`] : une graine existe. Elle s'affiche numérotée, avec un
//!   bouton « Copier » et un bouton « Fermer ».
//! - [`Etape::Saisie`] : aucune graine n'est enregistrée pour cette entrée.
//!   Plutôt qu'un échec sec, la fenêtre propose d'en saisir une tout de suite
//!   — exactement ce que fait le chemin terminal, qui demande « En enregistrer
//!   une maintenant ? ». Le vocabulaire de cette saisie (format attendu,
//!   verdict d'un refus, avertissement) est celui de [`super::ajout`], partagé
//!   avec elle plutôt que recopié : voir [`super::ajout::ETIQUETTE_GRAINE`].
//!
//! L'état est déterminé **avant** la création de la fenêtre, par une lecture
//! du magasin de graines : aucun basculement d'un état à l'autre n'a lieu
//! pendant la vie de la fenêtre, et un enregistrement réussi la referme comme
//! il referme celle d'ajout.
//!
//! # Un refus ne referme pas la fenêtre
//!
//! Phrase mal saisie, presse-papiers occupé : le verdict s'affiche dans
//! l'étiquette d'état et la fenêtre reste ouverte. Seuls la fermeture
//! demandée (bouton, Échap, Alt+F4, croix), l'enregistrement réussi d'une
//! phrase et un vrai échec d'écriture la referment.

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
use windows_sys::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, FlashWindowEx, GetForegroundWindow, GetMessageW, GetParent, GetSystemMetrics,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    IsDialogMessageW, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    SystemParametersInfoW, TranslateMessage, CW_USEDEFAULT, ES_AUTOHSCROLL, ES_LEFT, ES_MULTILINE,
    ES_PASSWORD, ES_READONLY, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG, GWLP_USERDATA,
    HWND_NOTOPMOST, HWND_TOPMOST, IDCANCEL, IDC_ARROW, IDOK, MSG, NONCLIENTMETRICSW, SM_CXSCREEN,
    SM_CYSCREEN, SPI_GETNONCLIENTMETRICS, SWP_NOMOVE, SWP_NOSIZE, SW_HIDE, SW_SHOW, WM_CLOSE,
    WM_COMMAND, WM_COPY, WM_CUT, WM_DESTROY, WM_KEYDOWN, WM_SETFOCUS, WM_SETFONT, WNDCLASSW,
    WS_BORDER, WS_CAPTION, WS_CHILD, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use zeroize::Zeroizing;

use sidvault_core::model::EntryId;
use sidvault_core::rng::OsRng;
use sidvault_core::wallet_seed::WalletSeed;
use sidvault_core::UnlockedVault;

use crate::clipboard;
use crate::errors::CliError;
use crate::paths::VaultPaths;
use crate::vault_ops;

use super::ajout::{
    mots_de_la_phrase, ETAT_GRAINE_EN_COURS, ETAT_GRAINE_REFUSEE, ETIQUETTE_AVERTISSEMENT_GRAINE,
    ETIQUETTE_GRAINE, MAX_GRAINE,
};

/// Nom de classe de fenêtre, propre à cet écran. Distinct de celles de
/// l'écran d'ouverture (`SidVaultFenetrePortefeuilleOuverture`) et de l'écran
/// d'ajout (`SidVaultFenetrePortefeuilleAjout`), des deux que ce binaire
/// enregistre déjà (`SidVaultFenetreKitRecuperation`,
/// `SidVaultFenetreExportTotp`) et de celle de l'agent
/// (`SidVaultFenetreDeverrouillage`) : deux `RegisterClassW` du même nom dans
/// un même processus, le second échoue et la fenêtre ne s'affiche jamais.
const CLASSE: &str = "SidVaultFenetrePortefeuilleRevelation";

/// Titre de la fenêtre. Constante, et **volontairement muette sur l'entrée
/// consultée** : un titre est lisible dans la barre des tâches et par
/// `EnumWindows` depuis n'importe quel processus de la session. Ni le titre du
/// portefeuille, ni a fortiori un mot de la phrase n'y entrent.
const TITRE: &str = "SidVault — phrase mnémonique";

/// Identifiants des contrôles. `IDOK` et `IDCANCEL` (1 et 2) restent ceux des
/// deux boutons, dont le libellé change d'un état à l'autre mais dont le rôle
/// — agir, fermer — ne change pas.
const ID_ZONE_PHRASE: usize = 201;
const ID_CHAMP_GRAINE: usize = 202;

/// Identifiant de la sous-classe posée sur [`ID_ZONE_PHRASE`] par
/// [`sous_classe_zone_phrase`]. Distinct de l'espace des identifiants de
/// contrôle ci-dessus : `SetWindowSubclass` a son propre espace de noms, par
/// contrôle sous-classé.
const ID_SOUS_CLASSE_ZONE_PHRASE: usize = 1;

/// Disposition, en pixels de la zone client.
const MARGE: i32 = 16;
const LARGEUR_CLIENT: i32 = 468;
const HAUTEUR_CLIENT: i32 = 390;
const LARGEUR_CHAMP: i32 = LARGEUR_CLIENT - 2 * MARGE;
const LARGEUR_BOUTON: i32 = 160;
const Y_BOUTONS: i32 = 346;

/// Libellés des deux boutons, selon l'état affiché.
const BOUTON_COPIER: &str = "Copier";
const BOUTON_ENREGISTRER: &str = "Enregistrer la phrase";
const BOUTON_FERMER: &str = "Fermer";

/// Étiquettes fixes.
const INTRO: &str = "La phrase ci-dessous est affichée en clair : assurez-vous que personne ne \
                     regarde votre écran, et qu'aucun partage d'écran n'est en cours.";
const ETIQUETTE_PHRASE: &str = "Phrase mnémonique, un mot par ligne, dans l'ordre.";
const ETIQUETTE_ABSENTE: &str =
    "Aucune phrase mnémonique n'est enregistrée pour cette entrée. Vous pouvez en saisir une \
     maintenant, ou fermer cette fenêtre.";
const AVERTISSEMENT_FINAL: &str =
    "Cette phrase donne un accès complet aux fonds du portefeuille. Ne la partagez jamais.";

/// Messages d'état : des constantes, jamais un format. Aucun ne recopie un mot
/// de la phrase, ni le titre de l'entrée, ni le `Display` d'une erreur — qui
/// porterait un chemin de fichier dans une fenêtre visible de loin.
const ETAT_COPIEE: &str =
    "Phrase copiée dans le presse-papiers, hors de son historique. Son effacement automatique \
     est programmé.";
const ETAT_COPIEE_SANS_EFFACEMENT: &str =
    "Phrase copiée, mais l'effacement automatique n'a pas pu être programmé : videz le \
     presse-papiers vous-même après usage.";
const ETAT_COPIE_IMPOSSIBLE: &str =
    "Copie impossible : le presse-papiers n'est pas disponible. La phrase reste lisible ci-dessus.";
const ETAT_SAISIE_VIDE: &str = "Saisissez la phrase, ou fermez cette fenêtre.";

/// État affiché par la fenêtre. Déterminé avant sa création, et invariant
/// ensuite : une graine existe, ou elle n'existe pas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Etape {
    /// Une graine est enregistrée : elle s'affiche.
    Phrase,
    /// Aucune graine : la fenêtre propose d'en saisir une.
    Saisie,
}

/// État d'une fenêtre ouverte, atteint par le `WNDPROC` via `GWLP_USERDATA`.
///
/// **Jamais emprunté durablement**, pour la même raison que dans
/// [`super::ouverture`] et [`super::ajout`] : `UpdateWindow` et `SendMessageW`
/// réentrent dans le `WNDPROC`, et un `&mut` vivant pendant ces appels serait
/// un alias mutable.
struct Etat {
    /// Zone d'affichage en lecture seule de la phrase (état [`Etape::Phrase`]).
    zone_phrase: HWND,
    /// Champ masqué de saisie d'une phrase (état [`Etape::Saisie`]).
    champ_graine: HWND,
    /// Les deux groupes de contrôles ne figurent **pas** ici, contrairement à
    /// [`super::ajout`] : l'étape est fixée avant la création de la fenêtre et
    /// n'en change plus, le groupe inutile est masqué une fois pour toutes, et
    /// aucun message n'a donc à le retrouver.
    etiquette_statut: HWND,
    bouton_ok: HWND,
    bouton_fermer: HWND,
    /// Copie possédée plutôt qu'un emprunt : `Etat` transite par un pointeur
    /// brut, et une durée de vie ne survit pas à ce voyage. Ce ne sont que
    /// des chemins de fichier, jamais un secret.
    paths: VaultPaths,
    /// Coffre déjà ouvert par [`super::ouverture::afficher`], atteint par
    /// pointeur brut pour la même raison. Le pointeur vient du `&` reçu par
    /// [`afficher`], qui **bloque** jusqu'à la destruction de la fenêtre :
    /// l'emprunt d'origine vit donc plus longtemps que le dernier message
    /// susceptible de lire ce pointeur. Partagé, jamais mutable — cet écran ne
    /// modifie pas le coffre principal, seulement le fichier des graines.
    coffre: *const UnlockedVault,
    /// Entrée consultée. Jamais affichée, jamais journalisée.
    id: EntryId,
    etape: Etape,
    /// Phrase à copier, mots séparés par une espace — c'est-à-dire exactement
    /// ce que `run_reveal_wallet_seed` met dans le presse-papiers en mode
    /// texte (`graine.words().join(" ")`). Vide à l'étape [`Etape::Saisie`].
    /// `Zeroizing` : effacée à la destruction de cette boîte.
    phrase: Zeroizing<String>,
    /// Vrai échec d'écriture, rendu tel quel à l'appelant. Jamais un refus de
    /// saisie ni un presse-papiers occupé, qui laissent la fenêtre ouverte.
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
        // change rien à la sécurité de l'affichage.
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

/// Étiquette non interactive.
fn creer_etiquette(parent: HWND, texte: &str, y: i32, hauteur: i32) -> HWND {
    creer_controle(parent, "STATIC", texte, 0, ligne(y, hauteur), 0)
}

/// Zone d'affichage de la phrase : un `EDIT` multiligne **en lecture seule**,
/// avec ascenseur.
///
/// Pourquoi un `EDIT` plutôt qu'un `STATIC` : vingt-quatre lignes ne tiennent
/// pas dans une fenêtre de hauteur raisonnable, et seul un `EDIT` sait
/// défiler. Il permet en outre de sélectionner un mot à la souris, ce qui est
/// exactement l'usage attendu de qui recopie sa phrase. `ES_READONLY` empêche
/// toute modification : rien de ce qui est affiché ici ne peut être réécrit
/// dans le magasin de graines.
fn creer_zone_phrase(parent: HWND, y: i32, hauteur: i32) -> HWND {
    creer_controle(
        parent,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | WS_VSCROLL | (ES_LEFT | ES_MULTILINE | ES_READONLY) as u32,
        ligne(y, hauteur),
        ID_ZONE_PHRASE,
    )
}

/// Champ masqué de saisie d'une phrase — même contrôle, même borne et même
/// masquage que celui de [`super::ajout`].
fn creer_champ_graine(parent: HWND, y: i32) -> HWND {
    let champ = creer_controle(
        parent,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_PASSWORD | ES_AUTOHSCROLL) as u32,
        ligne(y, 24),
        ID_CHAMP_GRAINE,
    );
    if !champ.is_null() {
        // SAFETY: `champ` vient d'être créé et est une fenêtre valide ;
        // `EM_SETLIMITTEXT` borne la longueur acceptée sans toucher au
        // contenu.
        unsafe {
            SendMessageW(champ, EM_SETLIMITTEXT, MAX_GRAINE as WPARAM, 0);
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

/// Écrit un texte **secret** dans un contrôle, sans en laisser de copie
/// intermédiaire non effacée : la conversion en UTF-16 passe par un tampon
/// `Zeroizing`.
fn definir_texte_secret(controle: HWND, texte: &str) {
    if controle.is_null() {
        return;
    }
    let large = Zeroizing::new(to_wide_null(texte));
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

/// Met la phrase en forme pour l'affichage : un mot par ligne, numéroté
/// `{:>2}. {mot}` — **exactement** la mise en forme de
/// `sidvault reveal-wallet-seed --afficher`, pour que personne n'ait à
/// réapprendre à lire sa phrase selon le chemin emprunté.
///
/// Les lignes sont séparées par `\r\n` : un contrôle `EDIT` ne reconnaît pas
/// le `\n` seul et afficherait tout sur une ligne.
///
/// Fonction pure, hors du `WNDPROC` et de tout appel Win32 : c'est elle que
/// les tests exercent, sans avoir à ouvrir de fenêtre.
fn lignes_numerotees(mots: &[String]) -> Zeroizing<String> {
    let mut sortie = Zeroizing::new(String::new());
    for (position, mot) in mots.iter().enumerate() {
        if position > 0 {
            sortie.push_str("\r\n");
        }
        // La numérotation est composée à la main plutôt que par
        // `format!("{:>2}. {mot}")` : `format!` allouerait une `String`
        // intermédiaire contenant le mot, libérée **sans être écrasée** — un
        // exemplaire du secret abandonné dans le tas à chaque ligne. Ici, le
        // mot n'est recopié que dans le tampon `Zeroizing` de sortie.
        //
        // `position + 1` ne peut pas déborder, et le rembourrage reproduit
        // exactement `{:>2}` : `WalletSeed` n'admet que 12 ou 24 mots, donc
        // des numéros à un ou deux chiffres.
        let numero = position + 1;
        if numero < 10 {
            sortie.push(' ');
        }
        sortie.push_str(&numero.to_string());
        sortie.push_str(". ");
        sortie.push_str(mot);
    }
    sortie
}

/// Ramène la fenêtre au premier plan et donne le focus clavier au contrôle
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

/// Affiche la phrase mnémonique de l'entrée `id` et **bloque** jusqu'à la
/// fermeture de la fenêtre.
///
/// - `Ok(true)` : la fenêtre s'est affichée jusqu'à sa fermeture normale. Peu
///   importe que « Copier » ait été cliqué ou non : il n'y a rien à annuler
///   sur un écran de lecture. Peu importe aussi, à l'étape [`Etape::Saisie`],
///   qu'une phrase ait été enregistrée ou non — n'en enregistrer aucune est
///   l'issue exacte que produit le chemin terminal quand on répond « non » à
///   « En enregistrer une maintenant ? », et ce n'est pas une annulation.
/// - `Ok(false)` : **cette fonction ne le rend jamais elle-même.** La valeur
///   existe pour que l'appelant traite les deux écrans du flux de la même
///   façon que ceux de `add-wallet --fenetre` : c'est
///   [`super::ouverture::afficher`] qui, en rendant `None`, signale une
///   annulation — et cette fonction n'est appelée qu'après qu'elle a rendu
///   `Some`.
/// - `Err(_)` : un vrai échec — magasin de graines illisible, fenêtre
///   impossible à créer, écriture ratée. Jamais une phrase refusée ni un
///   presse-papiers occupé, qui laissent la fenêtre ouverte.
pub fn afficher(vault: &UnlockedVault, paths: &VaultPaths, id: EntryId) -> Result<bool, CliError> {
    // Lu **avant** toute fenêtre : un magasin illisible est un vrai échec, que
    // l'appelant doit voir sur la sortie d'erreur du terminal avec son message
    // complet — pas dans une étiquette d'une fenêtre visible de loin.
    let magasin = vault_ops::load_wallet_seeds(paths, vault)?;
    let (etape, phrase, lignes) = match magasin.get(&id) {
        Some(graine) => (
            Etape::Phrase,
            // Même valeur, exactement, que celle que le chemin terminal met
            // dans le presse-papiers.
            Zeroizing::new(graine.words().join(" ")),
            lignes_numerotees(graine.words()),
        ),
        None => (
            Etape::Saisie,
            Zeroizing::new(String::new()),
            Zeroizing::new(String::new()),
        ),
    };
    drop(magasin);

    if !register_class() {
        return Err(CliError::Io(
            "impossible d'enregistrer la classe de la fenêtre de révélation".to_owned(),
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
        ((ecran_l - largeur) / 2, (ecran_h - hauteur) / 4)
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
            "impossible de créer la fenêtre de révélation de la phrase".to_owned(),
        ));
    }

    let police = police_systeme();

    // Les contrôles sont créés **après** `CreateWindowExW` plutôt que dans un
    // `WM_CREATE` : le `WNDPROC` n'a alors jamais à traiter de message avant
    // que son état ne soit installé.
    let etiquette_intro = creer_etiquette(fenetre, INTRO, 14, 32);

    // État 1 — la phrase existante.
    let etiquette_phrase = creer_etiquette(fenetre, ETIQUETTE_PHRASE, 54, 18);
    let zone_phrase = creer_zone_phrase(fenetre, 76, 208);
    if !zone_phrase.is_null() {
        // SAFETY: `zone_phrase` vient d'être créé, c'est une fenêtre valide de
        // cette classe `EDIT` ; `sous_classe_zone_phrase` a la signature
        // `SUBCLASSPROC` exacte. `ID_SOUS_CLASSE_ZONE_PHRASE` n'a besoin d'être
        // unique que parmi les sous-classes de *ce* contrôle, dont il n'y en a
        // qu'une ici.
        unsafe {
            SetWindowSubclass(
                zone_phrase,
                Some(sous_classe_zone_phrase),
                ID_SOUS_CLASSE_ZONE_PHRASE,
                0,
            );
        }
    }

    // État 2 — la saisie d'une phrase absente.
    let etiquette_absente = creer_etiquette(fenetre, ETIQUETTE_ABSENTE, 54, 34);
    let etiquette_graine = creer_etiquette(fenetre, ETIQUETTE_GRAINE, 96, 18);
    let champ_graine = creer_champ_graine(fenetre, 116);
    let etiquette_avertissement = creer_etiquette(fenetre, ETIQUETTE_AVERTISSEMENT_GRAINE, 148, 48);

    // `etiquette_finale` (y 292–324) s'enveloppe sur deux lignes à sa largeur
    // réelle ; `etiquette_statut` démarre à 330, sous sa seconde ligne, pour
    // qu'un message d'état n'en recouvre jamais le bas — les boutons
    // commencent à `Y_BOUTONS` (346), ce qui laisse 16px à l'étiquette.
    let etiquette_finale = creer_etiquette(fenetre, AVERTISSEMENT_FINAL, 292, 32);
    let etiquette_statut = creer_etiquette(fenetre, "", 330, 16);
    let bouton_ok = creer_controle(
        fenetre,
        "BUTTON",
        match etape {
            Etape::Phrase => BOUTON_COPIER,
            Etape::Saisie => BOUTON_ENREGISTRER,
        },
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - LARGEUR_BOUTON,
            y: Y_BOUTONS,
            largeur: LARGEUR_BOUTON,
            hauteur: 28,
        },
        IDOK as usize,
    );
    let bouton_fermer = creer_controle(
        fenetre,
        "BUTTON",
        BOUTON_FERMER,
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 2 * LARGEUR_BOUTON - 8,
            y: Y_BOUTONS,
            largeur: LARGEUR_BOUTON,
            hauteur: 28,
        },
        IDCANCEL as usize,
    );

    let groupe_phrase = [etiquette_phrase, zone_phrase];
    let groupe_saisie = [
        etiquette_absente,
        etiquette_graine,
        champ_graine,
        etiquette_avertissement,
    ];

    for controle in groupe_phrase.iter().chain(groupe_saisie.iter()).chain([
        &etiquette_intro,
        &etiquette_finale,
        &etiquette_statut,
        &bouton_ok,
        &bouton_fermer,
    ]) {
        if !controle.is_null() {
            appliquer_police(*controle, police);
        }
    }

    match etape {
        Etape::Phrase => {
            montrer(&groupe_saisie, false);
            definir_texte_secret(zone_phrase, &lignes);
        }
        Etape::Saisie => montrer(&groupe_phrase, false),
    }
    // Le seul exemplaire de la phrase mise en forme vit désormais dans le
    // contrôle ; celui-ci s'efface en sortant de portée.
    drop(lignes);

    let mut etat = Box::new(Etat {
        zone_phrase,
        champ_graine,
        etiquette_statut,
        bouton_ok,
        bouton_fermer,
        paths: paths.clone(),
        coffre: vault as *const UnlockedVault,
        id,
        etape,
        phrase,
        erreur: None,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — c'est-à-dire après la destruction de la fenêtre, donc après
    // le dernier message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }

    let focus = match etape {
        // Le focus va à la zone d'affichage : les touches de défilement y
        // agissent alors directement, ce qui est l'usage attendu d'une phrase
        // de vingt-quatre mots.
        Etape::Phrase => zone_phrase,
        Etape::Saisie => champ_graine,
    };
    amener_au_premier_plan(fenetre, focus);
    pomper_les_messages(fenetre);

    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite qu'un
    // message tardif ne le lise après la libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }

    if let Some(erreur) = etat.erreur.take() {
        return Err(erreur);
    }
    // Voir la documentation ci-dessus : cette fonction ne rend jamais
    // `Ok(false)`. La fenêtre s'est affichée, elle s'est refermée, c'est tout
    // ce que l'appelant a à savoir.
    Ok(true)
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
                // À l'étape [`Etape::Phrase`], Entrée ne doit **pas** valoir
                // « Copier » : l'intention la plus probable de qui appuie sur
                // Entrée sur un écran de lecture est de le refermer, pas de
                // recopier un secret irrécupérable au presse-papiers. Entrée y
                // vaut donc `IDCANCEL`, comme Échap ; à l'étape
                // [`Etape::Saisie`], Entrée reste `IDOK` (« Enregistrer »),
                // l'usage attendu d'un formulaire.
                //
                // SAFETY: `fenetre` est valide ; `etat_de` accepte un pointeur
                // nul (état pas encore installé), auquel cas Entrée se
                // comporte comme Échap plutôt que comme un « Copier » qui
                // n'aurait rien à copier.
                let commande = unsafe {
                    let etat = etat_de(fenetre);
                    if touche == VK_RETURN && (etat.is_null() || (*etat).etape != Etape::Phrase) {
                        IDOK
                    } else {
                        IDCANCEL
                    }
                };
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
                    Etape::Phrase => copier_la_phrase(etat),
                    Etape::Saisie => tenter_enregistrement(fenetre, etat),
                }
                return 0;
            }
            if identifiant == IDCANCEL as u32 {
                fermer(fenetre, etat);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_SETFOCUS => {
            if !etat.is_null() {
                let cible = match (*etat).etape {
                    Etape::Phrase => (*etat).zone_phrase,
                    Etape::Saisie => (*etat).champ_graine,
                };
                SetFocus(cible);
            }
            0
        }

        WM_CLOSE => {
            fermer(fenetre, etat);
            0
        }

        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(fenetre, message, wparam, lparam),
    }
}

/// Vide les deux contrôles susceptibles de contenir la phrase, puis détruit la
/// fenêtre.
///
/// **Le seul chemin de fermeture**, appelé par le bouton comme par `WM_CLOSE`
/// (croix, Alt+F4, Échap) : le tampon interne d'un contrôle `EDIT` appartient
/// à `user32` et rien ne permet de l'effacer soi-même, lui réécrire une chaîne
/// vide est le seul levier disponible et il ne doit être oublié sur aucune
/// sortie. Ni `erreur` ni `phrase` ne sont touchés ici : ils portent déjà
/// l'issue exacte, et `phrase` s'effacera avec la boîte.
///
/// # Safety
///
/// `fenetre` doit être valide ; `etat` est son pointeur d'état, possiblement
/// nul (message reçu avant l'installation de l'état).
unsafe fn fermer(fenetre: HWND, etat: *mut Etat) {
    if !etat.is_null() {
        definir_texte((*etat).zone_phrase, "");
        definir_texte((*etat).champ_graine, "");
    }
    DestroyWindow(fenetre);
}

/// Copie la phrase au presse-papiers, par le mécanisme du reste du CLI.
///
/// La fenêtre **reste ouverte** : la phrase est toujours affichée, et un
/// presse-papiers occupé — ressource unique de la session — doit pouvoir être
/// réessayé sans relancer toute la commande.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul d'une fenêtre vivante.
unsafe fn copier_la_phrase(etat: *mut Etat) {
    let statut = (*etat).etiquette_statut;

    // SAFETY: emprunt **partagé** de la phrase, le temps de deux appels qui ne
    // réentrent pas dans le `WNDPROC` — le presse-papiers Win32 et le
    // lancement d'un processus détaché ne postent ni n'envoient de message à
    // cette fenêtre. Aucun alias mutable ne peut donc naître entre-temps. La
    // phrase n'est pas recopiée pour l'occasion : ce serait un exemplaire de
    // plus du secret en mémoire, pour rien.
    let phrase: &str = (*etat).phrase.as_str();
    if phrase.is_empty() {
        return;
    }

    let verdict = match clipboard::copy_excluded(phrase) {
        // Mêmes fonctions, même ordre et même délai que `run_reveal_wallet_seed`
        // en mode texte : il n'existe qu'un seul mécanisme de presse-papiers
        // dans ce programme.
        Ok(_) => match clipboard::schedule_clear(phrase) {
            Ok(()) => ETAT_COPIEE,
            Err(_) => ETAT_COPIEE_SANS_EFFACEMENT,
        },
        // Le `Display` de l'erreur n'entre pas dans l'étiquette : il porterait
        // un détail Win32 dans une fenêtre visible de loin, sans rien
        // apprendre d'actionnable à qui la lit.
        Err(_) => ETAT_COPIE_IMPOSSIBLE,
    };

    definir_texte(statut, verdict);
}

/// Procédure de sous-classe de la zone d'affichage de la phrase.
///
/// Un contrôle `EDIT` standard traite `WM_COPY` (Ctrl+C, et le « Copier » de
/// son menu contextuel intégré, qui envoie le même message) lui-même, en
/// écrivant directement au presse-papiers par le chemin `user32` habituel —
/// sans les marqueurs `ExcludeClipboardContentFromMonitorProcessing` /
/// `CanIncludeInClipboardHistory` ni l'effacement programmé que pose
/// [`copier_la_phrase`]. Sans cette sous-classe, la phrase copiée par ce
/// chemin survivrait indéfiniment dans l'historique du presse-papiers et le
/// presse-papiers infonuagique — exactement ce que `copy_excluded` existe
/// pour empêcher.
///
/// `WM_COPY` et `WM_CUT` (rien ne s'y coupe réellement : `ES_READONLY`
/// empêche toute suppression, mais le message peut tout de même déclencher
/// une copie par la procédure par défaut) sont donc interceptés ici et
/// redirigés vers [`copier_la_phrase`] — le même chemin, dans le même ordre,
/// que le bouton « Copier ». Tout autre message traverse vers
/// `DefSubclassProc` sans changement : sélection, défilement, focus
/// continuent de fonctionner normalement.
///
/// # Safety
///
/// Signature imposée par `SUBCLASSPROC` ; appelée par `user32`/`comctl32`
/// pour `hwnd`, une fenêtre `EDIT` valide sous-classée par [`afficher`].
unsafe extern "system" fn sous_classe_zone_phrase(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id_sous_classe: usize,
    _donnee_ref: usize,
) -> LRESULT {
    // Aucun `unwrap`, aucune indexation : même discipline anti-panique que
    // `wnd_proc`, pour la même raison (`panic = "abort"`).
    if message == WM_COPY || message == WM_CUT {
        let parent = GetParent(hwnd);
        if !parent.is_null() {
            let etat = etat_de(parent);
            if !etat.is_null() {
                copier_la_phrase(etat);
            }
        }
        return 0;
    }
    DefSubclassProc(hwnd, message, wparam, lparam)
}

/// Valide la phrase saisie et la scelle dans le fichier des graines — même
/// enchaînement que `super::ajout`, et que `enregistrer_la_graine` sur le
/// chemin terminal.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_enregistrement(fenetre: HWND, etat: *mut Etat) {
    // Les champs sont recopiés dans des locales : aucun emprunt de `*etat` ne
    // reste vivant pendant les appels qui réentrent dans le `WNDPROC`
    // (`UpdateWindow`, `SendMessageW`) ni pendant l'écriture du fichier.
    let champ_graine = (*etat).champ_graine;
    let statut = (*etat).etiquette_statut;
    let bouton_ok = (*etat).bouton_ok;
    let bouton_fermer = (*etat).bouton_fermer;
    let paths = (*etat).paths.clone();
    let coffre = (*etat).coffre;
    let id = (*etat).id;

    let saisie = lire_texte(champ_graine);
    if saisie.is_empty() {
        definir_texte(statut, ETAT_SAISIE_VIDE);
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
            // Le champ n'est **pas** vidé, pour la même raison que dans
            // `super::ajout` : une faute de frappe sur un mot ne doit pas
            // coûter la ressaisie des vingt-trois autres. Le message ne dit ni
            // quel mot ni combien de mots ont été saisis.
            definir_texte(statut, ETAT_GRAINE_REFUSEE);
            SetFocus(champ_graine);
            return;
        }
    };

    definir_texte(statut, ETAT_GRAINE_EN_COURS);
    EnableWindow(bouton_ok, 0);
    EnableWindow(bouton_fermer, 0);
    EnableWindow(champ_graine, 0);
    UpdateWindow(fenetre);

    let mut rng = OsRng;
    let issue = vault_ops::load_wallet_seeds(&paths, &*coffre).and_then(|mut magasin| {
        magasin.set(id, graine);
        vault_ops::save_wallet_seeds(&paths, &*coffre, &magasin, &mut rng)
    });

    EnableWindow(champ_graine, 1);
    EnableWindow(bouton_ok, 1);
    EnableWindow(bouton_fermer, 1);

    if let Err(erreur) = issue {
        // Fichier de graines illisible ou disque en échec : un vrai échec,
        // rendu à l'appelant avec son message complet — sur la sortie d'erreur
        // du terminal, jamais dans un contrôle visible de loin.
        (*etat).erreur = Some(erreur);
    }
    // Succès comme échec, la fenêtre se referme : `fermer` vide le champ au
    // passage. Un second essai après un échec de disque n'aboutirait pas
    // davantage, et laisserait la phrase dans le contrôle en attendant.
    fermer(fenetre, etat);
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Mutex, MutexGuard};

    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;

    use crate::commands;
    use crate::entry_input::WalletFields;

    const MDP: &[u8] = b"mot de passe de test pour la fenetre de revelation";
    const CLE: &[u8] = &[0x33; 32];

    /// Une phrase BIP-39 valide, faite de mots de la liste anglaise. Ce n'est
    /// la graine d'aucun portefeuille réel : douze fois le premier mot de la
    /// liste, plus la somme de contrôle qui va avec.
    const PHRASE_DE_TEST: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                  abandon abandon abandon abandon about";

    /// Les deux tests qui créent une vraie fenêtre partagent le même nom de
    /// classe, et `FindWindowW` ne sait pas les distinguer : sans ce verrou,
    /// `cargo test` les exécutant en parallèle, l'un fermerait la fenêtre de
    /// l'autre et les deux échoueraient de façon non reproductible.
    static VERROU_FENETRE: Mutex<()> = Mutex::new(());

    /// Prend le verrou de la fenêtre pour la durée du test. Un test qui
    /// panique empoisonne le verrou sans rendre Windows inutilisable : on le
    /// reprend, pour qu'un seul échec réel ne se transforme pas en cascade
    /// d'échecs de verrou masquant sa cause.
    fn serialiser() -> MutexGuard<'static, ()> {
        VERROU_FENETRE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    /// Un vrai coffre sur disque, avec son fichier-clé et une entrée de
    /// portefeuille — c'est-à-dire l'état exact dans lequel
    /// `super::ouverture::afficher` puis `selector::resolve` laissent le
    /// programme au moment où cet écran s'ouvre.
    fn coffre_de_test(dossier: &std::path::Path) -> (UnlockedVault, VaultPaths, EntryId) {
        let paths = VaultPaths::resolve(Some(dossier.join("vault.svault")), None).unwrap();
        let mut rng = TestRng::new(7);
        let (mut coffre, _) = UnlockedVault::create(MDP, CLE, params(), 0, &mut rng).unwrap();
        let id = commands::wallet::add_wallet(
            &mut coffre,
            WalletFields {
                title: "Portefeuille froid".to_owned(),
                address: String::new(),
                note: String::new(),
            },
            0,
            &mut rng,
        )
        .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        std::fs::write(paths.vault(), &octets).unwrap();
        std::fs::write(paths.keyfile(), CLE).unwrap();
        (coffre, paths, id)
    }

    /// Enregistre [`PHRASE_DE_TEST`] pour `id`, comme l'aurait fait
    /// `add-wallet` ou une révélation précédente.
    fn enregistrer_une_graine(paths: &VaultPaths, coffre: &UnlockedVault, id: EntryId) {
        let graine = WalletSeed::parse(mots_de_la_phrase(PHRASE_DE_TEST)).unwrap();
        let mut magasin = vault_ops::load_wallet_seeds(paths, coffre).unwrap();
        magasin.set(id, graine);
        let mut rng = TestRng::new(11);
        vault_ops::save_wallet_seeds(paths, coffre, &magasin, &mut rng).unwrap();
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class(), "classe de fenêtre non enregistrable");
        // Second appel : le `OnceLock` doit rendre le même verdict sans
        // réenregistrer, ce que Windows refuserait.
        assert!(register_class());
    }

    /// Le nom de classe ne doit heurter aucune de celles que ce binaire
    /// enregistre déjà : deux `RegisterClassW` du même nom dans un même
    /// processus, le second échoue et la fenêtre ne s'affiche jamais.
    #[test]
    fn le_nom_de_classe_ne_heurte_pas_celles_du_binaire() {
        for autre in [
            "SidVaultFenetrePortefeuilleOuverture",
            "SidVaultFenetrePortefeuilleAjout",
            "SidVaultFenetreKitRecuperation",
            "SidVaultFenetreExportTotp",
            "SidVaultFenetreDeverrouillage",
        ] {
            assert_ne!(CLASSE, autre);
        }
    }

    /// Aucun message d'état, aucun libellé, aucun titre ne porte de secret ni
    /// de valeur interpolée : ce sont des constantes, et ce test épingle
    /// qu'elles le restent. C'est la garantie que la phrase ne peut sortir
    /// nulle part ailleurs que dans sa zone d'affichage.
    #[test]
    fn aucun_message_d_etat_ne_porte_de_secret() {
        for message in [
            ETAT_COPIEE,
            ETAT_COPIEE_SANS_EFFACEMENT,
            ETAT_COPIE_IMPOSSIBLE,
            ETAT_SAISIE_VIDE,
            BOUTON_COPIER,
            BOUTON_ENREGISTRER,
            BOUTON_FERMER,
            INTRO,
            ETIQUETTE_PHRASE,
            ETIQUETTE_ABSENTE,
            AVERTISSEMENT_FINAL,
            TITRE,
        ] {
            assert!(!message.contains('{'), "message paramétré : {message}");
        }
        // Le titre, lisible par tout le processus voisin, ne nomme ni l'entrée
        // ni son propriétaire.
        assert!(!TITRE.contains("Portefeuille"));
    }

    /// La numérotation doit être **exactement** celle du chemin terminal
    /// (`{:>2}. {mot}`), sans quoi la même phrase se lirait de deux façons
    /// selon la commande employée.
    #[test]
    fn la_numerotation_est_celle_du_chemin_terminal() {
        let mots: Vec<String> = mots_de_la_phrase(PHRASE_DE_TEST);
        let rendu = lignes_numerotees(&mots);

        let attendu: String = mots
            .iter()
            .enumerate()
            .map(|(position, mot)| format!("{:>2}. {mot}", position + 1))
            .collect::<Vec<_>>()
            .join("\r\n");
        assert_eq!(rendu.as_str(), attendu);

        // Alignement à droite sur deux caractères : la dixième ligne et les
        // suivantes ne décalent pas les mots.
        assert!(rendu.starts_with(" 1. abandon\r\n 2. abandon"));
        assert!(rendu.contains("\r\n10. abandon"));
        assert!(rendu.ends_with("12. about"));
    }

    #[test]
    fn une_phrase_vide_ne_rend_aucune_ligne() {
        assert!(lignes_numerotees(&[]).is_empty());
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

    /// Lit le libellé du bouton `IDOK` d'une fenêtre déjà affichée.
    ///
    /// `GetDlgItem` retrouve l'enfant portant l'identifiant `IDOK` par son
    /// identifiant de contrôle plutôt que par sa classe ou son texte — la
    /// fenêtre n'est pas une boîte de dialogue, mais l'API fonctionne pour
    /// toute fenêtre dont les enfants portent un identifiant, exactement ce
    /// que pose `creer_controle` via le paramètre `hMenu` de
    /// `CreateWindowExW`. C'est ce test qui distingue les deux états de la
    /// fenêtre : sans lui, [`une_vraie_fenetre_affiche_une_phrase_existante_puis_se_ferme`]
    /// et [`une_vraie_fenetre_propose_l_enregistrement_sans_graine`]
    /// réussiraient identiquement même si la logique d'étape était inversée.
    ///
    /// Réessaie plutôt que de supposer le bouton déjà là : `trouver_la_fenetre`
    /// ne voit que la fenêtre de premier niveau, créée par `CreateWindowExW`
    /// **avant** ses contrôles enfants — sous charge, l'appelant peut donc
    /// s'exécuter dans la fenêtre de temps où `fenetre` existe déjà mais
    /// `IDOK` pas encore.
    ///
    /// **Ne panique jamais** : appelée depuis `verifier`, donc avant la
    /// tentative de fermeture de `afficher_verifier_puis_fermer` — y paniquer
    /// laisserait cette fenêtre ouverte, et le test suivant, qui cherche une
    /// fenêtre par le même nom de classe sans distinguo de titre, la
    /// retrouverait à la place de la sienne et attendrait indéfiniment la
    /// fermeture de la bonne. `None` en cas d'échec : c'est à l'appelant, une
    /// fois la fenêtre refermée en sécurité, de faire échouer le test.
    fn texte_du_bouton_ok(fenetre: HWND) -> Option<String> {
        let mut bouton = ptr::null_mut();
        for _ in 0..200 {
            // SAFETY: `fenetre` est une fenêtre valide de cette classe,
            // trouvée par `trouver_la_fenetre`.
            bouton =
                unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetDlgItem(fenetre, IDOK) };
            if !bouton.is_null() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if bouton.is_null() {
            return None;
        }
        Some(String::from_utf16_lossy(&lire_texte(bouton)))
    }

    /// Fait apparaître la **vraie** fenêtre sur son propre fil — `afficher`
    /// étant bloquante —, appelle `verifier` avec la fenêtre trouvée (le
    /// point où ses contrôles reflètent encore l'étape affichée), lui poste
    /// un `WM_CLOSE`, et rend son issue.
    ///
    /// `None` veut dire « aucune fenêtre n'a pu être créée, et `afficher` a
    /// bien rendu une erreur » : **un saut du test**, exactement comme dans
    /// `super::ouverture` — une machine d'intégration continue sans station de
    /// fenêtre utilisable ne peut pas créer de fenêtre du tout, et l'y faire
    /// échouer signalerait un défaut là où il n'y en a pas.
    fn afficher_verifier_puis_fermer(
        coffre: UnlockedVault,
        paths: VaultPaths,
        id: EntryId,
        verifier: impl FnOnce(HWND),
    ) -> Option<Result<bool, CliError>> {
        let fil = std::thread::spawn(move || afficher(&coffre, &paths, id));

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
            let issue = fil.join().expect("le fil de la fenêtre a paniqué");
            assert!(
                issue.is_err(),
                "aucune fenêtre trouvée, mais `afficher` n'a pas rendu d'erreur"
            );
            return None;
        }

        verifier(fenetre);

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

        Some(fil.join().expect("le fil de la fenêtre a paniqué"))
    }

    /// Cas « une graine existe » : la fenêtre s'affiche, se ferme sur demande,
    /// et rend `Ok(true)` sans paniquer. Exerce d'un coup la lecture du
    /// magasin, la mise en forme de la phrase, la création de la fenêtre, sa
    /// boucle de messages et son démontage.
    #[test]
    fn une_vraie_fenetre_affiche_une_phrase_existante_puis_se_ferme() {
        let _verrou = serialiser();
        let dossier = tempfile::tempdir().unwrap();
        let (coffre, paths, id) = coffre_de_test(dossier.path());
        enregistrer_une_graine(&paths, &coffre, id);
        let chemin_graines = paths.wallet_seeds();
        let avant = std::fs::read(&chemin_graines).unwrap();

        let mut bouton_ok = None;
        let Some(issue) = afficher_verifier_puis_fermer(coffre, paths, id, |fenetre| {
            bouton_ok = texte_du_bouton_ok(fenetre);
        }) else {
            return;
        };
        match issue {
            Ok(true) => {}
            Ok(false) => panic!("`afficher` ne doit jamais rendre `Ok(false)`"),
            Err(erreur) => panic!("issue inattendue : {erreur}"),
        }
        // C'est cette assertion qui distingue les deux états de la fenêtre :
        // sans elle, ce test réussirait identiquement même si `afficher`
        // affichait l'écran de saisie plutôt que celui de la phrase. Vérifiée
        // seulement maintenant, la fenêtre déjà refermée par
        // `afficher_verifier_puis_fermer` : un échec ici ne doit pas empêcher
        // la fermeture d'avoir été tentée.
        assert_eq!(
            bouton_ok.as_deref(),
            Some(BOUTON_COPIER),
            "le bouton IDOK ne porte pas le libellé de l'étape « phrase »"
        );
        // Un écran de lecture n'écrit rien : le fichier des graines est
        // inchangé, octet pour octet.
        assert_eq!(
            std::fs::read(&chemin_graines).unwrap(),
            avant,
            "le fichier des graines a été réécrit par un écran de lecture"
        );
    }

    /// Cas « aucune graine enregistrée » : la fenêtre s'ouvre quand même — sur
    /// l'état de saisie, qui propose d'en enregistrer une — plutôt que
    /// d'échouer sèchement, et une fermeture sans rien saisir n'écrit rien.
    #[test]
    fn une_vraie_fenetre_propose_l_enregistrement_sans_graine() {
        let _verrou = serialiser();
        let dossier = tempfile::tempdir().unwrap();
        let (coffre, paths, id) = coffre_de_test(dossier.path());
        let chemin_graines = paths.wallet_seeds();
        assert!(!chemin_graines.exists(), "aucune graine ne doit préexister");

        let mut bouton_ok = None;
        let Some(issue) = afficher_verifier_puis_fermer(coffre, paths, id, |fenetre| {
            bouton_ok = texte_du_bouton_ok(fenetre);
        }) else {
            return;
        };
        match issue {
            Ok(true) => {}
            Ok(false) => panic!("`afficher` ne doit jamais rendre `Ok(false)`"),
            Err(erreur) => panic!("l'absence de graine ne doit pas être un échec : {erreur}"),
        }
        // C'est cette assertion qui distingue les deux états de la fenêtre :
        // sans elle, ce test réussirait identiquement même si `afficher`
        // affichait l'écran de la phrase plutôt que celui de la saisie.
        // Vérifiée seulement maintenant, la fenêtre déjà refermée : voir la
        // même remarque dans l'autre test.
        assert_eq!(
            bouton_ok.as_deref(),
            Some(BOUTON_ENREGISTRER),
            "le bouton IDOK ne porte pas le libellé de l'étape « saisie »"
        );
        assert!(
            !chemin_graines.exists(),
            "un fichier de graines a été écrit sans qu'on ait rien saisi"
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
