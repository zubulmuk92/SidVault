//! Fenêtre de déverrouillage native, en Win32 brut (`docs/design.md` §7.1).
//!
//! # Pourquoi cette fenêtre existe
//!
//! `docs/design.md` §7.1 interdit que le mot de passe maître, les octets du
//! fichier-clé ou la clé de récupération traversent un moteur de rendu web,
//! dans un sens comme dans l'autre. `sidvault-ui` linke WebView2 : elle est
//! de classe `Renderer` et ne peut donc pas collecter le mot de passe maître.
//! Quelque chose de natif doit le faire, et ce quelque chose est ici :
//! `CreateWindowExW` et des contrôles standard, aucun moteur de rendu, aucune
//! dépendance d'interface tierce.
//!
//! # Ce que ce module ne fait pas
//!
//! Il ne connaît ni l'acteur, ni le protocole, ni la cryptographie du coffre.
//! Il collecte deux valeurs, appelle
//! [`UnlockAttempt`](crate::unlock_prompt::UnlockAttempt), affiche le verdict,
//! et rend une issue. L'unicité de la fenêtre, la réponse au demandeur et le
//! choix du délai sont dans `crate::unlock_prompt`.
//!
//! # Traitement du secret saisi
//!
//! Le champ de mot de passe porte `ES_PASSWORD` : rien n'est jamais affiché en
//! clair. Le texte est lu dans un tampon `Zeroizing`, converti en `String`
//! `Zeroizing`, remis à la tentative de déverrouillage, puis le champ est
//! vidé. **Limite connue et non contournable de l'extérieur** : le tampon
//! interne du contrôle `EDIT` appartient à `user32` et rien ne permet de
//! l'effacer soi-même ; `EM_SETLIMITTEXT` en borne au moins la taille, et le
//! champ est vidé dès la tentative faite.
//!
//! # Mise à l'échelle
//!
//! Le processus n'est pas déclaré conscient du PPP (aucun manifeste
//! d'application) : sur un écran à forte densité, Windows met la fenêtre à
//! l'échelle lui-même. Le rendu y est moins net, jamais tronqué. Déclarer la
//! conscience du PPP exigerait de recalculer toute cette disposition en unités
//! de dialogue, ce que cette passe n'entreprend pas.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, GetStockObject, UpdateWindow, COLOR_BTNFACE,
    DEFAULT_GUI_FONT, HBRUSH, HFONT, HGDIOBJ,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::Controls::EM_SETLIMITTEXT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, SetActiveWindow, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, FlashWindowEx, GetForegroundWindow, GetMessageW, GetSystemMetrics,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    IsDialogMessageW, KillTimer, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassW,
    SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW,
    ShowWindow, SystemParametersInfoW, TranslateMessage, CW_USEDEFAULT, EN_CHANGE, ES_AUTOHSCROLL,
    ES_LEFT, ES_PASSWORD, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG, GWLP_USERDATA, HWND_NOTOPMOST,
    HWND_TOPMOST, IDCANCEL, IDC_ARROW, IDOK, MSG, NONCLIENTMETRICSW, SM_CXSCREEN, SM_CYSCREEN,
    SPI_GETNONCLIENTMETRICS, SWP_NOMOVE, SWP_NOSIZE, SW_SHOW, WM_CLOSE, WM_COMMAND, WM_DESTROY,
    WM_KEYDOWN, WM_SETFOCUS, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD,
    WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};
use zeroize::Zeroizing;

use crate::journal;
use crate::unlock_prompt::{
    AttemptOutcome, IssueTentativeHello, PromptOutcome, PromptRequest, PropositionHello,
    UnlockAttempt, UnlockWindow,
};

use super::to_wide_null;

/// Nom de classe de fenêtre. Propre à l'agent, pour ne jamais entrer en
/// collision avec la classe d'un autre programme.
const CLASSE: &str = "SidVaultFenetreDeverrouillage";

/// Message posté par un autre thread pour ramener la fenêtre au premier plan.
/// `WM_APP + 1` : plage réservée aux messages privés d'une application.
const WM_SIDVAULT_PREMIER_PLAN: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;

/// Message que la fenêtre se poste à elle-même pour lancer le geste Windows
/// Hello **après** être apparue : lancé avant, l'invite du système surgirait
/// sans la fenêtre qui l'explique, et sans parent visible.
const WM_SIDVAULT_HELLO: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 2;

/// Identifiants des contrôles. `IDOK` et `IDCANCEL` (1 et 2) sont ceux des
/// boutons, pour que la validation et l'annulation aient les identifiants que
/// Windows attend.
const ID_CHAMP_MOT_DE_PASSE: usize = 101;
const ID_CHAMP_FICHIER_CLE: usize = 102;
const ID_BOUTON_HELLO: usize = 103;

/// Minuterie de contrôle du délai d'inactivité.
const ID_MINUTERIE: usize = 1;
const PERIODE_MINUTERIE_MS: u32 = 1_000;

/// Bornes de saisie. Le mot de passe maître peut être une longue phrase de
/// passe ; au-delà, c'est un collage accidentel, pas une saisie.
const MAX_MOT_DE_PASSE: usize = 512;
const MAX_CHEMIN: usize = 4_096;

/// Disposition, en pixels de la zone client.
const MARGE: i32 = 16;
const LARGEUR_CLIENT: i32 = 468;
const HAUTEUR_CLIENT: i32 = 236;
const LARGEUR_CHAMP: i32 = LARGEUR_CLIENT - 2 * MARGE;

/// État d'une fenêtre ouverte, atteint par le `WNDPROC` via
/// `GWLP_USERDATA`.
///
/// **Jamais emprunté durablement.** Le `WNDPROC` accède à ses champs par
/// pointeur brut, un accès à la fois : `UpdateWindow` et `SendMessageW`
/// réentrent dans le `WNDPROC` (un `WM_PAINT`, par exemple), et un `&mut`
/// vivant pendant ces appels serait un alias mutable.
struct Etat {
    champ_mot_de_passe: HWND,
    champ_fichier_cle: HWND,
    etiquette_statut: HWND,
    bouton_ok: HWND,
    bouton_annuler: HWND,
    /// Nul quand Windows Hello n'est pas proposé.
    bouton_hello: HWND,
    attempt: Arc<dyn UnlockAttempt>,
    issue: PromptOutcome,
    derniere_activite_ms: u64,
    delai_inactivite_ms: u64,
    /// Valeur de `GetTickCount64` avant laquelle le bouton reste désactivé, `0`
    /// quand aucune temporisation n'est en cours.
    ///
    /// **Un reflet, jamais la limite elle-même.** Le compteur qui décide vit
    /// dans l'acteur (`crate::throttle`) et survit à cette fenêtre ; ce champ ne
    /// sert qu'à afficher un décompte et à remettre le bouton en service tout
    /// seul. Le remettre à zéro en refermant la fenêtre ne rend aucune tentative
    /// de plus : l'acteur refuserait quand même.
    attente_jusqu_a_ms: u64,
}

/// Fenêtre de déverrouillage réelle.
#[derive(Debug, Clone, Copy, Default)]
pub struct Win32UnlockWindow;

impl UnlockWindow for Win32UnlockWindow {
    fn show_modal(&self, request: PromptRequest) -> PromptOutcome {
        show_modal(request)
    }
}

/// Enveloppe rendant un `HWND` transportable vers un autre thread.
///
/// Un `HWND` est un identifiant opaque, pas un pointeur déréférencé : le seul
/// usage qu'en fait le thread receveur est `PostMessageW`, explicitement
/// permis depuis n'importe quel thread.
#[derive(Clone, Copy)]
struct HwndPostable(isize);

// SAFETY: voir la documentation du type — usage restreint à `PostMessageW`,
// documenté par Windows comme appelable depuis tout thread.
unsafe impl Send for HwndPostable {}
unsafe impl Sync for HwndPostable {}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| {
        let nom = to_wide_null(CLASSE);
        // SAFETY: `GetModuleHandleW(null)` rend le module de l'exécutable
        // courant, toujours valide.
        let instance = unsafe { GetModuleHandleW(ptr::null()) };
        // SAFETY: `IDC_ARROW` est un identifiant de curseur système, à
        // utiliser avec une instance nulle comme le documente `LoadCursorW`.
        let curseur = unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) };
        let classe = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: ptr::null_mut(),
            hCursor: curseur,
            hbrBackground: ((COLOR_BTNFACE + 1) as isize) as HBRUSH,
            lpszMenuName: ptr::null(),
            lpszClassName: nom.as_ptr(),
        };
        // SAFETY: `classe` et le tampon `nom` qu'elle pointe restent vivants
        // pour la durée de l'appel ; `RegisterClassW` recopie ce dont il a
        // besoin.
        let atome = unsafe { RegisterClassW(&classe) };
        if atome == 0 {
            journal::warn("impossible d'enregistrer la classe de la fenêtre de déverrouillage");
            return false;
        }
        true
    })
}

/// Police de message du système — Segoe UI sur Windows 11 — plutôt que la
/// police bitmap par défaut des contrôles, qui daterait la fenêtre de trente
/// ans.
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

fn appliquer_police(controle: HWND, police: HFONT) {
    // SAFETY: `controle` est une fenêtre valide et `police` un HFONT valide ;
    // `WM_SETFONT` avec `lParam = 1` demande un redessin immédiat.
    unsafe {
        SendMessageW(controle, WM_SETFONT, police as WPARAM, 1);
    }
}

fn definir_texte(controle: HWND, texte: &str) {
    let large = to_wide_null(texte);
    // SAFETY: chaîne large valide et vivante pour la durée de l'appel.
    unsafe {
        SetWindowTextW(controle, large.as_ptr());
    }
}

/// Lit le texte d'un contrôle dans un tampon qui s'effacera à sa
/// destruction.
fn lire_texte(controle: HWND) -> Zeroizing<Vec<u16>> {
    // SAFETY: `controle` est une fenêtre valide.
    let longueur = unsafe { GetWindowTextLengthW(controle) };
    if longueur <= 0 {
        return Zeroizing::new(Vec::new());
    }
    let mut tampon = vec![0u16; longueur as usize + 1];
    // SAFETY: le tampon a la capacité annoncée, `GetWindowTextW` écrit au
    // plus `nmaxcount` unités, zéro final compris.
    let ecrits = unsafe { GetWindowTextW(controle, tampon.as_mut_ptr(), tampon.len() as i32) };
    tampon.truncate(ecrits.max(0) as usize);
    Zeroizing::new(tampon)
}

/// Ramène la fenêtre au premier plan et donne le focus clavier au champ de
/// mot de passe.
///
/// # Restrictions de premier plan de Windows, et ce qui est fait à leur sujet
///
/// `SetForegroundWindow` n'aboutit que si le processus appelant y a droit :
/// il possède déjà la fenêtre de premier plan, il a reçu le dernier événement
/// d'entrée, aucune fenêtre ne détient le premier plan, ou un autre processus
/// lui a explicitement cédé ce droit par `AllowSetForegroundWindow`.
/// L'agent est un processus résident : dans le cas qui compte — un client
/// graphique lui demande la fenêtre pendant que c'est *ce client* qui est au
/// premier plan — il n'a aucun de ces droits, et `SetForegroundWindow` seul
/// se contenterait de faire clignoter le bouton de barre des tâches.
///
/// Trois mesures, dans cet ordre :
///
/// 1. **`AttachThreadInput` vers le thread de la fenêtre de premier plan**,
///    le temps de l'appel. Attaché à la file d'entrée de ce thread, notre
///    thread hérite de son droit de premier plan ; l'attachement est défait
///    immédiatement après, un attachement durable ferait dépendre notre file
///    de messages de celle d'un tiers.
/// 2. **Passage bref par `HWND_TOPMOST` puis retour à `HWND_NOTOPMOST`**,
///    qui relève la fenêtre dans l'ordre de profondeur sans l'y épingler —
///    une fenêtre de saisie de mot de passe définitivement au-dessus de tout
///    serait une nuisance, et n'ajouterait aucune sécurité.
/// 3. **`FlashWindowEx` en dernier recours**, si le premier plan n'a
///    malgré tout pas été obtenu : l'utilisateur voit alors clignoter le
///    bouton de la barre des tâches plutôt que rien du tout.
///
/// **La voie propre reste celle du demandeur** : un client qui va envoyer
/// `RequestUnlockWindow` devrait appeler lui-même
/// `AllowSetForegroundWindow(<pid de l'agent>)` juste avant, ce qui cède le
/// droit explicitement et rend l'étape 1 inutile. C'est à `sidvault-ui` de le
/// faire ; tant qu'elle ne le fait pas, ce qui précède est ce que l'agent peut
/// obtenir seul.
fn amener_au_premier_plan(fenetre: HWND, focus: HWND) {
    // SAFETY: tous les appels ci-dessous prennent des fenêtres valides et des
    // identifiants de thread obtenus juste avant ; aucun ne déréférence de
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

        // **Deux appels, et le premier n'est pas redondant.** Windows ignore le
        // `nCmdShow` du tout premier `ShowWindow` d'un processus : il applique
        // à la place le `wShowWindow` du `STARTUPINFO` que son lanceur a fourni.
        // Or l'agent est lancé par un raccourci du dossier Démarrage, et un
        // raccourci porte un état d'affichage — « minimisé » ou « masqué ».
        // Cette fenêtre étant la première que l'agent crée, un seul appel la
        // ferait donc apparaître minimisée, ou pas du tout : l'utilisateur
        // cliquerait « Déverrouiller… » dans l'interface et ne verrait rien.
        // Le premier appel consomme l'état hérité, le second impose le nôtre.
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

fn show_modal(request: PromptRequest) -> PromptOutcome {
    if !register_class() {
        return PromptOutcome::Unavailable;
    }

    // Taille extérieure déduite de la zone client voulue : les bordures et la
    // barre de titre ne doivent pas manger la disposition.
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    let mut rect = windows_sys::Win32::Foundation::RECT {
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
    let titre = to_wide_null("SidVault — déverrouiller le coffre");
    // SAFETY: les deux chaînes larges restent vivantes pour la durée de
    // l'appel ; la classe a été enregistrée juste avant ; aucun paramètre de
    // création n'est transmis (l'état est installé après coup, voir plus
    // bas).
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
        journal::warn("impossible de créer la fenêtre de déverrouillage native");
        return PromptOutcome::Unavailable;
    }

    let police = police_systeme();

    // Les contrôles sont créés **après** `CreateWindowExW` plutôt que dans un
    // `WM_CREATE` : le `WNDPROC` n'a alors jamais à traiter de message avant
    // que son état ne soit installé, et tout ce code reste du Rust ordinaire.
    let etiquette_intro = creer_controle(
        fenetre,
        "STATIC",
        "Fenêtre de l'agent SidVault : ce que vous saisissez ici ne quitte pas son processus.",
        0,
        ligne(14, 32),
        0,
    );
    let etiquette_mdp = creer_controle(
        fenetre,
        "STATIC",
        "Mot de passe maître",
        0,
        ligne(52, 18),
        0,
    );
    let champ_mot_de_passe = creer_controle(
        fenetre,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_PASSWORD | ES_AUTOHSCROLL) as u32,
        ligne(72, 24),
        ID_CHAMP_MOT_DE_PASSE,
    );
    let etiquette_cle = creer_controle(
        fenetre,
        "STATIC",
        "Fichier-clé (chemin ; laissez vide si ce coffre n'en exige pas)",
        0,
        ligne(106, 18),
        0,
    );
    let champ_fichier_cle = creer_controle(
        fenetre,
        "EDIT",
        &chemin_par_defaut_affichable(&request.keyfile_default),
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_AUTOHSCROLL) as u32,
        ligne(126, 24),
        ID_CHAMP_FICHIER_CLE,
    );
    let etiquette_statut = creer_controle(fenetre, "STATIC", "", 0, ligne(158, 32), 0);
    let bouton_ok = creer_controle(
        fenetre,
        "BUTTON",
        "Déverrouiller",
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 130,
            y: 196,
            largeur: 130,
            hauteur: 28,
        },
        IDOK as usize,
    );
    let bouton_annuler = creer_controle(
        fenetre,
        "BUTTON",
        "Annuler",
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 130 - 8 - 100,
            y: 196,
            largeur: 100,
            hauteur: 28,
        },
        IDCANCEL as usize,
    );

    // Windows Hello : un bouton à gauche quand le geste est proposé, une ligne
    // d'explication quand le délai est écoulé, rien sinon.
    let proposition = request.attempt.hello_propose();
    let bouton_hello = if proposition == PropositionHello::Disponible {
        creer_controle(
            fenetre,
            "BUTTON",
            "Windows Hello",
            WS_TABSTOP,
            Place {
                x: MARGE,
                y: 196,
                largeur: 150,
                hauteur: 28,
            },
            ID_BOUTON_HELLO,
        )
    } else {
        ptr::null_mut()
    };
    if proposition == PropositionHello::Expiree {
        definir_texte(
            etiquette_statut,
            "Mot de passe requis : 7 jours se sont écoulés depuis le dernier.",
        );
    }

    for controle in [
        etiquette_intro,
        etiquette_mdp,
        champ_mot_de_passe,
        etiquette_cle,
        champ_fichier_cle,
        etiquette_statut,
        bouton_ok,
        bouton_annuler,
        bouton_hello,
    ] {
        if !controle.is_null() {
            appliquer_police(controle, police);
        }
    }

    // SAFETY: les deux contrôles de saisie sont des fenêtres valides ;
    // `EM_SETLIMITTEXT` borne la longueur acceptée sans toucher au contenu.
    unsafe {
        SendMessageW(
            champ_mot_de_passe,
            EM_SETLIMITTEXT,
            MAX_MOT_DE_PASSE as WPARAM,
            0,
        );
        SendMessageW(champ_fichier_cle, EM_SETLIMITTEXT, MAX_CHEMIN as WPARAM, 0);
    }

    // SAFETY: aucune précondition — lecture d'un compteur de ticks.
    let maintenant = unsafe { GetTickCount64() };
    let mut etat = Box::new(Etat {
        champ_mot_de_passe,
        champ_fichier_cle,
        etiquette_statut,
        bouton_ok,
        bouton_annuler,
        bouton_hello,
        attempt: Arc::clone(&request.attempt),
        // Par défaut : une fenêtre fermée sans rien faire est une annulation.
        issue: PromptOutcome::Cancelled,
        derniere_activite_ms: maintenant,
        delai_inactivite_ms: request.inactivity_timeout.as_millis().min(u64::MAX as u128) as u64,
        attente_jusqu_a_ms: 0,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — c'est-à-dire après la destruction de la fenêtre, donc après
    // le dernier message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
        SetTimer(fenetre, ID_MINUTERIE, PERIODE_MINUTERIE_MS, None);
    }

    // Publie la reprise de premier plan pour une seconde demande, qui n'ouvre
    // jamais de seconde fenêtre : elle poste un message à celle-ci.
    let postable = HwndPostable(fenetre as isize);
    request.focus.install(Box::new(move || {
        // SAFETY: `PostMessageW` est appelable depuis n'importe quel thread ;
        // sur une fenêtre déjà détruite il échoue proprement, sans effet.
        unsafe {
            PostMessageW(postable.0 as HWND, WM_SIDVAULT_PREMIER_PLAN, 0, 0);
        }
    }));

    amener_au_premier_plan(fenetre, champ_mot_de_passe);
    if !bouton_hello.is_null() {
        // SAFETY: fenêtre valide, message privé de cette classe.
        unsafe {
            PostMessageW(fenetre, WM_SIDVAULT_HELLO, 0, 0);
        }
    }
    pomper_les_messages(fenetre);

    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite
    // qu'un message tardif ne le lise après la libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }

    etat.issue
}

/// Chemin proposé dans le champ de fichier-clé : seulement s'il existe
/// réellement, pour ne pas suggérer un fichier absent à quelqu'un qui devra
/// de toute façon en désigner un autre.
fn chemin_par_defaut_affichable(defaut: &Path) -> String {
    if defaut.is_file() {
        defaut.display().to_string()
    } else {
        String::new()
    }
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

        // Entrée et Échap traitées explicitement plutôt que confiées à
        // `IsDialogMessageW` : cette fonction ne les traduit en `IDOK` /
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
    // Aucune allocation, aucun `unwrap`, aucune indexation dans ce corps :
    // `panic = "abort"` (`docs/design.md` §8) transformerait la moindre
    // panique en arrêt du processus résident, et une panique traversant une
    // frontière `extern "system"` n'est de toute façon pas définie.
    let etat = etat_de(fenetre);

    match message {
        WM_COMMAND => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let identifiant = (wparam & 0xFFFF) as u32;
            let notification = ((wparam >> 16) & 0xFFFF) as u32;

            if identifiant == ID_CHAMP_MOT_DE_PASSE as u32 && notification == EN_CHANGE {
                // Toute frappe repousse l'expiration : le délai mesure
                // l'abandon de la fenêtre, pas la durée de la saisie.
                (*etat).derniere_activite_ms = GetTickCount64();
                return 0;
            }
            if identifiant == IDOK as u32 {
                (*etat).derniere_activite_ms = GetTickCount64();
                tenter_deverrouillage(fenetre, etat);
                return 0;
            }
            if identifiant == ID_BOUTON_HELLO as u32 {
                (*etat).derniere_activite_ms = GetTickCount64();
                tenter_hello(fenetre, etat);
                return 0;
            }
            if identifiant == IDCANCEL as u32 {
                (*etat).issue = PromptOutcome::Cancelled;
                DestroyWindow(fenetre);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_TIMER => {
            if etat.is_null() || wparam != ID_MINUTERIE {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let maintenant = GetTickCount64();
            // L'inactivité d'abord : si la fenêtre doit disparaître, rien ne sert
            // d'écrire dedans juste avant. **Une temporisation en cours ne
            // suspend pas ce délai** : quelqu'un qui a quitté son poste doit
            // voir cette fenêtre se refermer, et la temporisation ne se perd pas
            // pour autant — elle vit dans l'acteur, pas ici.
            let inactif = maintenant.saturating_sub((*etat).derniere_activite_ms);
            if inactif >= (*etat).delai_inactivite_ms {
                (*etat).issue = PromptOutcome::TimedOut;
                DestroyWindow(fenetre);
                return 0;
            }
            rafraichir_l_attente(etat, maintenant);
            0
        }

        WM_SIDVAULT_PREMIER_PLAN => {
            // Une seconde demande est arrivée : la fenêtre existante reprend
            // le premier plan. Exécuté ici, donc sur le thread propriétaire
            // de la fenêtre — seul endroit où Windows accepte un changement
            // de focus.
            let focus = if etat.is_null() {
                fenetre
            } else {
                (*etat).champ_mot_de_passe
            };
            amener_au_premier_plan(fenetre, focus);
            0
        }

        WM_SIDVAULT_HELLO => {
            if !etat.is_null() {
                tenter_hello(fenetre, etat);
            }
            0
        }

        WM_SETFOCUS => {
            if !etat.is_null() {
                SetFocus((*etat).champ_mot_de_passe);
            }
            0
        }

        WM_CLOSE => {
            if !etat.is_null() {
                (*etat).issue = PromptOutcome::Cancelled;
            }
            DestroyWindow(fenetre);
            0
        }

        WM_DESTROY => {
            KillTimer(fenetre, ID_MINUTERIE);
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(fenetre, message, wparam, lparam),
    }
}

/// Secondes à afficher pour une attente exprimée en millisecondes.
///
/// Arrondi **au-dessus** : afficher « 0 s » alors que la tentative sera encore
/// refusée ferait passer la limite pour une panne. Au moins une seconde tant
/// qu'il reste quelque chose à attendre.
fn secondes_a_afficher(reste_ms: u64) -> u64 {
    reste_ms.div_ceil(1_000).max(1)
}

/// Met à jour l'affichage d'une temporisation en cours, et remet le bouton en
/// service dès qu'elle est écoulée.
///
/// **C'est ici que se joue « ne jamais enfermer le propriétaire dehors »** : la
/// fenêtre ne se referme pas, ne se vide pas, ne se bloque pas — elle affiche un
/// décompte, puis réactive d'elle-même le bouton. Aucun geste n'est nécessaire, et
/// aucune fenêtre n'est à redemander.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de la fenêtre.
unsafe fn rafraichir_l_attente(etat: *mut Etat, maintenant_ms: u64) {
    let jusqu_a = (*etat).attente_jusqu_a_ms;
    if jusqu_a == 0 {
        return;
    }
    // Les champs sont recopiés avant tout appel réentrant, comme partout
    // ailleurs dans ce module : `definir_texte` et `EnableWindow` peuvent
    // réentrer dans le `WNDPROC`.
    let statut = (*etat).etiquette_statut;
    let bouton_ok = (*etat).bouton_ok;

    if maintenant_ms >= jusqu_a {
        (*etat).attente_jusqu_a_ms = 0;
        EnableWindow(bouton_ok, 1);
        definir_texte(statut, "Vous pouvez réessayer.");
        return;
    }

    let reste = secondes_a_afficher(jusqu_a - maintenant_ms);
    definir_texte(
        statut,
        &format!("Trop de tentatives. Nouvelle tentative dans {reste} s."),
    );
}

/// Arme la temporisation affichée par cette fenêtre et désactive le bouton
/// jusqu'à son terme.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de la fenêtre.
unsafe fn armer_l_attente(etat: *mut Etat, attente_ms: i64) {
    // Négatif ou nul : rien à armer. Le `max` évite aussi qu'une valeur absurde
    // reçue de l'acteur ne se transforme en attente d'une durée aberrante par
    // conversion signée.
    let attente_ms = attente_ms.max(0) as u64;
    if attente_ms == 0 {
        return;
    }
    let bouton_ok = (*etat).bouton_ok;
    (*etat).attente_jusqu_a_ms = GetTickCount64().saturating_add(attente_ms);
    EnableWindow(bouton_ok, 0);
}

/// Lance le geste Windows Hello et affiche son verdict.
///
/// Bloque le thread de la fenêtre pendant l'invite, comme une dérivation
/// Argon2id le fait déjà : l'invite est une fenêtre du système, rattachée à
/// celle-ci, et rien d'autre ne doit pouvoir être soumis pendant ce temps.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_hello(fenetre: HWND, etat: *mut Etat) {
    let statut = (*etat).etiquette_statut;
    let bouton_hello = (*etat).bouton_hello;
    let bouton_ok = (*etat).bouton_ok;
    let bouton_annuler = (*etat).bouton_annuler;
    let champ_mot_de_passe = (*etat).champ_mot_de_passe;
    let attempt = Arc::clone(&(*etat).attempt);
    if bouton_hello.is_null() {
        return;
    }

    definir_texte(statut, "Windows Hello : confirmez votre identité…");
    for controle in [bouton_hello, bouton_ok, bouton_annuler] {
        EnableWindow(controle, 0);
    }
    UpdateWindow(fenetre);

    let issue = attempt.try_hello(fenetre as isize);

    for controle in [bouton_ok, bouton_annuler] {
        EnableWindow(controle, 1);
    }
    match issue {
        IssueTentativeHello::Deverrouille => {
            (*etat).issue = PromptOutcome::Unlocked;
            DestroyWindow(fenetre);
            return;
        }
        // Fermer l'invite n'est pas une erreur : la fenêtre revient au mot de
        // passe, et le bouton reste là pour réessayer.
        IssueTentativeHello::Annule => {
            EnableWindow(bouton_hello, 1);
            definir_texte(statut, "");
        }
        IssueTentativeHello::Expire => {
            definir_texte(
                statut,
                "Mot de passe requis : 7 jours se sont écoulés depuis le dernier.",
            );
        }
        IssueTentativeHello::Indisponible => {
            definir_texte(
                statut,
                "Windows Hello n'est plus disponible pour SidVault. Saisissez le mot de passe, puis réactivez l'option dans les paramètres.",
            );
        }
    }
    (*etat).derniere_activite_ms = GetTickCount64();
    SetFocus(champ_mot_de_passe);
}

/// Collecte la saisie, tente le déverrouillage, et affiche le verdict.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_deverrouillage(fenetre: HWND, etat: *mut Etat) {
    // Les champs sont recopiés dans des locales : aucun emprunt de `*etat`
    // ne reste vivant pendant les appels qui réentrent dans le `WNDPROC`
    // (`UpdateWindow`, `SendMessageW`) ni pendant le déverrouillage, qui
    // dure le temps d'une dérivation Argon2id.
    let champ_mot_de_passe = (*etat).champ_mot_de_passe;
    let champ_fichier_cle = (*etat).champ_fichier_cle;
    let statut = (*etat).etiquette_statut;
    let bouton_ok = (*etat).bouton_ok;
    let bouton_annuler = (*etat).bouton_annuler;
    let attempt = Arc::clone(&(*etat).attempt);

    // Une temporisation en cours : ne rien soumettre du tout. Le bouton est déjà
    // désactivé, mais la touche Entrée poste un `IDOK` sans passer par lui
    // (`pomper_les_messages`) — sans ce contrôle, marteler Entrée enverrait des
    // tentatives que l'acteur refuserait une par une.
    let maintenant = GetTickCount64();
    if (*etat).attente_jusqu_a_ms > maintenant {
        rafraichir_l_attente(etat, maintenant);
        return;
    }

    let saisie = lire_texte(champ_mot_de_passe);
    if saisie.is_empty() {
        definir_texte(statut, "Saisissez le mot de passe maître.");
        SetFocus(champ_mot_de_passe);
        return;
    }

    let chemin_cle = String::from_utf16_lossy(&lire_texte(champ_fichier_cle));
    let chemin_cle = chemin_cle.trim().trim_matches('"').to_owned();

    // **Un champ vide est refusé ici, jamais soumis.**
    //
    // Cette branche transmettait auparavant un fichier-clé **vide**, et c'était
    // un piège de diagnostic. Tout coffre SidVault en possède un :
    // `sidvault init` en génère toujours un, et `UnlockedVault::create` l'exige
    // comme paramètre et non comme option — il n'existe donc aucun coffre
    // légitime qu'un champ vide ouvrirait. Or la dérivation refuse
    // explicitement un poivre vide (`sidvault_core::crypto::kdf`), en le
    // distinguant d'un poivre absent, de sorte que la tentative revenait
    // « identifiants refusés » : le message exact que produit un mauvais mot de
    // passe.
    //
    // Autrement dit, un propriétaire dont le champ était vide voyait son mot de
    // passe correct rejeté, sans rien qui distingue les deux causes. Le refus
    // dit maintenant laquelle des deux c'est.
    if chemin_cle.is_empty() {
        definir_texte(
            statut,
            "Indiquez le fichier-clé : tout coffre en a un, et il est exigé pour déverrouiller.",
        );
        SetFocus(champ_fichier_cle);
        return;
    }

    let octets_cle: Zeroizing<Vec<u8>> = {
        match std::fs::read(&chemin_cle) {
            Ok(octets) => Zeroizing::new(octets),
            Err(_) => {
                // Le chemin n'est pas un secret ; son contenu, oui. Ni l'un
                // ni l'autre n'entre dans ce message.
                definir_texte(statut, "Fichier-clé illisible : vérifiez le chemin saisi.");
                SetFocus(champ_fichier_cle);
                return;
            }
        }
    };

    let mot_de_passe = Zeroizing::new(String::from_utf16_lossy(&saisie));
    drop(saisie);

    definir_texte(statut, "Déverrouillage en cours…");
    EnableWindow(bouton_ok, 0);
    EnableWindow(bouton_annuler, 0);
    EnableWindow(champ_mot_de_passe, 0);
    UpdateWindow(fenetre);

    let issue = attempt.try_unlock(&mot_de_passe, &octets_cle);
    drop(mot_de_passe);
    drop(octets_cle);

    // Le champ est vidé dans tous les cas, succès comme échec : rien ne reste
    // à l'écran ni dans le contrôle après la tentative.
    definir_texte(champ_mot_de_passe, "");
    EnableWindow(champ_mot_de_passe, 1);
    EnableWindow(bouton_ok, 1);
    EnableWindow(bouton_annuler, 1);

    if issue == AttemptOutcome::Unlocked {
        (*etat).issue = PromptOutcome::Unlocked;
        DestroyWindow(fenetre);
        return;
    }

    // La fenêtre reste ouverte dans tous les cas de refus : se tromper de mot de
    // passe est le cas courant, et refermer la fenêtre obligerait le client à en
    // redemander une. Le délai d'inactivité, lui, continue de courir.
    //
    // Les trois messages distinguent ce que le propriétaire du coffre a besoin
    // de savoir, et rien d'autre. En particulier, un mot de passe refusé qui
    // vient d'armer une temporisation le dit : sans cela, quelqu'un qui saisit
    // ensuite le **bon** mot de passe pendant l'attente lirait « identifiants
    // refusés » et en conclurait qu'il l'a oublié.
    match issue {
        AttemptOutcome::Unlocked => {}
        AttemptOutcome::Refused { retry_after_ms } if retry_after_ms > 0 => {
            armer_l_attente(etat, retry_after_ms);
            definir_texte(
                statut,
                &format!(
                    "Identifiants refusés. Trop de tentatives : nouvelle tentative dans {} s.",
                    secondes_a_afficher(retry_after_ms.max(0) as u64)
                ),
            );
        }
        AttemptOutcome::Refused { .. } => {
            definir_texte(
                statut,
                "Identifiants refusés. Vérifiez le mot de passe maître et le fichier-clé.",
            );
        }
        AttemptOutcome::Throttled { retry_after_ms } => {
            armer_l_attente(etat, retry_after_ms);
            definir_texte(
                statut,
                &format!(
                    "Trop de tentatives. Nouvelle tentative dans {} s.",
                    secondes_a_afficher(retry_after_ms.max(0) as u64)
                ),
            );
        }
    }

    (*etat).derniere_activite_ms = GetTickCount64();
    SetFocus(champ_mot_de_passe);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        // L'enregistrement d'une classe n'exige pas de bureau interactif ; il
        // échouerait néanmoins sur une station de fenêtre inutilisable, cas
        // où la fenêtre répondrait `Unavailable` plutôt que de paniquer.
        assert!(register_class(), "classe de fenêtre non enregistrable");
        // Deuxième appel : le `OnceLock` doit rendre le même verdict sans
        // réenregistrer (Windows refuserait un doublon).
        assert!(register_class());
    }

    #[test]
    fn le_chemin_par_defaut_n_est_propose_que_s_il_existe() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("vault.keyfile");
        assert_eq!(chemin_par_defaut_affichable(&absent), "");

        std::fs::write(&absent, b"des octets").unwrap();
        assert_eq!(
            chemin_par_defaut_affichable(&absent),
            absent.display().to_string()
        );
    }

    struct AucuneTentative;
    impl UnlockAttempt for AucuneTentative {
        fn try_unlock(&self, _master_password: &str, _keyfile: &[u8]) -> AttemptOutcome {
            unreachable!("ce test ne valide jamais la fenêtre")
        }
    }

    /// L'arrondi du décompte affiché : jamais « 0 s » tant qu'il reste à
    /// attendre, sans quoi la limite se lirait comme une panne.
    #[test]
    fn le_decompte_affiche_arrondit_au_dessus() {
        assert_eq!(secondes_a_afficher(1), 1);
        assert_eq!(secondes_a_afficher(999), 1);
        assert_eq!(secondes_a_afficher(1_000), 1);
        assert_eq!(secondes_a_afficher(1_001), 2);
        assert_eq!(secondes_a_afficher(4_500), 5);
        assert_eq!(secondes_a_afficher(300_000), 300);
        assert_eq!(secondes_a_afficher(u64::MAX), u64::MAX.div_ceil(1_000));
    }

    /// Fait apparaître la **vraie** fenêtre, sans rien y saisir, avec un délai
    /// d'inactivité très court : elle doit se refermer d'elle-même et rendre
    /// `TimedOut`. Exerce d'un coup la création de la fenêtre, sa boucle de
    /// messages, sa minuterie et son démontage.
    ///
    /// **`Unavailable` est accepté comme un saut de ce test**, et pour une
    /// raison précise : une machine d'intégration continue sans station de
    /// fenêtre utilisable ne peut pas créer de fenêtre du tout, et c'est
    /// exactement l'issue que le code rend dans ce cas — la faire échouer
    /// signalerait un défaut là où il n'y en a pas. Toute autre issue, elle,
    /// est un vrai échec.
    #[test]
    fn une_vraie_fenetre_se_referme_seule_apres_le_delai_d_inactivite() {
        let focus = Arc::new(crate::unlock_prompt::FocusHook::default());
        let issue = show_modal(PromptRequest {
            keyfile_default: std::path::PathBuf::from(r"C:\rien\vault.keyfile"),
            inactivity_timeout: std::time::Duration::from_millis(1_200),
            focus,
            attempt: Arc::new(AucuneTentative),
        });
        assert!(
            matches!(issue, PromptOutcome::TimedOut | PromptOutcome::Unavailable),
            "issue inattendue : {issue:?}"
        );
    }

    /// Une seconde demande, arrivant d'un autre thread, ramène la fenêtre
    /// existante au premier plan sans la perturber : elle reste ouverte
    /// jusqu'à sa propre expiration. Exerce le message privé
    /// `WM_SIDVAULT_PREMIER_PLAN` sur une vraie fenêtre.
    #[test]
    fn une_reprise_de_premier_plan_ne_referme_pas_la_vraie_fenetre() {
        let focus = Arc::new(crate::unlock_prompt::FocusHook::default());
        let sonde = Arc::clone(&focus);
        let demandeur = std::thread::spawn(move || {
            // Laisse la fenêtre s'installer et publier son point d'accroche.
            for _ in 0..100 {
                if sonde.focus() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            false
        });

        let issue = show_modal(PromptRequest {
            keyfile_default: std::path::PathBuf::new(),
            inactivity_timeout: std::time::Duration::from_millis(1_200),
            focus,
            attempt: Arc::new(AucuneTentative),
        });
        let reprise_demandee = demandeur.join().unwrap_or(false);

        if issue == PromptOutcome::Unavailable {
            // Même saut que le test ci-dessus, pour la même raison.
            return;
        }
        assert!(
            reprise_demandee,
            "le point d'accroche de reprise n'a jamais été publié"
        );
        assert_eq!(
            issue,
            PromptOutcome::TimedOut,
            "la reprise de premier plan a modifié l'issue de la fenêtre"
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
