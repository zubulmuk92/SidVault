//! Écran d'ouverture du coffre, en Win32 brut, partagé par les deux flux
//! `--fenetre` de `crate::wallet_window`.
//!
//! # Pourquoi cette fenêtre existe
//!
//! `docs/design.md` §7.1 interdit que le mot de passe maître ou les octets du
//! fichier-clé traversent un moteur de rendu web. La phrase mnémonique d'un
//! portefeuille a la même gravité, et les deux flux qui la manipulent
//! (`add-wallet --fenetre`, `reveal-wallet-seed --fenetre`) doivent d'abord
//! ouvrir le coffre. Ils l'ouvrent ici : `CreateWindowExW` et des contrôles
//! standard, aucun moteur de rendu, aucune dépendance d'interface tierce.
//!
//! Le module est un portage de
//! `crates/sidvault-agent/src/win32/unlock_window.rs` — mêmes conventions, même
//! disposition, même discipline de commentaires `// SAFETY:` et **aucune
//! panique possible dans le `WNDPROC`** : `panic = "abort"` est en force pour
//! tout le workspace en profil de publication (racine `Cargo.toml`), et une
//! panique traversant une frontière `extern "system"` n'est de toute façon pas
//! définie.
//!
//! # Ce qui diffère de la fenêtre de l'agent, et pourquoi
//!
//! 1. **Aucun fil séparé.** L'agent est un processus résident : sa fenêtre de
//!    déverrouillage doit tourner à côté du service de pipe, qui continue de
//!    répondre à d'autres clients pendant qu'un humain tape. Ici, `--fenetre`
//!    est **toute la raison d'être** de cette invocation du processus :
//!    [`afficher`] est bloquante, pompe elle-même sa boucle de messages, et
//!    rend son résultat directement. Ni fil, ni `Arc`, ni canal.
//! 2. **La validation appelle [`crate::vault_ops::open_with_keyfile`]**, pas
//!    l'abstraction `UnlockAttempt` de l'agent — qui n'existe que pour parler à
//!    son acteur. Ce binaire est de classe `Terminal` et déchiffre le coffre
//!    lui-même (`docs/design.md` §5.2 point 3).
//!
//!    Deux conséquences directes, et non des écarts supplémentaires : il n'y a
//!    **ni minuterie d'inactivité** (elle vivait sur le `inactivity_timeout` de
//!    la requête de l'agent, qui n'a pas d'équivalent ici — et une fenêtre qui
//!    se referme seule ferait perdre au propriétaire l'invocation entière du
//!    programme), **ni temporisation affichée** (`AttemptOutcome::Throttled`
//!    est le compteur de l'acteur ; en mode direct, la seule limite est le coût
//!    d'une dérivation Argon2id, que rien ici ne peut ni ne doit compter).
//! 3. **Le champ fichier-clé se pré-remplit** avec le chemin proposé par
//!    [`VaultPaths::keyfile`] — une suggestion, jamais une lecture automatique :
//!    le fichier n'est lu qu'après validation de la fenêtre, et l'utilisateur
//!    peut remplacer le chemin.
//! 4. **Nom de classe propre** : [`CLASSE`], distinct de celles déjà
//!    enregistrées par ce binaire (`recovery_kit::window`,
//!    `recovery_kit::window_totp`) comme de celle de l'agent.
//! 5. **Titre propre** : [`TITRE`].
//!
//! # Traitement du secret saisi
//!
//! Le champ de mot de passe porte `ES_PASSWORD` : rien n'est jamais affiché en
//! clair. Le texte est lu dans un tampon `Zeroizing`, converti en `String`
//! `Zeroizing`, remis à l'ouverture, puis le champ est vidé — succès comme
//! échec. **Limite connue et non contournable de l'extérieur** : le tampon
//! interne du contrôle `EDIT` appartient à `user32` et rien ne permet de
//! l'effacer soi-même ; `EM_SETLIMITTEXT` en borne au moins la taille.
//!
//! # Un mot de passe refusé ne referme pas la fenêtre
//!
//! Se tromper est le cas courant. Le verdict s'affiche dans l'étiquette
//! d'état, les champs restent en place, et l'utilisateur réessaie. Seules
//! l'ouverture réussie et l'annulation (bouton, Échap, Alt+F4) ferment la
//! fenêtre.
//!
//! # Mise à l'échelle
//!
//! Le processus n'est pas déclaré conscient du PPP (aucun manifeste
//! d'application) : sur un écran à forte densité, Windows met la fenêtre à
//! l'échelle lui-même. Le rendu y est moins net, jamais tronqué.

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
    SPI_GETNONCLIENTMETRICS, SWP_NOMOVE, SWP_NOSIZE, SW_SHOW, WM_CLOSE, WM_COMMAND, WM_DESTROY,
    WM_KEYDOWN, WM_SETFOCUS, WM_SETFONT, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_OVERLAPPED,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};
use zeroize::Zeroizing;

use sidvault_core::UnlockedVault;

use crate::errors::CliError;
use crate::paths::VaultPaths;
use crate::vault_ops;

/// Nom de classe de fenêtre. Propre à cet écran, pour ne jamais entrer en
/// collision avec celle d'un autre programme — ni avec les deux autres classes
/// que ce binaire enregistre (`SidVaultFenetreKitRecuperation`,
/// `SidVaultFenetreExportTotp`), ni avec celle de l'agent
/// (`SidVaultFenetreDeverrouillage`).
const CLASSE: &str = "SidVaultFenetrePortefeuilleOuverture";

/// Titre de la fenêtre. Constante : un titre est lisible par tout le monde dans
/// la barre des tâches et par `EnumWindows` — rien de secret n'y entre.
const TITRE: &str = "SidVault — ouverture du coffre";

/// Identifiants des contrôles. `IDOK` et `IDCANCEL` (1 et 2) sont ceux des
/// boutons, pour que la validation et l'annulation portent les identifiants que
/// Windows attend.
const ID_CHAMP_MOT_DE_PASSE: usize = 101;
const ID_CHAMP_FICHIER_CLE: usize = 102;

/// Bornes de saisie. Le mot de passe maître peut être une longue phrase de
/// passe ; au-delà, c'est un collage accidentel, pas une saisie.
const MAX_MOT_DE_PASSE: usize = 512;
const MAX_CHEMIN: usize = 4_096;

/// Disposition, en pixels de la zone client.
const MARGE: i32 = 16;
const LARGEUR_CLIENT: i32 = 468;
const HAUTEUR_CLIENT: i32 = 236;
const LARGEUR_CHAMP: i32 = LARGEUR_CLIENT - 2 * MARGE;

/// Messages d'état : des constantes, jamais un format. Aucun ne porte de
/// secret, et aucun ne recopie le chemin saisi — un chemin de fichier-clé
/// affiché dans une fenêtre est déjà une indication de trop pour qui regarde
/// par-dessus l'épaule.
const ETAT_MDP_VIDE: &str = "Saisissez le mot de passe maître.";
const ETAT_CLE_VIDE: &str =
    "Indiquez le fichier-clé : tout coffre en a un, et il est exigé pour ouvrir.";
const ETAT_CLE_ILLISIBLE: &str = "Fichier-clé illisible : vérifiez le chemin saisi.";
const ETAT_EN_COURS: &str = "Ouverture en cours…";
const ETAT_REFUSE: &str =
    "Identifiants refusés. Vérifiez le mot de passe maître et le fichier-clé.";
const ETAT_COFFRE_ABSENT: &str = "Aucun coffre à l'emplacement attendu.";
const ETAT_COFFRE_ILLISIBLE: &str =
    "Le coffre n'a pas pu être lu. Vérifiez le fichier désigné par --coffre.";

/// État d'une fenêtre ouverte, atteint par le `WNDPROC` via `GWLP_USERDATA`.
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
    /// Copie possédée plutôt qu'un emprunt : `Etat` transite par un pointeur
    /// brut dans `GWLP_USERDATA`, et une durée de vie ne survit pas à ce
    /// voyage. Ce ne sont que deux chemins de fichier, jamais un secret.
    paths: VaultPaths,
    /// Coffre ouvert, une fois la fenêtre validée. `None` tant que rien n'a
    /// abouti — c'est-à-dire aussi l'issue d'une annulation.
    issue: Option<UnlockedVault>,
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
    if controle.is_null() {
        return;
    }
    let large = to_wide_null(texte);
    // SAFETY: chaîne large valide et vivante pour la durée de l'appel.
    unsafe {
        SetWindowTextW(controle, large.as_ptr());
    }
}

/// Lit le texte d'un contrôle dans un tampon qui s'effacera à sa destruction.
fn lire_texte(controle: HWND) -> Zeroizing<Vec<u16>> {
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

/// Ramène la fenêtre au premier plan et donne le focus clavier au champ de mot
/// de passe.
///
/// Porté tel quel de la fenêtre de l'agent, y compris l'emprunt temporaire du
/// droit de premier plan par `AttachThreadInput`. Ce processus-ci possède le
/// plus souvent déjà la fenêtre de premier plan — la console d'où `sidvault` a
/// été lancé —, cas où l'emprunt ne change rien ; mais `--fenetre` peut aussi
/// être lancé sans console visible (raccourci, tâche planifiée), et les trois
/// mesures ci-dessous sont alors ce qui évite qu'une fenêtre de saisie
/// apparaisse derrière tout le reste.
///
/// 1. **`AttachThreadInput` vers le fil de la fenêtre de premier plan**, le
///    temps de l'appel : attaché à sa file d'entrée, notre fil hérite de son
///    droit de premier plan. L'attachement est défait immédiatement après — un
///    attachement durable ferait dépendre notre file de messages de celle d'un
///    tiers.
/// 2. **Passage bref par `HWND_TOPMOST` puis retour à `HWND_NOTOPMOST`**, qui
///    relève la fenêtre dans l'ordre de profondeur sans l'y épingler : une
///    fenêtre de saisie de mot de passe définitivement au-dessus de tout serait
///    une nuisance, et n'ajouterait aucune sécurité.
/// 3. **`FlashWindowEx` en dernier recours**, si le premier plan n'a malgré
///    tout pas été obtenu : l'utilisateur voit alors clignoter le bouton de la
///    barre des tâches plutôt que rien du tout.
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

        // Deux `ShowWindow`, et le premier n'est pas redondant : Windows ignore
        // le `nCmdShow` du tout premier appel d'un processus et applique à la
        // place le `wShowWindow` du `STARTUPINFO` que son lanceur a fourni —
        // « minimisé » ou « masqué » pour un raccourci. Le premier appel
        // consomme l'état hérité, le second impose le nôtre.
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

/// Affiche l'écran d'ouverture et **bloque** jusqu'à sa fermeture.
///
/// - `Ok(Some(coffre))` : le mot de passe et le fichier-clé ont été acceptés.
/// - `Ok(None)` : l'utilisateur a renoncé (bouton Annuler, Échap, Alt+F4,
///   croix de fermeture). Ce n'est pas une erreur — l'appelant en fait ce
///   qu'il veut, en général [`CliError::FenetrePortefeuilleAnnulee`].
/// - `Err(_)` : **aucune fenêtre n'a pu être affichée** — classe non
///   enregistrable, station de fenêtre inutilisable. Jamais un mot de passe
///   refusé, qui reste dans la fenêtre pour un nouvel essai.
pub fn afficher(paths: &VaultPaths) -> Result<Option<UnlockedVault>, CliError> {
    if !register_class() {
        return Err(CliError::Io(
            "impossible d'enregistrer la classe de la fenêtre d'ouverture".to_owned(),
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
            "impossible de créer la fenêtre d'ouverture du coffre".to_owned(),
        ));
    }

    let police = police_systeme();

    // Les contrôles sont créés **après** `CreateWindowExW` plutôt que dans un
    // `WM_CREATE` : le `WNDPROC` n'a alors jamais à traiter de message avant
    // que son état ne soit installé, et tout ce code reste du Rust ordinaire.
    let etiquette_intro = creer_controle(
        fenetre,
        "STATIC",
        "Fenêtre native de SidVault : ce que vous saisissez ici ne quitte pas ce processus.",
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
        "Fichier-clé (chemin ; modifiable si le vôtre est ailleurs)",
        0,
        ligne(106, 18),
        0,
    );
    let champ_fichier_cle = creer_controle(
        fenetre,
        "EDIT",
        &chemin_propose(paths),
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_AUTOHSCROLL) as u32,
        ligne(126, 24),
        ID_CHAMP_FICHIER_CLE,
    );
    let etiquette_statut = creer_controle(fenetre, "STATIC", "", 0, ligne(158, 32), 0);
    let bouton_ok = creer_controle(
        fenetre,
        "BUTTON",
        "Ouvrir",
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

    for controle in [
        etiquette_intro,
        etiquette_mdp,
        champ_mot_de_passe,
        etiquette_cle,
        champ_fichier_cle,
        etiquette_statut,
        bouton_ok,
        bouton_annuler,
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

    let mut etat = Box::new(Etat {
        champ_mot_de_passe,
        champ_fichier_cle,
        etiquette_statut,
        bouton_ok,
        bouton_annuler,
        paths: paths.clone(),
        // Par défaut : une fenêtre fermée sans rien faire est une annulation.
        issue: None,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — c'est-à-dire après la destruction de la fenêtre, donc après le
    // dernier message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }

    amener_au_premier_plan(fenetre, champ_mot_de_passe);
    pomper_les_messages(fenetre);

    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite qu'un
    // message tardif ne le lise après la libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }

    Ok(etat.issue.take())
}

/// Chemin proposé dans le champ de fichier-clé.
///
/// **Une suggestion, jamais une lecture.** Le fichier n'est ouvert qu'après
/// validation de la fenêtre, et seulement au chemin qui s'y trouve alors —
/// que l'utilisateur l'ait laissé tel quel ou remplacé. Contrairement à la
/// fenêtre de l'agent, le chemin est proposé **même s'il n'existe pas** : ici
/// il vient de `--fichier-cle` ou du défaut résolu à côté du coffre, donc de
/// l'invocation elle-même ; l'effacer parce que le fichier est absent
/// (support amovible non branché, par exemple) laisserait l'utilisateur
/// retaper un chemin qu'il vient de donner.
fn chemin_propose(paths: &VaultPaths) -> String {
    paths.keyfile().display().to_string()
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
    // Aucun `unwrap`, aucune indexation, aucune panique possible dans ce
    // corps : `panic = "abort"` (`docs/design.md` §8) transformerait la moindre
    // panique en arrêt du processus, et une panique traversant une frontière
    // `extern "system"` n'est de toute façon pas définie.
    let etat = etat_de(fenetre);

    match message {
        WM_COMMAND => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let identifiant = (wparam & 0xFFFF) as u32;

            if identifiant == IDOK as u32 {
                tenter_ouverture(fenetre, etat);
                return 0;
            }
            if identifiant == IDCANCEL as u32 {
                DestroyWindow(fenetre);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_SETFOCUS => {
            if !etat.is_null() {
                SetFocus((*etat).champ_mot_de_passe);
            }
            0
        }

        WM_CLOSE => {
            // L'issue n'est pas remise à `None` ici, à la différence de la
            // fenêtre de l'agent qui y réinscrit `Cancelled` : elle vaut déjà
            // `None` tant que rien n'a abouti, et une ouverture réussie détruit
            // la fenêtre sans passer par `WM_CLOSE`. L'écraser ne pourrait donc
            // que jeter un coffre déjà ouvert.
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

/// Message d'état correspondant à un refus d'ouverture.
///
/// Fonction pure, hors du `WNDPROC` et hors de tout appel Win32 : c'est elle
/// que les tests exercent, y compris pour les cas qu'aucune fenêtre ne peut
/// provoquer sans un vrai coffre corrompu. Elle ne rend que des constantes —
/// jamais le `Display` de l'erreur, qui recopierait un chemin de fichier dans
/// une fenêtre visible de tous.
fn message_du_refus(erreur: &CliError) -> &'static str {
    match erreur {
        CliError::BadCredentials | CliError::NoPasswordKeyslot => ETAT_REFUSE,
        CliError::VaultNotFound(_) => ETAT_COFFRE_ABSENT,
        CliError::KeyfileUnreadable(_) => ETAT_CLE_ILLISIBLE,
        _ => ETAT_COFFRE_ILLISIBLE,
    }
}

/// Collecte la saisie, tente l'ouverture, et affiche le verdict.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_ouverture(fenetre: HWND, etat: *mut Etat) {
    // Les champs sont recopiés dans des locales : aucun emprunt de `*etat` ne
    // reste vivant pendant les appels qui réentrent dans le `WNDPROC`
    // (`UpdateWindow`, `SendMessageW`) ni pendant l'ouverture, qui dure le
    // temps d'une dérivation Argon2id.
    let champ_mot_de_passe = (*etat).champ_mot_de_passe;
    let champ_fichier_cle = (*etat).champ_fichier_cle;
    let statut = (*etat).etiquette_statut;
    let bouton_ok = (*etat).bouton_ok;
    let bouton_annuler = (*etat).bouton_annuler;
    let paths = (*etat).paths.clone();

    let saisie = lire_texte(champ_mot_de_passe);
    if saisie.is_empty() {
        definir_texte(statut, ETAT_MDP_VIDE);
        SetFocus(champ_mot_de_passe);
        return;
    }

    let chemin_cle = String::from_utf16_lossy(&lire_texte(champ_fichier_cle));
    let chemin_cle = chemin_cle.trim().trim_matches('"').to_owned();

    // **Un champ vide est refusé ici, jamais soumis.**
    //
    // Tout coffre SidVault possède un fichier-clé : `sidvault init` en génère
    // toujours un, et `UnlockedVault::create` l'exige comme paramètre et non
    // comme option. Or la dérivation refuse explicitement un poivre vide
    // (`sidvault_core::crypto::kdf`) en le distinguant d'un poivre absent : la
    // tentative reviendrait « identifiants refusés », le message exact que
    // produit un mauvais mot de passe. Le refus dit donc laquelle des deux
    // causes c'est, plutôt que de laisser croire un mot de passe oublié.
    if chemin_cle.is_empty() {
        definir_texte(statut, ETAT_CLE_VIDE);
        SetFocus(champ_fichier_cle);
        return;
    }

    let octets_cle: Zeroizing<Vec<u8>> = match std::fs::read(&chemin_cle) {
        Ok(octets) => Zeroizing::new(octets),
        Err(_) => {
            // Le chemin n'est pas un secret ; son contenu, oui. Ni l'un ni
            // l'autre n'entre dans ce message.
            definir_texte(statut, ETAT_CLE_ILLISIBLE);
            SetFocus(champ_fichier_cle);
            return;
        }
    };

    let mot_de_passe = Zeroizing::new(String::from_utf16_lossy(&saisie));
    drop(saisie);

    definir_texte(statut, ETAT_EN_COURS);
    EnableWindow(bouton_ok, 0);
    EnableWindow(bouton_annuler, 0);
    EnableWindow(champ_mot_de_passe, 0);
    UpdateWindow(fenetre);

    let issue = vault_ops::open_with_keyfile(&paths, mot_de_passe.as_bytes(), &octets_cle);
    drop(mot_de_passe);
    drop(octets_cle);

    // Le champ est vidé dans tous les cas, succès comme échec : rien ne reste
    // à l'écran ni dans le contrôle après la tentative.
    definir_texte(champ_mot_de_passe, "");
    EnableWindow(champ_mot_de_passe, 1);
    EnableWindow(bouton_ok, 1);
    EnableWindow(bouton_annuler, 1);

    match issue {
        Ok(coffre) => {
            (*etat).issue = Some(coffre);
            DestroyWindow(fenetre);
        }
        Err(erreur) => {
            // La fenêtre reste ouverte dans tous les cas de refus : se tromper
            // de mot de passe est le cas courant, et refermer la fenêtre
            // obligerait à relancer toute la commande.
            definir_texte(statut, message_du_refus(&erreur));
            SetFocus(champ_mot_de_passe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;

    const MDP: &[u8] = b"mot de passe de test pour la fenetre d'ouverture";
    const CLE: &[u8] = &[0x11; 32];

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    /// Un vrai coffre sur disque, dans un répertoire temporaire, avec son
    /// fichier-clé à côté — c'est-à-dire exactement ce que `VaultPaths::resolve`
    /// propose par défaut.
    fn coffre_de_test(dossier: &std::path::Path) -> VaultPaths {
        let paths = VaultPaths::resolve(Some(dossier.join("vault.svault")), None).unwrap();
        let mut rng = TestRng::new(3);
        let (mut coffre, _) = UnlockedVault::create(MDP, CLE, params(), 0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        std::fs::write(paths.vault(), &octets).unwrap();
        std::fs::write(paths.keyfile(), CLE).unwrap();
        paths
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        // L'enregistrement d'une classe n'exige pas de bureau interactif ; il
        // échouerait néanmoins sur une station de fenêtre inutilisable, cas où
        // `afficher` rend une erreur plutôt que de paniquer.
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
            "SidVaultFenetreKitRecuperation",
            "SidVaultFenetreExportTotp",
        ] {
            assert_ne!(CLASSE, autre);
        }
        // Ni celle de l'agent, qui peut tourner dans un autre processus mais
        // dont l'homonymie prêterait à confusion dans tout outil de diagnostic.
        assert_ne!(CLASSE, "SidVaultFenetreDeverrouillage");
    }

    #[test]
    fn le_chemin_propose_est_celui_des_chemins_resolus() {
        let paths = VaultPaths::resolve(
            Some(std::path::PathBuf::from(r"C:\r\vault.svault")),
            Some(std::path::PathBuf::from(r"E:\support\v.keyfile")),
        )
        .unwrap();
        assert_eq!(chemin_propose(&paths), r"E:\support\v.keyfile");

        // Absent du disque, il est **quand même** proposé : c'est le chemin que
        // l'invocation a désigné.
        let defaut = VaultPaths::resolve(
            Some(std::path::PathBuf::from(r"C:\rien\vault.svault")),
            None,
        )
        .unwrap();
        assert_eq!(chemin_propose(&defaut), r"C:\rien\vault.keyfile");
    }

    /// Aucun message d'état ne porte de secret ni de valeur interpolée : ce
    /// sont des constantes, et ce test épingle qu'elles le restent.
    #[test]
    fn aucun_message_d_etat_ne_porte_de_secret() {
        for message in [
            ETAT_MDP_VIDE,
            ETAT_CLE_VIDE,
            ETAT_CLE_ILLISIBLE,
            ETAT_EN_COURS,
            ETAT_REFUSE,
            ETAT_COFFRE_ABSENT,
            ETAT_COFFRE_ILLISIBLE,
        ] {
            assert!(!message.contains('{'), "message paramétré : {message}");
        }
        assert!(!TITRE.contains('{'));
    }

    /// Un refus d'identifiants et un coffre absent ne se lisent pas pareil :
    /// sans cette distinction, quelqu'un dont le `--coffre` pointe à côté
    /// croirait avoir oublié son mot de passe.
    #[test]
    fn le_message_de_refus_distingue_les_causes() {
        assert_eq!(message_du_refus(&CliError::BadCredentials), ETAT_REFUSE);
        assert_eq!(
            message_du_refus(&CliError::VaultNotFound(std::path::PathBuf::from(
                r"C:\rien\vault.svault"
            ))),
            ETAT_COFFRE_ABSENT
        );
        assert_eq!(
            message_du_refus(&CliError::KeyfileUnreadable(std::path::PathBuf::from(
                r"C:\rien\vault.keyfile"
            ))),
            ETAT_CLE_ILLISIBLE
        );
        assert_eq!(
            message_du_refus(&CliError::VaultCorrupted),
            ETAT_COFFRE_ILLISIBLE
        );
        // Aucun message ne recopie le chemin que porte l'erreur.
        let avec_chemin = CliError::VaultNotFound(std::path::PathBuf::from(r"C:\secret\v.svault"));
        assert!(!message_du_refus(&avec_chemin).contains("secret"));
    }

    /// Retrouve la fenêtre de cette classe, depuis le fil du test.
    ///
    /// `FindWindowW` est appelable depuis n'importe quel fil, et un seul test
    /// de ce module crée une fenêtre : le nom de classe suffit à la désigner
    /// sans ambiguïté, même quand `cargo test` exécute plusieurs tests en
    /// parallèle dans ce processus.
    fn trouver_la_fenetre() -> HWND {
        let nom = to_wide_null(CLASSE);
        // SAFETY: chaîne large valide et vivante pour la durée de l'appel ; un
        // titre nul demande « n'importe quelle fenêtre de cette classe ».
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW(nom.as_ptr(), ptr::null())
        }
    }

    /// Fait apparaître la **vraie** fenêtre sur son propre fil — `afficher`
    /// étant bloquante, le fil du test ne pourrait sinon rien lui envoyer —,
    /// lui poste un `WM_CLOSE`, et vérifie qu'elle rend `Ok(None)` sans
    /// paniquer. Exerce d'un coup la création de la fenêtre, sa disposition, sa
    /// boucle de messages et son démontage.
    ///
    /// **Une erreur est acceptée comme un saut de ce test**, exactement comme
    /// `Indisponible` dans `crate::recovery_kit::window` : une machine
    /// d'intégration continue sans station de fenêtre utilisable ne peut pas
    /// créer de fenêtre du tout, et c'est précisément l'issue que `afficher`
    /// rend dans ce cas — la faire échouer signalerait un défaut là où il n'y
    /// en a pas. Toute autre issue, elle, est un vrai échec.
    #[test]
    fn une_vraie_fenetre_s_affiche_puis_se_ferme_sur_demande() {
        let dossier = tempfile::tempdir().unwrap();
        let paths = coffre_de_test(dossier.path());

        let fil = std::thread::spawn(move || afficher(&paths));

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

        let issue = fil.join().expect("le fil de la fenêtre a paniqué");
        match issue {
            Ok(None) => {}
            Ok(Some(_)) => panic!("la fenêtre a ouvert un coffre sans qu'on ait rien saisi"),
            Err(erreur) => panic!("issue inattendue : {erreur}"),
        }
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
