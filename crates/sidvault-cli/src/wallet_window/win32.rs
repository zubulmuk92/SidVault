//! Fondations Win32 communes aux quatre écrans de [`super`].
//!
//! # Pourquoi ce module existe, et jusqu'où il va
//!
//! [`super::ouverture`], [`super::ajout`] et [`super::revelation`] portaient
//! chacun sa copie des mêmes douze fonctions — création de contrôles, police,
//! lecture et écriture de texte, mise au premier plan, boucle de messages. Des
//! copies **identiques**, sauf leurs commentaires, qui avaient déjà commencé à
//! diverger : l'explication du double `ShowWindow` faisait cinq lignes dans
//! l'une et deux dans les deux autres. Trois exemplaires d'un même bloc
//! `unsafe` sont trois endroits où corriger une erreur de sûreté, et deux
//! endroits où oublier de le faire.
//!
//! La mise en commun s'arrête là où commence ce qui distingue réellement les
//! quatre écrans, et **rien de plus n'est généralisé** :
//!
//! - Chaque module garde son `WNDPROC`, son `Etat`, son `etat_de`, son nom de
//!   classe et sa disposition. Ce sont eux, l'écran.
//! - [`super::revelation`] garde sa propre boucle de messages : la sienne
//!   traite Entrée autrement (voir son commentaire), ce qui est une différence
//!   de comportement, pas de forme.
//! - `crate::recovery_kit` n'est pas touché. Ses fenêtres sont d'un autre flux,
//!   et les rassembler ici demanderait de généraliser au-delà de ce que ce
//!   module tree recouvre — exactement ce que les notes de conception de cet
//!   écran écartent.
//!
//! Rien n'est exporté hors de [`super`] : tout est `pub(super)`.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{HWND, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, GetStockObject, COLOR_BTNFACE, DEFAULT_GUI_FONT, HBRUSH, HFONT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::Controls::{BST_CHECKED, BST_UNCHECKED};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SetActiveWindow, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CreateWindowExW, DispatchMessageW, FlashWindowEx, GetForegroundWindow,
    GetMessageW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsDialogMessageW,
    LoadCursorW, PostMessageW, RegisterClassW, SendMessageW, SetForegroundWindow, SetWindowPos,
    SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage, BM_GETCHECK, BM_SETCHECK,
    BS_AUTOCHECKBOX, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG, HWND_NOTOPMOST, HWND_TOPMOST,
    IDCANCEL, IDC_ARROW, IDOK, MSG, NONCLIENTMETRICSW, SPI_GETNONCLIENTMETRICS, SWP_NOMOVE,
    SWP_NOSIZE, SW_HIDE, SW_SHOW, WM_COMMAND, WM_KEYDOWN, WM_SETFONT, WNDCLASSW, WNDPROC, WS_CHILD,
    WS_TABSTOP, WS_VISIBLE,
};
use zeroize::Zeroizing;

/// Disposition commune, en pixels de la zone client. Les quatre écrans ont la
/// même marge et la même largeur : seule leur **hauteur** diffère, et elle
/// reste déclarée par chacun d'eux.
pub(super) const MARGE: i32 = 16;
pub(super) const LARGEUR_CLIENT: i32 = 468;
pub(super) const LARGEUR_CHAMP: i32 = LARGEUR_CLIENT - 2 * MARGE;
/// Hauteur d'une case à cocher : le texte qui l'accompagne joue le rôle
/// d'une étiquette d'une ligne (18px ailleurs dans ces écrans), pas celui,
/// plus haut, d'un champ de saisie — 20px lui laisse la même respiration.
pub(super) const HAUTEUR_CASE: i32 = 20;

pub(super) fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Enregistre une classe de fenêtre sous `nom`, avec `procedure` pour
/// `WNDPROC`.
///
/// Le `OnceLock` qui garantit l'unicité de l'enregistrement reste chez
/// l'appelant : c'est **sa** classe, et Windows refuserait un second
/// `RegisterClassW` du même nom dans le même processus.
pub(super) fn enregistrer_classe(nom: &str, procedure: WNDPROC) -> bool {
    let nom = to_wide_null(nom);
    // SAFETY: `GetModuleHandleW(null)` rend le module de l'exécutable
    // courant, toujours valide ; `IDC_ARROW` est un curseur système, à
    // charger avec une instance nulle comme le documente `LoadCursorW` ;
    // `classe` et les tampons qu'elle pointe vivent pour la durée de
    // l'appel, `RegisterClassW` recopiant ce dont il a besoin.
    unsafe {
        let classe = WNDCLASSW {
            style: 0,
            lpfnWndProc: procedure,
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
}

/// Police de message du système — Segoe UI sur Windows 11 — plutôt que la
/// police bitmap par défaut des contrôles, qui daterait la fenêtre de trente
/// ans.
pub(super) fn police_systeme() -> HFONT {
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
        // change rien à la sécurité de la saisie ni de l'affichage.
        GetStockObject(DEFAULT_GUI_FONT) as HFONT
    }
}

/// Emplacement d'un contrôle dans la zone client, en pixels.
#[derive(Debug, Clone, Copy)]
pub(super) struct Place {
    pub(super) x: i32,
    pub(super) y: i32,
    pub(super) largeur: i32,
    pub(super) hauteur: i32,
}

pub(super) fn creer_controle(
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
pub(super) fn ligne(y: i32, hauteur: i32) -> Place {
    Place {
        x: MARGE,
        y,
        largeur: LARGEUR_CHAMP,
        hauteur,
    }
}

/// Étiquette non interactive, pleine largeur, au-dessus d'un champ ou seule.
pub(super) fn creer_etiquette(parent: HWND, texte: &str, y: i32, hauteur: i32) -> HWND {
    creer_controle(parent, "STATIC", texte, 0, ligne(y, hauteur), 0)
}

/// Case à cocher standard, décochée à la création.
///
/// Aucune case n'existait dans ce module avant le jalon de validation
/// BIP-39 : c'est le premier contrôle de ce type ici, d'où sa place dans les
/// fondations partagées plutôt que dans l'un des deux écrans qui s'en
/// servent.
pub(super) fn creer_case_a_cocher(parent: HWND, texte: &str, y: i32, id: usize) -> HWND {
    creer_controle(
        parent,
        "BUTTON",
        texte,
        WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        ligne(y, HAUTEUR_CASE),
        id,
    )
}

/// Vrai si la case est cochée.
pub(super) fn case_est_cochee(case: HWND) -> bool {
    if case.is_null() {
        return false;
    }
    // SAFETY: `case` est une fenêtre vivante créée par `creer_case_a_cocher`,
    // et `BM_GETCHECK` ne fait que lire un état, sans toucher à la mémoire de
    // l'appelant.
    unsafe { SendMessageW(case, BM_GETCHECK, 0, 0) as u32 == BST_CHECKED }
}

/// Coche ou décoche une case, sans effet sur une case nulle (création
/// échouée) — même précaution que [`definir_texte`]. Contre-partie de
/// [`case_est_cochee`], pour le seul usage qui en a besoin : pré-cocher la
/// case à la création quand `--sans-controle` accompagne `--fenetre`.
pub(super) fn cocher(case: HWND, coche: bool) {
    if case.is_null() {
        return;
    }
    // SAFETY: `case` est une fenêtre vivante créée par `creer_case_a_cocher`,
    // et `BM_SETCHECK` ne fait qu'écrire un état d'affichage, sans toucher à
    // la mémoire de l'appelant.
    unsafe {
        SendMessageW(
            case,
            BM_SETCHECK,
            (if coche { BST_CHECKED } else { BST_UNCHECKED }) as WPARAM,
            0,
        );
    }
}

pub(super) fn appliquer_police(controle: HWND, police: HFONT) {
    // SAFETY: `controle` est une fenêtre valide et `police` un HFONT valide ;
    // `WM_SETFONT` avec `lParam = 1` demande un redessin immédiat.
    unsafe {
        SendMessageW(controle, WM_SETFONT, police as WPARAM, 1);
    }
}

pub(super) fn definir_texte(controle: HWND, texte: &str) {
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
pub(super) fn montrer(controles: &[HWND], visible: bool) {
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
///
/// Le contrôle nul est écarté d'emblée. Ce n'est pas un changement de
/// comportement mais un raccourci : `GetWindowTextLengthW(NULL)` rend `0`, que
/// le test de longueur ci-dessous traduit déjà par un tampon vide.
pub(super) fn lire_texte(controle: HWND) -> Zeroizing<Vec<u16>> {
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

/// Ramène la fenêtre au premier plan et donne le focus clavier au contrôle
/// indiqué.
///
/// Porté tel quel de la fenêtre de l'agent, y compris l'emprunt temporaire du
/// droit de premier plan par `AttachThreadInput`. Ce processus-ci possède le
/// plus souvent déjà la fenêtre de premier plan — la console d'où `sidvault` a
/// été lancé —, cas où l'emprunt ne change rien ; mais `--fenetre` peut aussi
/// être lancé sans console visible (raccourci, tâche planifiée, ou
/// `sidvault-ui` qui le lance avec `CREATE_NO_WINDOW`), et les trois mesures
/// ci-dessous sont alors ce qui évite qu'une fenêtre de saisie apparaisse
/// derrière tout le reste.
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
pub(super) fn amener_au_premier_plan(fenetre: HWND, focus: HWND) {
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

/// Boucle de messages bloquante, où Entrée vaut « valider » et Échap
/// « annuler ».
///
/// **Trois des quatre écrans l'emploient.** [`super::revelation`] garde la
/// sienne : sur un écran de lecture, Entrée doit refermer plutôt que copier un
/// secret irrécupérable au presse-papiers, ce qui est une vraie différence de
/// comportement et non de forme.
pub(super) fn pomper_les_messages(fenetre: HWND) {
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
        // `DM_GETDEFID`. Ces fenêtres n'en sont pas.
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
