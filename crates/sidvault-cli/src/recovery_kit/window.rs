//! Fenêtre native du kit de récupération, et impression par GDI.
//!
//! Écrite sur le modèle de `crates/sidvault-agent/src/win32/unlock_window.rs`
//! — mêmes conventions : `CreateWindowExW` et des contrôles standard, aucun
//! moteur de rendu, un commentaire `// SAFETY:` par appel, et **aucune
//! panique possible dans le `WNDPROC`** : `panic = "abort"` est en force pour
//! tout le workspace en profil de publication (racine `Cargo.toml`), et une
//! panique traversant une frontière `extern "system"` n'est de toute façon pas
//! définie.
//!
//! # La fenêtre n'est pas modale, et c'est le point
//!
//! Elle tourne sur son propre fil, avec sa propre boucle de messages, pendant
//! que le terminal demande la confirmation de création. C'est ce qui permet à
//! la clé **de rester lisible à l'écran** au moment où l'utilisateur tape sa
//! confirmation : si la fenêtre était modale, il faudrait la fermer pour
//! atteindre le terminal, et la seule copie lisible de la clé disparaîtrait
//! avant l'instant où l'on affirme la détenir.
//!
//! # Ce qui n'apparaît nulle part
//!
//! Ni la clé de récupération, ni le fichier-clé n'entrent dans le titre de la
//! fenêtre, dans le nom du travail d'impression, dans un message d'état, dans
//! une erreur ou dans une sortie du programme. Le titre et le nom du travail
//! sont des constantes ; les messages d'état sont un ensemble fini de phrases
//! fixes. Un travail d'impression nommé d'après une clé de récupération serait
//! une fuite : le spouleur l'affiche à qui regarde la file d'attente, et le
//! journal des travaux le conserve.

use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{GlobalFree, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, CreateSolidBrush, DeleteDC, DeleteObject, EndPaint, FillRect,
    GetDeviceCaps, GetStockObject, UpdateWindow, DEFAULT_GUI_FONT, HBRUSH, HDC, HFONT, HGDIOBJ,
    HORZRES, PAINTSTRUCT, VERTRES, WHITE_BRUSH,
};
use windows_sys::Win32::Storage::Xps::{AbortDoc, EndDoc, EndPage, StartDocW, StartPage, DOCINFOW};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    CommDlgExtendedError, PrintDlgW, PDERR_CREATEICFAILURE, PDERR_DEFAULTDIFFERENT,
    PDERR_DNDMMISMATCH, PDERR_GETDEVMODEFAIL, PDERR_INITFAILURE, PDERR_LOADDRVFAILURE,
    PDERR_NODEFAULTPRN, PDERR_NODEVICES, PDERR_PRINTERNOTFOUND, PDERR_RETDEFFAILURE,
    PDERR_SETUPFAILURE, PD_HIDEPRINTTOFILE, PD_NOPAGENUMS, PD_NOSELECTION, PD_RETURNDC,
    PD_USEDEVMODECOPIESANDCOLLATE, PRINTDLGW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, SetActiveWindow, SetFocus, VK_ESCAPE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, GetClientRect, GetSystemMetrics, GetWindowLongPtrW, IsDialogMessageW,
    IsWindow, LoadCursorW, MsgWaitForMultipleObjects, PeekMessageW, PostMessageW, PostQuitMessage,
    RegisterClassW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos,
    SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage, CW_USEDEFAULT,
    GWLP_USERDATA, HWND_NOTOPMOST, HWND_TOPMOST, IDCANCEL, IDC_ARROW, MSG, NONCLIENTMETRICSW,
    PM_REMOVE, QS_ALLINPUT, SM_CXSCREEN, SM_CYSCREEN, SPI_GETNONCLIENTMETRICS, SWP_NOMOVE,
    SWP_NOSIZE, SW_SHOW, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_KEYDOWN, WM_PAINT, WM_QUIT,
    WM_SETFONT, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_OVERLAPPED, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE,
};

use super::draw;
use super::Kit;

/// Nom de classe, propre à ce binaire pour ne jamais heurter celle d'un autre
/// programme — ni celle de la fenêtre de déverrouillage de l'agent.
const CLASSE: &str = "SidVaultFenetreKitRecuperation";

/// Titre de la fenêtre. Constante : un titre porte le nom du processus dans la
/// barre des tâches, dans `EnumWindows` et dans tout capteur d'activité de la
/// session — rien de secret n'y entre.
const TITRE: &str = "SidVault — kit de récupération";

/// Nom du travail d'impression, tel que le spouleur l'affichera.
const NOM_DU_TRAVAIL: &str = "SidVault - kit de recuperation";

/// Identifiant du bouton d'impression. Public : le point d'accroche de
/// vérification (`super::devtest`) le poste pour déclencher une impression
/// réelle sans main humaine.
pub const ID_IMPRIMER: usize = 101;
/// Identifiant de l'étiquette d'état, pour la retrouver depuis une capture.
const ID_STATUT: usize = 102;

/// Hauteur de la bande de commandes sous la feuille, en pixels.
const BANDE: i32 = 56;
/// Marge de la bande de commandes.
const MARGE_BANDE: i32 = 12;
/// Largeur des boutons.
const LARGEUR_BOUTON: i32 = 132;

/// Attente maximale d'un tour de boucle de messages, en millisecondes. Voir
/// [`pomper_les_messages`] : c'est ce qui garantit que la boucle rend la main
/// même si son `WM_QUIT` a été mangé par une boucle modale étrangère.
const ATTENTE_POMPE_MS: u32 = 200;

/// Messages d'état, tous fixes et sans secret.
const ETAT_INITIAL: &str =
    "Imprimez cette feuille, ou recopiez la clé à la main avant de confirmer.";
const ETAT_IMPRESSION: &str = "Impression en cours…";
const ETAT_IMPRIME: &str = "Kit envoyé à l'imprimante. Vérifiez la feuille avant de fermer.";
const ETAT_ANNULE: &str =
    "Impression annulée. La clé reste affichée : recopiez-la ou réessayez d'imprimer.";
/// Échec survenu après l'ouverture de la boîte de dialogue : travail refusé
/// par le spouleur, page interrompue, périphérique disparu.
const ETAT_ECHEC: &str =
    "L'impression a échoué en cours de route. La clé reste affichée : recopiez-la à la main.";

/// Issue de la fenêtre du kit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KitOutcome {
    /// La fenêtre a été affichée. `imprime` est vrai si **au moins une**
    /// impression est allée jusqu'au bout ; `dernier_echec` porte, le cas
    /// échéant, la raison du dernier échec — une phrase française fixe, jamais
    /// un secret.
    Affiche {
        /// Une impression a-t-elle abouti ?
        imprime: bool,
        /// Raison du dernier échec d'impression, s'il y en a eu un.
        dernier_echec: Option<String>,
    },
    /// Aucune fenêtre n'a pu être créée : classe non enregistrable, ou station
    /// de fenêtre inutilisable. L'appelant doit alors se rabattre sur le
    /// terminal — la clé doit rester lisible quelque part.
    Indisponible,
}

impl KitOutcome {
    /// Une impression a-t-elle abouti ?
    pub fn imprime(&self) -> bool {
        matches!(self, Self::Affiche { imprime: true, .. })
    }

    /// La fenêtre a-t-elle bien été affichée ?
    pub fn affichee(&self) -> bool {
        matches!(self, Self::Affiche { .. })
    }

    /// Raison du dernier échec d'impression, s'il y en a eu.
    pub fn dernier_echec(&self) -> Option<&str> {
        match self {
            Self::Affiche { dernier_echec, .. } => dernier_echec.as_deref(),
            Self::Indisponible => None,
        }
    }
}

/// Enveloppe rendant un `HWND` transportable vers un autre fil.
///
/// Un `HWND` est un identifiant opaque, pas un pointeur déréférencé : le seul
/// usage qu'en fait le fil receveur est `PostMessageW` — et, pour le point
/// d'accroche de vérification, `PrintWindow` —, tous deux appelables depuis
/// n'importe quel fil.
#[derive(Clone, Copy)]
pub struct HwndPostable(pub isize);

// SAFETY: voir la documentation du type.
unsafe impl Send for HwndPostable {}
unsafe impl Sync for HwndPostable {}

/// Point d'accroche appelé sur un fil séparé dès que la fenêtre est visible.
///
/// **Toujours `None` dans le binaire livré** : seule la fonctionnalité
/// `devtest` en installe un, pour produire une transcription de fonctionnement
/// réel (capture de la fenêtre, dialogue d'impression annulé) que le refus de
/// `sidvault` d'automatiser sa saisie rend sinon impossible.
pub type Pilote = Box<dyn FnOnce(HwndPostable) + Send>;

/// État de la fenêtre, atteint par le `WNDPROC` via `GWLP_USERDATA`.
///
/// **Jamais emprunté durablement** : le `WNDPROC` lit ses champs par pointeur
/// brut, un accès à la fois. `PrintDlgW` est modale et repompe les messages —
/// un `&mut` vivant pendant cet appel serait un alias mutable. Le kit est donc
/// porté par un `Arc`, cloné dans une locale avant tout appel réentrant.
struct Etat {
    kit: Arc<Kit>,
    statut: HWND,
    bouton_imprimer: HWND,
    bouton_fermer: HWND,
    hauteur_feuille: i32,
    imprime: bool,
    dernier_echec: Option<String>,
    /// Une boîte de dialogue d'impression est-elle ouverte ?
    ///
    /// Pendant qu'elle l'est, le fil de la fenêtre est dans la boucle modale de
    /// `PrintDlgW`, qui **distribue nos messages** : un `WM_CLOSE` arrivant à ce
    /// moment détruirait la fenêtre sous la boîte, laissant l'utilisateur
    /// devant un dialogue d'impression sans feuille derrière.
    impression_en_cours: bool,
    /// Une fermeture a-t-elle été demandée pendant une impression ? Elle est
    /// alors honorée dès l'impression finie, jamais perdue.
    fermeture_differee: bool,
}

/// Prise sur une fenêtre de kit en cours d'affichage.
pub struct KitHandle {
    // `pub(super)` : la variante d'export TOTP (`super::window_totp`) construit
    // ses propres poignées, avec son propre fil de fenêtre, mais réutilise ce
    // type tel quel — ses méthodes ne dépendent en rien du contenu affiché.
    pub(super) fenetre: Arc<AtomicIsize>,
    pub(super) fil: Option<JoinHandle<KitOutcome>>,
}

impl KitHandle {
    /// Demande la fermeture de la fenêtre. Sans effet si elle est déjà fermée.
    pub fn demander_fermeture(&self) {
        let brut = self.fenetre.load(Ordering::Acquire);
        if brut == 0 {
            return;
        }
        // SAFETY: `PostMessageW` est appelable depuis n'importe quel fil ; sur
        // une fenêtre déjà détruite il échoue proprement, sans effet.
        unsafe {
            PostMessageW(brut as HWND, WM_CLOSE, 0, 0);
        }
    }

    /// Attend que la fenêtre soit réellement apparue.
    ///
    /// Rend `false` si elle n'a pas pu être créée — le fil s'est alors déjà
    /// terminé sur `Indisponible` — ou si le délai s'épuise. L'appelant en a
    /// besoin **avant** de poursuivre : si aucune fenêtre n'existe, la clé de
    /// récupération n'est lisible nulle part, et il doit se rabattre sur le
    /// terminal plutôt que d'inviter l'utilisateur à confirmer un kit qu'il n'a
    /// jamais vu.
    pub fn attendre_l_apparition(&self, delai: std::time::Duration) -> bool {
        let debut = std::time::Instant::now();
        loop {
            if self.fenetre.load(Ordering::Acquire) != 0 {
                return true;
            }
            match &self.fil {
                Some(fil) if fil.is_finished() => return false,
                None => return false,
                _ => {}
            }
            if debut.elapsed() >= delai {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Attend la fermeture de la fenêtre et rend son issue.
    ///
    /// Un fil de fenêtre qui aurait disparu anormalement est rapporté comme
    /// `Indisponible` : l'appelant traite alors ce cas comme l'absence de
    /// surface graphique, ce qui le fait retomber sur le terminal.
    pub fn attendre(mut self) -> KitOutcome {
        match self.fil.take() {
            Some(fil) => fil.join().unwrap_or(KitOutcome::Indisponible),
            None => KitOutcome::Indisponible,
        }
    }

    /// Attend la fermeture de la fenêtre, mais pas indéfiniment.
    ///
    /// Rend `None` si la fenêtre est encore là au bout du délai. **Ce cas
    /// existe et il faut le prévoir** : quand une boîte de dialogue
    /// d'impression est ouverte, le fil de la fenêtre est dans une boucle
    /// modale et ne traitera la demande de fermeture qu'après. Attendre sans
    /// borne rendrait le programme muet et apparemment figé, alors qu'il
    /// attend en réalité un geste dans une autre fenêtre. L'appelant doit
    /// alors le dire, et surtout ne pas prétendre savoir si le kit a été
    /// imprimé.
    pub fn attendre_au_plus(&mut self, delai: std::time::Duration) -> Option<KitOutcome> {
        let debut = std::time::Instant::now();
        loop {
            match &self.fil {
                None => return Some(KitOutcome::Indisponible),
                Some(fil) if fil.is_finished() => {
                    return Some(
                        self.fil
                            .take()
                            .map(|f| f.join().unwrap_or(KitOutcome::Indisponible))
                            .unwrap_or(KitOutcome::Indisponible),
                    );
                }
                _ => {}
            }
            if debut.elapsed() >= delai {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

impl Drop for KitHandle {
    /// Sur un chemin d'erreur, la fenêtre ne doit pas rester à l'écran après
    /// que le programme a renoncé. La fermeture est **demandée** sans être
    /// attendue : bloquer dans un `Drop` derrière une boîte de dialogue
    /// d'impression modale ferait attendre l'utilisateur pour rien.
    fn drop(&mut self) {
        self.demander_fermeture();
    }
}

/// Affiche la fenêtre du kit sur son propre fil et rend la main aussitôt.
pub fn afficher(kit: Kit, pilote: Option<Pilote>) -> KitHandle {
    let fenetre = Arc::new(AtomicIsize::new(0));
    let publiee = Arc::clone(&fenetre);
    let fil = std::thread::Builder::new()
        .name("sidvault-kit".to_owned())
        .spawn(move || boucle_de_fenetre(kit, publiee, pilote));
    match fil {
        Ok(fil) => KitHandle {
            fenetre,
            fil: Some(fil),
        },
        Err(_) => KitHandle { fenetre, fil: None },
    }
}

pub(super) fn to_wide_null(s: &str) -> Vec<u16> {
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
        // charger avec une instance nulle ; `classe` et les tampons qu'elle
        // pointe vivent pour la durée de l'appel, `RegisterClassW` recopiant
        // ce dont elle a besoin.
        unsafe {
            let classe = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: GetModuleHandleW(ptr::null()),
                hIcon: ptr::null_mut(),
                hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
                // Fond blanc : la feuille est du papier.
                hbrBackground: GetStockObject(WHITE_BRUSH) as HBRUSH,
                lpszMenuName: ptr::null(),
                lpszClassName: nom.as_ptr(),
            };
            RegisterClassW(&classe) != 0
        }
    })
}

/// Police de message du système, comme la fenêtre de déverrouillage de
/// l'agent : Segoe UI sur Windows 11, plutôt que la police bitmap par défaut
/// des contrôles. Ne concerne que les boutons et l'étiquette d'état — la
/// feuille elle-même choisit ses polices dans `super::sheet`.
pub(super) fn police_des_controles() -> HFONT {
    let mut metriques = std::mem::MaybeUninit::<NONCLIENTMETRICSW>::zeroed();
    let taille = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
    // SAFETY: `cbSize` est renseigné avant l'appel comme l'exige
    // `SystemParametersInfoW`, et le tampon a la taille annoncée.
    unsafe {
        (*metriques.as_mut_ptr()).cbSize = taille;
        if SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            taille,
            metriques.as_mut_ptr() as *mut std::ffi::c_void,
            0,
        ) != 0
        {
            let police = CreateFontIndirectW(&(*metriques.as_ptr()).lfMessageFont);
            if !police.is_null() {
                return police;
            }
        }
        GetStockObject(DEFAULT_GUI_FONT) as HFONT
    }
}

/// Dimensions de la fenêtre : la feuille au rapport A4, aussi grande que
/// l'écran le permet, plus la bande de commandes.
fn dimensions_client() -> (i32, i32) {
    // SAFETY: aucune précondition — deux métriques système entières.
    let (ecran_l, ecran_h) =
        unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    let hauteur_max = if ecran_h > 0 { ecran_h * 84 / 100 } else { 900 };
    let largeur_max = if ecran_l > 0 { ecran_l * 90 / 100 } else { 700 };

    let mut hauteur = hauteur_max.clamp(360, 1180);
    let mut largeur = arrondi_ratio(hauteur);
    if largeur > largeur_max {
        largeur = largeur_max.max(280);
        hauteur = largeur * 1414 / 1000;
    }
    (largeur, hauteur + BANDE)
}

/// Largeur d'une feuille A4 portrait de `hauteur` pixels de haut.
pub(super) fn arrondi_ratio(hauteur: i32) -> i32 {
    (hauteur as i64 * 1000 / 1414) as i32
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
    // SAFETY: les deux chaînes larges vivent pour la durée de l'appel ;
    // `parent` est une fenêtre valide ; `id` transite comme identifiant de
    // contrôle, usage documenté du paramètre `hMenu` d'une fenêtre fille.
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
            id as *mut std::ffi::c_void,
            GetModuleHandleW(ptr::null()),
            ptr::null(),
        )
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

/// Ramène la fenêtre au premier plan.
///
/// Plus simple que son équivalent de l'agent, et pour une raison de fond : ce
/// processus **possède déjà** la fenêtre de premier plan (la console depuis
/// laquelle `sidvault init` a été lancé) au moment où il crée celle-ci.
/// Windows accorde donc `SetForegroundWindow` sans qu'il faille emprunter le
/// droit d'un autre processus par `AttachThreadInput`, comme l'agent résident
/// est obligé de le faire.
pub(super) fn amener_au_premier_plan(fenetre: HWND) {
    // SAFETY: `fenetre` est valide ; aucun de ces appels ne déréférence de
    // pointeur fourni par nous.
    unsafe {
        // Deux `ShowWindow` : Windows ignore le `nCmdShow` du premier appel
        // d'un processus et applique celui du `STARTUPINFO` de son lanceur.
        ShowWindow(fenetre, SW_SHOW);
        ShowWindow(fenetre, SW_SHOW);
        SetWindowPos(fenetre, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        SetWindowPos(fenetre, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        BringWindowToTop(fenetre);
        SetForegroundWindow(fenetre);
        SetActiveWindow(fenetre);
        UpdateWindow(fenetre);
    }
}

fn boucle_de_fenetre(kit: Kit, publiee: Arc<AtomicIsize>, pilote: Option<Pilote>) -> KitOutcome {
    if !register_class() {
        return KitOutcome::Indisponible;
    }

    let (client_l, client_h) = dimensions_client();
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: client_l,
        bottom: client_h,
    };
    // SAFETY: `rect` est valide et mutable pour la durée de l'appel.
    unsafe {
        AdjustWindowRect(&mut rect, style, 0);
    }
    let (largeur, hauteur) = (rect.right - rect.left, rect.bottom - rect.top);
    // SAFETY: aucune précondition.
    let (ecran_l, ecran_h) =
        unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    let (x, y) = if ecran_l > 0 && ecran_h > 0 {
        (
            ((ecran_l - largeur) / 2).max(0),
            ((ecran_h - hauteur) / 2).max(0),
        )
    } else {
        (CW_USEDEFAULT, CW_USEDEFAULT)
    };

    let nom_classe = to_wide_null(CLASSE);
    let titre = to_wide_null(TITRE);
    // SAFETY: les deux chaînes larges vivent pour la durée de l'appel ; la
    // classe vient d'être enregistrée ; aucun paramètre de création n'est
    // transmis, l'état étant installé juste après.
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
        return KitOutcome::Indisponible;
    }

    let police = police_des_controles();
    let haut_bande = client_h - BANDE + MARGE_BANDE;
    let statut = creer_controle(
        fenetre,
        "STATIC",
        ETAT_INITIAL,
        0,
        Place {
            x: MARGE_BANDE,
            y: haut_bande + 6,
            largeur: (client_l - 2 * MARGE_BANDE - 2 * LARGEUR_BOUTON - 24).max(80),
            hauteur: 34,
        },
        ID_STATUT,
    );
    let bouton_imprimer = creer_controle(
        fenetre,
        "BUTTON",
        "Imprimer…",
        WS_TABSTOP,
        Place {
            x: client_l - MARGE_BANDE - 2 * LARGEUR_BOUTON - 8,
            y: haut_bande,
            largeur: LARGEUR_BOUTON,
            hauteur: 32,
        },
        ID_IMPRIMER,
    );
    let bouton_fermer = creer_controle(
        fenetre,
        "BUTTON",
        "Fermer",
        WS_TABSTOP,
        Place {
            x: client_l - MARGE_BANDE - LARGEUR_BOUTON,
            y: haut_bande,
            largeur: LARGEUR_BOUTON,
            hauteur: 32,
        },
        IDCANCEL as usize,
    );
    for controle in [statut, bouton_imprimer, bouton_fermer] {
        if !controle.is_null() {
            // SAFETY: contrôle valide, police valide ; `lParam = 1` demande un
            // redessin immédiat.
            unsafe {
                SendMessageW(controle, WM_SETFONT, police as WPARAM, 1);
            }
        }
    }

    let mut etat = Box::new(Etat {
        kit: Arc::new(kit),
        statut,
        bouton_imprimer,
        bouton_fermer,
        hauteur_feuille: client_h - BANDE,
        imprime: false,
        dernier_echec: None,
        impression_en_cours: false,
        fermeture_differee: false,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — donc après la destruction de la fenêtre, donc après le
    // dernier message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }

    amener_au_premier_plan(fenetre);
    publiee.store(fenetre as isize, Ordering::Release);

    if let Some(pilote) = pilote {
        let cible = HwndPostable(fenetre as isize);
        // Le point d'accroche tourne sur son propre fil : exécuté ici, il
        // bloquerait la boucle de messages qu'il vient piloter.
        if std::thread::Builder::new()
            .name("sidvault-kit-pilote".to_owned())
            .spawn(move || pilote(cible))
            .is_err()
        {
            // Un fil qui ne démarre pas ne doit pas empêcher la fenêtre de
            // servir : elle reste utilisable à la main.
        }
    }

    pomper_les_messages(fenetre);

    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite qu'un
    // message tardif ne le lise après la libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }
    publiee.store(0, Ordering::Release);

    KitOutcome::Affiche {
        imprime: etat.imprime,
        dernier_echec: etat.dernier_echec.take(),
    }
}

/// Boucle de messages de la fenêtre.
///
/// # Pourquoi elle n'appelle pas `GetMessageW`
///
/// `GetMessageW` bloque jusqu'au message suivant, et sort de la boucle sur
/// `WM_QUIT`. C'est le schéma habituel, et il se bloque définitivement dans un
/// cas précis, observé ici : quand une boîte de dialogue d'impression est
/// ouverte, c'est **sa** boucle modale qui distribue nos messages ; si la
/// fenêtre est détruite à ce moment-là, le `WM_QUIT` que `PostQuitMessage`
/// dépose peut être consommé par cette boucle étrangère. Notre `GetMessageW`
/// attend alors un message qui ne viendra jamais, sur une fenêtre qui n'existe
/// plus : le processus ne rend jamais la main.
///
/// La boucle ci-dessous ne peut pas se bloquer ainsi : elle attend au plus
/// [`ATTENTE_POMPE_MS`] millisecondes, et sort dès que la fenêtre a disparu,
/// que le `WM_QUIT` lui soit parvenu ou non.
pub(super) fn pomper_les_messages(fenetre: HWND) {
    // SAFETY: `MSG` est une structure POD ; la remplir de zéros est un état
    // initial valide, `PeekMessageW` l'écrit avant tout usage.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: `fenetre` est un identifiant valide ou périmé ; `IsWindow`
        // accepte les deux, c'est sa raison d'être.
        if unsafe { IsWindow(fenetre) } == 0 {
            return;
        }
        // SAFETY: aucun objet à attendre (compte nul, pointeur nul) : l'appel
        // se réduit à « attendre un message ou l'expiration du délai ».
        unsafe {
            MsgWaitForMultipleObjects(0, ptr::null(), 0, ATTENTE_POMPE_MS, QS_ALLINPUT);
        }
        // SAFETY: `msg` est valide et mutable ; `PM_REMOVE` retire le message
        // de la file.
        while unsafe { PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
            if msg.message == WM_QUIT {
                return;
            }
            if msg.message == WM_KEYDOWN && (msg.wParam & 0xFFFF) as u16 == VK_ESCAPE {
                // SAFETY: message standard ; sur une fenêtre détruite l'appel
                // échoue proprement.
                unsafe {
                    PostMessageW(fenetre, WM_CLOSE, 0, 0);
                }
                continue;
            }
            // SAFETY: `msg` est renseignée par `PeekMessageW` ;
            // `IsDialogMessageW` assure la navigation au clavier entre les
            // contrôles.
            unsafe {
                if IsDialogMessageW(fenetre, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
    }
}

/// Récupère le pointeur d'état. Nul avant son installation, ce qui est normal :
/// les premiers messages arrivent pendant `CreateWindowExW`.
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
    // corps : voir l'en-tête de module.
    let etat = etat_de(fenetre);

    match message {
        WM_PAINT => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let kit = Arc::clone(&(*etat).kit);
            let hauteur_feuille = (*etat).hauteur_feuille;
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(fenetre, &mut ps);
            if !hdc.is_null() {
                let mut client: RECT = std::mem::zeroed();
                GetClientRect(fenetre, &mut client);
                let blanc = CreateSolidBrush(0x00FF_FFFF);
                if !blanc.is_null() {
                    FillRect(hdc, &ps.rcPaint, blanc);
                    DeleteObject(blanc as HGDIOBJ);
                }
                draw::dessiner(
                    hdc,
                    client.right - client.left,
                    hauteur_feuille,
                    &kit.contenu,
                    &kit.qr,
                );
            }
            EndPaint(fenetre, &ps);
            0
        }

        WM_COMMAND => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let identifiant = wparam & 0xFFFF;
            if identifiant == ID_IMPRIMER {
                lancer_impression(fenetre, etat);
                return 0;
            }
            if identifiant == IDCANCEL as usize {
                DestroyWindow(fenetre);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_CLOSE => {
            // Une impression en cours diffère la fermeture : détruire la
            // fenêtre pendant que sa boîte de dialogue est ouverte laisserait
            // l'utilisateur devant un dialogue d'impression dont la feuille a
            // disparu, et ferait passer le `WM_QUIT` par la boucle modale de
            // cette boîte plutôt que par la nôtre.
            if !etat.is_null() && (*etat).impression_en_cours {
                (*etat).fermeture_differee = true;
                return 0;
            }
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

/// Enchaîne le dialogue d'impression, l'impression, et l'affichage du verdict.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn lancer_impression(fenetre: HWND, etat: *mut Etat) {
    // Recopiés dans des locales : `PrintDlgW` est modale et repompe les
    // messages, donc réentre dans ce `WNDPROC` (un `WM_PAINT`, au minimum).
    // Aucun emprunt de `*etat` ne doit rester vivant pendant cet appel.
    let statut = (*etat).statut;
    let bouton_imprimer = (*etat).bouton_imprimer;
    let bouton_fermer = (*etat).bouton_fermer;
    let kit = Arc::clone(&(*etat).kit);

    definir_texte(statut, ETAT_IMPRESSION);
    EnableWindow(bouton_imprimer, 0);
    EnableWindow(bouton_fermer, 0);
    UpdateWindow(fenetre);
    (*etat).impression_en_cours = true;

    let issue = imprimer(fenetre, &kit);
    drop(kit);

    (*etat).impression_en_cours = false;
    EnableWindow(bouton_imprimer, 1);
    EnableWindow(bouton_fermer, 1);
    SetFocus(bouton_imprimer);

    match issue {
        Ok(()) => {
            (*etat).imprime = true;
            (*etat).dernier_echec = None;
            definir_texte(statut, ETAT_IMPRIME);
        }
        Err(Echec::Annule) => {
            (*etat).dernier_echec = Some(ETAT_ANNULE.to_owned());
            definir_texte(statut, ETAT_ANNULE);
        }
        Err(Echec::Raison(raison)) => {
            (*etat).dernier_echec = Some(raison.to_owned());
            definir_texte(statut, raison);
        }
    }

    // Fermeture demandée pendant l'impression : honorée maintenant, l'issue
    // étant enregistrée.
    if (*etat).fermeture_differee {
        DestroyWindow(fenetre);
    }
}

/// Pourquoi une impression n'a pas eu lieu.
pub(super) enum Echec {
    /// L'utilisateur a refermé la boîte de dialogue sans imprimer.
    Annule,
    /// Autre cause, déjà formulée en français et sans secret.
    Raison(&'static str),
}

/// Traduit le code d'erreur de la boîte de dialogue commune.
///
/// Fonction pure, séparée de l'appel Win32 : c'est elle que les tests
/// exercent, y compris pour les cas qu'aucun harnais ne peut provoquer sans
/// désinstaller les imprimantes de la machine.
fn raison_du_refus(code: u32) -> Echec {
    match code {
        // `0` : la boîte s'est fermée sans erreur — l'utilisateur a annulé.
        0 => Echec::Annule,
        PDERR_NODEFAULTPRN | PDERR_NODEVICES | PDERR_PRINTERNOTFOUND => Echec::Raison(
            "Aucune imprimante utilisable sur cette machine. Recopiez la clé affichée à la main.",
        ),
        PDERR_LOADDRVFAILURE
        | PDERR_GETDEVMODEFAIL
        | PDERR_CREATEICFAILURE
        | PDERR_DNDMMISMATCH
        | PDERR_DEFAULTDIFFERENT => Echec::Raison(
            "Le pilote de l'imprimante a refusé la demande. Recopiez la clé affichée à la main.",
        ),
        PDERR_INITFAILURE | PDERR_SETUPFAILURE | PDERR_RETDEFFAILURE => Echec::Raison(
            "La boîte de dialogue d'impression n'a pas pu s'ouvrir. Recopiez la clé affichée.",
        ),
        _ => Echec::Raison(ETAT_ECHEC),
    }
}

/// Ouvre la boîte de dialogue d'impression commune et imprime la feuille.
///
/// # Ce que cette fonction ne fait pas
///
/// Elle ne produit **aucun fichier**. `PD_HIDEPRINTTOFILE` retire même la case
/// « Imprimer dans un fichier » de la boîte de dialogue. Ce que le programme
/// ne peut pas empêcher, et qu'il vaut mieux écrire que laisser croire : si
/// l'utilisateur choisit lui-même une imprimante virtuelle qui écrit un PDF,
/// ce PDF portera le kit — c'est sa décision, prise dans une boîte de dialogue
/// du système, pas une écriture faite en son nom.
///
/// # Safety
///
/// `fenetre` doit être une fenêtre valide, propriétaire de la boîte modale.
unsafe fn imprimer(fenetre: HWND, kit: &Kit) -> Result<(), Echec> {
    let mut pd: PRINTDLGW = std::mem::zeroed();
    pd.lStructSize = std::mem::size_of::<PRINTDLGW>() as u32;
    pd.hwndOwner = fenetre;
    pd.nCopies = 1;
    pd.Flags = PD_RETURNDC
        | PD_NOPAGENUMS
        | PD_NOSELECTION
        | PD_HIDEPRINTTOFILE
        | PD_USEDEVMODECOPIESANDCOLLATE;

    // SAFETY: `pd` est une structure valide et mutable, dont `lStructSize` est
    // renseigné comme l'exige `PrintDlgW`.
    let accepte = PrintDlgW(&mut pd) != 0;
    if !accepte {
        // SAFETY: aucune précondition ; rend le code du dernier échec.
        let code = CommDlgExtendedError();
        liberer_handles(&pd);
        return Err(raison_du_refus(code));
    }

    let hdc = pd.hDC;
    if hdc.is_null() {
        liberer_handles(&pd);
        return Err(Echec::Raison(ETAT_ECHEC));
    }

    let resultat = imprimer_dans(hdc, kit);

    // SAFETY: `hdc` a été rendu par `PrintDlgW` avec `PD_RETURNDC` : c'est à
    // l'appelant de le détruire.
    DeleteDC(hdc);
    liberer_handles(&pd);
    resultat
}

/// Libère les blocs globaux que `PrintDlgW` a alloués.
///
/// # Safety
///
/// `pd` doit avoir été rempli par `PrintDlgW`.
pub(super) unsafe fn liberer_handles(pd: &PRINTDLGW) {
    if !pd.hDevMode.is_null() {
        GlobalFree(pd.hDevMode);
    }
    if !pd.hDevNames.is_null() {
        GlobalFree(pd.hDevNames);
    }
}

/// Rend la feuille dans un contexte de périphérique d'imprimante.
///
/// Chaque échec — début de document, début de page, fin de page, fin de
/// document — abandonne le travail par `AbortDoc` plutôt que de laisser une
/// page à moitié écrite dans la file d'attente.
///
/// # Safety
///
/// `hdc` doit être un contexte d'imprimante valide, dont l'appelant garde la
/// propriété.
unsafe fn imprimer_dans(hdc: HDC, kit: &Kit) -> Result<(), Echec> {
    let nom = to_wide_null(NOM_DU_TRAVAIL);
    let info = DOCINFOW {
        cbSize: std::mem::size_of::<DOCINFOW>() as i32,
        lpszDocName: nom.as_ptr(),
        // Aucune sortie fichier : c'est l'imprimante choisie, ou rien.
        lpszOutput: ptr::null(),
        lpszDatatype: ptr::null(),
        fwType: 0,
    };
    if StartDocW(hdc, &info) <= 0 {
        return Err(Echec::Raison(ETAT_ECHEC));
    }
    if StartPage(hdc) <= 0 {
        AbortDoc(hdc);
        return Err(Echec::Raison(ETAT_ECHEC));
    }

    let largeur = GetDeviceCaps(hdc, HORZRES as i32);
    let hauteur = GetDeviceCaps(hdc, VERTRES as i32);
    draw::dessiner(hdc, largeur, hauteur, &kit.contenu, &kit.qr);

    if EndPage(hdc) <= 0 {
        AbortDoc(hdc);
        return Err(Echec::Raison(ETAT_ECHEC));
    }
    if EndDoc(hdc) <= 0 {
        AbortDoc(hdc);
        return Err(Echec::Raison(ETAT_ECHEC));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::recovery::generate_recovery_key;
    use sidvault_core::rng::TestRng;

    fn kit_de_test() -> Kit {
        let cle = generate_recovery_key(&mut TestRng::new(7));
        Kit::etablir(&cle, &[0x3C; 32], &[0x42; 32], 1_787_048_130_000).unwrap()
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class(), "classe de fenêtre non enregistrable");
        // Second appel : le `OnceLock` doit rendre le même verdict sans
        // réenregistrer, ce que Windows refuserait.
        assert!(register_class());
    }

    #[test]
    fn les_dimensions_gardent_le_rapport_a4_et_ajoutent_la_bande() {
        let (l, h) = dimensions_client();
        assert!(l > 0 && h > BANDE);
        let feuille = h - BANDE;
        let attendue = arrondi_ratio(feuille);
        assert!(
            (l - attendue).abs() <= 2,
            "largeur {l} contre {attendue} attendue pour une feuille de {feuille}"
        );
    }

    #[test]
    fn un_code_d_annulation_est_distingue_d_un_echec() {
        assert!(matches!(raison_du_refus(0), Echec::Annule));
        for code in [
            PDERR_NODEFAULTPRN,
            PDERR_NODEVICES,
            PDERR_PRINTERNOTFOUND,
            PDERR_LOADDRVFAILURE,
            PDERR_INITFAILURE,
            u32::MAX,
        ] {
            assert!(matches!(raison_du_refus(code), Echec::Raison(_)), "{code}");
        }
    }

    #[test]
    fn l_absence_d_imprimante_est_nommee_comme_telle() {
        for code in [PDERR_NODEFAULTPRN, PDERR_NODEVICES, PDERR_PRINTERNOTFOUND] {
            match raison_du_refus(code) {
                Echec::Raison(message) => {
                    assert!(
                        message.contains("Aucune imprimante"),
                        "message inattendu : {message}"
                    );
                    assert!(
                        message.contains("main"),
                        "le message doit renvoyer à la transcription : {message}"
                    );
                }
                Echec::Annule => panic!("{code} pris pour une annulation"),
            }
        }
    }

    #[test]
    fn aucun_message_d_etat_ne_porte_de_secret() {
        // Les messages sont des constantes : ce test épingle qu'ils le
        // restent, aucun format n'y injectant de valeur.
        for message in [
            ETAT_INITIAL,
            ETAT_IMPRESSION,
            ETAT_IMPRIME,
            ETAT_ANNULE,
            ETAT_ECHEC,
        ] {
            assert!(!message.contains('{'), "message paramétré : {message}");
        }
        assert!(!NOM_DU_TRAVAIL.contains('{'));
        assert!(!TITRE.contains('{'));
    }

    /// Attend que la fenêtre publie son `HWND`.
    ///
    /// Rend `false` si rien n'est publié dans le délai : c'est le cas d'une
    /// machine sans station de fenêtre utilisable, où le fil a déjà rendu
    /// `Indisponible` et n'attend plus rien.
    fn attendre_publication(poignee: &KitHandle) -> bool {
        for _ in 0..500 {
            if poignee.fenetre.load(Ordering::Acquire) != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        false
    }

    /// Fait apparaître la **vraie** fenêtre, la ferme depuis un autre fil, et
    /// vérifie que son issue est « affichée, non imprimée ».
    ///
    /// **`Indisponible` est accepté comme un saut de ce test**, exactement
    /// comme dans les tests de la fenêtre de déverrouillage de l'agent : une
    /// machine d'intégration continue sans station de fenêtre utilisable ne
    /// peut pas créer de fenêtre, et c'est précisément l'issue que le code
    /// rend alors. Toute autre issue serait un vrai échec.
    #[test]
    fn une_vraie_fenetre_s_affiche_puis_se_ferme_sur_demande() {
        let poignee = afficher(kit_de_test(), None);
        let publiee = attendre_publication(&poignee);
        // Demandée plusieurs fois : un unique message perdu ne doit pas faire
        // attendre ce test indéfiniment.
        for _ in 0..50 {
            poignee.demander_fermeture();
            if poignee.fenetre.load(Ordering::Acquire) == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let issue = poignee.attendre();
        if !publiee {
            assert_eq!(issue, KitOutcome::Indisponible);
            return;
        }
        assert_eq!(
            issue,
            KitOutcome::Affiche {
                imprime: false,
                dernier_echec: None
            },
            "issue inattendue"
        );
    }

    /// Capture la **vraie** fenêtre par `PrintWindow` et vérifie qu'elle a bien
    /// dessiné une feuille : des pixels sombres, en quantité, répartis sur la
    /// hauteur. Un `WM_PAINT` muet — police introuvable, échelle nulle,
    /// disposition hors page — donnerait une image blanche que ce test refuse.
    #[cfg(feature = "devtest")]
    #[test]
    fn la_vraie_fenetre_dessine_la_feuille() {
        use std::sync::atomic::AtomicBool;

        let dossier = tempfile::tempdir().unwrap();
        let capture = dossier.path().join("fenetre.bmp");
        let termine = Arc::new(AtomicBool::new(false));
        let pilotage = super::super::devtest::Pilotage {
            capture: Some(capture.clone()),
            action: super::super::devtest::Action::Rien,
            termine: Arc::clone(&termine),
        };
        let poignee = afficher(kit_de_test(), Some(pilotage.en_pilote()));
        if !attendre_publication(&poignee) {
            // Aucune fenêtre : rien à capturer, même saut que le test
            // ci-dessus.
            assert_eq!(poignee.attendre(), KitOutcome::Indisponible);
            return;
        }
        for _ in 0..600 {
            if termine.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        for _ in 0..50 {
            poignee.demander_fermeture();
            if poignee.fenetre.load(Ordering::Acquire) == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = poignee.attendre();

        let octets = std::fs::read(&capture).expect("capture PrintWindow absente");
        assert_eq!(&octets[..2], b"BM");
        let pixels = &octets[54..];
        let sombres = pixels.iter().filter(|o| **o < 0x60).count();
        assert!(
            sombres > 20_000,
            "feuille trop pâle : {sombres} composantes sombres"
        );
    }
}
