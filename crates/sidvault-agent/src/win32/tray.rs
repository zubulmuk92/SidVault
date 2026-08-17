//! Icône de barre système, en Win32 brut (`docs/design.md` §7.1).
//!
//! `Shell_NotifyIconW` et un menu contextuel `user32`, rien d'autre : aucune
//! bibliothèque d'interface tierce, et surtout rien qui linke un moteur de
//! rendu web — ce que la classe de confiance de l'agent interdirait
//! (`docs/design.md` §5.2 point 3).
//!
//! # La fenêtre n'est pas une fenêtre « message-only », et c'est essentiel
//!
//! Une icône de barre système a besoin d'une fenêtre pour recevoir ses
//! rappels. Le réflexe est d'en créer une avec `HWND_MESSAGE` comme parent,
//! qui n'apparaît nulle part et coûte le minimum. **Ce serait un défaut** :
//! Windows diffuse `TaskbarCreated` par `PostMessage(HWND_BROADCAST, …)` quand
//! l'Explorateur redémarre, et une fenêtre `HWND_MESSAGE` ne reçoit pas les
//! messages diffusés. L'icône ne reviendrait donc jamais après un redémarrage
//! de l'Explorateur — exactement le défaut visible que ce module doit éviter.
//!
//! La fenêtre est donc une fenêtre de premier niveau ordinaire, simplement
//! **jamais affichée** : aucun `ShowWindow`, et `WS_EX_TOOLWINDOW` pour qu'elle
//! ne figure ni dans la barre des tâches ni dans le sélecteur de fenêtres même
//! si un jour quelque chose l'affichait par erreur.
//!
//! # Ce que l'icône ne fait jamais
//!
//! Elle ne bloque pas le serveur de pipe : sa boucle de messages vit sur un
//! thread système dédié, et tout ce qu'elle demande au runtime asynchrone est
//! envoyé sans attente (`crate::tray`). Et le serveur de pipe ne la bloque pas
//! davantage : les changements d'état lui arrivent par `PostMessageW`, qui rend
//! la main immédiatement à l'émetteur, même si la boucle est occupée à afficher
//! un menu.
//!
//! # Retrait de l'icône, y compris sur les chemins brutaux
//!
//! Une icône orpheline — un emplacement occupé dans la zone de notification
//! dont le processus a disparu — est un défaut visible que l'utilisateur ne
//! peut pas réparer autrement qu'en survolant la zone. Elle est donc retirée
//! sur **quatre** chemins :
//!
//! 1. `WM_DESTROY`, c'est-à-dire toute fermeture ordinaire de la fenêtre ;
//! 2. la sortie de [`run`], qui retire à nouveau — l'opération est idempotente
//!    et coûte un appel raté ;
//! 3. `WM_ENDSESSION`, à la fermeture de session ;
//! 4. un gestionnaire de `SetConsoleCtrlHandler`, qui couvre le `Ctrl+C` et la
//!    fermeture de la console quand l'agent a été lancé depuis un terminal —
//!    le seul chemin d'arrêt brutal que ce binaire possède, et celui où aucune
//!    destruction de fenêtre n'a lieu.
//!
//! Ce qui reste non couvert, et l'est par nature : un `TerminateProcess`. La
//! zone de notification s'en aperçoit d'elle-même au premier survol.
//!
//! # Mise à l'échelle
//!
//! Même choix que la fenêtre de déverrouillage : le processus n'est pas déclaré
//! conscient du PPP. La taille de l'icône est demandée à `SM_CXSMICON`, et les
//! `.ico` embarqués portent cinq tailles (16 à 48) pour que Windows en trouve
//! une proche plutôt que d'agrandir la plus petite.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_NOSOUND, NIIF_WARNING,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW, PostMessageW, PostQuitMessage,
    RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW,
    TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, GWLP_USERDATA, IDC_ARROW, LR_DEFAULTCOLOR,
    MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, SM_CXSMICON, SM_CYSMICON, TPM_LEFTALIGN,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION,
    WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_EX_TOOLWINDOW, WS_OVERLAPPED,
};

use sidvault_proto::VaultState;

use crate::journal;
use crate::tray::{TrayActions, TrayCommand, TrayLink, TrayNotice};

use super::to_wide_null;

/// Nom de classe de fenêtre, propre à l'agent.
const CLASSE: &str = "SidVaultIconeBarreSysteme";

/// Identifiant de l'icône dans la zone de notification. Une seule icône, donc
/// une seule valeur, mais elle doit être stable entre les appels : c'est le
/// couple `(HWND, uID)` qui identifie l'icône pour Windows.
const ID_ICONE: u32 = 1;

/// Rappel de l'icône (clic, survol). `WM_APP + 2` : `WM_APP + 1` est déjà pris
/// par la fenêtre de déverrouillage, et bien que les messages soient propres à
/// chaque fenêtre, deux valeurs distinctes évitent toute confusion en lecture.
const WM_SIDVAULT_ICONE: u32 = WM_APP + 2;

/// Nouvel état de coffre poussé depuis le runtime asynchrone. `wParam` porte le
/// code de [`code_etat`].
const WM_SIDVAULT_ETAT: u32 = WM_APP + 3;

/// Identifiants des entrées de menu. Au-delà de la plage des identifiants de
/// contrôle de la fenêtre de déverrouillage, sans nécessité mais sans coût.
const ID_MENU_DEVERROUILLER: usize = 0x200;
const ID_MENU_VERROUILLER: usize = 0x201;
const ID_MENU_FENETRE: usize = 0x202;
const ID_MENU_QUITTER: usize = 0x203;

/// Minuterie de réessai d'ajout de l'icône.
const ID_MINUTERIE_AJOUT: usize = 1;
const PERIODE_REESSAI_MS: u32 = 2_000;

/// Nombre maximal de réessais d'ajout, soit une minute.
///
/// **Pourquoi réessayer du tout.** L'agent démarre par un raccourci du dossier
/// Démarrage, donc potentiellement avant que l'Explorateur n'ait construit sa
/// zone de notification : le premier `NIM_ADD` échoue alors, et
/// `TaskbarCreated` n'est pas diffusé puisque l'Explorateur ne *redémarre* pas,
/// il démarre. Sans réessai, l'agent tournerait sans icône jusqu'à la fin de la
/// session.
const MAX_REESSAIS_AJOUT: u32 = 30;

/// Icônes embarquées, dérivées de `logo.png` par
/// `crates/sidvault-agent/assets/generer-icones.ps1`.
///
/// Embarquées plutôt que converties à la compilation : un script de
/// construction qui décoderait un PNG obligerait ce crate à lier un décodeur
/// d'image pour un résultat qui ne change qu'à la main.
const ICO_VERROUILLE: &[u8] = include_bytes!("../../assets/tray-locked.ico");
const ICO_DEVERROUILLE: &[u8] = include_bytes!("../../assets/tray-unlocked.ico");

/// Fenêtre portant l'icône, pour le gestionnaire de signaux de console — seul
/// chemin de retrait qui n'a pas de `WNDPROC` sous la main.
///
/// `0` signifie « aucune icône ». Un `AtomicIsize` plutôt qu'un `Mutex` : le
/// gestionnaire de console s'exécute sur un thread que Windows crée pour
/// l'occasion, et prendre un verrou qu'un thread mourant détiendrait le
/// bloquerait jusqu'à l'expiration du délai d'arrêt.
static FENETRE_ICONE: AtomicIsize = AtomicIsize::new(0);

/// Ce dont la surface a besoin pour vivre.
pub struct TraySpec {
    /// Exécution des commandes de menu.
    pub actions: Arc<dyn TrayActions>,
    /// Point d'accroche publié à l'agent une fois la fenêtre créée.
    pub link: Arc<TrayLink>,
    /// État affiché au démarrage, avant tout événement.
    pub initial_state: VaultState,
}

/// Comment la boucle de messages a rendu la main.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayExit {
    /// Arrêt demandé — par le menu « Quitter », ou par
    /// [`TrayLink::request_quit`].
    Quit,
    /// La fenêtre s'est refermée sans qu'un arrêt ait été demandé : fermeture
    /// de session, ou destruction par un tiers.
    Closed,
    /// Rien n'a pu être créé : pas de station de fenêtre utilisable, classe
    /// refusée, icônes illisibles. **Jamais fatal** : l'agent continue sans
    /// barre système, et le dit dans son journal.
    Unavailable,
}

/// État d'une icône vivante, atteint par le `WNDPROC` via `GWLP_USERDATA`.
///
/// **Jamais emprunté durablement**, même discipline que
/// `crate::win32::unlock_window` : le `WNDPROC` est réentrant (`TrackPopupMenu`
/// pompe des messages), et un `&mut` vivant pendant ces appels serait un alias
/// mutable.
struct Etat {
    actions: Arc<dyn TrayActions>,
    etat_coffre: VaultState,
    icone_verrouille: isize,
    icone_deverrouille: isize,
    icone_ajoutee: bool,
    reessais_restants: u32,
    message_taskbar_created: u32,
    arret_demande: bool,
}

/// Enveloppe rendant un `HWND` transportable vers un autre thread, pour le seul
/// usage de `PostMessageW` — explicitement permis depuis n'importe quel thread.
#[derive(Clone, Copy)]
struct HwndPostable(isize);

// SAFETY: voir la documentation du type — usage restreint à `PostMessageW`.
unsafe impl Send for HwndPostable {}
unsafe impl Sync for HwndPostable {}

/// Code entier d'un état, pour le faire tenir dans un `WPARAM`.
///
/// Une correspondance explicite plutôt qu'un `as usize` sur la variante : les
/// discriminants de `VaultState` ne sont pas figés par le protocole, et un
/// ajout de variante ne doit pas décaler silencieusement ce qu'une icône
/// affiche.
fn code_etat(etat: VaultState) -> usize {
    match etat {
        VaultState::NoVault => 1,
        VaultState::Locked => 2,
        VaultState::SessionLocked => 3,
        VaultState::Unlocked => 4,
    }
}

/// Inverse de [`code_etat`]. `None` pour tout code inconnu — un message posté
/// par un tiers ne doit jamais changer ce que l'icône affiche.
fn etat_depuis_code(code: usize) -> Option<VaultState> {
    match code {
        1 => Some(VaultState::NoVault),
        2 => Some(VaultState::Locked),
        3 => Some(VaultState::SessionLocked),
        4 => Some(VaultState::Unlocked),
        _ => None,
    }
}

/// Infobulle de l'icône, en français, bornée par les 127 caractères que
/// `szTip` accepte.
fn infobulle(etat: VaultState) -> &'static str {
    match etat {
        VaultState::NoVault => "SidVault — aucun coffre sur cette machine",
        VaultState::Locked => "SidVault — coffre verrouillé",
        VaultState::SessionLocked => "SidVault — coffre verrouillé (session)",
        VaultState::Unlocked => "SidVault — coffre déverrouillé",
    }
}

/// Charge une icône depuis un fichier `.ico` embarqué, en choisissant l'image
/// la plus proche de `cote`.
///
/// L'analyse du répertoire est faite ici plutôt que confiée à
/// `LookupIconIdFromDirectoryEx`, dont le contrat porte sur un répertoire de
/// **ressource** (`RT_GROUP_ICON`) et non sur un fichier `.ico` chargé en
/// mémoire.
///
/// **Totale par construction** : aucune indexation, aucun `unwrap`, aucune
/// arithmétique non contrôlée. Un fichier tronqué, un compte d'entrées
/// mensonger ou un décalage hors bornes rendent `None`, jamais une panique —
/// `panic = "abort"` (`docs/design.md` §8) ferait avorter l'agent.
fn charger_icone(ico: &[u8], cote: i32) -> Option<isize> {
    let reserve = u16::from_le_bytes([*ico.first()?, *ico.get(1)?]);
    let genre = u16::from_le_bytes([*ico.get(2)?, *ico.get(3)?]);
    let compte = u16::from_le_bytes([*ico.get(4)?, *ico.get(5)?]);
    if reserve != 0 || genre != 1 || compte == 0 {
        return None;
    }

    let cote_voulu = cote.max(1) as u32;
    let mut meilleure: Option<(u32, usize, usize)> = None;
    for index in 0..compte as usize {
        let base = 6usize.checked_add(index.checked_mul(16)?)?;
        let entree = ico.get(base..base.checked_add(16)?)?;
        // Un `0` code 256 dans le format ICO.
        let largeur = match entree.first()? {
            0 => 256u32,
            autre => u32::from(*autre),
        };
        let taille = u32::from_le_bytes([
            *entree.get(8)?,
            *entree.get(9)?,
            *entree.get(10)?,
            *entree.get(11)?,
        ]) as usize;
        let decalage = u32::from_le_bytes([
            *entree.get(12)?,
            *entree.get(13)?,
            *entree.get(14)?,
            *entree.get(15)?,
        ]) as usize;
        if taille == 0 || decalage.checked_add(taille)? > ico.len() {
            continue;
        }
        // Écart en valeur absolue, en préférant la taille supérieure ou égale :
        // Windows réduit mieux qu'il n'agrandit.
        let ecart = if largeur >= cote_voulu {
            largeur - cote_voulu
        } else {
            (cote_voulu - largeur).saturating_mul(2)
        };
        if meilleure.is_none_or(|(precedent, _, _)| ecart < precedent) {
            meilleure = Some((ecart, decalage, taille));
        }
    }

    let (_, decalage, taille) = meilleure?;
    let image = ico.get(decalage..decalage.checked_add(taille)?)?;
    // SAFETY: `image` est une tranche vivante de `taille` octets, exactement la
    // longueur annoncée à l'appel. `0x00030000` est la version de format que
    // documente `CreateIconFromResourceEx` pour une image d'icône ; `TRUE`
    // (`1`) dit qu'il s'agit d'une icône et non d'un curseur.
    let icone = unsafe {
        CreateIconFromResourceEx(
            image.as_ptr(),
            taille as u32,
            1,
            0x0003_0000,
            cote,
            cote,
            LR_DEFAULTCOLOR,
        )
    };
    if icone.is_null() {
        None
    } else {
        Some(icone as isize)
    }
}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| {
        let nom = to_wide_null(CLASSE);
        // SAFETY: `GetModuleHandleW(null)` rend le module de l'exécutable
        // courant, toujours valide.
        let instance = unsafe { GetModuleHandleW(ptr::null()) };
        // SAFETY: `IDC_ARROW` est un identifiant de curseur système, à utiliser
        // avec une instance nulle comme le documente `LoadCursorW`.
        let curseur = unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) };
        let classe = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: ptr::null_mut(),
            hCursor: curseur,
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: nom.as_ptr(),
        };
        // SAFETY: `classe` et le tampon `nom` qu'elle pointe restent vivants
        // pour la durée de l'appel ; `RegisterClassW` recopie ce dont il a
        // besoin.
        let atome = unsafe { RegisterClassW(&classe) };
        if atome == 0 {
            journal::warn("impossible d'enregistrer la classe de l'icône de barre système");
            return false;
        }
        true
    })
}

/// Structure de notification minimale : de quoi désigner l'icône, et rien de
/// plus. Les champs utiles sont ajoutés par l'appelant avec leur drapeau.
fn donnees_icone(fenetre: HWND) -> NOTIFYICONDATAW {
    // SAFETY: `NOTIFYICONDATAW` est une structure POD ; la remplir de zéros est
    // l'état initial que Windows attend pour les champs non signalés par
    // `uFlags`.
    let mut donnees: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    donnees.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    donnees.hWnd = fenetre;
    donnees.uID = ID_ICONE;
    donnees
}

/// Recopie une chaîne dans un tampon `szTip` / `szInfo` de taille fixe, en
/// tronquant plutôt qu'en débordant, et toujours terminée par un zéro.
fn copier_borne(destination: &mut [u16], texte: &str) {
    let large = to_wide_null(texte);
    // Réserve la place du zéro final : `szTip` doit rester une chaîne C.
    let place = destination.len().saturating_sub(1);
    let a_copier = large.len().min(place);
    destination[..a_copier].copy_from_slice(&large[..a_copier]);
    for unite in destination.iter_mut().skip(a_copier) {
        *unite = 0;
    }
}

/// Retire l'icône. Idempotent : l'appeler sur une icône déjà retirée échoue
/// sans conséquence, et c'est ce qui permet de couvrir plusieurs chemins
/// d'arrêt sans les coordonner.
fn retirer_icone(fenetre: HWND) {
    let donnees = donnees_icone(fenetre);
    // SAFETY: `donnees` est valide pour la durée de l'appel ; `NIM_DELETE` ne
    // lit que `cbSize`, `hWnd` et `uID`.
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &donnees);
    }
}

/// Ajoute ou met à jour l'icône. `true` si Windows l'a acceptée.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn poser_icone(fenetre: HWND, etat: *mut Etat, message: u32) -> bool {
    let etat_coffre = (*etat).etat_coffre;
    let icone = if etat_coffre == VaultState::Unlocked {
        (*etat).icone_deverrouille
    } else {
        (*etat).icone_verrouille
    };

    let mut donnees = donnees_icone(fenetre);
    donnees.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    donnees.uCallbackMessage = WM_SIDVAULT_ICONE;
    donnees.hIcon = icone as *mut c_void;
    copier_borne(&mut donnees.szTip, infobulle(etat_coffre));
    Shell_NotifyIconW(message, &donnees) != 0
}

/// Affiche une bulle d'information. **Jamais un secret** : les deux chaînes
/// viennent de `crate::tray`, qui ne sait produire que des libellés fixes et
/// des chemins de fichier.
fn afficher_bulle(fenetre: HWND, titre: &str, texte: &str) {
    let mut donnees = donnees_icone(fenetre);
    donnees.uFlags = NIF_INFO;
    // `NIIF_NOSOUND` : l'agent signale un fichier manquant, il n'a pas à faire
    // sonner la machine pour cela.
    donnees.dwInfoFlags = NIIF_WARNING | NIIF_NOSOUND;
    copier_borne(&mut donnees.szInfoTitle, titre);
    copier_borne(&mut donnees.szInfo, texte);
    // SAFETY: `donnees` est valide pour la durée de l'appel, et ses deux
    // tampons de texte sont terminés par un zéro (`copier_borne`).
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &donnees);
    }
}

/// Gestionnaire de signaux de console : retire l'icône avant que le processus
/// ne disparaisse, puis laisse le traitement par défaut opérer.
///
/// # Safety
///
/// Appelé par Windows sur un thread qu'il crée pour l'occasion. Ce corps ne
/// prend aucun verrou, n'alloue rien et ne journalise rien : il lit un entier
/// atomique et fait un appel Win32.
unsafe extern "system" fn gestionnaire_console(genre: u32) -> BOOL {
    if matches!(
        genre,
        CTRL_C_EVENT
            | CTRL_BREAK_EVENT
            | CTRL_CLOSE_EVENT
            | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT
    ) {
        let fenetre = FENETRE_ICONE.load(Ordering::SeqCst);
        if fenetre != 0 {
            retirer_icone(fenetre as HWND);
        }
    }
    // `FALSE` : le traitement par défaut termine le processus, ce qui est bien
    // ce qu'on veut. L'icône, elle, est déjà partie.
    0
}

/// Fait vivre l'icône jusqu'à ce qu'on lui demande de partir.
///
/// **Bloque le thread appelant** : à lancer sur un thread système dédié, jamais
/// sur un thread du runtime asynchrone.
pub fn run(spec: TraySpec) -> TrayExit {
    if !register_class() {
        return TrayExit::Unavailable;
    }

    // SAFETY: aucune précondition — deux métriques système entières.
    let cote = unsafe { GetSystemMetrics(SM_CXSMICON).max(GetSystemMetrics(SM_CYSMICON)) };
    let cote = if cote > 0 { cote } else { 16 };
    let (Some(icone_verrouille), Some(icone_deverrouille)) = (
        charger_icone(ICO_VERROUILLE, cote),
        charger_icone(ICO_DEVERROUILLE, cote),
    ) else {
        journal::warn("icônes de barre système illisibles : l'agent continue sans icône");
        return TrayExit::Unavailable;
    };

    let nom_classe = to_wide_null(CLASSE);
    let titre = to_wide_null("SidVault");
    // SAFETY: les deux chaînes larges restent vivantes pour la durée de
    // l'appel ; la classe a été enregistrée juste avant. Fenêtre de premier
    // niveau — surtout **pas** `HWND_MESSAGE`, voir la documentation du module
    // — jamais affichée, et hors du sélecteur de fenêtres.
    let fenetre = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            nom_classe.as_ptr(),
            titre.as_ptr(),
            WS_OVERLAPPED,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            GetModuleHandleW(ptr::null()),
            ptr::null(),
        )
    };
    if fenetre.is_null() {
        journal::warn("impossible de créer la fenêtre de l'icône de barre système");
        // SAFETY: les deux icônes ont été créées par ce processus et ne sont
        // utilisées par personne.
        unsafe {
            DestroyIcon(icone_verrouille as *mut c_void);
            DestroyIcon(icone_deverrouille as *mut c_void);
        }
        return TrayExit::Unavailable;
    }

    let nom_message = to_wide_null("TaskbarCreated");
    // SAFETY: chaîne large valide et vivante pour la durée de l'appel.
    let message_taskbar_created = unsafe { RegisterWindowMessageW(nom_message.as_ptr()) };

    let mut etat = Box::new(Etat {
        actions: Arc::clone(&spec.actions),
        etat_coffre: spec.initial_state,
        icone_verrouille,
        icone_deverrouille,
        icone_ajoutee: false,
        reessais_restants: MAX_REESSAIS_AJOUT,
        message_taskbar_created,
        arret_demande: false,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — donc après la destruction de la fenêtre, donc après le dernier
    // message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }

    FENETRE_ICONE.store(fenetre as isize, Ordering::SeqCst);
    // SAFETY: `gestionnaire_console` est une fonction `extern "system"` de la
    // signature attendue ; `1` l'ajoute à la liste des gestionnaires.
    unsafe {
        SetConsoleCtrlHandler(Some(gestionnaire_console), 1);
    }

    // SAFETY: `fenetre` est valide et `etat_ptr` est son pointeur d'état.
    let ajoutee = unsafe { poser_icone(fenetre, etat_ptr, NIM_ADD) };
    etat.icone_ajoutee = ajoutee;
    if ajoutee {
        journal::info(&format!(
            "icône de barre système en place — {}",
            infobulle(spec.initial_state)
        ));
    } else {
        // Cas normal au démarrage de session : l'Explorateur n'a pas encore
        // construit sa zone de notification.
        journal::info(
            "zone de notification pas encore prête : nouvelle tentative d'ici quelques secondes",
        );
        // SAFETY: `fenetre` est valide ; la minuterie est tuée en `WM_DESTROY`.
        unsafe {
            SetTimer(fenetre, ID_MINUTERIE_AJOUT, PERIODE_REESSAI_MS, None);
        }
    }

    let postable = HwndPostable(fenetre as isize);
    spec.link.install(
        Box::new(move |nouvel_etat| {
            // SAFETY: `PostMessageW` est appelable depuis n'importe quel
            // thread ; sur une fenêtre déjà détruite il échoue proprement.
            unsafe {
                PostMessageW(
                    postable.0 as HWND,
                    WM_SIDVAULT_ETAT,
                    code_etat(nouvel_etat),
                    0,
                );
            }
        }),
        Box::new(move || {
            // SAFETY: même raisonnement.
            unsafe {
                PostMessageW(postable.0 as HWND, WM_CLOSE, 0, 0);
            }
        }),
    );

    pomper_les_messages();

    // Second retrait, après la boucle : `WM_DESTROY` l'a déjà fait dans le cas
    // ordinaire, mais une boucle qui rend la main sur une erreur de
    // `GetMessageW` n'est jamais passée par là.
    retirer_icone(fenetre);
    FENETRE_ICONE.store(0, Ordering::SeqCst);
    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite qu'un
    // message tardif ne le lise après la libération de la boîte. Les deux
    // icônes ont été créées par ce processus et ne servent plus.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DestroyIcon(icone_verrouille as *mut c_void);
        DestroyIcon(icone_deverrouille as *mut c_void);
    }

    if etat.arret_demande {
        TrayExit::Quit
    } else {
        TrayExit::Closed
    }
}

fn pomper_les_messages() {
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
        // SAFETY: `msg` est renseignée par `GetMessageW`.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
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
    // Aucune allocation risquée, aucun `unwrap`, aucune indexation dans ce
    // corps : `panic = "abort"` (`docs/design.md` §8) transformerait la moindre
    // panique en arrêt de l'agent résident, et une panique traversant une
    // frontière `extern "system"` n'est de toute façon pas définie.
    let etat = etat_de(fenetre);

    // Message diffusé par l'Explorateur à son démarrage : il faut réajouter
    // l'icône, que l'Explorateur ait redémarré après un plantage ou qu'il
    // démarre pour la première fois de la session.
    if !etat.is_null() && message != 0 && message == (*etat).message_taskbar_created {
        (*etat).icone_ajoutee = poser_icone(fenetre, etat, NIM_ADD);
        if (*etat).icone_ajoutee {
            KillTimer(fenetre, ID_MINUTERIE_AJOUT);
            journal::info("zone de notification reconstruite : icône réinstallée");
        }
        return 0;
    }

    match message {
        WM_SIDVAULT_ICONE => {
            if etat.is_null() {
                return 0;
            }
            // Sémantique héritée (aucun `NIM_SETVERSION` n'est envoyé) :
            // `lParam` porte le message de souris, `wParam` l'identifiant de
            // l'icône.
            let evenement = (lparam as u32) & 0xFFFF;
            if matches!(evenement, WM_LBUTTONUP | WM_RBUTTONUP | WM_CONTEXTMENU) {
                // **Le clic gauche ouvre le même menu que le clic droit.**
                // Choix délibéré : les deux actions candidates pour un clic
                // gauche « direct » sont de faire surgir une invite de mot de
                // passe maître et de lancer un processus qui linke un moteur de
                // rendu web. Ni l'une ni l'autre ne doit pouvoir se produire
                // sur un clic involontaire — la première est une surface
                // d'usurpation d'invite (`docs/j2b-spec.md` §... « fatigue
                // d'invite »), la seconde démarre un processus. Un menu, lui,
                // est inerte : il montre ce qui est possible, il n'agit pas. Et
                // il rend l'ensemble des commandes découvrable à qui n'a pas
                // l'habitude d'essayer le clic droit sur une icône.
                afficher_menu(fenetre, etat);
            }
            0
        }

        WM_SIDVAULT_ETAT => {
            if etat.is_null() {
                return 0;
            }
            // Un code inconnu est ignoré : rien de ce que l'icône affiche ne
            // doit dépendre d'un message qu'un tiers aurait posté.
            if let Some(nouvel_etat) = etat_depuis_code(wparam) {
                if nouvel_etat != (*etat).etat_coffre {
                    (*etat).etat_coffre = nouvel_etat;
                    if (*etat).icone_ajoutee {
                        poser_icone(fenetre, etat, NIM_MODIFY);
                        // Journalisé parce que c'est la seule trace vérifiable
                        // que l'icône suit réellement l'état : personne ne peut
                        // relire une infobulle depuis un autre processus, et un
                        // dessin qui ne changerait plus passerait inaperçu.
                        journal::info(&format!(
                            "icône de barre système mise à jour — {}",
                            infobulle(nouvel_etat)
                        ));
                    }
                }
            }
            0
        }

        WM_TIMER => {
            if etat.is_null() || wparam != ID_MINUTERIE_AJOUT {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            if (*etat).icone_ajoutee || (*etat).reessais_restants == 0 {
                KillTimer(fenetre, ID_MINUTERIE_AJOUT);
                return 0;
            }
            (*etat).reessais_restants -= 1;
            if poser_icone(fenetre, etat, NIM_ADD) {
                (*etat).icone_ajoutee = true;
                KillTimer(fenetre, ID_MINUTERIE_AJOUT);
                journal::info("icône de barre système en place");
            } else if (*etat).reessais_restants == 0 {
                KillTimer(fenetre, ID_MINUTERIE_AJOUT);
                journal::warn(
                    "la zone de notification n'a jamais accepté l'icône : l'agent continue sans \
                     elle",
                );
            }
            0
        }

        WM_CLOSE => {
            if !etat.is_null() {
                (*etat).arret_demande = true;
            }
            DestroyWindow(fenetre);
            0
        }

        // Fermeture de session : retirer l'icône tant que la zone de
        // notification existe encore.
        WM_ENDSESSION => {
            retirer_icone(fenetre);
            if !etat.is_null() {
                (*etat).icone_ajoutee = false;
            }
            PostQuitMessage(0);
            0
        }

        WM_DESTROY => {
            KillTimer(fenetre, ID_MINUTERIE_AJOUT);
            retirer_icone(fenetre);
            if !etat.is_null() {
                (*etat).icone_ajoutee = false;
            }
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(fenetre, message, wparam, lparam),
    }
}

/// Ajoute une entrée au menu, grisée si elle n'a pas de sens dans l'état
/// courant.
///
/// # Safety
///
/// `menu` doit être un menu valide en cours de construction.
unsafe fn ajouter_entree(menu: *mut c_void, id: usize, libelle: &str, active: bool) {
    let large = to_wide_null(libelle);
    let drapeaux = if active {
        MF_STRING
    } else {
        MF_STRING | MF_GRAYED
    };
    AppendMenuW(menu, drapeaux, id, large.as_ptr());
}

/// Affiche le menu contextuel et exécute la commande choisie.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn afficher_menu(fenetre: HWND, etat: *mut Etat) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }

    let etat_coffre = (*etat).etat_coffre;
    // Les commandes sans effet dans l'état courant sont **grisées plutôt que
    // masquées** : un menu dont les entrées apparaissent et disparaissent
    // apprend moins qu'un menu dont on voit ce qui existe et pourquoi ce n'est
    // pas disponible.
    ajouter_entree(
        menu,
        ID_MENU_DEVERROUILLER,
        "&Déverrouiller le coffre…",
        etat_coffre.is_locked_family(),
    );
    ajouter_entree(
        menu,
        ID_MENU_VERROUILLER,
        "&Verrouiller maintenant",
        etat_coffre == VaultState::Unlocked,
    );
    AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    ajouter_entree(menu, ID_MENU_FENETRE, "&Ouvrir la fenêtre SidVault", true);
    AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    ajouter_entree(menu, ID_MENU_QUITTER, "&Quitter l'agent SidVault", true);

    let mut point = POINT { x: 0, y: 0 };
    GetCursorPos(&mut point);
    // Obligatoire, et pas décoratif : sans premier plan, un menu ouvert depuis
    // une icône de barre système ne se referme pas quand l'utilisateur clique
    // ailleurs, et reste collé à l'écran. Le `WM_NULL` posté juste après clôt
    // la boucle interne du menu, second morceau du même contrat documenté.
    SetForegroundWindow(fenetre);
    let choix = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
        point.x,
        point.y,
        0,
        fenetre,
        ptr::null(),
    );
    PostMessageW(fenetre, WM_NULL, 0, 0);
    DestroyMenu(menu);

    let commande = match choix as usize {
        ID_MENU_DEVERROUILLER => Some(TrayCommand::Unlock),
        ID_MENU_VERROUILLER => Some(TrayCommand::LockNow),
        ID_MENU_FENETRE => Some(TrayCommand::OpenDesktopWindow),
        ID_MENU_QUITTER => {
            (*etat).arret_demande = true;
            journal::info("arrêt de l'agent demandé depuis la barre système");
            DestroyWindow(fenetre);
            return;
        }
        // `0` : l'utilisateur a refermé le menu sans rien choisir.
        _ => None,
    };

    let Some(commande) = commande else { return };
    // L'`Arc` est recopié dans une locale : aucun emprunt de `*etat` ne reste
    // vivant pendant l'exécution de la commande.
    let actions = Arc::clone(&(*etat).actions);
    match actions.execute(commande) {
        TrayNotice::Silence => {}
        TrayNotice::Balloon { title, text } => afficher_bulle(fenetre, &title, &text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::Mutex;

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class(), "classe de fenêtre non enregistrable");
        // Deuxième appel : le `OnceLock` doit rendre le même verdict sans
        // réenregistrer (Windows refuserait un doublon).
        assert!(register_class());
    }

    #[test]
    fn les_deux_icones_embarquees_se_chargent() {
        for (nom, ico) in [
            ("tray-locked.ico", ICO_VERROUILLE),
            ("tray-unlocked.ico", ICO_DEVERROUILLE),
        ] {
            for cote in [16, 20, 24, 32, 48, 64, 1] {
                let icone = charger_icone(ico, cote)
                    .unwrap_or_else(|| panic!("{nom} illisible en {cote} px"));
                // SAFETY: l'icône vient d'être créée par ce processus et n'est
                // utilisée par aucune fenêtre.
                unsafe {
                    DestroyIcon(icone as *mut c_void);
                }
            }
        }
    }

    /// Les deux icônes doivent **différer** : c'est tout l'intérêt d'en avoir
    /// deux. Comparé sur les octets embarqués, seule chose qu'un test puisse
    /// affirmer sans regarder l'écran.
    #[test]
    fn l_icone_verrouillee_differe_de_l_icone_deverrouillee() {
        assert_ne!(ICO_VERROUILLE, ICO_DEVERROUILLE);
        assert!(ICO_VERROUILLE.len() > 1_000);
    }

    /// Un `.ico` malformé ne doit jamais faire paniquer l'agent : ces octets ne
    /// viennent pas d'un attaquant aujourd'hui, mais l'analyseur est écrit pour
    /// être total et c'est ce qu'on épingle.
    #[test]
    fn un_ico_malforme_rend_none_sans_paniquer() {
        let mut tronque = ICO_VERROUILLE[..40].to_vec();
        let mut compte_mensonger = ICO_VERROUILLE.to_vec();
        compte_mensonger[4] = 0xFF;
        compte_mensonger[5] = 0xFF;
        let mut decalage_hors_bornes = ICO_VERROUILLE.to_vec();
        for octet in decalage_hors_bornes.iter_mut().skip(18).take(4) {
            *octet = 0xFF;
        }

        for cas in [
            Vec::new(),
            vec![0u8],
            vec![0u8; 5],
            vec![0xFFu8; 6],
            vec![0u8; 6],
            std::mem::take(&mut tronque),
            std::mem::take(&mut compte_mensonger),
            std::mem::take(&mut decalage_hors_bornes),
        ] {
            // Certains cas peuvent légitimement réussir (un décalage encore
            // valide) ; ce qui compte est l'absence de panique, et qu'un cas
            // franchement invalide rende `None`.
            if let Some(icone) = charger_icone(&cas, 16) {
                // SAFETY: icône créée par ce processus, inutilisée.
                unsafe {
                    DestroyIcon(icone as *mut c_void);
                }
            }
        }
        assert_eq!(charger_icone(&[], 16), None);
        assert_eq!(charger_icone(&[0, 0, 1, 0, 0, 0], 16), None);
        assert_eq!(charger_icone(&[0, 0, 2, 0, 1, 0], 16), None);
    }

    #[test]
    fn les_codes_d_etat_font_un_aller_retour_et_refusent_l_inconnu() {
        for etat in VaultState::ALL {
            assert_eq!(etat_depuis_code(code_etat(etat)), Some(etat), "{etat:?}");
        }
        for code in [0usize, 5, 99, usize::MAX] {
            assert_eq!(etat_depuis_code(code), None, "code={code}");
        }
    }

    #[test]
    fn chaque_etat_a_une_infobulle_francaise_qui_tient_dans_le_tampon() {
        for etat in VaultState::ALL {
            let texte = infobulle(etat);
            assert!(texte.starts_with("SidVault"), "{texte}");
            // `szTip` accepte 128 unités UTF-16, zéro final compris.
            assert!(texte.encode_utf16().count() < 128, "{texte}");
        }
        // Verrouillé et déverrouillé doivent se lire différemment : c'est la
        // moitié textuelle de la distinction d'état.
        assert_ne!(
            infobulle(VaultState::Locked),
            infobulle(VaultState::Unlocked)
        );
    }

    #[test]
    fn une_chaine_trop_longue_est_tronquee_et_reste_terminee_par_un_zero() {
        let mut tampon = [0xFFFFu16; 8];
        copier_borne(&mut tampon, "abcdefghijklmnop");
        assert_eq!(tampon[7], 0, "le zéro final a été écrasé");
        assert_eq!(
            String::from_utf16_lossy(&tampon[..7]),
            "abcdefg",
            "troncature inattendue : {tampon:?}"
        );

        let mut court = [0xFFFFu16; 8];
        copier_borne(&mut court, "ok");
        assert_eq!(&court[..3], &[b'o' as u16, b'k' as u16, 0]);
        assert!(court[3..].iter().all(|u| *u == 0), "reliquat : {court:?}");
    }

    /// Actions feintes : n'exécutent rien, comptent ce qu'on leur demande.
    struct ActionsFeintes {
        recues: Mutex<Vec<TrayCommand>>,
    }

    impl TrayActions for ActionsFeintes {
        fn execute(&self, command: TrayCommand) -> TrayNotice {
            self.recues
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(command);
            TrayNotice::Silence
        }
    }

    /// Fait vivre la **vraie** icône, avec sa vraie fenêtre, sa vraie boucle de
    /// messages et son vrai `Shell_NotifyIconW` : deux changements d'état sont
    /// poussés depuis un autre thread, puis l'arrêt est demandé par le même
    /// chemin que le menu « Quitter ». Exerce d'un coup la création, l'ajout,
    /// la mise à jour, le point d'accroche et le démontage.
    ///
    /// **`Unavailable` est accepté comme un saut**, même raison que pour la
    /// fenêtre de déverrouillage : une machine d'intégration continue sans
    /// station de fenêtre utilisable ne peut rien créer, et c'est exactement
    /// l'issue que ce code rend dans ce cas. Toute autre issue que `Quit` est,
    /// elle, un vrai échec.
    #[test]
    fn une_vraie_icone_change_d_etat_puis_se_retire() {
        let link = Arc::new(TrayLink::default());
        let actions = Arc::new(ActionsFeintes {
            recues: Mutex::new(Vec::new()),
        });
        let vu = Arc::new(AtomicU32::new(0));

        let sonde = Arc::clone(&link);
        let sonde_vu = Arc::clone(&vu);
        let pilote = std::thread::spawn(move || {
            for _ in 0..200 {
                if sonde.push_state(VaultState::Unlocked) {
                    sonde_vu.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
            sonde.push_state(VaultState::Locked);
            std::thread::sleep(std::time::Duration::from_millis(150));
            sonde.request_quit()
        });

        let issue = run(TraySpec {
            actions: actions.clone(),
            link,
            initial_state: VaultState::Locked,
        });
        let arret_demande = pilote.join().unwrap_or(false);

        if issue == TrayExit::Unavailable {
            return;
        }
        assert!(
            vu.load(Ordering::SeqCst) > 0,
            "le point d'accroche d'état n'a jamais été publié"
        );
        assert!(arret_demande, "l'arrêt n'a pas pu être demandé");
        assert_eq!(issue, TrayExit::Quit, "issue inattendue : {issue:?}");
        assert!(
            actions
                .recues
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "aucune commande de menu n'a été choisie dans ce test"
        );
    }
}
