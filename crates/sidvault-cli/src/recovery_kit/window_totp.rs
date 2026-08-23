//! Fenêtre native de l'export TOTP, et impression multi-page par GDI.
//!
//! Variante de [`super::window`] pour `docs/totp-export-spec.md` §4.2 :
//! « le squelette (boucle de messages, bouton Imprimer, aperçu à l'écran) est
//! commun, seule la construction du contenu affiché diffère. » Ce module
//! réutilise donc directement de `super::window` tout ce qui ne dépend pas du
//! contenu affiché — `KitHandle`, `KitOutcome`, `Pilote`, `HwndPostable`,
//! `Echec`, `to_wide_null`, `police_des_controles`, `creer_controle`,
//! `definir_texte`, `amener_au_premier_plan`, `pomper_les_messages`,
//! `liberer_handles`, `arrondi_ratio` — et n'écrit en propre que ce qui en
//! dépend : la classe de fenêtre, son `WNDPROC`, la disposition des contrôles
//! (navigation de page en plus), et la boucle d'impression, qui doit
//! désormais parcourir plusieurs pages au lieu d'une seule.
//!
//! # Ce qui reste à l'écran, en toutes lettres (§6)
//!
//! L'avertissement (« ce feuillet porte N secrets... ») est une étiquette
//! **permanente** de la fenêtre, toujours visible, distincte du statut qui lui
//! change avec chaque tentative d'impression — pas une boîte de dialogue à
//! part, pas de re-saisie, exactement ce que demande la spécification.
//!
//! # Ce qui n'apparaît nulle part
//!
//! Même règle que `super::window` : aucune URI `otpauth://`, aucun secret TOTP
//! n'entre dans le titre de la fenêtre, le nom du travail d'impression, un
//! message d'état ou une erreur. Les titres d'entrées affichés sur la feuille
//! ne sont pas des secrets — ce sont les mêmes titres que `sidvault list`
//! affiche déjà en clair.

use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DeleteDC, DeleteObject, EndPaint, FillRect, GetDeviceCaps,
    GetStockObject, InvalidateRect, UpdateWindow, HBRUSH, HDC, HGDIOBJ, HORZRES, PAINTSTRUCT,
    VERTRES, WHITE_BRUSH,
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
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect,
    GetSystemMetrics, GetWindowLongPtrW, LoadCursorW, PostQuitMessage, RegisterClassW,
    SendMessageW, SetWindowLongPtrW, CW_USEDEFAULT, GWLP_USERDATA, IDCANCEL, IDC_ARROW,
    SM_CXSCREEN, SM_CYSCREEN, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_PAINT, WM_SETFONT, WNDCLASSW,
    WS_CAPTION, WS_CLIPCHILDREN, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP,
};

use super::draw;
use super::sheet::{self, ContenuTotp};
use super::window::{
    self, amener_au_premier_plan, creer_controle, definir_texte, liberer_handles,
    police_des_controles, pomper_les_messages, to_wide_null, Echec, HwndPostable, KitHandle,
    KitOutcome, Pilote, Place,
};

/// Nom de classe, distinct de celui du kit de récupération : deux `WNDPROC`
/// différents ne peuvent pas partager une classe.
const CLASSE: &str = "SidVaultFenetreExportTotp";

/// Titre de la fenêtre. Constante, comme `super::window::TITRE` : aucun
/// secret n'y entre, ni le nombre d'entrées ni un titre de compte.
const TITRE: &str = "SidVault — export TOTP";

/// Nom du travail d'impression.
const NOM_DU_TRAVAIL: &str = "SidVault - export TOTP";

const ID_PRECEDENT: usize = 201;
const ID_SUIVANT: usize = 202;
const ID_IMPRIMER: usize = 203;
const ID_STATUT: usize = 204;
const ID_PAGE: usize = 205;
const ID_AVERTISSEMENT: usize = 206;

/// Hauteur de la bande de commandes : plus haute que celle du kit de
/// récupération ([`window::BANDE`] n'est pas exposée) parce qu'elle porte
/// trois rangées — avertissement, navigation de page, impression — au lieu
/// d'une seule.
const BANDE: i32 = 136;
const MARGE_BANDE: i32 = 12;
const LARGEUR_BOUTON: i32 = 110;
const LARGEUR_BOUTON_NAV: i32 = 90;

const ETAT_INITIAL: &str = "Imprimez ce feuillet, page par page, avant de fermer cette fenêtre.";
const ETAT_IMPRESSION: &str = "Impression en cours…";
const ETAT_IMPRIME: &str = "Feuillet envoyé à l'imprimante. Vérifiez les pages avant de fermer.";
const ETAT_ANNULE: &str = "Impression annulée. Le feuillet reste affiché : réessayez si besoin.";
const ETAT_ECHEC: &str =
    "L'impression a échoué en cours de route. Le feuillet reste affiché : réessayez si besoin.";

/// État de la fenêtre, atteint par le `WNDPROC` via `GWLP_USERDATA`. Mêmes
/// invariants de réentrance que `super::window::Etat` — voir sa
/// documentation : `PrintDlgW` est modale et repompe nos messages, donc aucun
/// emprunt de `*etat` ne doit survivre à un appel qui peut réentrer.
struct Etat {
    contenu: Arc<ContenuTotp>,
    total_pages: usize,
    page_courante: usize,
    statut: HWND,
    page_label: HWND,
    bouton_precedent: HWND,
    bouton_suivant: HWND,
    bouton_imprimer: HWND,
    bouton_fermer: HWND,
    hauteur_feuille: i32,
    imprime: bool,
    dernier_echec: Option<String>,
    impression_en_cours: bool,
    fermeture_differee: bool,
}

/// Affiche la fenêtre d'export TOTP sur son propre fil et rend la main
/// aussitôt. `contenu` doit porter au moins une entrée : l'appelant
/// (`docs/totp-export-spec.md` §2 point 3) ne montre aucune fenêtre pour un
/// coffre sans TOTP, et cette fonction ne le revérifie pas — elle afficherait
/// simplement un feuillet sans aucune page, ce qui n'est pas une panique mais
/// n'a aucun sens à montrer.
pub fn afficher_export(contenu: ContenuTotp, pilote: Option<Pilote>) -> KitHandle {
    let fenetre = Arc::new(AtomicIsize::new(0));
    let publiee = Arc::clone(&fenetre);
    let fil = std::thread::Builder::new()
        .name("sidvault-export-totp".to_owned())
        .spawn(move || boucle_de_fenetre(contenu, publiee, pilote));
    match fil {
        Ok(fil) => KitHandle {
            fenetre,
            fil: Some(fil),
        },
        Err(_) => KitHandle { fenetre, fil: None },
    }
}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| {
        let nom = to_wide_null(CLASSE);
        // SAFETY: mêmes préconditions que `window::register_class`, avec sa
        // propre classe et son propre `WNDPROC`.
        unsafe {
            let classe = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: GetModuleHandleW(ptr::null()),
                hIcon: ptr::null_mut(),
                hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
                hbrBackground: GetStockObject(WHITE_BRUSH) as HBRUSH,
                lpszMenuName: ptr::null(),
                lpszClassName: nom.as_ptr(),
            };
            RegisterClassW(&classe) != 0
        }
    })
}

/// Dimensions de la zone client : la feuille au rapport A4, plus une bande de
/// commandes plus haute que celle du kit de récupération (voir [`BANDE`]).
fn dimensions_client() -> (i32, i32) {
    // SAFETY: aucune précondition — deux métriques système entières.
    let (ecran_l, ecran_h) =
        unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    let hauteur_max = if ecran_h > 0 { ecran_h * 84 / 100 } else { 900 };
    let largeur_max = if ecran_l > 0 { ecran_l * 90 / 100 } else { 700 };

    let mut hauteur = hauteur_max.clamp(360, 1180);
    let mut largeur = window::arrondi_ratio(hauteur);
    if largeur > largeur_max {
        largeur = largeur_max.max(280);
        hauteur = largeur * 1414 / 1000;
    }
    (largeur, hauteur + BANDE)
}

fn boucle_de_fenetre(
    contenu: ContenuTotp,
    publiee: Arc<AtomicIsize>,
    pilote: Option<Pilote>,
) -> KitOutcome {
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

    let total_pages = sheet::nombre_de_pages_totp(&contenu).max(1);
    let police = police_des_controles();
    let haut_bande = client_h - BANDE + MARGE_BANDE;

    let etiquette_avertissement = creer_controle(
        fenetre,
        "STATIC",
        avertissement_ligne(&contenu).as_str(),
        0,
        Place {
            x: MARGE_BANDE,
            y: haut_bande,
            largeur: (client_l - 2 * MARGE_BANDE).max(80),
            hauteur: 34,
        },
        ID_AVERTISSEMENT,
    );
    let bouton_precedent = creer_controle(
        fenetre,
        "BUTTON",
        "◀ Précédente",
        WS_TABSTOP,
        Place {
            x: MARGE_BANDE,
            y: haut_bande + 38,
            largeur: LARGEUR_BOUTON_NAV,
            hauteur: 30,
        },
        ID_PRECEDENT,
    );
    let bouton_suivant = creer_controle(
        fenetre,
        "BUTTON",
        "Suivante ▶",
        WS_TABSTOP,
        Place {
            x: MARGE_BANDE + LARGEUR_BOUTON_NAV + 8,
            y: haut_bande + 38,
            largeur: LARGEUR_BOUTON_NAV,
            hauteur: 30,
        },
        ID_SUIVANT,
    );
    let page_label = creer_controle(
        fenetre,
        "STATIC",
        &texte_page(1, total_pages),
        0,
        Place {
            x: MARGE_BANDE + 2 * (LARGEUR_BOUTON_NAV + 8) + 12,
            y: haut_bande + 44,
            largeur: 160,
            hauteur: 24,
        },
        ID_PAGE,
    );
    let haut_ligne_3 = haut_bande + 76;
    let statut = creer_controle(
        fenetre,
        "STATIC",
        ETAT_INITIAL,
        0,
        Place {
            x: MARGE_BANDE,
            y: haut_ligne_3 + 6,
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
            y: haut_ligne_3,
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
            y: haut_ligne_3,
            largeur: LARGEUR_BOUTON,
            hauteur: 32,
        },
        IDCANCEL as usize,
    );
    for controle in [
        etiquette_avertissement,
        bouton_precedent,
        bouton_suivant,
        page_label,
        statut,
        bouton_imprimer,
        bouton_fermer,
    ] {
        if !controle.is_null() {
            // SAFETY: contrôle valide, police valide ; `lParam = 1` demande un
            // redessin immédiat.
            unsafe {
                SendMessageW(controle, WM_SETFONT, police as WPARAM, 1);
            }
        }
    }

    let mut etat = Box::new(Etat {
        contenu: Arc::new(contenu),
        total_pages,
        page_courante: 0,
        statut,
        page_label,
        bouton_precedent,
        bouton_suivant,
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
        if std::thread::Builder::new()
            .name("sidvault-export-totp-pilote".to_owned())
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

/// Texte de l'avertissement §6, sur une seule ligne pour l'étiquette de
/// fenêtre — la page imprimée porte, elle, la version repliée sur deux
/// lignes que produit `sheet::ContenuTotp::etablir`.
fn avertissement_ligne(contenu: &ContenuTotp) -> String {
    contenu.avertissement.join(" ")
}

fn texte_page(numero_un_base: usize, total: usize) -> String {
    format!("Page {numero_un_base} / {total}")
}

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
    // corps : voir l'en-tête de `super::window`.
    let etat = etat_de(fenetre);

    match message {
        WM_PAINT => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let contenu = Arc::clone(&(*etat).contenu);
            let page = (*etat).page_courante;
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
                draw::dessiner_export(
                    hdc,
                    client.right - client.left,
                    hauteur_feuille,
                    &contenu,
                    page,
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
            if identifiant == ID_PRECEDENT {
                changer_de_page(fenetre, etat, -1);
                return 0;
            }
            if identifiant == ID_SUIVANT {
                changer_de_page(fenetre, etat, 1);
                return 0;
            }
            if identifiant == IDCANCEL as usize {
                DestroyWindow(fenetre);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_CLOSE => {
            // Voir `super::window::wnd_proc` : une impression en cours diffère
            // la fermeture pour la même raison.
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

/// Change de page affichée, borné à `[0, total_pages - 1]`, et redemande un
/// `WM_PAINT`.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn changer_de_page(fenetre: HWND, etat: *mut Etat, delta: i64) {
    let total = (*etat).total_pages.max(1);
    let courante = (*etat).page_courante as i64;
    let nouvelle = (courante + delta).clamp(0, total as i64 - 1);
    (*etat).page_courante = nouvelle as usize;
    definir_texte(
        (*etat).page_label,
        &texte_page(nouvelle as usize + 1, total),
    );
    // SAFETY: `fenetre` est valide ; `InvalidateRect` avec un rectangle nul
    // invalide toute la zone cliente, `TRUE` en efface le fond avant le
    // prochain `WM_PAINT`.
    InvalidateRect(fenetre, ptr::null(), 1);
}

/// Enchaîne le dialogue d'impression, l'impression de toutes les pages, et
/// l'affichage du verdict.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn lancer_impression(fenetre: HWND, etat: *mut Etat) {
    // Recopiés dans des locales pour la même raison que
    // `super::window::lancer_impression` : `PrintDlgW` est modale et repompe
    // les messages, donc réentre dans ce `WNDPROC`.
    let statut = (*etat).statut;
    let bouton_imprimer = (*etat).bouton_imprimer;
    let bouton_fermer = (*etat).bouton_fermer;
    let bouton_precedent = (*etat).bouton_precedent;
    let bouton_suivant = (*etat).bouton_suivant;
    let contenu = Arc::clone(&(*etat).contenu);
    let total_pages = (*etat).total_pages;

    definir_texte(statut, ETAT_IMPRESSION);
    EnableWindow(bouton_imprimer, 0);
    EnableWindow(bouton_fermer, 0);
    EnableWindow(bouton_precedent, 0);
    EnableWindow(bouton_suivant, 0);
    UpdateWindow(fenetre);
    (*etat).impression_en_cours = true;

    let issue = imprimer(fenetre, &contenu, total_pages);
    drop(contenu);

    (*etat).impression_en_cours = false;
    EnableWindow(bouton_imprimer, 1);
    EnableWindow(bouton_fermer, 1);
    EnableWindow(bouton_precedent, 1);
    EnableWindow(bouton_suivant, 1);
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

    if (*etat).fermeture_differee {
        DestroyWindow(fenetre);
    }
}

/// Traduit le code d'erreur de la boîte de dialogue commune, avec un
/// vocabulaire propre à ce feuillet — « le feuillet » plutôt que « la clé » :
/// il n'y a rien ici qui se recopie à la main.
fn raison_du_refus(code: u32) -> Echec {
    match code {
        0 => Echec::Annule,
        PDERR_NODEFAULTPRN | PDERR_NODEVICES | PDERR_PRINTERNOTFOUND => Echec::Raison(
            "Aucune imprimante utilisable sur cette machine. Le feuillet reste affiché à l'écran.",
        ),
        PDERR_LOADDRVFAILURE
        | PDERR_GETDEVMODEFAIL
        | PDERR_CREATEICFAILURE
        | PDERR_DNDMMISMATCH
        | PDERR_DEFAULTDIFFERENT => Echec::Raison(
            "Le pilote de l'imprimante a refusé la demande. Le feuillet reste affiché à l'écran.",
        ),
        PDERR_INITFAILURE | PDERR_SETUPFAILURE | PDERR_RETDEFFAILURE => {
            Echec::Raison("La boîte de dialogue d'impression n'a pas pu s'ouvrir.")
        }
        _ => Echec::Raison(ETAT_ECHEC),
    }
}

/// Ouvre la boîte de dialogue d'impression commune et imprime toutes les
/// pages du feuillet. Aucun fichier n'est produit — voir la note de
/// `super::window::imprimer`, qui s'applique ici à l'identique.
///
/// # Safety
///
/// `fenetre` doit être une fenêtre valide, propriétaire de la boîte modale.
unsafe fn imprimer(fenetre: HWND, contenu: &ContenuTotp, total_pages: usize) -> Result<(), Echec> {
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
        let code = CommDlgExtendedError();
        liberer_handles(&pd);
        return Err(raison_du_refus(code));
    }

    let hdc = pd.hDC;
    if hdc.is_null() {
        liberer_handles(&pd);
        return Err(Echec::Raison(ETAT_ECHEC));
    }

    let resultat = imprimer_dans(hdc, contenu, total_pages);

    // SAFETY: `hdc` a été rendu par `PrintDlgW` avec `PD_RETURNDC` : c'est à
    // l'appelant de le détruire.
    DeleteDC(hdc);
    liberer_handles(&pd);
    resultat
}

/// Rend toutes les pages du feuillet dans un contexte de périphérique
/// d'imprimante : une seule paire `StartDocW`/`EndDoc`, une paire
/// `StartPage`/`EndPage` par page — c'est le seul point où cette fenêtre
/// diffère structurellement de `super::window::imprimer_dans`, qui n'appelle
/// chacune qu'une fois.
///
/// # Safety
///
/// `hdc` doit être un contexte d'imprimante valide, dont l'appelant garde la
/// propriété.
unsafe fn imprimer_dans(hdc: HDC, contenu: &ContenuTotp, total_pages: usize) -> Result<(), Echec> {
    let nom = to_wide_null(NOM_DU_TRAVAIL);
    let info = DOCINFOW {
        cbSize: std::mem::size_of::<DOCINFOW>() as i32,
        lpszDocName: nom.as_ptr(),
        lpszOutput: ptr::null(),
        lpszDatatype: ptr::null(),
        fwType: 0,
    };
    if StartDocW(hdc, &info) <= 0 {
        return Err(Echec::Raison(ETAT_ECHEC));
    }

    let largeur = GetDeviceCaps(hdc, HORZRES as i32);
    let hauteur = GetDeviceCaps(hdc, VERTRES as i32);

    for page in 0..total_pages.max(1) {
        if StartPage(hdc) <= 0 {
            AbortDoc(hdc);
            return Err(Echec::Raison(ETAT_ECHEC));
        }
        draw::dessiner_export(hdc, largeur, hauteur, contenu, page);
        if EndPage(hdc) <= 0 {
            AbortDoc(hdc);
            return Err(Echec::Raison(ETAT_ECHEC));
        }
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
    use sidvault_core::model::{TotpAlgorithm, TotpConfig};
    use sidvault_core::totp::build_otpauth_uri;

    fn contenu_de_test(n: usize) -> ContenuTotp {
        let entrees = (0..n)
            .map(|i| {
                let config = TotpConfig {
                    secret: b"12345678901234567890".to_vec(),
                    digits: 6,
                    period_secs: 30,
                    algorithm: TotpAlgorithm::Sha1,
                };
                let titre = format!("Entrée {i}");
                let uri = build_otpauth_uri(&titre, &config);
                let qr = super::super::qr::encoder_texte(&uri).unwrap();
                (titre, qr)
            })
            .collect();
        ContenuTotp::etablir(entrees)
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class());
        assert!(register_class());
    }

    #[test]
    fn un_code_d_annulation_est_distingue_d_un_echec() {
        assert!(matches!(raison_du_refus(0), Echec::Annule));
        assert!(matches!(
            raison_du_refus(PDERR_NODEFAULTPRN),
            Echec::Raison(_)
        ));
    }

    #[test]
    fn aucun_message_d_etat_ne_porte_de_secret() {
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
    fn attendre_publication(poignee: &KitHandle) -> bool {
        for _ in 0..500 {
            if poignee.fenetre.load(Ordering::Acquire) != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        false
    }

    /// Même schéma que `window::tests::une_vraie_fenetre_s_affiche_puis_se_ferme_sur_demande` :
    /// `Indisponible` est un saut accepté sur une machine sans station de
    /// fenêtre utilisable (intégration continue), toute autre issue qu'
    /// « affichée, non imprimée » est un vrai échec.
    #[test]
    fn une_vraie_fenetre_d_export_s_affiche_puis_se_ferme_sur_demande() {
        let poignee = afficher_export(contenu_de_test(3), None);
        let publiee = attendre_publication(&poignee);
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
            }
        );
    }

    #[test]
    fn une_fenetre_sans_aucune_entree_ne_panique_pas_a_l_affichage() {
        // Ne devrait jamais arriver en pratique (l'appelant filtre avant),
        // mais un contenu vide ne doit ni paniquer ni boucler : c'est la
        // même discipline que `sheet::elements_totp` avec un index de page
        // hors bornes.
        let poignee = afficher_export(contenu_de_test(0), None);
        let publiee = attendre_publication(&poignee);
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
        assert!(issue.affichee());
    }
}
