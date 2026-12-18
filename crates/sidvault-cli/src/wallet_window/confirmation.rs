//! Confirmation tapée, en Win32 brut, pour les flux `--fenetre` qui
//! remplacent un facteur du coffre (`renouveler-cle-de-recuperation
//! --fenetre`).
//!
//! Le terminal demande de taper une phrase exacte avant d'écrire : c'est une
//! attestation (« je détiens le nouveau kit »), pas un clic distrait. Cette
//! fenêtre demande la même phrase, `crate::commands::init::CONFIRMATION_TOKEN`,
//! vérifiée par la même fonction. Rien de secret n'y est saisi.
//!
//! Même construction que `super::nouveau_mot_de_passe` : contrôles standard,
//! aucune panique possible dans le `WNDPROC`.

use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{DeleteObject, HGDIOBJ};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, CreateWindowExW, DefWindowProcW, DestroyWindow, GetSystemMetrics,
    GetWindowLongPtrW, PostQuitMessage, SetWindowLongPtrW, CW_USEDEFAULT, ES_AUTOHSCROLL, ES_LEFT,
    GWLP_USERDATA, IDCANCEL, IDOK, SM_CXSCREEN, SM_CYSCREEN, WM_CLOSE, WM_COMMAND, WM_DESTROY,
    WM_SETFOCUS, WS_BORDER, WS_CAPTION, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP,
};

use crate::commands::init::{confirmation_matches, CONFIRMATION_TOKEN};
use crate::errors::CliError;

use super::win32::{
    amener_au_premier_plan, appliquer_police, creer_controle, definir_texte, ligne, lire_texte,
    police_systeme, pomper_les_messages, to_wide_null, Place, LARGEUR_CLIENT, MARGE,
};

const CLASSE: &str = "SidVaultFenetreConfirmation";
const TITRE: &str = "SidVault : confirmer le nouveau kit de récupération";
const ID_CHAMP: usize = 101;
const HAUTEUR_CLIENT: i32 = 214;
const ETAT_DIFFERENT: &str = "La phrase ne correspond pas. Tapez-la exactement, en majuscules.";

struct Etat {
    champ: HWND,
    etiquette_statut: HWND,
    confirme: bool,
}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| super::win32::enregistrer_classe(CLASSE, Some(wnd_proc)))
}

/// Affiche la demande et **bloque** jusqu'à sa fermeture. `Ok(true)` quand la
/// phrase exacte a été tapée, `Ok(false)` sur annulation.
pub fn afficher() -> Result<bool, CliError> {
    if !register_class() {
        return Err(CliError::Io(
            "impossible d'enregistrer la classe de la fenêtre de confirmation".to_owned(),
        ));
    }
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: LARGEUR_CLIENT,
        bottom: HAUTEUR_CLIENT,
    };
    // SAFETY: `rect` est valide et mutable pour la durée de l'appel.
    unsafe {
        AdjustWindowRect(&mut rect, style, 0);
    }
    let largeur = rect.right - rect.left;
    let hauteur = rect.bottom - rect.top;
    // SAFETY: deux métriques système entières, sans précondition.
    let (ecran_l, ecran_h) =
        unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    // Placée dans le tiers bas de l'écran : le kit, affiché au même moment,
    // doit rester lisible au-dessus.
    let (x, y) = if ecran_l > 0 && ecran_h > 0 {
        ((ecran_l - largeur) / 2, (ecran_h - hauteur) * 4 / 5)
    } else {
        (CW_USEDEFAULT, CW_USEDEFAULT)
    };
    let nom_classe = to_wide_null(CLASSE);
    let titre = to_wide_null(TITRE);
    // SAFETY: chaînes larges vivantes pendant l'appel ; classe enregistrée.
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
            "impossible de créer la fenêtre de confirmation".to_owned(),
        ));
    }
    let police = police_systeme();
    let consigne = format!(
        "Imprimez le nouveau kit ou recopiez la clé sur papier. Puis tapez « {CONFIRMATION_TOKEN} » \
         pour remplacer la clé de récupération : l'ancienne cessera d'ouvrir le coffre."
    );
    let intro = creer_controle(fenetre, "STATIC", &consigne, 0, ligne(14, 64), 0);
    let champ = creer_controle(
        fenetre,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_AUTOHSCROLL) as u32,
        ligne(88, 24),
        ID_CHAMP,
    );
    let etiquette_statut = creer_controle(fenetre, "STATIC", "", 0, ligne(122, 32), 0);
    let bouton_ok = creer_controle(
        fenetre,
        "BUTTON",
        "Remplacer la clé",
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 150,
            y: 174,
            largeur: 150,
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
            x: LARGEUR_CLIENT - MARGE - 150 - 8 - 100,
            y: 174,
            largeur: 100,
            hauteur: 28,
        },
        IDCANCEL as usize,
    );
    for controle in [intro, champ, etiquette_statut, bouton_ok, bouton_annuler] {
        if !controle.is_null() {
            appliquer_police(controle, police);
        }
    }
    let mut etat = Box::new(Etat {
        champ,
        etiquette_statut,
        confirme: false,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `etat` vit jusqu'après la destruction de la fenêtre.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }
    amener_au_premier_plan(fenetre, champ);
    pomper_les_messages(fenetre);
    // SAFETY: fenêtre détruite ; pointeur retiré avant la libération.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }
    Ok(etat.confirme)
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
    let etat = etat_de(fenetre);
    match message {
        WM_COMMAND => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let identifiant = (wparam & 0xFFFF) as u32;
            if identifiant == IDOK as u32 {
                let saisie = String::from_utf16_lossy(&lire_texte((*etat).champ));
                if confirmation_matches(&saisie) {
                    (*etat).confirme = true;
                    DestroyWindow(fenetre);
                } else {
                    definir_texte((*etat).etiquette_statut, ETAT_DIFFERENT);
                    SetFocus((*etat).champ);
                }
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
                SetFocus((*etat).champ);
            }
            0
        }
        WM_CLOSE => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_phrase_attendue_est_celle_du_terminal() {
        assert!(confirmation_matches(CONFIRMATION_TOKEN));
        assert!(!confirmation_matches("oui je confirme"));
    }

    #[test]
    fn le_nom_de_classe_ne_heurte_aucune_autre() {
        for autre in [
            "SidVaultFenetreKitRecuperation",
            "SidVaultFenetreExportTotp",
            "SidVaultFenetrePortefeuilleOuverture",
            "SidVaultFenetreNouveauMotDePasse",
            "SidVaultFenetreDeverrouillage",
        ] {
            assert_ne!(CLASSE, autre);
        }
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class());
    }
}
