//! Saisie du nouveau mot de passe maître, en Win32 brut, pour
//! `sidvault change-mot-de-passe --fenetre`.
//!
//! # Pourquoi cette fenêtre existe
//!
//! La fenêtre de bureau (`sidvault-ui`) héberge un moteur de rendu web : elle
//! n'a pas le droit de voir un mot de passe maître (`docs/design.md` §7.1).
//! Pour changer ce mot de passe sans terminal, elle lance donc ce binaire, de
//! classe `Terminal`, qui ouvre le coffre dans `super::ouverture` puis demande
//! ici le nouveau mot de passe, deux fois. Rien de ce qui est tapé ne quitte
//! ce processus.
//!
//! Même construction que `super::ouverture`, dont ce module reprend les
//! conventions : contrôles standard, `ES_PASSWORD`, saisies lues dans des
//! tampons `Zeroizing`, champs vidés après lecture, **aucune panique possible
//! dans le `WNDPROC`**.
//!
//! Les règles sont celles du terminal (`crate::master_password`) : les deux
//! saisies doivent être identiques, et un champ vide est refusé.

use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{DeleteObject, HGDIOBJ};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::EM_SETLIMITTEXT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, CreateWindowExW, DefWindowProcW, DestroyWindow, GetSystemMetrics,
    GetWindowLongPtrW, PostQuitMessage, SendMessageW, SetWindowLongPtrW, CW_USEDEFAULT,
    ES_AUTOHSCROLL, ES_LEFT, ES_PASSWORD, GWLP_USERDATA, IDCANCEL, IDOK, SM_CXSCREEN, SM_CYSCREEN,
    WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_SETFOCUS, WS_BORDER, WS_CAPTION, WS_OVERLAPPED,
    WS_SYSMENU, WS_TABSTOP,
};
use zeroize::Zeroizing;

use crate::errors::CliError;

use super::win32::{
    amener_au_premier_plan, appliquer_police, creer_controle, definir_texte, ligne, lire_texte,
    police_systeme, pomper_les_messages, to_wide_null, Place, LARGEUR_CLIENT, MARGE,
};

/// Nom de classe propre à cet écran (voir `super::ouverture` pour la règle).
const CLASSE: &str = "SidVaultFenetreNouveauMotDePasse";

/// Titre constant : rien de secret n'entre dans un titre de fenêtre.
const TITRE: &str = "SidVault : nouveau mot de passe maître";

const ID_CHAMP_NOUVEAU: usize = 101;
const ID_CHAMP_CONFIRMATION: usize = 102;
const MAX_MOT_DE_PASSE: usize = 512;
const HAUTEUR_CLIENT: i32 = 236;

/// Messages d'état : des constantes, jamais un format.
const ETAT_VIDE: &str = "Saisissez le nouveau mot de passe maître.";
const ETAT_DIFFERENTS: &str =
    "Les deux saisies diffèrent. Retapez-les : une faute non vue enfermerait le coffre.";

struct Etat {
    champ_nouveau: HWND,
    champ_confirmation: HWND,
    etiquette_statut: HWND,
    issue: Option<Zeroizing<String>>,
}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| super::win32::enregistrer_classe(CLASSE, Some(wnd_proc)))
}

/// Verdict sur les deux saisies, hors de toute fenêtre pour être testable.
fn verdict(nouveau: &[u16], confirmation: &[u16]) -> Result<(), &'static str> {
    if nouveau.is_empty() {
        return Err(ETAT_VIDE);
    }
    if nouveau != confirmation {
        return Err(ETAT_DIFFERENTS);
    }
    Ok(())
}

/// Affiche l'écran et **bloque** jusqu'à sa fermeture.
///
/// - `Ok(Some(mot_de_passe))` : deux saisies identiques et non vides.
/// - `Ok(None)` : l'utilisateur a renoncé.
/// - `Err(_)` : aucune fenêtre n'a pu être affichée.
pub fn afficher() -> Result<Option<Zeroizing<String>>, CliError> {
    if !register_class() {
        return Err(CliError::Io(
            "impossible d'enregistrer la classe de la fenêtre de nouveau mot de passe".to_owned(),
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
    let (x, y) = if ecran_l > 0 && ecran_h > 0 {
        ((ecran_l - largeur) / 2, (ecran_h - hauteur) / 3)
    } else {
        (CW_USEDEFAULT, CW_USEDEFAULT)
    };

    let nom_classe = to_wide_null(CLASSE);
    let titre = to_wide_null(TITRE);
    // SAFETY: chaînes larges vivantes pendant l'appel ; classe enregistrée
    // juste avant ; aucun paramètre de création.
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
            "impossible de créer la fenêtre de nouveau mot de passe".to_owned(),
        ));
    }

    let police = police_systeme();
    let intro = creer_controle(
        fenetre,
        "STATIC",
        "Coffre ouvert. Choisissez le nouveau mot de passe maître : il remplace l'ancien dès \
         l'enregistrement.",
        0,
        ligne(14, 32),
        0,
    );
    let etiquette_nouveau = creer_controle(
        fenetre,
        "STATIC",
        "Nouveau mot de passe maître",
        0,
        ligne(52, 18),
        0,
    );
    let champ_nouveau = creer_controle(
        fenetre,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_PASSWORD | ES_AUTOHSCROLL) as u32,
        ligne(72, 24),
        ID_CHAMP_NOUVEAU,
    );
    let etiquette_confirmation = creer_controle(
        fenetre,
        "STATIC",
        "Confirmez le nouveau mot de passe maître",
        0,
        ligne(106, 18),
        0,
    );
    let champ_confirmation = creer_controle(
        fenetre,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_PASSWORD | ES_AUTOHSCROLL) as u32,
        ligne(126, 24),
        ID_CHAMP_CONFIRMATION,
    );
    let etiquette_statut = creer_controle(fenetre, "STATIC", "", 0, ligne(158, 32), 0);
    let bouton_ok = creer_controle(
        fenetre,
        "BUTTON",
        "Changer",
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
        intro,
        etiquette_nouveau,
        champ_nouveau,
        etiquette_confirmation,
        champ_confirmation,
        etiquette_statut,
        bouton_ok,
        bouton_annuler,
    ] {
        if !controle.is_null() {
            appliquer_police(controle, police);
        }
    }
    // SAFETY: deux contrôles de saisie valides ; la borne ne touche pas au
    // contenu.
    unsafe {
        SendMessageW(
            champ_nouveau,
            EM_SETLIMITTEXT,
            MAX_MOT_DE_PASSE as WPARAM,
            0,
        );
        SendMessageW(
            champ_confirmation,
            EM_SETLIMITTEXT,
            MAX_MOT_DE_PASSE as WPARAM,
            0,
        );
    }

    let mut etat = Box::new(Etat {
        champ_nouveau,
        champ_confirmation,
        etiquette_statut,
        issue: None,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `etat` vit jusqu'après la destruction de la fenêtre.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }
    amener_au_premier_plan(fenetre, champ_nouveau);
    pomper_les_messages(fenetre);
    // SAFETY: fenêtre détruite ; le pointeur d'état est retiré avant la
    // libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }
    Ok(etat.issue.take())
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
    // Aucun `unwrap`, aucune indexation, aucune panique possible ici.
    let etat = etat_de(fenetre);
    match message {
        WM_COMMAND => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let identifiant = (wparam & 0xFFFF) as u32;
            if identifiant == IDOK as u32 {
                valider(fenetre, etat);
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
                SetFocus((*etat).champ_nouveau);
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

/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn valider(fenetre: HWND, etat: *mut Etat) {
    let champ_nouveau = (*etat).champ_nouveau;
    let champ_confirmation = (*etat).champ_confirmation;
    let statut = (*etat).etiquette_statut;

    let nouveau = lire_texte(champ_nouveau);
    let confirmation = lire_texte(champ_confirmation);
    // Vidés dans tous les cas : rien ne reste dans les contrôles.
    definir_texte(champ_nouveau, "");
    definir_texte(champ_confirmation, "");

    match verdict(&nouveau, &confirmation) {
        Ok(()) => {
            (*etat).issue = Some(Zeroizing::new(String::from_utf16_lossy(&nouveau)));
            DestroyWindow(fenetre);
        }
        Err(message) => {
            definir_texte(statut, message);
            SetFocus(champ_nouveau);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn large(texte: &str) -> Vec<u16> {
        texte.encode_utf16().collect()
    }

    #[test]
    fn deux_saisies_identiques_sont_acceptees() {
        assert!(verdict(&large("correct cheval"), &large("correct cheval")).is_ok());
    }

    #[test]
    fn une_saisie_vide_ou_differente_est_refusee() {
        assert_eq!(verdict(&large(""), &large("")), Err(ETAT_VIDE));
        assert_eq!(
            verdict(&large("un mot"), &large("un autre")),
            Err(ETAT_DIFFERENTS)
        );
        assert_eq!(
            verdict(&large("Casse"), &large("casse")),
            Err(ETAT_DIFFERENTS)
        );
    }

    #[test]
    fn le_nom_de_classe_ne_heurte_aucune_autre() {
        for autre in [
            "SidVaultFenetreKitRecuperation",
            "SidVaultFenetreExportTotp",
            "SidVaultFenetrePortefeuilleOuverture",
            "SidVaultFenetreDeverrouillage",
        ] {
            assert_ne!(CLASSE, autre);
        }
    }

    #[test]
    fn aucun_message_ne_porte_de_valeur() {
        for message in [ETAT_VIDE, ETAT_DIFFERENTS, TITRE] {
            assert!(!message.contains('{'));
        }
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class());
        assert!(register_class());
    }
}
