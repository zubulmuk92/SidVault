//! Point d'accroche de vérification du kit — **jamais compilé dans le binaire
//! livré** (`required-features = ["devtest"]`, `#[cfg(feature = "devtest")]`).
//!
//! # Pourquoi il existe
//!
//! Même raison que `src/bin/sidvault-devtest.rs` et que l'option
//! `--mot-de-passe-de-test` : `sidvault` refuse son mot de passe maître
//! ailleurs que dans une invite masquée d'un vrai terminal, et une fenêtre
//! Win32 ne se clique pas depuis un script. Sans ce module, « la fenêtre du kit
//! s'ouvre » resterait une affirmation sans transcription — or c'est justement
//! la surface dont on ne peut pas vérifier le bon fonctionnement en relisant
//! du code : ce qui compte est ce qui apparaît à l'écran et ce que
//! l'imprimante reçoit.
//!
//! # Ce qu'il ne fait pas
//!
//! Il ne simule aucun résultat. Il **clique** : il poste au bouton
//! « Imprimer… » le message qu'un vrai clic poste, laisse la vraie boîte de
//! dialogue d'impression s'ouvrir, et la referme comme un utilisateur la
//! refermerait. Les issues observées sont donc celles du chemin réel, pas
//! celles d'un remplacement de test.
//!
//! **Ce qu'il ne sait pas faire, en revanche** : accepter cette boîte pour
//! lancer une impression réelle. Sur Windows 11, `PrintDlgW` ouvre une boîte
//! moderne hébergée par un autre processus (voir [`CLASSES_DE_DIALOGUE`]) :
//! valider son bouton « Imprimer » demanderait d'injecter des frappes clavier
//! dans la session de l'utilisateur, ce qui n'est pas une chose qu'un harnais
//! de test a le droit de faire. Le geste d'annulation, lui, ne demande qu'un
//! `WM_CLOSE`.
//!
//! # Ce qu'il écrit sur disque, et pourquoi c'est acceptable ici
//!
//! Les captures d'écran demandées par `--kit-capture` sont des images de la
//! feuille : elles portent donc la clé de récupération et le code QR du
//! fichier-clé. Cela reste réservé à ce module, qui n'existe que dans l'arbre
//! de compilation, et n'est utilisé que contre un coffre temporaire dont les
//! secrets sont jetés avec lui. **Le chemin livré, lui, n'écrit jamais rien**
//! (voir `super::draw`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
    HGDIOBJ,
};
use windows_sys::Win32::Storage::Xps::PrintWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetClientRect, GetWindow, IsWindowVisible, PostMessageW,
    GW_ENABLEDPOPUP, WM_CLOSE, WM_COMMAND,
};

use super::window::{HwndPostable, Pilote, ID_IMPRIMER};
use super::Kit;

/// Classes des fenêtres qui portent une boîte de dialogue d'impression.
///
/// **Deux, et pas une seule, parce que Windows 11 a déplacé la boîte.**
/// `PrintDlgW` n'ouvre plus la boîte de dialogue commune classique (`#32770`,
/// dans le processus appelant) : elle est redirigée vers une boîte moderne
/// **hébergée par un autre processus** (`ApplicationFrameHost`), dont la
/// fenêtre est de classe `ApplicationFrameWindow` et porte un titre du genre
/// « Impression à partir de l'application Win32 ». Relevé sur la machine de
/// développement, en énumérant les fenêtres apparues après le clic. Les deux
/// classes sont reconnues : l'ancienne pour les machines où la redirection
/// n'existe pas, la nouvelle pour Windows 11.
const CLASSES_DE_DIALOGUE: [&str; 2] = ["#32770", "ApplicationFrameWindow"];

/// Ce que le point d'accroche fait de la fenêtre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Ne touche à rien : la fenêtre est seulement affichée (et capturée).
    Rien,
    /// Ouvre la vraie boîte de dialogue d'impression et l'**annule**.
    AnnulerLeDialogue,
}

impl Action {
    /// Analyse la valeur passée en ligne de commande.
    pub fn depuis_le_nom(nom: &str) -> Option<Self> {
        match nom {
            "rien" => Some(Self::Rien),
            "annuler-dialogue" => Some(Self::AnnulerLeDialogue),
            _ => None,
        }
    }
}

/// Consigne de pilotage d'une fenêtre de kit.
pub struct Pilotage {
    /// Chemin d'une capture `PrintWindow` de la fenêtre, si demandée.
    pub capture: Option<PathBuf>,
    /// Ce qu'il faut faire de la fenêtre.
    pub action: Action,
    /// Passé à `true` quand tout est fait : l'appelant attend ce drapeau avant
    /// de poursuivre, pour ne pas fermer la fenêtre sous les pieds du pilote.
    pub termine: Arc<AtomicBool>,
}

impl Pilotage {
    /// Emballe la consigne en point d'accroche pour
    /// [`super::window::afficher`].
    pub fn en_pilote(self) -> Pilote {
        Box::new(move |cible: HwndPostable| {
            let fenetre = cible.0 as HWND;
            // Laisse la fenêtre se peindre : la capture doit montrer la
            // feuille, pas une zone client vide.
            std::thread::sleep(Duration::from_millis(900));

            if let Some(chemin) = &self.capture {
                match capturer(cible, chemin) {
                    Ok((l, h)) => {
                        tracer(&format!("capture {l}x{h} écrite dans {}", chemin.display()))
                    }
                    Err(raison) => tracer(&format!("capture impossible : {raison}")),
                }
            }

            match self.action {
                Action::Rien => {}
                Action::AnnulerLeDialogue => {
                    let avant = fenetres_visibles();
                    tracer("clic sur « Imprimer… »");
                    poster(fenetre, WM_COMMAND, ID_IMPRIMER, 0);
                    match attendre_une_nouvelle_fenetre(fenetre, &avant, Duration::from_secs(30)) {
                        Some(dialogue) => fermer_avec_insistance(dialogue),
                        None => tracer("aucune boîte de dialogue d'impression n'est apparue"),
                    }
                }
            }

            if self.action != Action::Rien {
                // Laisse le verdict s'inscrire dans l'étiquette d'état, puis
                // reprend une capture : c'est elle qui montre que la clé est
                // **toujours lisible** après une impression annulée ou
                // manquée, ce qui est la propriété qui compte.
                std::thread::sleep(Duration::from_millis(2_500));
                if let Some(chemin) = &self.capture {
                    let apres = chemin.with_file_name(format!(
                        "{}-apres.bmp",
                        chemin
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "kit".to_owned())
                    ));
                    match capturer(cible, &apres) {
                        Ok(_) => tracer(&format!("capture après le geste : {}", apres.display())),
                        Err(raison) => tracer(&format!("capture impossible : {raison}")),
                    }
                }
            }
            tracer(if est_visible(fenetre) {
                "la fenêtre du kit est encore à l'écran"
            } else {
                "la fenêtre du kit n'est plus à l'écran"
            });

            self.termine.store(true, Ordering::Release);
        })
    }
}

/// Trace du pilote, sur la sortie d'erreur : jamais un secret, seulement des
/// phrases fixes décrivant le geste effectué.
fn tracer(message: &str) {
    eprintln!("[pilote-kit] {message}");
}

fn poster(cible: HWND, message: u32, wparam: usize, lparam: isize) {
    if cible.is_null() {
        return;
    }
    // SAFETY: `PostMessageW` est appelable depuis n'importe quel fil ; sur une
    // fenêtre déjà détruite il échoue proprement.
    unsafe {
        PostMessageW(cible, message, wparam, lparam);
    }
}

/// Referme une boîte de dialogue, et insiste jusqu'à ce qu'elle disparaisse.
///
/// `WM_CLOSE`, répété : une boîte qui vient de s'ouvrir n'a pas toujours fini
/// d'installer sa boucle de messages, et un message unique peut arriver trop
/// tôt. Sans cette insistance, la boîte reste ouverte, le fil de la fenêtre
/// reste bloqué dans `PrintDlgW`, et le harnais attend sans fin.
fn fermer_avec_insistance(dialogue: HWND) {
    tracer(&format!(
        "boîte d'impression trouvée (classe {}), annulation",
        classe_de(dialogue)
    ));
    for essai in 0..60 {
        if !est_visible(dialogue) {
            tracer(&format!("boîte refermée après {essai} tentative(s)"));
            return;
        }
        poster(dialogue, WM_CLOSE, 0, 0);
        std::thread::sleep(Duration::from_millis(250));
    }
    tracer("la boîte de dialogue n'a pas voulu se refermer");
}

/// Relève toutes les fenêtres de niveau supérieur visibles de la session.
///
/// Sert d'instantané avant le clic : la boîte cherchée est celle qui
/// **apparaît ensuite**. Regarder la fenêtre de premier plan ne suffit pas —
/// lancé depuis un harnais, ce processus n'obtient pas toujours le droit de
/// premier plan — et se limiter à nos propres fenêtres ne suffit pas non plus,
/// la boîte d'impression de Windows 11 appartenant à un autre processus.
fn fenetres_visibles() -> Vec<isize> {
    let mut trouvees: Vec<isize> = Vec::new();
    // SAFETY: `visiteur` est une fonction `extern "system"` valide, et
    // `trouvees` reste vivant et exclusivement emprunté pour la durée de
    // l'énumération, qui est synchrone.
    unsafe {
        EnumWindows(Some(visiteur), &mut trouvees as *mut Vec<isize> as LPARAM);
    }
    trouvees
}

/// Rappel d'énumération : ajoute les fenêtres visibles à la liste.
///
/// Aucun `unwrap`, aucune indexation, aucune panique : ce code s'exécute dans
/// une frontière `extern "system"` sous `panic = "abort"`.
unsafe extern "system" fn visiteur(fenetre: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return 0;
    }
    let liste = &mut *(lparam as *mut Vec<isize>);
    if est_visible(fenetre) {
        liste.push(fenetre as isize);
    }
    1
}

/// Attend qu'une fenêtre de boîte d'impression apparaisse.
///
/// Deux voies : une fenêtre nouvellement visible dont la classe est l'une de
/// [`CLASSES_DE_DIALOGUE`] — c'est ainsi que se repère la boîte moderne, qui
/// vit dans un autre processus —, ou à défaut le popup actif que Windows
/// déclare appartenir à notre fenêtre (`GW_ENABLEDPOPUP`), qui vise la boîte
/// commune classique.
fn attendre_une_nouvelle_fenetre(fenetre: HWND, avant: &[isize], delai: Duration) -> Option<HWND> {
    let debut = Instant::now();
    while debut.elapsed() < delai {
        for candidat in fenetres_visibles() {
            if avant.contains(&candidat) || candidat == fenetre as isize {
                continue;
            }
            let candidat = candidat as HWND;
            if CLASSES_DE_DIALOGUE.contains(&classe_de(candidat).as_str()) {
                return Some(candidat);
            }
        }
        // SAFETY: `fenetre` est valide ; `GetWindow` rend notre propre fenêtre
        // quand il n'y a pas de popup, cas écarté par la comparaison.
        let popup = unsafe { GetWindow(fenetre, GW_ENABLEDPOPUP) };
        if !popup.is_null() && popup != fenetre && est_visible(popup) {
            return Some(popup);
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    None
}

/// Nom de classe d'une fenêtre, vide s'il n'a pas pu être lu.
fn classe_de(fenetre: HWND) -> String {
    let mut tampon = [0u16; 128];
    // SAFETY: le tampon a la capacité annoncée ; `GetClassNameW` écrit au plus
    // `nmaxcount` unités, zéro final compris.
    let ecrits = unsafe { GetClassNameW(fenetre, tampon.as_mut_ptr(), tampon.len() as i32) };
    if ecrits <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&tampon[..ecrits as usize])
}

fn est_visible(fenetre: HWND) -> bool {
    // SAFETY: `fenetre` non nul, vérifié par l'appelant.
    unsafe { IsWindowVisible(fenetre) != 0 }
}

/// Capture la fenêtre par `PrintWindow` et écrit une image BMP 24 bits.
///
/// `PrintWindow` plutôt qu'une capture d'écran : il demande à la fenêtre de se
/// redessiner dans un contexte de périphérique mémoire, ce qui donne son
/// contenu réel même si une autre fenêtre la recouvre — et prouve donc que
/// c'est bien *cette* fenêtre qui dessine ce que l'on voit.
/// La cible est passée en [`HwndPostable`] plutôt qu'en `HWND` brut : ce type
/// dit ce que le handle est — un identifiant opaque transportable entre fils —
/// et évite de faire traverser un pointeur brut à une frontière publique.
pub fn capturer(cible: HwndPostable, chemin: &Path) -> Result<(i32, i32), String> {
    let fenetre = cible.0 as HWND;
    if fenetre.is_null() {
        return Err("fenêtre absente".to_owned());
    }
    // SAFETY: `fenetre` est valide ; `rect` est une structure POD renseignée
    // par l'appel.
    let (largeur, hauteur) = unsafe {
        let mut rect = std::mem::zeroed();
        if GetClientRect(fenetre, &mut rect) == 0 {
            return Err("GetClientRect a échoué".to_owned());
        }
        (rect.right - rect.left, rect.bottom - rect.top)
    };
    if largeur <= 0 || hauteur <= 0 {
        return Err("zone client vide".to_owned());
    }

    // SAFETY: chaque objet GDI créé ci-dessous est détruit avant de rendre la
    // main, et le bitmap est désélectionné du contexte mémoire avant sa
    // destruction.
    unsafe {
        let ecran = GetDC(std::ptr::null_mut());
        if ecran.is_null() {
            return Err("aucun contexte d'écran".to_owned());
        }
        let memoire = CreateCompatibleDC(ecran);
        let bitmap = CreateCompatibleBitmap(ecran, largeur, hauteur);
        let resultat = if memoire.is_null() || bitmap.is_null() {
            Err("contexte mémoire indisponible".to_owned())
        } else {
            let ancien = SelectObject(memoire, bitmap as HGDIOBJ);
            let imprime = PrintWindow(fenetre, memoire, 1 /* PW_CLIENTONLY */) != 0;
            SelectObject(memoire, ancien);
            if imprime {
                ecrire_bmp(chemin, ecran, bitmap, largeur, hauteur)
            } else {
                Err("PrintWindow a échoué".to_owned())
            }
        };
        if !bitmap.is_null() {
            DeleteObject(bitmap as HGDIOBJ);
        }
        if !memoire.is_null() {
            DeleteDC(memoire);
        }
        ReleaseDC(std::ptr::null_mut(), ecran);
        resultat.map(|()| (largeur, hauteur))
    }
}

/// Rend la feuille dans un bitmap mémoire de la taille demandée et l'écrit en
/// BMP.
///
/// Sert à contrôler **le rendu destiné à l'imprimante** : c'est le même appel
/// à `super::draw::dessiner` que `super::window` fait sur le contexte de
/// périphérique rendu par la boîte de dialogue d'impression, à la même échelle
/// qu'une page à 300 points par pouce. Le code QR de cette image se décode donc
/// comme celui de la feuille imprimée.
pub fn rendre_pour_impression(
    kit: &Kit,
    largeur: i32,
    hauteur: i32,
    chemin: &Path,
) -> Result<(), String> {
    if largeur <= 0 || hauteur <= 0 {
        return Err("dimensions invalides".to_owned());
    }
    // SAFETY: mêmes précautions que `capturer` — objets GDI détruits, bitmap
    // désélectionné avant destruction.
    unsafe {
        let ecran = GetDC(std::ptr::null_mut());
        if ecran.is_null() {
            return Err("aucun contexte d'écran".to_owned());
        }
        let memoire = CreateCompatibleDC(ecran);
        let bitmap = CreateCompatibleBitmap(ecran, largeur, hauteur);
        let resultat = if memoire.is_null() || bitmap.is_null() {
            Err("contexte mémoire indisponible".to_owned())
        } else {
            let ancien = SelectObject(memoire, bitmap as HGDIOBJ);
            let blanc = windows_sys::Win32::Graphics::Gdi::CreateSolidBrush(0x00FF_FFFF);
            let tout = windows_sys::Win32::Foundation::RECT {
                left: 0,
                top: 0,
                right: largeur,
                bottom: hauteur,
            };
            windows_sys::Win32::Graphics::Gdi::FillRect(memoire, &tout, blanc);
            DeleteObject(blanc as HGDIOBJ);
            super::draw::dessiner(memoire, largeur, hauteur, &kit.contenu, &kit.qr);
            SelectObject(memoire, ancien);
            ecrire_bmp(chemin, ecran, bitmap, largeur, hauteur)
        };
        if !bitmap.is_null() {
            DeleteObject(bitmap as HGDIOBJ);
        }
        if !memoire.is_null() {
            DeleteDC(memoire);
        }
        ReleaseDC(std::ptr::null_mut(), ecran);
        resultat
    }
}

/// Écrit un bitmap GDI dans un fichier BMP 24 bits, sans dépendance d'image.
///
/// # Safety
///
/// `reference` doit être un contexte de périphérique valide et `bitmap` un
/// bitmap compatible avec lui, de `largeur` × `hauteur` pixels.
unsafe fn ecrire_bmp(
    chemin: &Path,
    reference: HDC,
    bitmap: HBITMAP,
    largeur: i32,
    hauteur: i32,
) -> Result<(), String> {
    let stride = ((largeur as usize * 3) + 3) & !3usize;
    let taille_pixels = stride * hauteur as usize;
    let mut pixels = vec![0u8; taille_pixels];

    let mut info: BITMAPINFO = std::mem::zeroed();
    info.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: largeur,
        // Positif : lignes du bas vers le haut, exactement l'ordre du format
        // BMP — aucune inversion à faire.
        biHeight: hauteur,
        biPlanes: 1,
        biBitCount: 24,
        biCompression: BI_RGB,
        biSizeImage: 0,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };
    let lignes = GetDIBits(
        reference,
        bitmap,
        0,
        hauteur as u32,
        pixels.as_mut_ptr() as *mut std::ffi::c_void,
        &mut info,
        DIB_RGB_COLORS,
    );
    if lignes <= 0 {
        return Err("GetDIBits a échoué".to_owned());
    }

    let decalage = 14u32 + std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    let total = decalage + taille_pixels as u32;
    let mut fichier = Vec::with_capacity(total as usize);
    fichier.extend_from_slice(b"BM");
    fichier.extend_from_slice(&total.to_le_bytes());
    fichier.extend_from_slice(&0u16.to_le_bytes());
    fichier.extend_from_slice(&0u16.to_le_bytes());
    fichier.extend_from_slice(&decalage.to_le_bytes());
    let en_tete = &info.bmiHeader as *const BITMAPINFOHEADER as *const u8;
    fichier.extend_from_slice(std::slice::from_raw_parts(
        en_tete,
        std::mem::size_of::<BITMAPINFOHEADER>(),
    ));
    fichier.extend_from_slice(&pixels);

    std::fs::write(chemin, &fichier).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_noms_d_action_sont_reconnus() {
        assert_eq!(Action::depuis_le_nom("rien"), Some(Action::Rien));
        assert_eq!(
            Action::depuis_le_nom("annuler-dialogue"),
            Some(Action::AnnulerLeDialogue)
        );
        assert_eq!(Action::depuis_le_nom("autre"), None);
    }

    #[test]
    fn le_rendu_pour_impression_produit_un_bmp_lisible() {
        let cle = sidvault_core::recovery::generate_recovery_key(
            &mut sidvault_core::rng::TestRng::new(3),
        );
        let kit = Kit::etablir(&cle, &[0x7Eu8; 32], &[0x01u8; 32], 0).unwrap();
        let dossier = tempfile::tempdir().unwrap();
        let chemin = dossier.path().join("rendu.bmp");
        match rendre_pour_impression(&kit, 620, 877, &chemin) {
            Ok(()) => {
                let octets = std::fs::read(&chemin).unwrap();
                assert_eq!(&octets[..2], b"BM");
                assert!(octets.len() > 620 * 877 * 3);
                // Des pixels sombres : la feuille n'est pas vide.
                assert!(octets[54..].iter().any(|o| *o < 0x40));
            }
            Err(raison) => {
                // Une machine sans station de fenêtre utilisable n'a pas de
                // contexte d'écran : même saut que les tests de fenêtre.
                assert!(
                    raison.contains("contexte") || raison.contains("écran"),
                    "échec inattendu : {raison}"
                );
            }
        }
    }
}
