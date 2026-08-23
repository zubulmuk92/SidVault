//! Dessin de la feuille en GDI, pour l'écran **et** pour l'imprimante.
//!
//! Un seul chemin de dessin sert les deux surfaces : la fenêtre passe le
//! contexte de périphérique de sa zone client, le chemin d'impression celui
//! que la boîte de dialogue d'impression a rendu. Ce qui est affiché est donc
//! exactement ce qui sort de l'imprimante, sans seconde disposition à tenir
//! d'accord avec la première.
//!
//! **Aucun fichier n'est produit ici, et c'est délibéré.** Il aurait été plus
//! simple de composer une image ou un PDF puis de le confier à une visionneuse
//! : ce fichier porterait la clé de récupération et le fichier-clé en clair,
//! sur le disque même dont la perte est le scénario que ce kit existe pour
//! couvrir — et il y survivrait à toute suppression logique (secteurs
//! réalloués, clichés instantanés, corbeille, indexation). Le kit ne quitte
//! donc la mémoire que par GDI, vers l'écran ou vers le spouleur
//! d'impression.

use std::ptr;

use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, FillRect, SelectObject, SetBkMode, SetTextAlign,
    SetTextColor, TextOutW, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH,
    FF_DONTCARE, FW_BOLD, FW_NORMAL, HBRUSH, HDC, HFONT, HGDIOBJ, OUT_TT_PRECIS, TA_TOP,
    TRANSPARENT,
};
use zeroize::Zeroizing;

use super::qr::QrMatrix;
use super::sheet::{
    self, Contenu, ContenuTotp, Element, ElementExport, Style, HAUTEUR_UNITES, LARGEUR_UNITES,
};

/// Noir et blanc en `COLORREF` (0x00BBGGRR).
const NOIR: u32 = 0x0000_0000;
const BLANC: u32 = 0x00FF_FFFF;

/// Épaisseur des filets et du cadre, en unités de disposition.
const EPAISSEUR_TRAIT: f32 = 2.0;

/// Largeur de la zone de silence autour du code QR, en modules.
///
/// Quatre modules : c'est le minimum imposé par la norme du code QR. En deçà,
/// un lecteur ne reconnaît pas le symbole — l'économiser rendrait le kit
/// joliment compact et inutilisable.
const SILENCE_MODULES: usize = 4;

/// Tous les styles, dans l'ordre où leurs polices sont créées.
const STYLES: [Style; 6] = [
    Style::Titre,
    Style::Section,
    Style::Corps,
    Style::Identifiant,
    Style::Cle,
    Style::Petit,
];

/// Transformation des unités de disposition vers les pixels d'un
/// périphérique, à échelle uniforme et centrée.
#[derive(Debug, Clone, Copy)]
pub struct Toile {
    ox: f32,
    oy: f32,
    echelle: f32,
}

impl Toile {
    /// Ajuste la page dans un rectangle de `largeur` × `hauteur` pixels, sans
    /// la déformer et en la centrant.
    ///
    /// Une dimension nulle ou négative donne une échelle nulle : le dessin ne
    /// produit alors rien, plutôt qu'une division par zéro.
    pub fn ajustee(largeur: i32, hauteur: i32) -> Self {
        if largeur <= 0 || hauteur <= 0 {
            return Self {
                ox: 0.0,
                oy: 0.0,
                echelle: 0.0,
            };
        }
        let echelle = (largeur as f32 / LARGEUR_UNITES).min(hauteur as f32 / HAUTEUR_UNITES);
        Self {
            ox: (largeur as f32 - LARGEUR_UNITES * echelle) / 2.0,
            oy: (hauteur as f32 - HAUTEUR_UNITES * echelle) / 2.0,
            echelle,
        }
    }

    /// L'échelle est-elle utilisable ?
    pub fn utilisable(&self) -> bool {
        self.echelle > 0.0
    }

    fn x(&self, u: f32) -> i32 {
        arrondi(self.ox + u * self.echelle)
    }

    fn y(&self, u: f32) -> i32 {
        arrondi(self.oy + u * self.echelle)
    }

    fn taille(&self, u: f32) -> i32 {
        arrondi(u * self.echelle).max(1)
    }
}

/// Arrondi vers l'entier le plus proche, saturé — `as i32` sur un flottant
/// hors bornes est défini en Rust (saturation), mais l'écrire ainsi rend
/// l'intention explicite et interdit toute panique.
fn arrondi(v: f32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    v.round().clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

/// Jeu de polices créé pour une échelle donnée.
struct Polices {
    handles: [HFONT; STYLES.len()],
}

impl Polices {
    /// # Safety
    ///
    /// Les polices rendues doivent être détruites par [`Self::detruire`] et
    /// ne plus être sélectionnées dans aucun contexte de périphérique.
    unsafe fn creer(toile: &Toile) -> Self {
        let mut handles = [ptr::null_mut(); STYLES.len()];
        for (i, style) in STYLES.iter().enumerate() {
            let nom = to_wide_null(style.police());
            // Hauteur négative : GDI l'interprète comme la hauteur des
            // caractères et non celle de la cellule, ce qui rend les corps
            // comparables d'une police à l'autre.
            handles[i] = CreateFontW(
                -toile.taille(style.taille()),
                0,
                0,
                0,
                if style.gras() { FW_BOLD } else { FW_NORMAL } as i32,
                0,
                0,
                0,
                DEFAULT_CHARSET as u32,
                OUT_TT_PRECIS as u32,
                CLIP_DEFAULT_PRECIS as u32,
                CLEARTYPE_QUALITY as u32,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
                nom.as_ptr(),
            );
        }
        Self { handles }
    }

    fn pour(&self, style: Style) -> HFONT {
        for (i, s) in STYLES.iter().enumerate() {
            if *s == style {
                return self.handles[i];
            }
        }
        // Inatteignable : `STYLES` énumère toutes les variantes. Rendre une
        // police nulle laisse GDI garder la police courante, ce qui est un
        // rendu dégradé et jamais une panique.
        ptr::null_mut()
    }

    /// # Safety
    ///
    /// Aucune de ces polices ne doit être sélectionnée dans un contexte de
    /// périphérique au moment de l'appel.
    unsafe fn detruire(self) {
        for police in self.handles {
            if !police.is_null() {
                DeleteObject(police as HGDIOBJ);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Zeroizing<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Zeroizing::new(wide)
}

/// Dessine la feuille entière dans un rectangle de `largeur` × `hauteur`
/// pixels, à partir du coin haut-gauche du contexte de périphérique.
///
/// # Safety
///
/// `hdc` doit être un contexte de périphérique valide, dont l'appelant reste
/// propriétaire ; cette fonction restaure la police et le mode de fond qu'elle
/// y trouve et détruit tous les objets GDI qu'elle a créés.
pub unsafe fn dessiner(hdc: HDC, largeur: i32, hauteur: i32, contenu: &Contenu, qr: &QrMatrix) {
    let toile = Toile::ajustee(largeur, hauteur);
    if !toile.utilisable() {
        return;
    }

    let noir = CreateSolidBrush(NOIR);
    let blanc = CreateSolidBrush(BLANC);
    let polices = Polices::creer(&toile);

    let ancien_mode = SetBkMode(hdc, TRANSPARENT as i32);
    let ancienne_couleur = SetTextColor(hdc, NOIR);
    let ancien_alignement = SetTextAlign(hdc, TA_TOP);
    let mut ancienne_police: HGDIOBJ = ptr::null_mut();
    let mut police_posee = false;

    for element in sheet::elements(contenu) {
        match element {
            Element::Texte { style, x, y, texte } => {
                let police = polices.pour(style);
                if !police.is_null() {
                    let precedente = SelectObject(hdc, police as HGDIOBJ);
                    if !police_posee {
                        ancienne_police = precedente;
                        police_posee = true;
                    }
                }
                let large = to_wide_null(texte);
                // La longueur passée exclut le zéro final ; `saturating_sub`
                // couvre le cas impossible d'un tampon vide sans paniquer.
                let longueur = i32::try_from(large.len().saturating_sub(1)).unwrap_or(i32::MAX);
                TextOutW(hdc, toile.x(x), toile.y(y), large.as_ptr(), longueur);
            }
            Element::Filet { x, y, largeur } => {
                remplir(
                    hdc,
                    noir,
                    toile.x(x),
                    toile.y(y),
                    toile.taille(largeur),
                    toile.taille(EPAISSEUR_TRAIT),
                );
            }
            Element::Cadre {
                x,
                y,
                largeur,
                hauteur,
            } => {
                let e = toile.taille(EPAISSEUR_TRAIT);
                let (px, py) = (toile.x(x), toile.y(y));
                let (l, h) = (toile.taille(largeur), toile.taille(hauteur));
                remplir(hdc, noir, px, py, l, e);
                remplir(hdc, noir, px, py + h - e, l, e);
                remplir(hdc, noir, px, py, e, h);
                remplir(hdc, noir, px + l - e, py, e, h);
            }
            Element::Qr { x, y, cote } => {
                dessiner_qr(hdc, &toile, noir, blanc, qr, x, y, cote);
            }
        }
    }

    if police_posee && !ancienne_police.is_null() {
        SelectObject(hdc, ancienne_police);
    }
    SetTextAlign(hdc, ancien_alignement);
    SetTextColor(hdc, ancienne_couleur);
    SetBkMode(hdc, ancien_mode);
    polices.detruire();
    DeleteObject(noir as HGDIOBJ);
    DeleteObject(blanc as HGDIOBJ);
}

/// Dessine une page d'export TOTP dans un rectangle de `largeur` × `hauteur`
/// pixels — le pendant de [`dessiner`] pour le contenu multi-page de
/// `docs/totp-export-spec.md` §4.2.
///
/// Même chemin de dessin, à une différence près : chaque code QR de la page
/// porte sa propre matrice ([`ElementExport::Qr`]), là où [`dessiner`] en
/// reçoit une seule, valable pour toute la feuille. Rien d'autre ne change —
/// même `Toile`, mêmes polices, même `remplir`, même `dessiner_qr`.
///
/// # Safety
///
/// Mêmes préconditions que [`dessiner`].
pub unsafe fn dessiner_export(
    hdc: HDC,
    largeur: i32,
    hauteur: i32,
    contenu: &ContenuTotp,
    page: usize,
) {
    let toile = Toile::ajustee(largeur, hauteur);
    if !toile.utilisable() {
        return;
    }

    let noir = CreateSolidBrush(NOIR);
    let blanc = CreateSolidBrush(BLANC);
    let polices = Polices::creer(&toile);

    let ancien_mode = SetBkMode(hdc, TRANSPARENT as i32);
    let ancienne_couleur = SetTextColor(hdc, NOIR);
    let ancien_alignement = SetTextAlign(hdc, TA_TOP);
    let mut ancienne_police: HGDIOBJ = ptr::null_mut();
    let mut police_posee = false;

    for element in sheet::elements_totp(contenu, page) {
        match element {
            ElementExport::Texte { style, x, y, texte } => {
                let police = polices.pour(style);
                if !police.is_null() {
                    let precedente = SelectObject(hdc, police as HGDIOBJ);
                    if !police_posee {
                        ancienne_police = precedente;
                        police_posee = true;
                    }
                }
                let large = to_wide_null(texte.as_ref());
                let longueur = i32::try_from(large.len().saturating_sub(1)).unwrap_or(i32::MAX);
                TextOutW(hdc, toile.x(x), toile.y(y), large.as_ptr(), longueur);
            }
            ElementExport::Filet { x, y, largeur } => {
                remplir(
                    hdc,
                    noir,
                    toile.x(x),
                    toile.y(y),
                    toile.taille(largeur),
                    toile.taille(EPAISSEUR_TRAIT),
                );
            }
            ElementExport::Cadre {
                x,
                y,
                largeur,
                hauteur,
            } => {
                let e = toile.taille(EPAISSEUR_TRAIT);
                let (px, py) = (toile.x(x), toile.y(y));
                let (l, h) = (toile.taille(largeur), toile.taille(hauteur));
                remplir(hdc, noir, px, py, l, e);
                remplir(hdc, noir, px, py + h - e, l, e);
                remplir(hdc, noir, px, py, e, h);
                remplir(hdc, noir, px + l - e, py, e, h);
            }
            ElementExport::Qr {
                x,
                y,
                cote,
                matrice,
            } => {
                dessiner_qr(hdc, &toile, noir, blanc, matrice, x, y, cote);
            }
        }
    }

    if police_posee && !ancienne_police.is_null() {
        SelectObject(hdc, ancienne_police);
    }
    SetTextAlign(hdc, ancien_alignement);
    SetTextColor(hdc, ancienne_couleur);
    SetBkMode(hdc, ancien_mode);
    polices.detruire();
    DeleteObject(noir as HGDIOBJ);
    DeleteObject(blanc as HGDIOBJ);
}

/// # Safety
///
/// `hdc` valide, `brosse` une brosse GDI valide.
unsafe fn remplir(hdc: HDC, brosse: HBRUSH, x: i32, y: i32, largeur: i32, hauteur: i32) {
    if largeur <= 0 || hauteur <= 0 {
        return;
    }
    let rect = RECT {
        left: x,
        top: y,
        right: x.saturating_add(largeur),
        bottom: y.saturating_add(hauteur),
    };
    FillRect(hdc, &rect, brosse);
}

/// Dessine le symbole QR, zone de silence comprise.
///
/// Les bords des modules sont calculés en coordonnées cumulées plutôt que par
/// un pas arrondi : sur une imprimante à 600 points par pouce comme à
/// l'écran, un pas arrondi laisserait un liseré clair entre deux modules
/// sombres ou décalerait le dernier module hors du carré, et un lecteur QR
/// refuserait le symbole.
///
/// # Safety
///
/// `hdc`, `noir` et `blanc` doivent être valides.
#[allow(clippy::too_many_arguments)]
unsafe fn dessiner_qr(
    hdc: HDC,
    toile: &Toile,
    noir: HBRUSH,
    blanc: HBRUSH,
    qr: &QrMatrix,
    x: f32,
    y: f32,
    cote: f32,
) {
    let modules = qr.cote();
    if modules == 0 {
        return;
    }
    let total = modules + 2 * SILENCE_MODULES;
    let origine_x = toile.x(x);
    let origine_y = toile.y(y);
    let cote_px = toile.taille(cote);

    // Fond blanc explicite : la zone de silence doit être claire même si la
    // surface de dessous ne l'est pas.
    remplir(hdc, blanc, origine_x, origine_y, cote_px, cote_px);

    let bord = |i: usize| -> i32 {
        let proportion = i as f32 / total as f32;
        arrondi(proportion * cote_px as f32)
    };

    for ligne in 0..modules {
        for colonne in 0..modules {
            if !qr.est_sombre(colonne, ligne) {
                continue;
            }
            let gauche = bord(colonne + SILENCE_MODULES);
            let droite = bord(colonne + SILENCE_MODULES + 1);
            let haut = bord(ligne + SILENCE_MODULES);
            let bas = bord(ligne + SILENCE_MODULES + 1);
            remplir(
                hdc,
                noir,
                origine_x + gauche,
                origine_y + haut,
                (droite - gauche).max(1),
                (bas - haut).max(1),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_toile_centre_la_page_sans_la_deformer() {
        // Zone deux fois plus large que nécessaire : la page doit être
        // centrée horizontalement et coller le haut et le bas.
        let toile = Toile::ajustee(2000, 1414);
        assert!(toile.utilisable());
        assert_eq!(toile.y(0.0), 0);
        assert_eq!(toile.y(HAUTEUR_UNITES), 1414);
        assert_eq!(toile.x(0.0), 500);
        assert_eq!(toile.x(LARGEUR_UNITES), 1500);
    }

    #[test]
    fn une_zone_degeneree_rend_une_toile_inutilisable() {
        for (l, h) in [(0, 100), (100, 0), (-10, -10)] {
            assert!(!Toile::ajustee(l, h).utilisable(), "{l}x{h}");
        }
    }

    #[test]
    fn les_tailles_ne_sont_jamais_nulles() {
        let toile = Toile::ajustee(100, 141);
        assert!(toile.taille(0.01) >= 1, "un trait fin doit rester visible");
    }

    #[test]
    fn l_arrondi_ne_panique_pas_sur_les_valeurs_extremes() {
        assert_eq!(arrondi(f32::NAN), 0);
        assert_eq!(arrondi(f32::INFINITY), 0);
        assert_eq!(arrondi(1e30), i32::MAX);
        assert_eq!(arrondi(-1e30), i32::MIN);
        assert_eq!(arrondi(2.5), 3);
    }
}
